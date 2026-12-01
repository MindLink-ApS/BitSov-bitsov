// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Bitcoin Core RPC client that follows credential rotation.
//!
//! Bitcoin Core writes a new `.cookie` every time it starts. The upstream
//! `RpcClient` keeps the credentials it was built with, so a routine Core
//! restart left every later request rejected with HTTP 401 until the node
//! restarted. This wrapper asks the owner for fresh credentials once on a 401
//! and retries the same request once if they changed. Credentials are never
//! logged or included in errors.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use base64::prelude::BASE64_STANDARD;
use base64::Engine;
use bitcoin::{BlockHash, OutPoint};
use lightning_block_sync::gossip::UtxoSource;
use lightning_block_sync::http::{HttpEndpoint, JsonResponse};
use lightning_block_sync::rpc::RpcClient;
use lightning_block_sync::{AsyncBlockSourceResult, BlockData, BlockHeaderData, BlockSource};

/// Returns fresh Bitcoin Core RPC `(user, password)`, for example by re-reading
/// Core's cookie file, or `None` if they cannot be read right now.
#[derive(Clone)]
pub struct BitcoindCredentialsReload(Arc<dyn Fn() -> Option<(String, String)> + Send + Sync>);

impl BitcoindCredentialsReload {
	/// Wraps a credential source. It is called only after Core answers HTTP 401.
	pub fn new(reload: impl Fn() -> Option<(String, String)> + Send + Sync + 'static) -> Self {
		Self(Arc::new(reload))
	}
}

impl std::fmt::Debug for BitcoindCredentialsReload {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("BitcoindCredentialsReload")
	}
}

fn endpoint(host: &str, port: u16) -> HttpEndpoint {
	HttpEndpoint::for_host(host.to_string()).with_port(port)
}

fn encode_credentials(user: &str, password: &str) -> String {
	BASE64_STANDARD.encode(format!("{}:{}", user, password))
}

/// True for Core's credential rejection. Core answers HTTP 401 with
/// `Content-Length: 0`, which the upstream HTTP client reports as an empty
/// response before it looks at the status; without that header it reports the
/// crate-private HTTP error with status 401. Both are matched by their stable
/// `Display` text; no response contents are inspected or kept. Every Core
/// JSON-RPC answer, success or error, has a body.
pub(crate) fn is_auth_failure(error: &std::io::Error) -> bool {
	let Some(inner) = error.get_ref() else { return false };
	let text = inner.to_string();
	match error.kind() {
		std::io::ErrorKind::Other => text.starts_with("status_code: 401"),
		std::io::ErrorKind::InvalidData => text == "invalid response length: 0 bytes",
		_ => false,
	}
}

pub struct ReloadingRpcClient {
	host: String,
	port: u16,
	current: RwLock<(String, Arc<RpcClient>)>,
	reload: Option<BitcoindCredentialsReload>,
	auth_failed: AtomicBool,
}

impl ReloadingRpcClient {
	pub(crate) fn new(
		host: String, port: u16, rpc_user: String, rpc_password: String,
		reload: Option<BitcoindCredentialsReload>,
	) -> Self {
		let credentials = encode_credentials(&rpc_user, &rpc_password);
		let client = Arc::new(RpcClient::new(&credentials, endpoint(&host, port)));
		Self {
			host,
			port,
			current: RwLock::new((credentials, client)),
			reload,
			auth_failed: AtomicBool::new(false),
		}
	}

	/// True while Core's last answer was HTTP 401, even after a re-read.
	pub(crate) fn auth_failed(&self) -> bool {
		self.auth_failed.load(Ordering::Acquire)
	}

	fn client(&self) -> Arc<RpcClient> {
		Arc::clone(&self.current.read().unwrap().1)
	}

	/// Returns the client to retry with after `used` got HTTP 401, or `None`
	/// if there is nothing newer to try. Under the write lock, a client that
	/// another request installed since `used` wins; otherwise the credentials
	/// are re-read and installed only if they changed.
	fn reload_client(&self, used: &Arc<RpcClient>) -> Option<Arc<RpcClient>> {
		let reload = self.reload.as_ref()?;
		{
			let current = self.current.read().unwrap();
			if !Arc::ptr_eq(&current.1, used) {
				return Some(Arc::clone(&current.1));
			}
		}
		let Some((user, password)) = (reload.0)() else {
			// The re-read failed, but another request may have installed fresh
			// credentials meanwhile.
			let current = self.current.read().unwrap();
			return (!Arc::ptr_eq(&current.1, used)).then(|| Arc::clone(&current.1));
		};
		let credentials = encode_credentials(&user, &password);
		let mut current = self.current.write().unwrap();
		if !Arc::ptr_eq(&current.1, used) {
			return Some(Arc::clone(&current.1));
		}
		if current.0 == credentials {
			return None;
		}
		let client = Arc::new(RpcClient::new(&credentials, endpoint(&self.host, self.port)));
		*current = (credentials, Arc::clone(&client));
		Some(client)
	}

	/// `RpcClient::call_method`, retried once with re-read credentials after HTTP 401.
	pub async fn call_method<T>(
		&self, method: &str, params: &[serde_json::Value],
	) -> std::io::Result<T>
	where
		JsonResponse: TryFrom<Vec<u8>, Error = std::io::Error> + TryInto<T, Error = std::io::Error>,
	{
		let used = self.client();
		let mut result = used.call_method(method, params).await;
		if matches!(&result, Err(e) if is_auth_failure(e)) {
			// Another request may already have installed the new credentials;
			// `reload_client` re-checks that under the lock before re-reading.
			if let Some(client) = self.reload_client(&used) {
				result = client.call_method(method, params).await;
				if result.is_ok() {
					log::warn!(target: "ldk_node::chain_sync",
						"chain_auth_reloaded source=bitcoind: Bitcoin Core RPC credentials re-read after rotation");
				}
			}
		}
		self.observe(&result);
		result
	}

	fn observe<T>(&self, result: &std::io::Result<T>) {
		match result {
			Err(e) if is_auth_failure(e) => {
				if !self.auth_failed.swap(true, Ordering::AcqRel) {
					log::error!(target: "ldk_node::chain_sync",
						"chain_auth_failed source=bitcoind: Bitcoin Core rejected the RPC credentials; \
						check the configured cookie or password file, or restart BitSov");
				}
			},
			// A transport error says nothing about the credentials.
			Err(e) if e.kind() != std::io::ErrorKind::Other => {},
			_ => self.auth_failed.store(false, Ordering::Release),
		}
	}
}

impl BlockSource for ReloadingRpcClient {
	fn get_header<'a>(
		&'a self, header_hash: &'a BlockHash, _height: Option<u32>,
	) -> AsyncBlockSourceResult<'a, BlockHeaderData> {
		Box::pin(async move {
			let header_hash = serde_json::json!(header_hash.to_string());
			Ok(self.call_method("getblockheader", &[header_hash]).await?)
		})
	}

	fn get_block<'a>(
		&'a self, header_hash: &'a BlockHash,
	) -> AsyncBlockSourceResult<'a, BlockData> {
		Box::pin(async move {
			let header_hash = serde_json::json!(header_hash.to_string());
			let verbosity = serde_json::json!(0);
			Ok(BlockData::FullBlock(self.call_method("getblock", &[header_hash, verbosity]).await?))
		})
	}

	fn get_best_block<'a>(&'a self) -> AsyncBlockSourceResult<'a, (BlockHash, Option<u32>)> {
		Box::pin(async move { Ok(self.call_method("getblockchaininfo", &[]).await?) })
	}
}

impl UtxoSource for ReloadingRpcClient {
	fn get_block_hash_by_height<'a>(
		&'a self, block_height: u32,
	) -> AsyncBlockSourceResult<'a, BlockHash> {
		Box::pin(async move {
			let height_param = serde_json::json!(block_height);
			Ok(self.call_method("getblockhash", &[height_param]).await?)
		})
	}

	fn is_output_unspent<'a>(&'a self, outpoint: OutPoint) -> AsyncBlockSourceResult<'a, bool> {
		Box::pin(async move {
			let txid_param = serde_json::json!(outpoint.txid.to_string());
			let vout_param = serde_json::json!(outpoint.vout);
			let include_mempool = serde_json::json!(false);
			let utxo_opt: serde_json::Value =
				self.call_method("gettxout", &[txid_param, vout_param, include_mempool]).await?;
			Ok(!utxo_opt.is_null())
		})
	}
}

#[cfg(test)]
mod bitsov_cookie_rotation_tests {
	use super::*;
	use std::io::{BufRead, BufReader, Read, Write};
	use std::net::TcpListener;
	use std::sync::Mutex;

	/// Minimal Core stand-in: accepts only the credentials in `accepted`, answers
	/// 401 with an empty body otherwise (with `Content-Length: 0` like Core when
	/// `core_like`), and records every Authorization header.
	fn fake_core(
		accepted: Arc<Mutex<String>>, seen: Arc<Mutex<Vec<String>>>, core_like: bool,
	) -> u16 {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let port = listener.local_addr().unwrap().port();
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(stream) = stream else { return };
				let (accepted, seen) = (Arc::clone(&accepted), Arc::clone(&seen));
				std::thread::spawn(move || {
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut writer = stream;
					loop {
						let (mut auth, mut length) = (String::new(), 0usize);
						loop {
							let mut line = String::new();
							if reader.read_line(&mut line).unwrap_or(0) == 0 {
								return;
							}
							let line = line.trim_end();
							if line.is_empty() {
								break;
							}
							let lower = line.to_ascii_lowercase();
							if let Some(value) = lower.strip_prefix("content-length:") {
								length = value.trim().parse().unwrap();
							} else if lower.starts_with("authorization:") {
								auth = line["authorization:".len()..].trim().to_string();
							}
						}
						let mut body = vec![0; length];
						reader.read_exact(&mut body).unwrap();
						seen.lock().unwrap().push(auth.clone());
						let response = if auth == format!("Basic {}", accepted.lock().unwrap()) {
							let body = r#"{"result":101,"error":null,"id":"0"}"#;
							format!(
								"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
								body.len(),
								body
							)
						} else if core_like {
							"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string()
						} else {
							"HTTP/1.1 401 Unauthorized\r\n\r\n".to_string()
						};
						if writer.write_all(response.as_bytes()).is_err() {
							return;
						}
					}
				});
			}
		});
		port
	}

	fn cookie_reload(path: std::path::PathBuf) -> BitcoindCredentialsReload {
		BitcoindCredentialsReload::new(move || {
			let text = std::fs::read_to_string(&path).ok()?;
			let (user, password) = text.trim_end().split_once(':')?;
			Some((user.to_string(), password.to_string()))
		})
	}

	/// Two requests that both got 401 with the old client: whichever reloads
	/// second must still get the newly installed client, not `None`.
	#[test]
	fn concurrent_401s_both_retry_with_the_installed_client() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let client = ReloadingRpcClient::new(
			"127.0.0.1".into(),
			1,
			"__cookie__".into(),
			"old".into(),
			Some(cookie_reload(cookie.clone())),
		);
		let used_a = client.client();
		let used_b = client.client();
		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		let first = client.reload_client(&used_a).expect("first reload installs new credentials");
		assert!(!Arc::ptr_eq(&first, &used_a));
		let second = client.reload_client(&used_b).expect("second request retries too");
		assert!(Arc::ptr_eq(&first, &second));
		// A request that already used the installed client has nothing newer.
		assert!(client.reload_client(&second).is_none());
	}

	#[tokio::test]
	async fn rotated_cookie_is_reread_and_request_retried_once() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let accepted = Arc::new(Mutex::new(encode_credentials("__cookie__", "old")));
		let seen = Arc::new(Mutex::new(Vec::new()));
		let port = fake_core(Arc::clone(&accepted), Arc::clone(&seen), true);
		let client = ReloadingRpcClient::new(
			"127.0.0.1".into(),
			port,
			"__cookie__".into(),
			"old".into(),
			Some(cookie_reload(cookie.clone())),
		);
		let height: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(height, 101);

		// Core restarts: new cookie on disk, old one rejected.
		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		*accepted.lock().unwrap() = encode_credentials("__cookie__", "new");
		let height: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(height, 101);
		assert!(!client.auth_failed());
		let old = format!("Basic {}", encode_credentials("__cookie__", "old"));
		let new = format!("Basic {}", encode_credentials("__cookie__", "new"));
		// The upstream HTTP client resends a failed request once on a fresh
		// connection, so the stale cookie is tried twice before the re-read.
		assert_eq!(*seen.lock().unwrap(), vec![old.clone(), old.clone(), old, new.clone()]);

		// Later requests use the new cookie directly: no further 401.
		let _: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(seen.lock().unwrap().last(), Some(&new));
		assert_eq!(seen.lock().unwrap().len(), 5);
	}

	#[tokio::test]
	async fn unchanged_or_missing_credentials_fail_once_typed_without_secrets() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:SECRET\n").unwrap();
		let accepted = Arc::new(Mutex::new(encode_credentials("__cookie__", "other")));
		let seen = Arc::new(Mutex::new(Vec::new()));
		let port = fake_core(Arc::clone(&accepted), Arc::clone(&seen), true);
		let client = ReloadingRpcClient::new(
			"127.0.0.1".into(),
			port,
			"__cookie__".into(),
			"SECRET".into(),
			Some(cookie_reload(cookie.clone())),
		);
		// Same cookie on disk: no retry, the failure is typed as authentication.
		let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
		assert!(is_auth_failure(&error));
		assert!(client.auth_failed());
		assert_eq!(seen.lock().unwrap().len(), 2);
		assert!(!format!("{error} {error:?}").contains("SECRET"));
		assert!(!format!("{:?}", client.reload).contains("SECRET"));

		// Unreadable cookie: no retry either.
		std::fs::remove_file(&cookie).unwrap();
		assert!(client.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert_eq!(seen.lock().unwrap().len(), 4);

		// Recovery clears the flag.
		std::fs::write(&cookie, "__cookie__:other\n").unwrap();
		let _: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert!(!client.auth_failed());

		// Without a reload source (upstream API) a 401 still marks the failure,
		// also when the 401 carries no Content-Length header.
		let port = fake_core(accepted, seen, false);
		let fixed =
			ReloadingRpcClient::new("127.0.0.1".into(), port, "__cookie__".into(), "stale".into(), None);
		assert!(fixed.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert!(fixed.auth_failed());
	}

	#[test]
	fn only_http_401_counts_as_auth_failure() {
		let other = std::io::Error::other("status_code: 500, contents: ");
		assert!(!is_auth_failure(&other));
		let empty = std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid response length: 0 bytes");
		assert!(is_auth_failure(&empty));
		let large =
			std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid response length: 9 bytes");
		assert!(!is_auth_failure(&large));
		let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "status_code: 401");
		assert!(!is_auth_failure(&refused));
		let auth = std::io::Error::other("status_code: 401, contents: ");
		assert!(is_auth_failure(&auth));
	}
}
