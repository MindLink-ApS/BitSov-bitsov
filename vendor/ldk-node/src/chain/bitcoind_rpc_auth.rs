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
//! and retries the same request once if they changed. Changed credentials mean
//! Core restarted, possibly on another network, so the network is verified
//! again before any request is served with them. Credentials are never logged
//! or included in errors.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::prelude::BASE64_STANDARD;
use base64::Engine;
use bitcoin::{BlockHash, Network, OutPoint};
use lightning_block_sync::gossip::UtxoSource;
use lightning_block_sync::http::{HttpEndpoint, JsonResponse};
use lightning_block_sync::rpc::RpcClient;
use lightning_block_sync::{AsyncBlockSourceResult, BlockData, BlockHeaderData, BlockSource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// Bitcoin Core came back on a different network than the node's after its
/// credentials rotated. Requests are refused until Core reports the node's
/// network again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitcoindNetworkMismatch {
	/// The node's configured network.
	pub expected: Network,
	/// What Core reported, or `None` if its `chain` was missing or unknown.
	pub reported: Option<Network>,
}

impl std::fmt::Display for BitcoindNetworkMismatch {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self.reported {
			Some(reported) => write!(
				f,
				"Bitcoin Core is on {} but this node runs on {}; refusing its chain data",
				reported, self.expected
			),
			None => write!(
				f,
				"Bitcoin Core reported an unknown chain but this node runs on {}; refusing its chain data",
				self.expected
			),
		}
	}
}

impl std::error::Error for BitcoindNetworkMismatch {}

fn endpoint(host: &str, port: u16) -> HttpEndpoint {
	HttpEndpoint::for_host(host.to_string()).with_port(port)
}

fn encode_credentials(user: &str, password: &str) -> String {
	BASE64_STANDARD.encode(format!("{}:{}", user, password))
}

/// How an upstream error relates to Core's credential rejection.
#[derive(Debug, PartialEq, Eq)]
enum AuthSignal {
	/// The crate-private HTTP error with status 401.
	Rejected,
	/// An empty response. The upstream HTTP client reports `Content-Length: 0`
	/// before it looks at the status, so this may be Core's 401 or any other
	/// empty answer (for example a proxy's 503); the status must be probed.
	EmptyBody,
	/// Anything else, including a non-401 HTTP status.
	Other,
}

/// Classifies `error` by its stable `Display` text; no response contents are
/// inspected or kept. Every Core JSON-RPC answer, success or error, has a body.
fn auth_signal(error: &std::io::Error) -> AuthSignal {
	let Some(inner) = error.get_ref() else { return AuthSignal::Other };
	let text = inner.to_string();
	match error.kind() {
		std::io::ErrorKind::Other if text.starts_with("status_code: 401") => AuthSignal::Rejected,
		std::io::ErrorKind::InvalidData if text == "invalid response length: 0 bytes" => {
			AuthSignal::EmptyBody
		},
		_ => AuthSignal::Other,
	}
}

/// Upper bound for the status probe after an empty response.
const STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a request's outcome says about the credentials it used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialVerdict {
	/// Core answered HTTP 401.
	Rejected,
	/// Core, or whatever answered in its place, confirmed a status other than
	/// 401, so the credentials are not what failed.
	NotRejected,
	/// Nothing was confirmed either way, for example a transport error or a
	/// status probe that could not be read.
	Unknown,
}

/// `Host` header value for `host`, with an IPv6 literal in brackets.
fn host_header(host: &str, port: u16) -> String {
	if host.contains(':') && !host.starts_with('[') {
		format!("[{}]:{}", host, port)
	} else {
		format!("{}:{}", host, port)
	}
}

/// One set of credentials with its client. `network_verified` is false from
/// the moment credentials change until Core reports the node's network.
struct Installed {
	credentials: String,
	client: RpcClient,
	network_verified: AtomicBool,
}

pub struct ReloadingRpcClient {
	host: String,
	port: u16,
	network: Network,
	current: RwLock<Arc<Installed>>,
	reload: Option<BitcoindCredentialsReload>,
	auth_failed: AtomicBool,
}

impl ReloadingRpcClient {
	pub(crate) fn new(
		host: String, port: u16, rpc_user: String, rpc_password: String,
		reload: Option<BitcoindCredentialsReload>, network: Network,
	) -> Self {
		let credentials = encode_credentials(&rpc_user, &rpc_password);
		// The configured credentials keep upstream behavior: no extra network
		// check before the first request.
		let installed = Self::install(&host, port, credentials, true);
		Self {
			host,
			port,
			network,
			current: RwLock::new(installed),
			reload,
			auth_failed: AtomicBool::new(false),
		}
	}

	fn install(host: &str, port: u16, credentials: String, verified: bool) -> Arc<Installed> {
		let client = RpcClient::new(&credentials, endpoint(host, port));
		Arc::new(Installed { credentials, client, network_verified: AtomicBool::new(verified) })
	}

	/// True while Core's last answer was HTTP 401, even after a re-read.
	pub(crate) fn auth_failed(&self) -> bool {
		self.auth_failed.load(Ordering::Acquire)
	}

	fn client(&self) -> Arc<Installed> {
		Arc::clone(&self.current.read().unwrap())
	}

	/// Returns the client to retry with after `used` got HTTP 401, or `None`
	/// if there is nothing newer to try. Under the write lock, a client that
	/// another request installed since `used` wins; otherwise the credentials
	/// are re-read and installed only if they changed. A newly installed
	/// client starts with its network unverified.
	fn reload_client(&self, used: &Arc<Installed>) -> Option<Arc<Installed>> {
		let reload = self.reload.as_ref()?;
		{
			let current = self.current.read().unwrap();
			if !Arc::ptr_eq(&current, used) {
				return Some(Arc::clone(&current));
			}
		}
		let Some((user, password)) = (reload.0)() else {
			// The re-read failed, but another request may have installed fresh
			// credentials meanwhile.
			let current = self.current.read().unwrap();
			return (!Arc::ptr_eq(&current, used)).then(|| Arc::clone(&current));
		};
		let credentials = encode_credentials(&user, &password);
		let mut current = self.current.write().unwrap();
		if !Arc::ptr_eq(&current, used) {
			return Some(Arc::clone(&current));
		}
		if current.credentials == credentials {
			return None;
		}
		let installed = Self::install(&self.host, self.port, credentials, false);
		*current = Arc::clone(&installed);
		Some(installed)
	}

	/// Before serving anything with `installed`, make sure Core is on the
	/// node's network if those credentials have not been verified yet. A
	/// mismatch is refused with [`BitcoindNetworkMismatch`] and stays refused:
	/// the next request asks Core again.
	async fn ensure_network(&self, installed: &Installed) -> std::io::Result<()> {
		let expected = self.network;
		if installed.network_verified.load(Ordering::Acquire) {
			return Ok(());
		}
		let info: serde_json::Value =
			installed.client.call_method("getblockchaininfo", &[]).await?;
		// Core accepted these credentials, whatever network it is on.
		self.auth_failed.store(false, Ordering::Release);
		let reported = info["chain"].as_str().and_then(|chain| Network::from_core_arg(chain).ok());
		if reported != Some(expected) {
			log::error!(target: "ldk_node::chain_sync",
				"chain_network_mismatch source=bitcoind: Bitcoin Core restarted on another network; refusing its chain data");
			return Err(std::io::Error::other(BitcoindNetworkMismatch { expected, reported }));
		}
		installed.network_verified.store(true, Ordering::Release);
		Ok(())
	}

	async fn call_verified<T>(
		&self, installed: &Installed, method: &str, params: &[serde_json::Value],
	) -> std::io::Result<T>
	where
		JsonResponse: TryFrom<Vec<u8>, Error = std::io::Error> + TryInto<T, Error = std::io::Error>,
	{
		self.ensure_network(installed).await?;
		installed.client.call_method(method, params).await
	}

	/// Rejected only if `result` is Core's credential rejection. An empty
	/// response is confirmed by [`Self::probe_status`]; a probe that reads a
	/// status other than 401 confirms the credentials were not what failed.
	async fn credential_verdict<T>(
		&self, result: &std::io::Result<T>, installed: &Installed,
	) -> CredentialVerdict {
		let Err(error) = result else { return CredentialVerdict::NotRejected };
		match auth_signal(error) {
			AuthSignal::Rejected => CredentialVerdict::Rejected,
			AuthSignal::EmptyBody => match self.probe_status(&installed.credentials).await {
				Some(401) => CredentialVerdict::Rejected,
				Some(_) => CredentialVerdict::NotRejected,
				None => CredentialVerdict::Unknown,
			},
			// A non-401 status, a JSON-RPC error or a network mismatch is an
			// answer past the credential check; a transport error says nothing.
			AuthSignal::Other if error.kind() == std::io::ErrorKind::Other => {
				CredentialVerdict::NotRejected
			},
			AuthSignal::Other => CredentialVerdict::Unknown,
		}
	}

	/// Status code of a minimal request of our own with the same credentials,
	/// or `None` if it could not be read in time. The upstream HTTP error that
	/// carries the status is crate-private and an empty response never reaches
	/// it, so the status is asked for again. Only the status line is read; the
	/// rest of the answer is discarded and the connection closed. The probe is
	/// a read-only `getblockcount`; Core checks credentials before the method.
	async fn probe_status(&self, credentials: &str) -> Option<u16> {
		let body = r#"{"method":"getblockcount","params":[],"id":"status-probe"}"#;
		let request = format!(
			"POST / HTTP/1.1\r\n\
			 Host: {}\r\n\
			 Authorization: Basic {}\r\n\
			 Connection: close\r\n\
			 Content-Type: application/json\r\n\
			 Content-Length: {}\r\n\
			 \r\n\
			 {}",
			host_header(&self.host, self.port),
			credentials,
			body.len(),
			body
		);
		let probe = async {
			let mut stream =
				tokio::net::TcpStream::connect((self.host.as_str(), self.port)).await.ok()?;
			stream.write_all(request.as_bytes()).await.ok()?;
			// "HTTP/1.1 401"
			let mut line = [0u8; 12];
			stream.read_exact(&mut line).await.ok()?;
			if !line.starts_with(b"HTTP/1.") || line[8] != b' ' {
				return None;
			}
			std::str::from_utf8(&line[9..12]).ok()?.parse().ok()
		};
		tokio::time::timeout(STATUS_PROBE_TIMEOUT, probe).await.ok().flatten()
	}

	/// `RpcClient::call_method`, retried once with re-read credentials after HTTP 401.
	pub async fn call_method<T>(
		&self, method: &str, params: &[serde_json::Value],
	) -> std::io::Result<T>
	where
		JsonResponse: TryFrom<Vec<u8>, Error = std::io::Error> + TryInto<T, Error = std::io::Error>,
	{
		let used = self.client();
		let mut result = self.call_verified(&used, method, params).await;
		let mut verdict = self.credential_verdict(&result, &used).await;
		if verdict == CredentialVerdict::Rejected {
			// Another request may already have installed the new credentials;
			// `reload_client` re-checks that under the lock before re-reading.
			if let Some(installed) = self.reload_client(&used) {
				result = self.call_verified(&installed, method, params).await;
				verdict = self.credential_verdict(&result, &installed).await;
				if result.is_ok() {
					log::warn!(target: "ldk_node::chain_sync",
						"chain_auth_reloaded source=bitcoind: Bitcoin Core RPC credentials re-read after rotation");
				}
			}
		}
		self.observe(verdict);
		result
	}

	fn observe(&self, verdict: CredentialVerdict) {
		match verdict {
			CredentialVerdict::Rejected => {
				if !self.auth_failed.swap(true, Ordering::AcqRel) {
					log::error!(target: "ldk_node::chain_sync",
						"chain_auth_failed source=bitcoind: Bitcoin Core rejected the RPC credentials; \
						check the configured cookie or password file, or restart BitSov");
				}
			},
			CredentialVerdict::NotRejected => self.auth_failed.store(false, Ordering::Release),
			CredentialVerdict::Unknown => {},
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

	/// Core's credential rejection: 401 with `Content-Length: 0`.
	const CORE_401: &str = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
	/// A 401 without `Content-Length`.
	const BARE_401: &str = "HTTP/1.1 401 Unauthorized\r\n\r\n";
	/// An empty non-auth answer, for example from a proxy in front of Core.
	const EMPTY_503: &str = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";

	/// Minimal Core stand-in: accepts only the credentials in `accepted` and
	/// answers `reject` otherwise. Records every Authorization header in `seen`
	/// and every `(Authorization, method)` in `calls`. `getblockchaininfo`
	/// reports `chain`; every other method answers 101.
	#[derive(Clone)]
	struct FakeCore {
		accepted: Arc<Mutex<String>>,
		seen: Arc<Mutex<Vec<String>>>,
		calls: Arc<Mutex<Vec<(String, String)>>>,
		chain: Arc<Mutex<&'static str>>,
		reject: Arc<Mutex<&'static str>>,
	}

	impl FakeCore {
		fn new(accepted: &str, reject: &'static str) -> Self {
			Self {
				accepted: Arc::new(Mutex::new(accepted.to_string())),
				seen: Arc::new(Mutex::new(Vec::new())),
				calls: Arc::new(Mutex::new(Vec::new())),
				chain: Arc::new(Mutex::new("regtest")),
				reject: Arc::new(Mutex::new(reject)),
			}
		}

		fn seen(&self) -> Vec<String> {
			self.seen.lock().unwrap().clone()
		}

		/// Methods requested with `credentials`.
		fn methods_with(&self, credentials: &str) -> Vec<String> {
			let auth = format!("Basic {}", credentials);
			let calls = self.calls.lock().unwrap();
			calls.iter().filter(|(a, _)| *a == auth).map(|(_, m)| m.clone()).collect()
		}

		fn start(&self) -> u16 {
			let listener = TcpListener::bind("127.0.0.1:0").unwrap();
			let port = listener.local_addr().unwrap().port();
			let fake = self.clone();
			std::thread::spawn(move || {
				for stream in listener.incoming() {
					let Ok(stream) = stream else { return };
					let fake = fake.clone();
					std::thread::spawn(move || fake.serve(stream));
				}
			});
			port
		}

		fn serve(&self, stream: std::net::TcpStream) {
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
				if reader.read_exact(&mut body).is_err() {
					return;
				}
				let request: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
				let method = request["method"].as_str().unwrap_or_default().to_string();
				self.seen.lock().unwrap().push(auth.clone());
				self.calls.lock().unwrap().push((auth.clone(), method.clone()));
				let response = if auth == format!("Basic {}", self.accepted.lock().unwrap()) {
					let result = if method == "getblockchaininfo" {
						serde_json::json!({ "chain": *self.chain.lock().unwrap(), "blocks": 101 })
					} else {
						serde_json::json!(101)
					};
					let body = serde_json::json!({ "result": result, "error": null, "id": "0" })
						.to_string();
					format!(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
						body.len(),
						body
					)
				} else {
					self.reject.lock().unwrap().to_string()
				};
				if writer.write_all(response.as_bytes()).is_err() {
					return;
				}
			}
		}
	}

	fn cookie_reload(path: std::path::PathBuf) -> BitcoindCredentialsReload {
		BitcoindCredentialsReload::new(move || {
			let text = std::fs::read_to_string(&path).ok()?;
			let (user, secret) = text.trim_end().split_once(':')?;
			Some((user.to_string(), secret.to_string()))
		})
	}

	fn cookie_client(
		port: u16, secret: &str, cookie: &std::path::Path, network: Network,
	) -> ReloadingRpcClient {
		ReloadingRpcClient::new(
			"127.0.0.1".into(),
			port,
			"__cookie__".into(),
			secret.into(),
			Some(cookie_reload(cookie.to_path_buf())),
			network,
		)
	}

	/// Two requests that both got 401 with the old client: whichever reloads
	/// second must still get the newly installed client, not `None`.
	#[test]
	fn concurrent_401s_both_retry_with_the_installed_client() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let client = cookie_client(1, "old", &cookie, Network::Regtest);
		let used_a = client.client();
		let used_b = client.client();
		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		let first = client.reload_client(&used_a).expect("first reload installs new credentials");
		assert!(!Arc::ptr_eq(&first, &used_a));
		assert!(!first.network_verified.load(Ordering::Acquire));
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
		let core = FakeCore::new(&encode_credentials("__cookie__", "old"), CORE_401);
		let port = core.start();
		let client = cookie_client(port, "old", &cookie, Network::Regtest);
		let height: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(height, 101);

		// Core restarts on the same network: new cookie on disk, old one rejected.
		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		*core.accepted.lock().unwrap() = encode_credentials("__cookie__", "new");
		let height: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(height, 101);
		assert!(!client.auth_failed());
		let old = format!("Basic {}", encode_credentials("__cookie__", "old"));
		let new = format!("Basic {}", encode_credentials("__cookie__", "new"));
		// The upstream HTTP client resends a failed request once on a fresh
		// connection, so the stale cookie is tried twice; the empty answer is
		// then confirmed as a 401 by one status probe before the re-read. The
		// new cookie is first used to verify the network, then for the request.
		assert_eq!(core.seen(), vec![old.clone(), old.clone(), old.clone(), old, new.clone(), new.clone()]);
		assert_eq!(
			core.methods_with(&encode_credentials("__cookie__", "new")),
			vec!["getblockchaininfo", "getblockcount"]
		);

		// Later requests use the new cookie directly: no further 401 or check.
		let _: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(core.seen().last(), Some(&new));
		assert_eq!(core.seen().len(), 7);
	}

	/// Core restarted on another network: the rotated cookie is accepted, but
	/// nothing is served from that network, now or on later requests, until
	/// Core reports the node's network again.
	#[tokio::test]
	async fn rotation_to_another_network_is_refused() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let core = FakeCore::new(&encode_credentials("__cookie__", "old"), CORE_401);
		let port = core.start();
		let client = cookie_client(port, "old", &cookie, Network::Regtest);
		let _: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();

		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		*core.accepted.lock().unwrap() = encode_credentials("__cookie__", "new");
		*core.chain.lock().unwrap() = "signet";
		for _ in 0..2 {
			let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
			let mismatch = error
				.get_ref()
				.and_then(|inner| inner.downcast_ref::<BitcoindNetworkMismatch>())
				.expect("typed network mismatch");
			assert_eq!(
				*mismatch,
				BitcoindNetworkMismatch { expected: Network::Regtest, reported: Some(Network::Signet) }
			);
			assert!(error.to_string().contains("refusing"));
			assert!(!client.auth_failed());
		}
		// Only the network was asked with the new cookie; no request was served.
		let new = encode_credentials("__cookie__", "new");
		assert_eq!(core.methods_with(&new), vec!["getblockchaininfo", "getblockchaininfo"]);

		// Core comes back on the node's network: requests are served again.
		*core.chain.lock().unwrap() = "regtest";
		let height: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert_eq!(height, 101);
		assert_eq!(core.methods_with(&new).last().map(String::as_str), Some("getblockcount"));
	}

	/// An empty answer that is not a 401 (for example a proxy's 503) is neither
	/// an authentication failure nor a reason to re-read the cookie.
	#[tokio::test]
	async fn empty_non_401_response_is_not_an_auth_failure() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let core = FakeCore::new("never", EMPTY_503);
		let port = core.start();
		let client = cookie_client(port, "old", &cookie, Network::Regtest);
		// A changed cookie on disk would be retried if this counted as a 401.
		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
		assert_eq!(auth_signal(&error), AuthSignal::EmptyBody);
		assert!(!client.auth_failed());
		let old = format!("Basic {}", encode_credentials("__cookie__", "old"));
		// Request, upstream resend, status probe; no re-read and no retry.
		assert_eq!(core.seen(), vec![old.clone(), old.clone(), old]);
		assert_eq!(client.probe_status(&encode_credentials("__cookie__", "old")).await, Some(503));
	}

	#[tokio::test]
	async fn unchanged_or_missing_credentials_fail_once_typed_without_secrets() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:SECRET\n").unwrap();
		let core = FakeCore::new(&encode_credentials("__cookie__", "other"), CORE_401);
		let port = core.start();
		let client = cookie_client(port, "SECRET", &cookie, Network::Regtest);
		// Same cookie on disk: no retry, the failure is typed as authentication.
		let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
		assert_eq!(auth_signal(&error), AuthSignal::EmptyBody);
		assert!(client.auth_failed());
		// Request, upstream resend, status probe.
		assert_eq!(core.seen().len(), 3);
		assert!(!format!("{error} {error:?}").contains("SECRET"));
		assert!(!format!("{:?}", client.reload).contains("SECRET"));

		// Unreadable cookie: no retry either.
		std::fs::remove_file(&cookie).unwrap();
		assert!(client.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert_eq!(core.seen().len(), 6);

		// Recovery clears the flag.
		std::fs::write(&cookie, "__cookie__:other\n").unwrap();
		let _: serde_json::Value = client.call_method("getblockcount", &[]).await.unwrap();
		assert!(!client.auth_failed());

		// Without a reload source (upstream API) a 401 still marks the failure,
		// also when the 401 carries no Content-Length header.
		*core.reject.lock().unwrap() = BARE_401;
		let port = core.start();
		let fixed = ReloadingRpcClient::new(
			"127.0.0.1".into(),
			port,
			"__cookie__".into(),
			"stale".into(),
			None,
			Network::Regtest,
		);
		assert!(fixed.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert!(fixed.auth_failed());
	}

	/// After a 401, a later empty answer whose probe reads another status (for
	/// example a proxy's 503) shows the credentials are no longer what fails,
	/// so the flag is cleared; an unreadable probe leaves it as it was.
	#[tokio::test]
	async fn confirmed_non_401_after_401_clears_auth_failed() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let core = FakeCore::new("never", CORE_401);
		let port = core.start();
		let client = cookie_client(port, "old", &cookie, Network::Regtest);
		assert!(client.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert!(client.auth_failed());

		*core.reject.lock().unwrap() = EMPTY_503;
		let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
		assert_eq!(auth_signal(&error), AuthSignal::EmptyBody);
		assert!(!client.auth_failed());

		// Unknown outcomes keep the last confirmed state.
		client.observe(CredentialVerdict::Rejected);
		client.observe(CredentialVerdict::Unknown);
		assert!(client.auth_failed());
	}

	/// A 401 followed by a rotation onto another network: Core accepted the new
	/// credentials, so the flag is cleared even though the request is refused.
	#[tokio::test]
	async fn auth_into_network_mismatch_clears_auth_failed() {
		let dir = tempfile::tempdir().unwrap();
		let cookie = dir.path().join(".cookie");
		std::fs::write(&cookie, "__cookie__:old\n").unwrap();
		let core = FakeCore::new("never", CORE_401);
		let port = core.start();
		let client = cookie_client(port, "old", &cookie, Network::Regtest);
		assert!(client.call_method::<serde_json::Value>("getblockcount", &[]).await.is_err());
		assert!(client.auth_failed());

		std::fs::write(&cookie, "__cookie__:new\n").unwrap();
		*core.accepted.lock().unwrap() = encode_credentials("__cookie__", "new");
		*core.chain.lock().unwrap() = "signet";
		let error = client.call_method::<serde_json::Value>("getblockcount", &[]).await.unwrap_err();
		assert!(error.get_ref().and_then(|e| e.downcast_ref::<BitcoindNetworkMismatch>()).is_some());
		assert!(!client.auth_failed());
	}

	/// The status probe brackets an IPv6 literal in its `Host` header.
	#[tokio::test]
	async fn status_probe_brackets_ipv6_host() {
		let Ok(listener) = TcpListener::bind("[::1]:0") else { return };
		let port = listener.local_addr().unwrap().port();
		let host = Arc::new(Mutex::new(String::new()));
		let seen = Arc::clone(&host);
		std::thread::spawn(move || {
			let (stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream.try_clone().unwrap());
			loop {
				let mut line = String::new();
				if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
					break;
				}
				if let Some(value) = line.trim_end().strip_prefix("Host:") {
					*seen.lock().unwrap() = value.trim().to_string();
				}
			}
			let mut stream = stream;
			let _ = stream.write_all(CORE_401.as_bytes());
		});
		let client = ReloadingRpcClient::new(
			"::1".into(),
			port,
			"__cookie__".into(),
			"x".into(),
			None,
			Network::Regtest,
		);
		assert_eq!(client.probe_status(&encode_credentials("__cookie__", "x")).await, Some(401));
		assert_eq!(*host.lock().unwrap(), format!("[::1]:{}", port));
		assert_eq!(host_header("127.0.0.1", 8332), "127.0.0.1:8332");
		assert_eq!(host_header("[::1]", 8332), "[::1]:8332");
	}

	#[test]
	fn only_http_401_counts_as_auth_failure() {
		let other = std::io::Error::other("status_code: 500, contents: ");
		assert_eq!(auth_signal(&other), AuthSignal::Other);
		// An empty body needs a status probe before it counts.
		let empty = std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid response length: 0 bytes");
		assert_eq!(auth_signal(&empty), AuthSignal::EmptyBody);
		let large =
			std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid response length: 9 bytes");
		assert_eq!(auth_signal(&large), AuthSignal::Other);
		let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "status_code: 401");
		assert_eq!(auth_signal(&refused), AuthSignal::Other);
		let auth = std::io::Error::other("status_code: 401, contents: ");
		assert_eq!(auth_signal(&auth), AuthSignal::Rejected);
	}
}
