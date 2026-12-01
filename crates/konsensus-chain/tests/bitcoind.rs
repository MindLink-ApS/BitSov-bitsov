use axum::{routing::post, Json, Router};
use konsensus_chain::{BitcoindConfig, BitcoindProvider};
use konsensus_core::traits::chain::{ChainProvider, TrustLevel};
use serde_json::{json, Value};

#[test]
fn file_auth_validation_and_redaction() {
    for auth in [
        json!({"cookie_file":"/tmp/core.cookie"}),
        json!({"rpc_user":"bitsov","rpc_password_file":"/tmp/core.pass"}),
    ] {
        let mut config = auth;
        config["rpc_host"] = json!("localhost");
        config["rpc_port"] = json!(18443);
        assert!(serde_json::from_value::<BitcoindConfig>(config).is_ok());
    }
    for extra in [
        json!({"rpc_password":"SECRET"}),
        json!({"rpc_host":"user:SECRET@localhost"}),
        json!({"rpc_host":"http://localhost"}),
        json!({"rpc_user":"bitsov"}),
        json!({"rpc_password_file":"/tmp/pass"}),
    ] {
        let mut config =
            json!({"rpc_host":"localhost","rpc_port":18443,"cookie_file":"/tmp/core.cookie"});
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(serde_json::from_value::<BitcoindConfig>(config).is_err());
    }
}

#[tokio::test]
async fn rpc_data_pruned_confirmation_and_cookie_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "user:secret\n").unwrap();
    let app = Router::new().route("/", post(|headers: axum::http::HeaderMap, Json(request): Json<Value>| async move {
        // A rotated cookie must be loaded for the next RPC request.
        let auth = headers.get("authorization").unwrap().to_str().unwrap();
        assert_eq!(auth, if request["method"] == "getblockcount" {
            "Basic dXNlcjpzZWNyZXQ="
        } else { "Basic dXNlcjpuZXc=" });
        let result = match request["method"].as_str().unwrap() {
            "getblockcount" => json!(101),
            "getblockchaininfo" => json!({"blocks":101,"headers":101,"initialblockdownload":false,"pruned":true,"pruneheight":100}),
            "getblockhash" => json!("ab".repeat(32)),
            "getblockheader" => json!({"height":101,"hash":"ab".repeat(32),"time":1700000000,"bits":"207fffff"}),
            "estimatesmartfee" => json!({"feerate":0.00002,"blocks":6}),
            "getrawtransaction" => return Json(json!({"result":null,"error":{"code":-5,"message":"SECRET must not escape"},"id":1})),
            "getblock" => json!({"confirmations":2,"tx":["cd".repeat(32)]}),
            _ => panic!("unexpected RPC"),
        };
        Json(json!({"result":result,"error":null,"id":1}))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host":"127.0.0.1","rpc_port":port,"cookie_file":cookie}),
    )
    .unwrap();
    let provider = BitcoindProvider::new(config).unwrap();
    assert_eq!(provider.trust_level(), TrustLevel::FullValidation);
    assert_eq!(provider.get_block_height().await.unwrap(), 101);
    std::fs::write(&cookie, "user:new\n").unwrap();
    assert!(provider.is_synced().await);
    let header = provider.get_block_header(101).await.unwrap();
    assert_eq!(header.bits, 0x207fffff);
    assert_eq!(header.timestamp, 1700000000);
    assert_eq!(provider.estimate_fee(6).await.unwrap().sat_per_vbyte, 2.0);
    assert!(provider.is_tx_confirmed(&"cd".repeat(32), 2).await.unwrap());
    assert!(!provider.is_tx_confirmed(&"cd".repeat(32), 3).await.unwrap());
    assert!(provider.is_tx_confirmed(&"CD".repeat(32), 2).await.unwrap());
    let error = provider
        .is_tx_confirmed(&"ef".repeat(32), 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("SECRET"));
    server.abort();
}

#[test]
fn password_file_contents_are_read_without_trimming_password_spaces() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rpc.pass");
    std::fs::write(&path, " SECRET with spaces \n").unwrap();
    let config: BitcoindConfig = serde_json::from_value(json!({
        "rpc_host":"::1", "rpc_port":18443, "rpc_user":"bitsov", "rpc_password_file":path
    }))
    .unwrap();
    let (user, password) = config.credentials().unwrap();
    assert_eq!(user.as_str(), "bitsov");
    assert_eq!(password.as_str(), " SECRET with spaces ");
    assert!(!format!("{config:?}").contains("SECRET"));
    assert!(!serde_json::to_string(&config).unwrap().contains("SECRET"));
    std::fs::write(&path, "SECRET\nbad").unwrap();
    assert!(!config
        .credentials()
        .unwrap_err()
        .to_string()
        .contains("SECRET"));
}

/// Core restarts between the cookie read and the request: the old cookie is
/// rejected with 401, the provider re-reads the file and retries once.
#[tokio::test]
async fn cookie_rotated_mid_request_is_reread_and_retried_once() {
    use std::sync::{Arc, Mutex};
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:old\n").unwrap();
    // Authorization headers seen, and whether Core has "restarted".
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let (server_seen, server_cookie) = (Arc::clone(&seen), cookie.clone());
    let app = Router::new().route(
        "/",
        post(move |headers: axum::http::HeaderMap| {
            let (seen, cookie) = (Arc::clone(&server_seen), server_cookie.clone());
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                let first = seen.lock().unwrap().is_empty();
                seen.lock().unwrap().push(auth.clone());
                if first {
                    // Restart: rotate the cookie, reject the request that used the old one.
                    std::fs::write(&cookie, "__cookie__:new\n").unwrap();
                }
                // base64("__cookie__:new")
                if auth == "Basic X19jb29raWVfXzpuZXc=" {
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({"result":101,"error":null,"id":1})),
                    )
                } else {
                    (axum::http::StatusCode::UNAUTHORIZED, Json(json!(null)))
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host":"127.0.0.1","rpc_port":port,"cookie_file":cookie}),
    )
    .unwrap();
    let provider = BitcoindProvider::new(config).unwrap();
    assert_eq!(provider.get_block_height().await.unwrap(), 101);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "Basic X19jb29raWVfXzpvbGQ=".to_string(), // base64("__cookie__:old")
            "Basic X19jb29raWVfXzpuZXc=".to_string(),
        ]
    );
    server.abort();
}

/// A cookie Core does not accept is not retried blindly and is reported as an
/// authentication failure without the secret.
#[tokio::test]
async fn rejected_unchanged_cookie_is_typed_and_not_retried() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:SECRET\n").unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);
    let app = Router::new().route(
        "/",
        post(move || {
            server_hits.fetch_add(1, Ordering::SeqCst);
            async { axum::http::StatusCode::UNAUTHORIZED }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host":"127.0.0.1","rpc_port":port,"cookie_file":cookie}),
    )
    .unwrap();
    let provider = BitcoindProvider::new(config).unwrap();
    let error = provider.get_block_height().await.unwrap_err().to_string();
    assert!(error.contains("authentication failed"), "{error}");
    assert!(!error.contains("SECRET"), "{error}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    server.abort();
}

/// A rotated cookie means Core restarted. If it came back on another network,
/// the retry must not answer from the earlier network verification.
#[tokio::test]
async fn rotated_cookie_reverifies_network_before_retry() {
    use std::sync::{Arc, Mutex};
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:old\n").unwrap();
    // (getblockcount calls seen, restarted). Before the restart Core is on
    // regtest; it restarts while the second getblockcount is in flight, rotating
    // the cookie and coming back on signet.
    let state = Arc::new(Mutex::new((0usize, false)));
    let (server_state, server_cookie) = (Arc::clone(&state), cookie.clone());
    let app = Router::new().route(
        "/",
        post(move |headers: axum::http::HeaderMap, Json(body): Json<Value>| {
            let (state, cookie) = (Arc::clone(&server_state), server_cookie.clone());
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                let method = body["method"].as_str().unwrap_or_default().to_string();
                let is_new = auth == "Basic X19jb29raWVfXzpuZXc="; // base64("__cookie__:new")
                let mut state = state.lock().unwrap();
                if method == "getblockcount" && !is_new {
                    state.0 += 1;
                    if state.0 == 2 {
                        state.1 = true;
                        std::fs::write(&cookie, "__cookie__:new\n").unwrap();
                    }
                }
                if state.1 && !is_new {
                    return (axum::http::StatusCode::UNAUTHORIZED, Json(json!(null)));
                }
                let chain = if state.1 { "signet" } else { "regtest" };
                let result = match method.as_str() {
                    "getblockchaininfo" => json!({"chain": chain, "blocks": 101}),
                    _ => json!(101),
                };
                (axum::http::StatusCode::OK, Json(json!({"result": result, "error": null, "id": 1})))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host":"127.0.0.1","rpc_port":port,"cookie_file":cookie}),
    )
    .unwrap();
    let provider = BitcoindProvider::new(config)
        .unwrap()
        .with_network(bitcoin::Network::Regtest);
    // First call verifies regtest and succeeds; Core then restarts on signet.
    assert_eq!(provider.get_block_height().await.unwrap(), 101);
    // The next call gets 401 with the old cookie; the retry must re-verify and refuse.
    let error = provider.get_block_height().await.unwrap_err().to_string();
    assert!(!error.is_empty());
    assert!(provider.get_block_height().await.is_err(), "mismatch must keep refusing");
    server.abort();
}

/// The rotated cookie is rejected too (for example Core rotated again while
/// BitSov re-read it): the network probe's 401 is an authentication failure,
/// not a generic HTTP error, and the original request is not retried.
#[tokio::test]
async fn rejected_rotated_cookie_on_network_probe_is_typed_as_auth() {
    use std::sync::{Arc, Mutex};
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:old\n").unwrap();
    // (Authorization, method) seen; the accepted Authorization header; and
    // whether the next getblockcount restarts Core twice.
    let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let accepted = Arc::new(Mutex::new("Basic X19jb29raWVfXzpvbGQ=".to_string())); // base64("__cookie__:old")
    let armed = Arc::new(Mutex::new(false));
    let (server_seen, server_accepted, server_armed, server_cookie) = (
        Arc::clone(&seen),
        Arc::clone(&accepted),
        Arc::clone(&armed),
        cookie.clone(),
    );
    let app = Router::new().route(
        "/",
        post(move |headers: axum::http::HeaderMap, Json(body): Json<Value>| {
            let (seen, accepted, armed, cookie) = (
                Arc::clone(&server_seen),
                Arc::clone(&server_accepted),
                Arc::clone(&server_armed),
                server_cookie.clone(),
            );
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                let method = body["method"].as_str().unwrap_or_default().to_string();
                seen.lock().unwrap().push((auth.clone(), method.clone()));
                if method == "getblockcount" && std::mem::take(&mut *armed.lock().unwrap()) {
                    // Core restarts twice while this request is in flight: the
                    // cookie BitSov will re-read is already stale.
                    std::fs::write(&cookie, "__cookie__:new\n").unwrap();
                    *accepted.lock().unwrap() = "Basic bmV3ZXI=".to_string();
                }
                if auth != *accepted.lock().unwrap() {
                    return (axum::http::StatusCode::UNAUTHORIZED, Json(json!(null)));
                }
                let result = match method.as_str() {
                    "getblockchaininfo" => json!({"chain": "regtest", "blocks": 101}),
                    _ => json!(101),
                };
                (axum::http::StatusCode::OK, Json(json!({"result": result, "error": null, "id": 1})))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host":"127.0.0.1","rpc_port":port,"cookie_file":cookie}),
    )
    .unwrap();
    let provider = BitcoindProvider::new(config)
        .unwrap()
        .with_network(bitcoin::Network::Regtest);
    assert_eq!(provider.get_block_height().await.unwrap(), 101);
    *armed.lock().unwrap() = true;
    let error = provider.get_block_height().await.unwrap_err().to_string();
    assert!(error.contains("authentication failed"), "{error}");
    let new = "Basic X19jb29raWVfXzpuZXc=".to_string(); // base64("__cookie__:new")
    let with_new: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(auth, _)| *auth == new)
        .map(|(_, method)| method.clone())
        .collect();
    assert_eq!(with_new, vec!["getblockchaininfo".to_string()]);
    server.abort();
}
