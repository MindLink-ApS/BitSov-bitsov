//! The device-key flow over the real router: request → owner approves at the
//! control socket → signed intent → the token carries a recipient-bound spend.

#![allow(dead_code)]

mod common;

#[path = "common/owner_console.rs"]
mod owner_console;
use owner_console::OwnerConsole;

#[path = "common/scoped_trace.rs"]
mod scoped_trace;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use tower::ServiceExt;

use konsensus_api::control::{self, ControlContext, ControlRequest, ControlResponse};
use konsensus_api::pairing::device::{intent_message, registration_message};
use konsensus_api::pairing::{self, PairingService, RelationIntent};
use konsensus_api::state::AppState;

use common::*;

const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn call(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    call_router(test_router(state.clone()), method, uri, body, token).await
}

async fn remote_call(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let router = konsensus_api::build_remote_router_with_limiter(
        state.clone(),
        Arc::new(konsensus_api::rate_limit::RateLimiter::new(10_000)),
    )
    .layer(axum::extract::connect_info::MockConnectInfo(
        "127.0.0.1:40001".parse::<std::net::SocketAddr>().unwrap(),
    ));
    call_router(router, method, uri, body, token).await
}

const REMOTE_TRANSPORT: [u8; 32] = [19; 32];

fn noise_remote_router(
    state: Arc<AppState>,
    client_id: &str,
    client_static: [u8; 32],
) -> axum::Router {
    konsensus_api::build_remote_router_with_limiter(
        state,
        Arc::new(konsensus_api::rate_limit::RateLimiter::new(10_000)),
    )
    .layer(axum::extract::connect_info::MockConnectInfo(
        "127.0.0.1:40001".parse::<std::net::SocketAddr>().unwrap(),
    ))
    .layer(axum::Extension(
        konsensus_api::rate_limit::AuthenticatedNoise {
            client_id: client_id.to_string().into(),
            binding: konsensus_api::sas::NoiseBinding {
                handshake_hash: [1; 32],
                client_static,
                box_public_key: [3; 32],
            },
        },
    ))
}

/// Relation intents on the remote router require the tunnel Noise binding.
async fn relation_call(
    remote: bool,
    state: &Arc<AppState>,
    client_id: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    if remote {
        call_router(
            noise_remote_router(state.clone(), client_id, REMOTE_TRANSPORT),
            "POST",
            "/api/v1/pair/relation-intent",
            body,
            token,
        )
        .await
    } else {
        call(state, "POST", "/api/v1/pair/relation-intent", body, token).await
    }
}

async fn enroll_call(
    remote: bool,
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    if remote {
        remote_call(state, method, uri, body, token).await
    } else {
        call(state, method, uri, body, token).await
    }
}

async fn call_router(
    router: axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let body = body
        .map(|b| Body::from(b.to_string()))
        .unwrap_or_else(Body::empty);
    let response = router.oneshot(req.body(body).unwrap()).await.unwrap();
    let status = response.status();
    if uri.starts_with("/api/v1/pair/relation-intent") {
        assert!(!response
            .headers()
            .keys()
            .any(|name| name.as_str().contains("reason")));
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)})),
    )
}

// Reopen durable authority as locked startup does. Password verification is
// injected here; the node locked_mode_tests cover real seed decryption/startup.
async fn assert_locked_restart(
    state: &Arc<AppState>,
    owner: ed25519_dalek::VerifyingKey,
    client: &pairing::PairedClient,
    device: &EcdsaKeyPair,
    key_id: &str,
    expected_ids: &[&str],
    expected_status: StatusCode,
) {
    use axum::extract::ConnectInfo;
    use konsensus_api::locked::{locked_router, unlock_message, LockedState, UnlockError};
    use konsensus_api::rate_limit::RemoteTunnelClients;
    let node_id = state.identity.node_id().to_hex();
    let service = Arc::new(
        PairingService::open(
            state.data_dir.as_ref().unwrap(),
            pairing::identity_fingerprint(&node_id),
            false,
        )
        .unwrap()
        .with_pairing_closed(),
    );
    let clients = Arc::new(RemoteTunnelClients::default());
    let peer: std::net::SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let _guard = clients.register(peer, client.client_id.clone());
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let verified_node = node_id.clone();
    let router = locked_router(Arc::new(LockedState::new(
        node_id,
        service.clone(),
        clients,
        move |password| {
            if password == "contract-test-password" {
                Ok((verified_node.clone(), owner))
            } else {
                Err(UnlockError::Failed)
            }
        },
        tx,
    )));
    let request = |path: &str, body: Value| {
        Request::builder()
            .method("POST")
            .uri(path)
            .extension(ConnectInfo(peer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = router
        .clone()
        .oneshot(request("/api/v1/node/unlock/challenge", json!({})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16384)
        .await
        .unwrap();
    let challenge: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(challenge["key_ids"], json!(expected_ids));
    let message = unlock_message(
        &service.bound_fingerprint(),
        &client.client_id,
        client.epoch,
        key_id,
        challenge["challenge"].as_str().unwrap(),
        &hex::encode(service.box_transport_pubkey()),
    );
    let signature = hex::encode(
        device
            .sign(&ring::rand::SystemRandom::new(), message.as_bytes())
            .unwrap()
            .as_ref(),
    );
    let response = router
        .oneshot(request(
            "/api/v1/node/unlock",
            json!({
                "challenge": challenge["challenge"], "key_id": key_id,
                "signature": signature, "password": "contract-test-password",
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), expected_status);
    if expected_status == StatusCode::NO_CONTENT {
        assert_eq!(rx.await.unwrap().as_str(), "contract-test-password");
    } else {
        assert!(
            rx.try_recv().is_err(),
            "unapproved key must never hand off the password"
        );
    }
}

#[tokio::test]
async fn register_once_then_sign_per_peer_over_http() {
    register_device_over_http(false, false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn headless_register_once_then_sign_per_peer_over_http() {
    register_device_over_http(true, false).await;
}

#[tokio::test]
async fn tunnel_registration_console_approval_then_locked_restart_unlocks() {
    // Isolate the tracing subscriber from parallel tests' callsite caches.
    const CHILD: &str = "BITSOV_REMOTE_RELATION_LOG_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tunnel_registration_console_approval_then_locked_restart_unlocks",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use tracing::instrument::WithSubscriber;

    scoped_trace::preserve_scoped_interest();
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    async {
        register_device_over_http(false, true).await;
        second_device_tunnel_contract().await;
        let router = konsensus_api::build_remote_router(test_state()).layer(
            axum::middleware::from_fn_with_state(
                Arc::new(konsensus_api::rate_limit::RemoteTunnelClients::default()),
                konsensus_api::rate_limit::remote_tunnel_identity,
            ),
        );
        let (status, _) = call_router(
            router,
            "POST",
            "/api/v1/pair/relation-intent?PRIVATE_QUERY",
            Some(json!({"signature": "PRIVATE_SIGNATURE"})),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }
    .with_subscriber(subscriber)
    .await;
    let captured = std::fs::read_to_string(log.path()).unwrap();
    for (code, reason) in [
        (401, "unauthorized"),
        (403, "bad_signature"),
        (403, "replayed_nonce"),
        (409, "stale_or_future"),
        (403, "unknown_or_revoked_key"),
        (401, "wrong_epoch"),
        (403, "provisional_session"),
        (403, "owner_channel_off"),
        (400, "cap_exceeded"),
        (403, "cap_exceeded"),
        (403, "no_pairing"),
        (403, "noise_required"),
        (403, "invalid_pairing"),
        (403, "device_approvals_disabled"),
        (400, "console_grant_live"),
        (429, "rate_limited"),
        (422, "malformed"),
        (500, "tunnel_identity_unavailable"),
    ] {
        assert!(
            captured.lines().any(|line| {
                line.contains("INFO")
                    && line.contains("path=\"/api/v1/pair/relation-intent\"")
                    && line.contains(&format!("status={code}"))
                    && line.contains(&format!("code={code}"))
                    && line.contains(&format!("reason=\"{reason}\""))
            }),
            "missing refusal {code}/{reason}: {captured}"
        );
    }
    assert!(!captured.contains("PRIVATE_SIGNATURE"));
    assert!(!captured.contains("PRIVATE_QUERY"));
    assert!(!captured.contains("PRIVATE_UNKNOWN_KEY"));
    assert!(!captured.contains(&"0f".repeat(16)));
    for line in captured
        .lines()
        .filter(|line| line.contains("relation intent refused"))
    {
        assert!(!line.contains(PEER));
        assert!(!line.contains("status=200"));
        for field in ["nonce", "signature", "device_key", "public_key", "body"] {
            assert!(!line.contains(&format!("{field}=")), "{line}");
        }
    }
}

struct NoOwnerTerminal;
impl std::io::Write for NoOwnerTerminal {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(6))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn register_device_over_http(headless: bool, remote: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let console = OwnerConsole::default();
    let owner = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", &[9u8; 32]).unwrap();
    let service = Arc::new(
        PairingService::open(tmp.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(if headless {
                Box::new(NoOwnerTerminal)
            } else {
                Box::new(console.clone())
            })
            .without_stdout_code()
            .with_owner_config("/Users/owner/bitsov/konsensus.toml".into())
            .with_owner_approval_key(owner.verifying_key()),
    );
    let state = Arc::new(AppState {
        pairing: Some(Arc::clone(&service)),
        data_dir: Some(tmp.path().to_path_buf()),
        ..(*base).clone()
    });

    // Use a transport-bound remote pairing for the tunnel case.
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let client = if remote {
        service
            .create_ticket_remote_pairing("desktop app", &pubkey, &REMOTE_TRANSPORT)
            .unwrap()
    } else {
        let outcome = service.request_pairing("desktop app", &pubkey).unwrap();
        let challenge =
            std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
        let sig = hex::encode(
            key.sign(&PairingService::proof_message(
                &outcome.pair_id,
                &pubkey,
                &challenge,
            ))
            .to_bytes(),
        );
        service
            .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
            .unwrap()
    };
    let token = || async {
        let challenge = service.issue_token_challenge(&client.client_id).unwrap();
        let sig = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
        let (status, body) = call(
            &state,
            "POST",
            "/api/v1/pair/token",
            Some(json!({"client_id": client.client_id, "challenge": challenge, "signature": sig})),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    };
    let read = token().await;
    let read_token = read["token"].as_str().unwrap().to_string();

    // The device key (Secure Enclave on the Mac; ring here).
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let device =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(device.public_key().as_ref());
    let sign = |msg: &str| hex::encode(device.sign(&rng, msg.as_bytes()).unwrap().as_ref());

    if remote {
        let intent = RelationIntent {
            device_key_id: "PRIVATE_UNKNOWN_KEY".into(),
            peer: PEER.into(),
            level: 1,
            budget_msat: 200_000,
            per_act_max_msat: 20_000,
            window_secs: 86_400,
            issued_at: chrono::Utc::now().timestamp(),
            nonce: "ab".repeat(16),
        };
        let payload = json!({"intent": intent, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &intent))});
        let (status, _) = relation_call(
            true,
            &state,
            &client.client_id,
            Some(payload.clone()),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // A paired token with no Noise session never reaches the signature check.
        let (status, body) = remote_call(
            &state,
            "POST",
            "/api/v1/pair/relation-intent",
            Some(payload.clone()),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            body["error"].as_str(),
            Some("matching authenticated Noise session required")
        );
        assert!(body.get("reason").is_none(), "{body}");
        // A Noise session whose transport key is not this pairing's is refused
        // before the signature is checked.
        let (status, body) = call_router(
            noise_remote_router(state.clone(), &client.client_id, [7; 32]),
            "POST",
            "/api/v1/pair/relation-intent",
            Some(payload),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(service.device_keys_for(&client.client_id).is_empty());
        assert!(service.grant_view_for(&client.client_id).is_none());
    }

    let (status, reg) = enroll_call(remote, &state, "POST", "/api/v1/pair/device-key", Some(json!({
        "public_key": public, "name": "MacBook", "proof": sign(&registration_message(&fp, &client.client_id, &public)),
    })), Some(&read_token)).await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    let op_id = reg["op_id"].as_str().unwrap().to_string();
    assert_eq!(
        reg["owner_action"],
        format!(
            "konsensus device approve --op {op_id} --config /Users/owner/bitsov/konsensus.toml"
        )
    );
    let approval_path = service.dir().join(format!("owner-approval-{op_id}"));
    let code = if headless {
        std::fs::read_to_string(&approval_path)
            .unwrap()
            .lines()
            .find_map(|line| {
                line.split_once("type this code when it asks: ")
                    .map(|(_, code)| code.to_string())
            })
            .unwrap()
    } else {
        assert!(!approval_path.exists());
        console.owner_code(&op_id)
    };
    assert!(
        !reg.to_string().contains(&code),
        "the app never sees the owner code"
    );

    // Pending until the owner approves at the socket; the app cannot.
    let status_path = format!("/api/v1/pair/device-key/{op_id}");
    let (_, pending) =
        enroll_call(remote, &state, "GET", &status_path, None, Some(&read_token)).await;
    assert_eq!(pending["status"], "pending");
    let ctx = ControlContext {
        service: Arc::clone(&service),
        identity_fingerprint: fp.clone(),
        data_dir: tmp.path().to_path_buf(),
        mnemonic_path: tmp.path().join("mnemonic.txt"),
        replacement_guard: control::ReplacementGuard {
            layout: konsensus_api::bootstrap::DataDirLayout::new(tmp.path()),
            uses_identity_derived_keys: false,
            has_identity_passphrase: false,
        },
    };
    // The owner CLI signs the tuple the node describes.
    let tuple = match control::handle(
        &ctx,
        ControlRequest::Describe {
            op_id: op_id.clone(),
        },
    ) {
        ControlResponse::Describe {
            device: Some(t), ..
        } => t,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        (
            tuple.node.as_str(),
            tuple.client_pubkey.as_str(),
            tuple.device_public_key.as_str()
        ),
        (fp.as_str(), pubkey.as_str(), public.as_str())
    );
    let owner_signature = hex::encode(
        owner
            .sign(
                pairing::device::owner_approval_message(
                    &tuple.node,
                    &tuple.client_pubkey,
                    tuple.epoch,
                    &tuple.device_public_key,
                )
                .as_bytes(),
            )
            .to_bytes(),
    );
    let reply = control::handle(
        &ctx,
        ControlRequest::ApproveDeviceKey {
            op_id: op_id.clone(),
            confirmation: code,
            owner_signature,
        },
    );
    assert!(matches!(reply, ControlResponse::Ok { .. }), "{reply:?}");
    let (_, done) = enroll_call(remote, &state, "GET", &status_path, None, Some(&read_token)).await;
    assert_eq!(done["status"], "registered");
    let key_id = reg["key_id"].as_str().unwrap();
    assert_locked_restart(
        &state,
        owner.verifying_key(),
        &client,
        &device,
        key_id,
        &[key_id],
        StatusCode::NO_CONTENT,
    )
    .await;
    assert!(!approval_path.exists());
    let (_, keys) = enroll_call(
        remote,
        &state,
        "GET",
        "/api/v1/pair/device-keys",
        None,
        Some(&read_token),
    )
    .await;
    assert_eq!(keys["device_keys"].as_array().unwrap().len(), 1, "{keys}");
    assert_eq!(keys["owner_control"], true);
    assert_eq!(keys["local_owner_device"], false);
    assert_eq!(
        (keys["node"].as_str(), keys["client_id"].as_str()),
        (Some(fp.as_str()), Some(client.client_id.as_str()))
    );
    assert_eq!(keys["epoch"].as_u64(), Some(client.epoch));

    // A bad signature is a 403 for this request, never a 401 that re-pairs.
    let key_id = reg["key_id"].as_str().unwrap().to_string();
    let intent = RelationIntent {
        device_key_id: key_id,
        peer: PEER.into(),
        level: 1,
        budget_msat: 200_000,
        per_act_max_msat: 20_000,
        window_secs: 86_400,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: "0f".repeat(16),
    };
    if remote {
        for (field, value, expected) in [
            (
                "issued_at",
                json!(intent.issued_at - 600),
                StatusCode::CONFLICT,
            ),
            (
                "issued_at",
                json!(intent.issued_at + 600),
                StatusCode::CONFLICT,
            ),
            ("budget_msat", json!(100_000_001), StatusCode::BAD_REQUEST),
            ("window_secs", json!(86_401), StatusCode::BAD_REQUEST),
            ("level", json!(2), StatusCode::FORBIDDEN),
        ] {
            let mut changed = serde_json::to_value(&intent).unwrap();
            changed[field] = value;
            let changed: RelationIntent = serde_json::from_value(changed).unwrap();
            let (status, body) = relation_call(true, &state, &client.client_id,
                Some(json!({"intent": changed, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &changed))})),
                Some(&read_token)).await;
            assert_eq!(status, expected, "{body}");
            assert!(
                body.get("reason").is_none(),
                "internal reason leaked: {body}"
            );
            assert!(service.grant_view_for(&client.client_id).is_none());
        }
        let wrong_epoch_token = konsensus_api::auth::create_paired_token(
            &base.identity.node_id().to_hex(),
            &state.jwt_secret,
            client.scopes.clone(),
            &client.client_id,
            client.epoch + 1,
            &fp,
        )
        .unwrap();
        let payload = json!({"intent": intent, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &intent))});
        let (status, body) = relation_call(
            true,
            &state,
            &client.client_id,
            Some(payload.clone()),
            Some(&wrong_epoch_token),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({"raw": "invalid token"}));
        let off = Arc::new(AppState {
            pairing: Some(Arc::new(
                PairingService::open(tmp.path(), fp.clone(), false)
                    .unwrap()
                    .with_owner_approval_key(owner.verifying_key()),
            )),
            ..(*state).clone()
        });
        let (status, _) = relation_call(
            true,
            &off,
            &client.client_id,
            Some(payload.clone()),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let unpaired = konsensus_api::auth::create_token(
            &base.identity.node_id().to_hex(),
            &state.jwt_secret,
            client.scopes.clone(),
        )
        .unwrap();
        let (status, _) = relation_call(
            true,
            &state,
            &client.client_id,
            Some(payload.clone()),
            Some(&unpaired),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let disabled = Arc::new(AppState {
            pairing: Some(Arc::new(
                PairingService::open(tmp.path(), fp.clone(), true)
                    .unwrap()
                    .with_device_authority_disabled(pairing::device::SEED_NOT_ENCRYPTED),
            )),
            ..(*state).clone()
        });
        let (status, body) = relation_call(
            true,
            &disabled,
            &client.client_id,
            Some(payload.clone()),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // This reason was already public before log-only reasons were added.
        assert_eq!(body["reason"], "seed_not_encrypted");
        let limited = konsensus_api::build_remote_router_with_limiter(
            state.clone(),
            Arc::new(konsensus_api::rate_limit::RateLimiter::new(0)),
        )
        .layer(axum::extract::connect_info::MockConnectInfo(
            "127.0.0.1:40001".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let (status, _) = call_router(
            limited,
            "POST",
            "/api/v1/pair/relation-intent",
            Some(payload),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
    let message = intent_message(&fp, &client.client_id, client.epoch, &intent);
    let valid_signature = sign(&message);
    let wrong_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let wrong_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, wrong_pkcs8.as_ref(), &rng)
            .unwrap();
    let wrong_signature = hex::encode(wrong_key.sign(&rng, message.as_bytes()).unwrap().as_ref());
    for (payload, token, expected) in [
        (
            json!({"intent": intent, "signature": valid_signature}),
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            json!({"intent": intent}),
            Some(read_token.as_str()),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"intent": intent, "signature": ""}),
            Some(read_token.as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"intent": intent, "signature": "PRIVATE_SIGNATURE"}),
            Some(read_token.as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"intent": intent, "signature": wrong_signature}),
            Some(read_token.as_str()),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, body) =
            relation_call(remote, &state, &client.client_id, Some(payload), token).await;
        assert_eq!(status, expected, "{body}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(
                body,
                json!({
                    "code": 403,
                    "error": "the device signature did not verify, or that intent was already used",
                })
            );
        }
        assert!(service.grant_view_for(&client.client_id).is_none());
    }
    let (status, body) = relation_call(
        remote,
        &state,
        &client.client_id,
        Some(json!({"intent": intent, "signature": sign("something else")})),
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (_, none) = call(&state, "GET", "/api/v1/pair/grant", None, Some(&read_token)).await;
    assert!(none["grant"].is_null(), "{none}");

    let (status, body) = relation_call(
        remote,
        &state,
        &client.client_id,
        Some(json!({
            "intent": intent, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &intent)),
        })),
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["recipients_only"], true);
    assert_eq!(body["grant"]["per_call_max_msat"], 6_000);
    let envelope_a = body["envelope_id"]
        .as_str()
        .expect("relation-intent envelope_id");
    assert_eq!(body["grant"]["envelope_id_by_recipient"][PEER], envelope_a);
    let (status, status_body) =
        call(&state, "GET", "/api/v1/status", None, Some(&read_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(status_body["api_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "relation_envelope_id_v1"));
    assert!(status_body["api_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "relation_intent_v2"));

    // Replaying the accepted nonce must neither renew nor replace the envelope.
    let before = serde_json::to_value(service.grant_view_for(&client.client_id)).unwrap();
    let (status, replay) = relation_call(
        remote,
        &state,
        &client.client_id,
        Some(json!({"intent": intent, "signature": valid_signature})),
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{replay}");
    assert_eq!(
        replay,
        json!({
            "code": 403,
            "error": "the device signature did not verify, or that intent was already used",
        })
    );
    assert_eq!(
        serde_json::to_value(service.grant_view_for(&client.client_id)).unwrap(),
        before
    );
    // A fresh token now carries spend, and GET /pair/grant shows the envelope.
    let spend = token().await;
    assert!(
        spend["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "spend"),
        "{spend}"
    );
    let (_, grant) = call(
        &state,
        "GET",
        "/api/v1/pair/grant",
        None,
        Some(spend["token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(
        grant["grant"]["per_recipient_msat"][PEER], 200_000,
        "{grant}"
    );
    assert_eq!(
        grant["grant"]["per_act_max_by_recipient"][PEER], 20_000,
        "{grant}"
    );

    assert_eq!(grant["grant"]["envelope_id_by_recipient"][PEER], envelope_a);
    let mut renewal = intent.clone();
    renewal.nonce = "10".repeat(16);
    let (status, renewed) = relation_call(remote, &state, &client.client_id,
        Some(json!({"intent": renewal, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &renewal))})),
        Some(&read_token)).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert!(renewed["envelope_id"].is_string());
    assert_ne!(renewed["envelope_id"], envelope_a);
    assert_eq!(renewed["grant"]["op_id"], body["grant"]["op_id"]);
    let (_, current) = call(&state, "GET", "/api/v1/pair/grant", None, Some(&read_token)).await;
    assert_eq!(
        current["grant"]["envelope_id_by_recipient"][PEER],
        renewed["envelope_id"]
    );

    // Cancel: a new registration request, withdrawn by the client.
    let other = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap()
            .as_ref(),
        &rng,
    )
    .unwrap();
    let other_pub = hex::encode(other.public_key().as_ref());
    let proof = hex::encode(
        other
            .sign(
                &rng,
                registration_message(&fp, &client.client_id, &other_pub).as_bytes(),
            )
            .unwrap()
            .as_ref(),
    );
    let (_, reg2) = enroll_call(
        remote,
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key": other_pub, "name": "iPad", "proof": proof})),
        Some(&read_token),
    )
    .await;
    let op2 = reg2["op_id"].as_str().unwrap();
    let (status, _) = enroll_call(
        remote,
        &state,
        "DELETE",
        &format!("/api/v1/pair/device-key/{op2}"),
        None,
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, gone) = enroll_call(
        remote,
        &state,
        "GET",
        &format!("/api/v1/pair/device-key/{op2}"),
        None,
        Some(&read_token),
    )
    .await;
    assert_eq!(gone["status"], "absent");

    // Local restart retains the signer and accepts only a device delegation.
    let owner_verifier = owner.verifying_key();
    let local = Arc::new(
        PairingService::open(tmp.path(), fp.clone(), false)
            .unwrap()
            .with_local_owner_device()
            .with_owner_signing_key(owner)
            .without_stdout_code(),
    );
    let local_state = Arc::new(AppState {
        pairing: Some(local.clone()),
        ..(*state).clone()
    });
    let (_, keys) = call(
        &local_state,
        "GET",
        "/api/v1/pair/device-keys",
        None,
        Some(&read_token),
    )
    .await;
    assert_eq!(keys["owner_device_count"], 1);
    // A second device has its own pairing, as it would after ticket enrollment.
    let second_signer = SigningKey::from_bytes(&[10; 32]);
    let second = local
        .create_ticket_remote_pairing(
            "second desktop",
            &hex::encode(second_signer.verifying_key().to_bytes()),
            &[20; 32],
        )
        .unwrap();
    let challenge = local.issue_token_challenge(&second.client_id).unwrap();
    let signature = hex::encode(second_signer.sign(challenge.as_bytes()).to_bytes());
    let (status, token) = call(
        &local_state,
        "POST",
        "/api/v1/pair/token",
        Some(
            json!({"client_id": second.client_id, "challenge": challenge, "signature": signature}),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let second_token = token["token"].as_str().unwrap();
    let proof = hex::encode(
        other
            .sign(
                &rng,
                registration_message(&fp, &second.client_id, &other_pub).as_bytes(),
            )
            .unwrap()
            .as_ref(),
    );
    let (status, reg) = call(
        &local_state,
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key": other_pub, "name": "phone", "proof": proof})),
        Some(second_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    let second_key_id = reg["key_id"].as_str().unwrap();
    assert_locked_restart(
        &local_state,
        owner_verifier,
        &second,
        &other,
        second_key_id,
        &[],
        StatusCode::FORBIDDEN,
    )
    .await;
    let op = reg["op_id"].as_str().unwrap();
    let msg = reg["delegation_message"].as_str().unwrap();
    assert!(msg.starts_with("bitsov-owner-delegation-v1\nnode:"));
    let (_, pending) = call(
        &local_state,
        "GET",
        &format!("/api/v1/pair/device-key/{op}"),
        None,
        Some(second_token),
    )
    .await;
    assert_eq!(pending["delegation_message"], msg);
    let uri = format!("/api/v1/pair/device-key/{op}/delegate");
    let body = json!({"approver_key_id": intent.device_key_id, "signature": sign(msg)});
    let (status, _) = call(&local_state, "POST", &uri, Some(body.clone()), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &local_state,
        "POST",
        &uri,
        Some(json!({"approver_key_id": intent.device_key_id, "signature": sign("wrong tuple")})),
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(local.device_keys().len(), 1);
    let (status, approved) = call(
        &local_state,
        "POST",
        &uri,
        Some(body.clone()),
        Some(&read_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "registered");
    assert_eq!(approved["key_id"], reg["key_id"]);
    let (_, keys) = call(
        &local_state,
        "GET",
        "/api/v1/pair/device-keys",
        None,
        Some(&read_token),
    )
    .await;
    assert_eq!(keys["owner_device_count"], 2);
    // key_ids is per pairing, not a node-wide list: both devices survive relock.
    assert_locked_restart(
        &local_state,
        owner_verifier,
        &client,
        &device,
        &intent.device_key_id,
        &[&intent.device_key_id],
        StatusCode::NO_CONTENT,
    )
    .await;
    assert_locked_restart(
        &local_state,
        owner_verifier,
        &second,
        &other,
        second_key_id,
        &[second_key_id],
        StatusCode::NO_CONTENT,
    )
    .await;
    let (status, _) = call(&local_state, "POST", &uri, Some(body), Some(&read_token)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    if remote {
        // Two nonces succeeded above; the service limit is 30 per client/hour.
        for n in 2..=30 {
            let mut fresh = intent.clone();
            fresh.nonce = format!("{n:032x}");
            let before = serde_json::to_value(local.grant_view_for(&client.client_id)).unwrap();
            let (status, body) = relation_call(true, &local_state, &client.client_id,
                Some(json!({"intent": fresh, "signature": sign(&intent_message(&fp, &client.client_id, client.epoch, &fresh))})),
                Some(&read_token)).await;
            assert_eq!(
                status,
                if n < 30 {
                    StatusCode::OK
                } else {
                    StatusCode::TOO_MANY_REQUESTS
                },
                "{body}"
            );
            if n == 30 {
                assert_eq!(
                    serde_json::to_value(local.grant_view_for(&client.client_id)).unwrap(),
                    before
                );
            }
        }
        // Reopen in console mode to exercise a live console grant conflict.
        let console_service = Arc::new(
            PairingService::open(tmp.path(), fp.clone(), true)
                .unwrap()
                .with_owner_console(Box::new(console.clone()))
                .without_stdout_code()
                .with_owner_approval_key(owner_verifier),
        );
        let op = console_service
            .create_elevation_request(&client.client_id, vec![konsensus_api::auth::Scope::Spend])
            .unwrap();
        console_service
            .grant_elevation(
                &op.op_id,
                &console.owner_code(&op.op_id),
                konsensus_api::spend_budget::GrantTerms::new(1_000_000),
            )
            .unwrap();
        let console_state = Arc::new(AppState {
            pairing: Some(console_service.clone()),
            ..(*state).clone()
        });
        let before =
            serde_json::to_value(console_service.grant_view_for(&client.client_id)).unwrap();
        let (status, body) = relation_call(
            true,
            &console_state,
            &client.client_id,
            Some(json!({"intent": intent, "signature": valid_signature})),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.get("reason").is_none());
        assert_eq!(
            serde_json::to_value(console_service.grant_view_for(&client.client_id)).unwrap(),
            before
        );
        let options = pairing::console::RevokeOptions {
            root: intent.device_key_id.clone(),
            cascade: false,
            with_pairing: false,
            keep: vec![],
            allow_zero_owner: false,
        };
        let plan = console_service
            .console_revoke_devices(&options, None)
            .unwrap();
        console_service
            .console_revoke_devices(&options, Some(&plan.confirmation))
            .unwrap();
        let (status, body) = relation_call(
            true,
            &console_state,
            &client.client_id,
            Some(json!({"intent": intent, "signature": valid_signature})),
            Some(&read_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            body,
            json!({"code": 403, "error": "scope is not grantable to a pairing: unknown or revoked device key"})
        );
    }
}

#[tokio::test]
async fn a_plaintext_seed_node_says_why_touch_id_is_off() {
    let tmp = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let service = Arc::new(
        PairingService::open(tmp.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(Box::new(OwnerConsole::default()))
            .without_stdout_code()
            .with_device_authority_disabled(pairing::device::SEED_NOT_ENCRYPTED),
    );
    let state = Arc::new(AppState {
        pairing: Some(Arc::clone(&service)),
        data_dir: Some(tmp.path().to_path_buf()),
        ..(*base).clone()
    });
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let outcome = service.request_pairing("desktop app", &pubkey).unwrap();
    let challenge =
        std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let sig = hex::encode(
        key.sign(&PairingService::proof_message(
            &outcome.pair_id,
            &pubkey,
            &challenge,
        ))
        .to_bytes(),
    );
    let client = service
        .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
        .unwrap();
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let sig = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let (_, tok) = call(
        &state,
        "POST",
        "/api/v1/pair/token",
        Some(json!({"client_id": client.client_id, "challenge": challenge, "signature": sig})),
        None,
    )
    .await;
    let token = tok["token"].as_str().unwrap();

    // The app can tell before trying.
    let (_, keys) = call(&state, "GET", "/api/v1/pair/device-keys", None, Some(token)).await;
    assert_eq!(keys["device_approvals"], "seed_not_encrypted", "{keys}");
    // And a request is refused with the same stable reason.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let device =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(device.public_key().as_ref());
    let proof = hex::encode(
        device
            .sign(
                &rng,
                registration_message(&fp, &client.client_id, &public).as_bytes(),
            )
            .unwrap()
            .as_ref(),
    );
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key": public, "name": "MacBook", "proof": proof})),
        Some(token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "seed_not_encrypted", "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("Encrypt your recovery phrase"),
        "{body}"
    );
}

#[tokio::test]
async fn local_mode_reports_owner_count_and_requires_delegation() {
    let tmp = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let owner = PairingService::open(tmp.path(), fp.clone(), true)
        .unwrap()
        .without_stdout_code();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let outcome = owner.request_pairing("desktop app", &pubkey).unwrap();
    let challenge =
        std::fs::read(owner.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let sig = hex::encode(
        key.sign(&PairingService::proof_message(
            &outcome.pair_id,
            &pubkey,
            &challenge,
        ))
        .to_bytes(),
    );
    let client = owner
        .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
        .unwrap();
    drop(owner);
    let service = Arc::new(
        PairingService::open(tmp.path(), fp, false)
            .unwrap()
            .with_local_owner_device()
            .with_owner_approval_key(SigningKey::from_bytes(&[14; 32]).verifying_key())
            .without_stdout_code(),
    );
    let state = Arc::new(AppState {
        pairing: Some(Arc::clone(&service)),
        data_dir: Some(tmp.path().to_path_buf()),
        ..(*base).clone()
    });
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let sig = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let (_, tok) = call(
        &state,
        "POST",
        "/api/v1/pair/token",
        Some(json!({"client_id": client.client_id, "challenge": challenge, "signature": sig})),
        None,
    )
    .await;
    let token = tok["token"].as_str().unwrap();
    let (status, keys) = call(&state, "GET", "/api/v1/pair/device-keys", None, Some(token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys["owner_control"], false);
    assert_eq!(keys["local_owner_device"], true);
    assert_eq!(keys["device_approvals"], "enabled");
    assert_eq!(keys["owner_device_count"], 0);
    let (status, _) = call(
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key": "04", "name": "mac", "proof": "00"})),
        Some(token),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for route in ["/api/v1/pair/device-key/op/approve"] {
        let (status, _) = call(&state, "POST", route, Some(json!({})), Some(token)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert!(service.pending_device_keys().is_empty());
    assert!(service.device_keys().is_empty());
}

#[tokio::test]
async fn pending_registration_cap_is_node_wide_and_cancel_frees_a_slot() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let console = OwnerConsole::default();
    let service = Arc::new(
        PairingService::open(dir.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code()
            .with_owner_approval_key(SigningKey::from_bytes(&[42; 32]).verifying_key()),
    );
    let state = Arc::new(AppState {
        pairing: Some(service.clone()),
        ..(*base).clone()
    });
    let rng = ring::rand::SystemRandom::new();
    let device = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap()
            .as_ref(),
        &rng,
    )
    .unwrap();
    let public = hex::encode(device.public_key().as_ref());
    let mut requests = Vec::new();
    for n in 0..9 {
        let signer = SigningKey::from_bytes(&[n + 1; 32]);
        let client = service
            .create_ticket_remote_pairing(
                "phone",
                &hex::encode(signer.verifying_key().to_bytes()),
                &[n + 1; 32],
            )
            .unwrap();
        let challenge = service.issue_token_challenge(&client.client_id).unwrap();
        let signature = hex::encode(signer.sign(challenge.as_bytes()).to_bytes());
        let token = service
            .issue_token(
                &state.identity.node_id().to_hex(),
                &state.jwt_secret,
                &client.client_id,
                &challenge,
                &signature,
            )
            .unwrap()
            .token;
        let proof = hex::encode(
            device
                .sign(
                    &rng,
                    registration_message(&fp, &client.client_id, &public).as_bytes(),
                )
                .unwrap()
                .as_ref(),
        );
        requests.push((
            token,
            json!({"public_key": public, "name": "phone", "proof": proof}),
        ));
    }
    let mut first_op = String::new();
    for (n, (token, body)) in requests.iter().take(8).enumerate() {
        let (status, reg) = enroll_call(
            n % 2 == 0,
            &state,
            "POST",
            "/api/v1/pair/device-key",
            Some(body.clone()),
            Some(token),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{reg}");
        if n == 0 {
            first_op = reg["op_id"].as_str().unwrap().into();
        }
    }
    let console_before = console.text();
    let (token, body) = &requests[8];
    for remote in [false, true] {
        let (status, response) = enroll_call(
            remote,
            &state,
            "POST",
            "/api/v1/pair/device-key",
            Some(body.clone()),
            Some(token),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{response}");
    }
    assert_eq!(
        console.text(),
        console_before,
        "over-cap requests must not print owner challenges"
    );
    assert_eq!(service.pending_device_keys().len(), 8);
    let (status, _) = remote_call(
        &state,
        "DELETE",
        &format!("/api/v1/pair/device-key/{first_op}"),
        None,
        Some(&requests[0].0),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, reg) = remote_call(
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(body.clone()),
        Some(token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    assert_eq!(service.pending_device_keys().len(), 8);

    // Reopen durable pending requests with elapsed timestamps, avoiding a
    // wall-clock sleep: replacement at capacity must still use only one slot.
    let path = service.dir().join("clients.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for pending in file["pending_device_keys"].as_array_mut().unwrap() {
        pending["expires_at"] = (chrono::Utc::now().timestamp() + 800).into();
        pending["created_at"] = (chrono::Utc::now().timestamp() - 100).into();
    }
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let reopen = || {
        let service = Arc::new(
            PairingService::open(dir.path(), fp.clone(), true)
                .unwrap()
                .with_owner_console(Box::new(console.clone()))
                .without_stdout_code()
                .with_owner_approval_key(SigningKey::from_bytes(&[42; 32]).verifying_key()),
        );
        Arc::new(AppState {
            pairing: Some(service),
            ..(*base).clone()
        })
    };
    let reopened = reopen();
    let (status, reg) = remote_call(
        &reopened,
        "POST",
        "/api/v1/pair/device-key",
        Some(body.clone()),
        Some(token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "replacement at capacity: {reg}");
    assert_eq!(
        reopened
            .pairing
            .as_ref()
            .unwrap()
            .pending_device_keys()
            .len(),
        8
    );
    // An expired request frees a slot for a different client after restart.
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["pending_device_keys"][0]["expires_at"] = 0.into();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let reopened = reopen();
    let (status, reg) = remote_call(
        &reopened,
        "POST",
        "/api/v1/pair/device-key",
        Some(requests[0].1.clone()),
        Some(&requests[0].0),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "expiry frees capacity: {reg}");
    assert_eq!(
        reopened
            .pairing
            .as_ref()
            .unwrap()
            .pending_device_keys()
            .len(),
        8
    );
}

#[tokio::test]
async fn tunnel_client_cannot_cancel_another_clients_pending_device_key() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let service = Arc::new(
        PairingService::open(dir.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(Box::new(OwnerConsole::default()))
            .without_stdout_code()
            .with_owner_approval_key(SigningKey::from_bytes(&[42; 32]).verifying_key()),
    );
    let state = Arc::new(AppState {
        pairing: Some(service.clone()),
        ..(*base).clone()
    });
    let mut clients = Vec::new();
    for seed in [1, 2] {
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let client = service
            .create_ticket_remote_pairing(
                "phone",
                &hex::encode(signer.verifying_key().to_bytes()),
                &[seed; 32],
            )
            .unwrap();
        let challenge = service.issue_token_challenge(&client.client_id).unwrap();
        let signature = hex::encode(signer.sign(challenge.as_bytes()).to_bytes());
        let token = service
            .issue_token(
                &state.identity.node_id().to_hex(),
                &state.jwt_secret,
                &client.client_id,
                &challenge,
                &signature,
            )
            .unwrap()
            .token;
        clients.push((client, token));
    }
    let (a, a_token) = &clients[0];
    let (_, b_token) = &clients[1];
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let device =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(device.public_key().as_ref());
    let proof = hex::encode(
        device
            .sign(
                &rng,
                registration_message(&fp, &a.client_id, &public).as_bytes(),
            )
            .unwrap()
            .as_ref(),
    );
    let (status, reg) = remote_call(
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key": public, "name": "phone", "proof": proof})),
        Some(a_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    let op_id = reg["op_id"].as_str().unwrap();
    let path = format!("/api/v1/pair/device-key/{op_id}");
    assert_eq!(
        service.device_key_status(&a.client_id, op_id),
        pairing::DeviceKeyStatus::Pending
    );

    let unknown = remote_call(
        &state,
        "DELETE",
        "/api/v1/pair/device-key/unknown-operation",
        None,
        Some(b_token),
    )
    .await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{:?}", unknown.1);
    let refused = remote_call(&state, "DELETE", &path, None, Some(b_token)).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{:?}", refused.1);
    assert_eq!(refused, unknown, "another client's op must look unknown");

    let (status, pending) = remote_call(&state, "GET", &path, None, Some(a_token)).await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    assert_eq!(pending["status"], "pending");
}

#[tokio::test]
async fn tunnel_keeps_approval_and_owner_management_routes_absent() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let service = Arc::new(
        PairingService::open(
            dir.path(),
            pairing::identity_fingerprint(&base.identity.node_id().to_hex()),
            true,
        )
        .unwrap(),
    );
    let signer = SigningKey::from_bytes(&[71; 32]);
    let client = service
        .create_ticket_remote_pairing(
            "phone",
            &hex::encode(signer.verifying_key().to_bytes()),
            &[72; 32],
        )
        .unwrap();
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let signature = hex::encode(signer.sign(challenge.as_bytes()).to_bytes());
    let token = service
        .issue_token(
            &base.identity.node_id().to_hex(),
            &base.jwt_secret,
            &client.client_id,
            &challenge,
            &signature,
        )
        .unwrap()
        .token;
    let state = Arc::new(AppState {
        pairing: Some(service),
        ..(*base).clone()
    });
    for (method, path) in [
        ("POST", "/api/v1/pair/device-key/op/approve"),
        ("DELETE", "/api/v1/pair/device-keys/key"),
        ("GET", "/api/v1/pair"),
        ("POST", "/api/v1/pair/revoke"),
        ("POST", "/api/v1/pair/window"),
        ("POST", "/api/v1/pair/request"),
        ("POST", "/api/v1/pair/confirm"),
        ("POST", "/api/v1/pair/approve"),
        ("POST", "/api/v1/pair/first-contact-grant"),
        ("POST", "/api/v1/identity/replacement-request"),
        ("POST", "/api/v1/auth/local"),
        ("GET", "/metrics"),
    ] {
        for token in [None, Some(token.as_str())] {
            assert_eq!(
                remote_call(&state, method, path, Some(json!({})), token)
                    .await
                    .0,
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
        }
    }
}

// Pin the route declarations themselves: merging the full local device router
// would accidentally expose self-revocation.
#[test]
fn remote_pairing_route_declarations_are_an_explicit_allowlist() {
    let source = include_str!("../src/handlers/pairing_routes.rs");
    let remote = source
        .split("pub fn remote_routes(")
        .nth(1)
        .unwrap()
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    assert!(!remote.contains(".merge("));
    assert!(!remote.contains(".nest("));
    let compact: String = remote.chars().filter(|c| !c.is_whitespace()).collect();
    let declarations: Vec<_> = compact
        .split(".route(")
        .skip(1)
        .map(|route| {
            let mut depth = 1;
            let end = route
                .char_indices()
                .find_map(|(i, c)| {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    (depth == 0).then_some(i)
                })
                .unwrap();
            route[..end].trim_end_matches(',')
        })
        .collect();
    assert_eq!(
        declarations,
        vec![
            r#""/api/v1/pair/approval-request",post(super::owner_approval_routes::request)"#,
            r#""/api/v1/pair/approval/:op_id",get(super::owner_approval_routes::status)"#,
            r#""/api/v1/pair/approvals/pending",get(super::owner_approval_routes::pending)"#,
            r#""/api/v1/pair/approval/:op_id/approve",post(super::owner_approval_routes::approve)"#,
            r#""/api/v1/pair/ticket",get(super::owner_device_routes::ticket_challenge).post(super::owner_device_routes::mint_ticket)"#,
            r#""/api/v1/pair/device-key/pending",get(super::owner_device_routes::pending_devices)"#,
            r#""/api/v1/pair/device-key/:op_id/delegation",get(super::owner_device_routes::pending_device)"#,
            r#""/api/v1/pair/device-key/:op_id/delegate",post(super::owner_device_routes::delegate)"#,
            r#""/api/v1/pair/challenge",get(remote_pair_challenge)"#,
            r#""/api/v1/pair/token",post(pair_token)"#,
            r#""/api/v1/pair/rotate",post(rotate_pairing)"#,
            r#""/api/v1/pair/elevation-request",post(elevation_request)"#,
            r#""/api/v1/pair/elevation/:op_id",get(elevation_status).delete(super::device_routes::cancel_elevation)"#,
            r#""/api/v1/pair/grant",get(own_grant)"#,
            r#""/api/v1/pair/first-contact-grant/:op_id",get(first_contact_status)"#,
            r#""/api/v1/pair/device-key",post(super::device_routes::request_device_key)"#,
            r#""/api/v1/pair/device-key/:op_id",get(super::device_routes::device_key_status).delete(super::device_routes::cancel_pending)"#,
            r#""/api/v1/pair/device-key/:op_id/finalize",post(super::device_routes::finalize_device_sas)"#,
            r#""/api/v1/pair/device-keys",get(super::device_routes::list_device_keys)"#,
            r#""/api/v1/pair/relation-intent",post(super::owner_device_routes::relation_intent)"#,
        ]
    );
}

#[tokio::test]
async fn sas_enrollment_http_uses_server_noise_context_and_grants_no_authority() {
    use konsensus_api::rate_limit::{remote_tunnel_identity, RemoteTunnelClients};
    let dir = tempfile::tempdir().unwrap();
    let (claim, _) = konsensus_api::sas::initialize(dir.path()).unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let owner = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", &[9; 32]).unwrap();
    let svc = Arc::new(
        PairingService::open(dir.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(Box::new(OwnerConsole::default()))
            .with_owner_approval_key(owner.verifying_key())
            .without_stdout_code(),
    );
    let signer = SigningKey::from_bytes(&[71; 32]);
    let client = svc
        .create_ticket_remote_pairing(
            "phone",
            &hex::encode(signer.verifying_key().to_bytes()),
            &[72; 32],
        )
        .unwrap();
    let challenge = svc.issue_token_challenge(&client.client_id).unwrap();
    let token = svc
        .issue_token(
            &base.identity.node_id().to_hex(),
            &base.jwt_secret,
            &client.client_id,
            &challenge,
            &hex::encode(signer.sign(challenge.as_bytes()).to_bytes()),
        )
        .unwrap()
        .token;
    let state = Arc::new(AppState {
        pairing: Some(svc.clone()),
        data_dir: Some(dir.path().into()),
        ..(*base).clone()
    });
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let sign = |message: &str| hex::encode(key.sign(&rng, message.as_bytes()).unwrap().as_ref());
    let body = json!({"sas_version":1,"public_key":public,"name":"phone","proof":sign(&registration_message(&fp, &client.client_id, &public))});
    let mut legacy = body.clone();
    legacy.as_object_mut().unwrap().remove("sas_version");
    assert!(remote_call(
        &state,
        "POST",
        "/api/v1/pair/device-key",
        Some(legacy),
        Some(&token)
    )
    .await
    .0
    .is_client_error());
    assert!(svc.pending_device_keys().is_empty());
    // A valid token and key without server-supplied Noise context cannot generate a nonce.
    assert_eq!(
        remote_call(
            &state,
            "POST",
            "/api/v1/pair/device-key",
            Some(body.clone()),
            Some(&token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(svc.pending_device_keys().is_empty());
    let binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [73; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [72; 32],
    };
    let tunnels = Arc::new(RemoteTunnelClients::default());
    let peer: std::net::SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let _registration = tunnels.register_noise(peer, client.client_id.clone(), binding);
    let router = konsensus_api::build_remote_router_with_limiter(
        state.clone(),
        Arc::new(konsensus_api::rate_limit::RateLimiter::new(10_000)),
    )
    .layer(axum::middleware::from_fn_with_state(
        tunnels.clone(),
        remote_tunnel_identity,
    ))
    .layer(axum::extract::connect_info::MockConnectInfo(peer));
    let (status, pending) = call_router(
        router.clone(),
        "POST",
        "/api/v1/pair/device-key",
        Some(body),
        Some(&token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    assert_eq!(pending["sas_version"], 1);
    assert!(pending["delegation_message"].is_null());
    let nonce: [u8; 16] = hex::decode(pending["box_nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let digest = konsensus_api::sas::digest(
        &binding,
        &key.public_key().as_ref().try_into().unwrap(),
        &nonce,
        &claim.commitment(),
    );
    let proof = sign(&pairing::device::sas_registration_message(
        &fp,
        &client.client_id,
        &public,
        &digest,
    ));
    let path = format!(
        "/api/v1/pair/device-key/{}/finalize",
        pending["op_id"].as_str().unwrap()
    );
    let body = json!({"sas_version":1,"sas_digest":digest.to_hex().to_string(),"proof":proof});
    assert_eq!(
        remote_call(&state, "POST", &path, Some(body.clone()), Some(&token))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, unknown) = call_router(
        router.clone(),
        "POST",
        "/api/v1/pair/device-key/000000000000000000000000/finalize",
        Some(body.clone()),
        Some(&token),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");
    assert_eq!(
        call_router(router, "POST", &path, Some(body), Some(&token))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert!(svc.device_keys().is_empty());
    let mut secret = Vec::new();
    claim.write_local(&mut secret).unwrap();
    for forbidden in [
        String::from_utf8(secret).unwrap(),
        hex::encode(claim.commitment()),
        digest.to_hex().to_string(),
    ] {
        assert!(!pending.to_string().contains(&forbidden));
    }
}

#[tokio::test]
async fn owner_tunnel_ticket_and_sas_delegation_happy_path_and_refusals() {
    use konsensus_api::pairing::device;
    use konsensus_api::rate_limit::{remote_tunnel_identity, RemoteTunnelClients};
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let owner = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", &[9; 32]).unwrap();
    let console = OwnerConsole::default();
    let svc = PairingService::open(dir.path(), fp.clone(), true)
        .unwrap()
        .with_owner_approval_key(owner.verifying_key())
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code();
    let signing = SigningKey::from_bytes(&[91; 32]);
    let client = svc
        .create_ticket_remote_pairing(
            "owner",
            &hex::encode(signing.verifying_key().to_bytes()),
            &[92; 32],
        )
        .unwrap();
    let rng = ring::rand::SystemRandom::new();
    let new_key = || {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    };
    let key = new_key();
    let sign = |key: &EcdsaKeyPair, msg: &str| {
        hex::encode(key.sign(&rng, msg.as_bytes()).unwrap().as_ref())
    };
    let public = hex::encode(key.public_key().as_ref());
    let op = svc
        .request_device_key(
            &client.client_id,
            &public,
            "owner",
            &sign(&key, &registration_message(&fp, &client.client_id, &public)),
        )
        .unwrap();
    let approved = svc
        .approve_device_key(
            &op.op_id,
            &console.owner_code(&op.op_id),
            &hex::encode(
                owner
                    .sign(
                        device::owner_approval_message(
                            &fp,
                            &client.client_pubkey,
                            client.epoch,
                            &public,
                        )
                        .as_bytes(),
                    )
                    .to_bytes(),
            ),
        )
        .unwrap();
    drop(svc);
    let svc = Arc::new(
        PairingService::open(dir.path(), fp.clone(), true)
            .unwrap()
            .with_local_owner_device()
            .with_owner_signing_key(owner)
            .without_stdout_code(),
    );
    svc.configure_owner_tickets(&base.identity, vec!["127.0.0.1:9737".into()])
        .unwrap();
    let token_for = |client: &pairing::PairedClient, signing: &SigningKey| {
        let challenge = svc.issue_token_challenge(&client.client_id).unwrap();
        svc.issue_token(
            &base.identity.node_id().to_hex(),
            &base.jwt_secret,
            &client.client_id,
            &challenge,
            &hex::encode(signing.sign(challenge.as_bytes()).to_bytes()),
        )
        .unwrap()
        .token
    };
    let token = token_for(&client, &signing);
    let state = Arc::new(AppState {
        pairing: Some(svc.clone()),
        data_dir: Some(dir.path().into()),
        audit_log: Arc::new(
            konsensus_api::audit::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        ),
        ..(*base).clone()
    });
    let tunnels = Arc::new(RemoteTunnelClients::default());
    let peer = "127.0.0.1:40001".parse().unwrap();
    let binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [93; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [92; 32],
    };
    let registration = tunnels.register_noise(peer, client.client_id.clone(), binding);
    let router = konsensus_api::build_remote_router_with_limiter(
        state.clone(),
        Arc::new(konsensus_api::rate_limit::RateLimiter::new(10_000)),
    )
    .layer(axum::middleware::from_fn_with_state(
        tunnels.clone(),
        remote_tunnel_identity,
    ))
    .layer(axum::extract::connect_info::MockConnectInfo(peer));
    let challenge_path = format!("/api/v1/pair/ticket?approver_key_id={}", approved.key_id);
    assert_eq!(
        remote_call(&state, "GET", &challenge_path, None, Some(&token))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&state, "GET", &challenge_path, None, Some(&token))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, challenge) =
        call_router(router.clone(), "GET", &challenge_path, None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let body = json!({"approver_key_id":approved.key_id,"nonce":challenge["nonce"],"signature":sign(&key,challenge["message"].as_str().unwrap())});
    let mut bad = body.clone();
    bad["signature"] = json!(sign(&new_key(), challenge["message"].as_str().unwrap()));
    assert_eq!(
        call_router(
            router.clone(),
            "POST",
            "/api/v1/pair/ticket",
            Some(bad),
            Some(&token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, ticket) = call_router(
        router.clone(),
        "POST",
        "/api/v1/pair/ticket",
        Some(body.clone()),
        Some(&token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ticket}");
    assert_eq!(
        call_router(
            router.clone(),
            "POST",
            "/api/v1/pair/ticket",
            Some(body),
            Some(&token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let link =
        konsensus_api::remote_access::PairLink::from_uri(ticket["uri"].as_str().unwrap()).unwrap();
    link.verify_endpoints(&base.identity.node_id().to_hex())
        .unwrap();
    let phone_signing = SigningKey::from_bytes(&[94; 32]);
    let phone = svc
        .consume_owner_ticket(
            &link.code,
            "phone",
            &hex::encode(phone_signing.verifying_key().to_bytes()),
            &[95; 32],
        )
        .unwrap();
    let phone_token = token_for(&phone, &phone_signing);
    // A read/receive (including AI) pairing cannot borrow the owner's key or token.
    assert_eq!(
        call_router(
            router.clone(),
            "GET",
            &challenge_path,
            None,
            Some(&phone_token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    drop(registration);
    let phone_binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [96; 32],
        client_static: [95; 32],
        ..binding
    };
    let phone_registration = tunnels.register_noise(peer, phone.client_id.clone(), phone_binding);
    assert_eq!(
        call_router(
            router.clone(),
            "GET",
            &challenge_path,
            None,
            Some(&phone_token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let phone_key = new_key();
    let phone_public = hex::encode(phone_key.public_key().as_ref());
    let (claim, _) = konsensus_api::sas::initialize(dir.path()).unwrap();
    let (status,pending) = call_router(router.clone(),"POST","/api/v1/pair/device-key",Some(json!({"sas_version":1,"public_key":phone_public,"name":"phone","proof":sign(&phone_key,&registration_message(&fp,&phone.client_id,&phone_public))})),Some(&phone_token)).await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    let op = pending["op_id"].as_str().unwrap();
    let digest = konsensus_api::sas::digest(
        &phone_binding,
        &phone_key.public_key().as_ref().try_into().unwrap(),
        &hex::decode(pending["box_nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        &claim.commitment(),
    );
    let pending_path = format!(
        "/api/v1/pair/device-key/pending?approver_key_id={}",
        approved.key_id
    );
    assert_eq!(
        call_router(
            router.clone(),
            "GET",
            &pending_path,
            None,
            Some(&phone_token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let view_path = format!(
        "/api/v1/pair/device-key/{op}/delegation?approver_key_id={}",
        approved.key_id
    );
    assert_eq!(
        call_router(router.clone(), "GET", &view_path, None, Some(&phone_token))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(call_router(router.clone(),"POST",&format!("/api/v1/pair/device-key/{op}/finalize"),Some(json!({"sas_version":1,"sas_digest":digest.to_hex().to_string(),"proof":sign(&phone_key,&device::sas_registration_message(&fp,&phone.client_id,&phone_public,&digest))})),Some(&phone_token)).await.0,StatusCode::NO_CONTENT);
    drop(phone_registration);
    let _registration = tunnels.register_noise(peer, client.client_id.clone(), binding);
    // The owner discovers the operation without receiving the phone's op id.
    let pending_path = format!(
        "/api/v1/pair/device-key/pending?approver_key_id={}",
        approved.key_id
    );
    let (status, discovery) =
        call_router(router.clone(), "GET", &pending_path, None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{discovery}");
    assert_eq!(discovery["pending"].as_array().unwrap().len(), 1);
    let mut secret = Vec::new();
    claim.write_local(&mut secret).unwrap();
    assert!(!discovery
        .to_string()
        .contains(std::str::from_utf8(&secret).unwrap()));
    assert!(!discovery
        .to_string()
        .contains(&hex::encode(claim.commitment())));
    let discovered_op = discovery["pending"][0]["op_id"].as_str().unwrap();
    let view_path = format!(
        "/api/v1/pair/device-key/{discovered_op}/delegation?approver_key_id={}",
        approved.key_id
    );
    let (status, view) = call_router(router.clone(), "GET", &view_path, None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["sas_words"], json!(konsensus_api::sas::words(&digest)));
    let delegation = json!({"approver_key_id":approved.key_id,"signature":sign(&key,view["delegation_message"].as_str().unwrap())});
    let path = format!("/api/v1/pair/device-key/{discovered_op}/delegate");
    assert_eq!(
        remote_call(
            &state,
            "POST",
            &path,
            Some(delegation.clone()),
            Some(&token)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, result) = call_router(
        router.clone(),
        "POST",
        &path,
        Some(delegation.clone()),
        Some(&token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["status"], "registered");
    assert_eq!(
        call_router(
            router.clone(),
            "POST",
            &path,
            Some(delegation),
            Some(&token)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, discovery) =
        call_router(router.clone(), "GET", &pending_path, None, Some(&token)).await;
    assert_eq!(discovery["pending"], json!([]));
    let audit = std::fs::read_to_string(state.audit_log.path()).unwrap();
    assert!(audit.contains("pair.ticket_refused"));
    assert!(audit.contains("pair.ticket_issued"));
    assert!(audit.contains("pair.device_delegated"));
    assert!(!audit.contains(&link.code));
    assert!(!audit.contains(&digest.to_hex().to_string()));
    assert!(svc
        .revoke_device_key(&approved.key_id, Some(&client.client_id))
        .is_err());
    let options = pairing::console::RevokeOptions {
        root: approved.key_id.clone(),
        cascade: false,
        with_pairing: false,
        keep: vec![],
        allow_zero_owner: false,
    };
    let plan = svc.console_revoke_devices(&options, None).unwrap();
    svc.console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    assert_eq!(
        call_router(router, "GET", &challenge_path, None, Some(&token))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(svc.device_keys_for(&phone.client_id).len(), 1);
}

#[tokio::test]
async fn t3_t6_t9_t13_t14_second_device_tunnel_contract() {
    second_device_tunnel_contract().await;
}

async fn second_device_tunnel_contract() {
    use konsensus_api::pairing::device::{self, owner_approval_message};
    use konsensus_api::rate_limit::{remote_tunnel_identity, RemoteTunnelClients};
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let console = OwnerConsole::default();
    let owner = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    let svc = PairingService::open(dir.path(), fp.clone(), true)
        .unwrap()
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code()
        .with_owner_approval_key(owner.verifying_key());
    let rng = ring::rand::SystemRandom::new();
    let new_key = || {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    };
    let sign =
        |k: &EcdsaKeyPair, m: &str| hex::encode(k.sign(&rng, m.as_bytes()).unwrap().as_ref());
    let mac_signing = SigningKey::from_bytes(&[61; 32]);
    let mac = svc
        .create_ticket_remote_pairing(
            "Mac",
            &hex::encode(mac_signing.verifying_key().to_bytes()),
            &[62; 32],
        )
        .unwrap();
    let mac_key = new_key();
    let mac_public = hex::encode(mac_key.public_key().as_ref());
    let first = svc
        .request_device_key(
            &mac.client_id,
            &mac_public,
            "Mac",
            &sign(
                &mac_key,
                &registration_message(&fp, &mac.client_id, &mac_public),
            ),
        )
        .unwrap();
    let mac_key_id = svc
        .approve_device_key(
            &first.op_id,
            &console.owner_code(&first.op_id),
            &hex::encode(
                owner
                    .sign(
                        owner_approval_message(&fp, &mac.client_pubkey, mac.epoch, &mac_public)
                            .as_bytes(),
                    )
                    .to_bytes(),
            ),
        )
        .unwrap()
        .key_id;
    let audit =
        Arc::new(konsensus_api::audit::AuditLog::open(dir.path().join("audit.jsonl")).unwrap());
    let svc = Arc::new(
        svc.with_local_owner_device()
            .with_second_device_enrollment(true)
            .with_owner_signing_key(owner)
            .with_enrollment_audit(audit.clone()),
    );
    svc.configure_owner_tickets(&base.identity, vec!["127.0.0.1:9737".into()])
        .unwrap();
    let token_for = |c: &pairing::PairedClient, k: &SigningKey| {
        let challenge = svc.issue_token_challenge(&c.client_id).unwrap();
        svc.issue_token(
            &base.identity.node_id().to_hex(),
            &base.jwt_secret,
            &c.client_id,
            &challenge,
            &hex::encode(k.sign(challenge.as_bytes()).to_bytes()),
        )
        .unwrap()
        .token
    };
    let mac_token = token_for(&mac, &mac_signing);
    let state = Arc::new(AppState {
        pairing: Some(svc.clone()),
        data_dir: Some(dir.path().into()),
        audit_log: audit,
        ..(*base).clone()
    });
    let tunnels = Arc::new(RemoteTunnelClients::default());
    let mac_peer = "127.0.0.1:40001".parse().unwrap();
    let phone_peer = "127.0.0.1:40002".parse().unwrap();
    let mac_binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [63; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [62; 32],
    };
    let _mac_guard = tunnels.register_noise(mac_peer, mac.client_id.clone(), mac_binding);
    let router = |peer| {
        konsensus_api::build_remote_router_with_limiter(
            state.clone(),
            Arc::new(konsensus_api::rate_limit::RateLimiter::new(100_000)),
        )
        .layer(axum::middleware::from_fn_with_state(
            tunnels.clone(),
            remote_tunnel_identity,
        ))
        .layer(axum::extract::connect_info::MockConnectInfo(peer))
    };
    let mac_router = router(mac_peer);
    let (_, health) = call_router(
        mac_router.clone(),
        "GET",
        "/api/v1/health",
        None,
        Some(&mac_token),
    )
    .await;
    assert!(health["api_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "second_device_enrollment_v1"));
    let nonce = svc
        .owner_ticket_challenge(&mac.client_id, mac.epoch, &mac_key_id)
        .unwrap();
    let (status,ticket)=call_router(mac_router.clone(),"POST","/api/v1/pair/ticket",Some(json!({"approver_key_id":mac_key_id,"nonce":nonce,"purpose":"second_device","signature":sign(&mac_key,&format!("bitsov-ticket-v2\nnode:{fp}\nnonce:{nonce}\npurpose:second_device"))})),Some(&mac_token)).await;
    assert_eq!(status, StatusCode::OK, "{ticket}");
    let link =
        konsensus_api::remote_access::PairLink::from_uri(ticket["uri"].as_str().unwrap()).unwrap();
    let phone_signing = SigningKey::from_bytes(&[64; 32]);
    let phone = svc
        .consume_owner_ticket(
            &link.code,
            "iPhone",
            &hex::encode(phone_signing.verifying_key().to_bytes()),
            &[65; 32],
        )
        .unwrap();
    assert!(phone.scopes.is_empty());
    let phone_token = token_for(&phone, &phone_signing);
    let phone_binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [66; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [65; 32],
    };
    let _phone_guard = tunnels.register_noise(phone_peer, phone.client_id.clone(), phone_binding);
    let phone_router = router(phone_peer);
    // Even a valid enrolled owner's signed intent cannot pass a provisional tunnel.
    let intent = RelationIntent {
        device_key_id: mac_key_id.clone(),
        peer: PEER.into(),
        level: 1,
        budget_msat: 200_000,
        per_act_max_msat: 20_000,
        window_secs: 86_400,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: "0e".repeat(16),
    };
    let payload = json!({"intent": intent, "signature": sign(&mac_key, &intent_message(&fp, &mac.client_id, mac.epoch, &intent))});
    let (status, refused) = call_router(
        phone_router.clone(),
        "POST",
        "/api/v1/pair/relation-intent",
        Some(payload.clone()),
        Some(&mac_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["raw"], "provisional enrollment only");
    assert!(svc.grant_view_for(&mac.client_id).is_none());
    assert!(svc.grant_view_for(&phone.client_id).is_none());
    let (status, accepted) = call_router(
        mac_router.clone(),
        "POST",
        "/api/v1/pair/relation-intent",
        Some(payload),
        Some(&mac_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["grant"]["per_recipient_msat"][PEER], 200_000);
    // Probe the real router with each non-enrollment endpoint family, including public reads.
    for (method, path) in [
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/status"),
        ("GET", "/api/v1/balance"),
        ("GET", "/api/v1/messages"),
        ("GET", "/api/v1/payments/history"),
        ("GET", "/api/v1/peers"),
        ("GET", "/api/v1/identity"),
        ("GET", "/api/v1/pair/device-keys"),
        ("GET", "/api/v1/pair/device-key/pending"),
        ("GET", "/api/v1/pair/ticket"),
        ("POST", "/api/v1/pair/rotate"),
        ("GET", "/api/v1/pair/grant"),
        ("POST", "/api/v1/pair/elevation-request"),
        ("POST", "/api/v1/pair/approval-request"),
        ("GET", "/api/v1/pair/approvals/pending"),
        ("GET", "/api/v1/pair/approval/000000000000000000000000"),
        (
            "POST",
            "/api/v1/pair/approval/000000000000000000000000/approve",
        ),
        ("GET", "/api/v1/ws"),
        (
            "POST",
            "/api/v1/pair/device-key/000000000000000000000000/delegate",
        ),
        (
            "POST",
            "/api/v1/pair/device-key/000000000000000000000000/second-device/approve",
        ),
    ] {
        let (status, _) = call_router(
            phone_router.clone(),
            method,
            path,
            Some(json!({})),
            Some(&phone_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    // T9: discover the router declarations, then exercise every non-enrollment
    // path/method against the real router. New route families join this test automatically.
    let handlers = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers");
    let mut paths = std::collections::BTreeSet::new();
    let mut sources: Vec<_> = std::fs::read_dir(handlers)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    sources.push(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"));
    for source in sources {
        let text = std::fs::read_to_string(source).unwrap();
        for route in text.split(".route(").skip(1) {
            if let Some(literal) = route.trim_start().strip_prefix('"') {
                let path = literal.split('"').next().unwrap();
                if path.starts_with("/api/") {
                    paths.insert(
                        path.split('/')
                            .map(|segment| {
                                if segment.starts_with(':') {
                                    "000000000000000000000000"
                                } else {
                                    segment
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("/"),
                    );
                }
            }
        }
    }
    for path in paths {
        for method in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
            if matches!(
                (method, path.as_str()),
                ("GET", "/api/v1/pair/challenge")
                    | ("POST", "/api/v1/pair/token")
                    | ("POST", "/api/v1/pair/device-key")
                    | (
                        "GET" | "DELETE",
                        "/api/v1/pair/device-key/000000000000000000000000"
                    )
                    | (
                        "POST",
                        "/api/v1/pair/device-key/000000000000000000000000/finalize"
                    )
            ) {
                continue;
            }
            let (status, body) = call_router(
                phone_router.clone(),
                method,
                &path,
                Some(json!({})),
                Some(&phone_token),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
        }
    }
    // Ensure chronology is strictly before op creation at Unix-second resolution.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let phone_key = new_key();
    let public = hex::encode(phone_key.public_key().as_ref());
    let proof = sign(
        &phone_key,
        &registration_message(&fp, &phone.client_id, &public),
    );
    for version in [Value::Null, json!(1)] {
        let (status, _) = call_router(
            phone_router.clone(),
            "POST",
            "/api/v1/pair/device-key",
            Some(json!({"public_key":public,"name":"iPhone","proof":proof,"sas_version":version})),
            Some(&phone_token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, op) = call_router(
        phone_router.clone(),
        "POST",
        "/api/v1/pair/device-key",
        Some(json!({"public_key":public,"name":"iPhone","proof":proof,"sas_version":2})),
        Some(&phone_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let id = op["op_id"].as_str().unwrap();
    let nonce: [u8; 16] = hex::decode(op["box_nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let digest = konsensus_api::sas::digest_v2(
        &phone_binding,
        &konsensus_api::sas::device_key(&public).unwrap(),
        &nonce,
        &pairing::second_device::ticket_commitment(&link.code),
    );
    let(status,_)=call_router(phone_router.clone(),"POST",&format!("/api/v1/pair/device-key/{id}/finalize"),Some(json!({"sas_version":2,"sas_digest":digest.to_hex().to_string(),"proof":sign(&phone_key,&device::sas_registration_message(&fp,&phone.client_id,&public,&digest))})),Some(&phone_token)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, view) = call_router(
        mac_router.clone(),
        "GET",
        &format!("/api/v1/pair/device-key/{id}/delegation?approver_key_id={mac_key_id}"),
        None,
        Some(&mac_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["issuer"], mac_key_id);
    assert_eq!(view["sas_words"], json!(konsensus_api::sas::words(&digest)));
    let legacy = sign(
        &mac_key,
        &device::delegation_message(&fp, &svc.pending_device_key(id).unwrap()),
    );
    for remote in [false, true] {
        let (status, _) = if remote {
            call_router(
                mac_router.clone(),
                "POST",
                &format!("/api/v1/pair/device-key/{id}/delegate"),
                Some(json!({"approver_key_id":mac_key_id,"signature":legacy})),
                Some(&mac_token),
            )
            .await
        } else {
            call(
                &state,
                "POST",
                &format!("/api/v1/pair/device-key/{id}/delegate"),
                Some(json!({"approver_key_id":mac_key_id,"signature":legacy})),
                Some(&mac_token),
            )
            .await
        };
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let(status,result)=call_router(mac_router.clone(),"POST",&format!("/api/v1/pair/device-key/{id}/second-device/approve"),Some(json!({"approver_key_id":mac_key_id,"signature":sign(&mac_key,view["approval_message"].as_str().unwrap())})),Some(&mac_token)).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let (status, status_body) = call_router(
        phone_router.clone(),
        "GET",
        &format!("/api/v1/pair/device-key/{id}"),
        None,
        Some(&phone_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{status_body}");
    assert_eq!(status_body["status"], "registered");
    assert!(svc
        .consume_owner_ticket(
            &link.code,
            "rescan",
            &hex::encode(SigningKey::from_bytes(&[67; 32]).verifying_key().to_bytes()),
            &[68; 32]
        )
        .is_err());
    assert!(svc.validate_remote_transport(&[65; 32]).is_ok());
    assert!(std::fs::read_to_string(dir.path().join("audit.jsonl"))
        .unwrap()
        .contains("pair.second_device_contested_after_enroll"));
    let contested = svc
        .create_second_device_pairing(
            "second_contested",
            "contested phone",
            &hex::encode(SigningKey::from_bytes(&[79; 32]).verifying_key().to_bytes()),
            &[80; 32],
            "console",
        )
        .unwrap();
    let contested_key = new_key();
    let public = hex::encode(contested_key.public_key().as_ref());
    let op = svc
        .request_device_key_versioned(
            &contested.client_id,
            &public,
            "contested phone",
            &sign(
                &contested_key,
                &registration_message(&fp, &contested.client_id, &public),
            ),
            Some(2),
            Some(konsensus_api::sas::NoiseBinding {
                handshake_hash: [81; 32],
                box_public_key: svc.box_transport_pubkey(),
                client_static: [80; 32],
            }),
        )
        .unwrap();
    assert!(svc
        .check_second_device_rescan("second_contested", &mac.client_pubkey, &[62; 32])
        .is_err());
    let (status, error) = call_router(
        mac_router.clone(),
        "POST",
        &format!("/api/v1/pair/device-key/{}/second-device/approve", op.op_id),
        Some(json!({"approver_key_id":mac_key_id,"signature":"00"})),
        Some(&mac_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["kind"], "contested", "{error}");
    let (_, pending) = call_router(
        mac_router,
        "GET",
        &format!("/api/v1/pair/device-key/pending?approver_key_id={mac_key_id}"),
        None,
        Some(&mac_token),
    )
    .await;
    assert_eq!(pending["alerts"][0]["name"], "iPhone");
}

#[tokio::test]
async fn t14_flag_off_and_unlocked_without_owner_signer() {
    use konsensus_api::rate_limit::{remote_tunnel_identity, RemoteTunnelClients};
    for enabled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let base = test_state();
        let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
        let svc = Arc::new(
            PairingService::open(dir.path(), fp, false)
                .unwrap()
                .with_local_owner_device()
                .with_second_device_enrollment(enabled),
        );
        let signing = SigningKey::from_bytes(&[71; 32]);
        let client = svc
            .create_ticket_remote_pairing(
                "Mac",
                &hex::encode(signing.verifying_key().to_bytes()),
                &[72; 32],
            )
            .unwrap();
        let challenge = svc.issue_token_challenge(&client.client_id).unwrap();
        let token = svc
            .issue_token(
                &base.identity.node_id().to_hex(),
                &base.jwt_secret,
                &client.client_id,
                &challenge,
                &hex::encode(signing.sign(challenge.as_bytes()).to_bytes()),
            )
            .unwrap()
            .token;
        let state = Arc::new(AppState {
            pairing: Some(svc.clone()),
            ..(*base).clone()
        });
        let tunnels = Arc::new(RemoteTunnelClients::default());
        let peer = "127.0.0.1:41001".parse().unwrap();
        let _guard = tunnels.register_noise(
            peer,
            client.client_id.clone(),
            konsensus_api::sas::NoiseBinding {
                handshake_hash: [73; 32],
                box_public_key: svc.box_transport_pubkey(),
                client_static: [72; 32],
            },
        );
        let router = konsensus_api::build_remote_router_with_limiter(
            state.clone(),
            Arc::new(konsensus_api::rate_limit::RateLimiter::new(10000)),
        )
        .layer(axum::middleware::from_fn_with_state(
            tunnels,
            remote_tunnel_identity,
        ))
        .layer(axum::extract::connect_info::MockConnectInfo(peer));
        let (status, body) = call_router(
            router.clone(),
            "POST",
            "/api/v1/pair/device-key/000000000000000000000000/second-device/approve",
            Some(json!({"approver_key_id":"key","signature":"00"})),
            Some(&token),
        )
        .await;
        assert_eq!(
            status,
            if enabled {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::NOT_FOUND
            },
            "{body}"
        );
        if enabled {
            assert_eq!(body["kind"], "box_locked");
        }
        let(status,body)=call_router(router.clone(),"POST","/api/v1/pair/ticket",Some(json!({"approver_key_id":"key","nonce":"nonce","purpose":"second_device","signature":"00"})),Some(&token)).await;
        assert_eq!(
            status,
            if enabled {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::NOT_FOUND
            },
            "{body}"
        );
        let (_, status) = call_router(router, "GET", "/api/v1/status", None, Some(&token)).await;
        assert_eq!(
            status["api_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "second_device_enrollment_v1"),
            enabled
        );
        assert!(svc.pending_device_keys().is_empty());
    }
}

#[tokio::test]
async fn t14_locked_router_never_mounts_enrollment_or_health() {
    use konsensus_api::locked::{locked_router, LockedState, UnlockError};
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let node = base.identity.node_id().to_hex();
    let svc = Arc::new(
        PairingService::open(dir.path(), pairing::identity_fingerprint(&node), false)
            .unwrap()
            .with_pairing_closed(),
    );
    let (tx, _rx) = tokio::sync::oneshot::channel();
    let router = locked_router(Arc::new(
        LockedState::new(
            node,
            svc,
            Arc::new(konsensus_api::rate_limit::RemoteTunnelClients::default()),
            |_| Err(UnlockError::Failed),
            tx,
        )
        .with_local_admission("127.0.0.1:3141".parse().unwrap()),
    ));
    for (method, path) in [
        ("GET", "/api/v1/pair/ticket"),
        ("POST", "/api/v1/pair/ticket"),
        (
            "POST",
            "/api/v1/pair/device-key/000000000000000000000000/second-device/approve",
        ),
        ("GET", "/api/v1/health"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "127.0.0.1:3141")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    let denied = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/node/lock")
                .header("host", "evil.example:3141")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let response = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/node/lock")
                .header("host", "127.0.0.1:3141")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "locked");
}

// The real router must surface the service refusal, with no durable mutation.
#[tokio::test]
async fn http_unreviewed_device_removals_are_refused() {
    use konsensus_api::auth::{create_paired_token, create_token, Scope};
    use konsensus_api::pairing::device::{key_id_for, owner_approval_message};
    for enabled in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let base = test_state();
        let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
        let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
        let svc = PairingService::open(dir.path(), fp.clone(), true).unwrap();
        let client_key = SigningKey::from_bytes(&[1; 32]);
        let public = hex::encode(client_key.verifying_key().to_bytes());
        let client = svc
            .create_ticket_remote_pairing("owner", &public, &[1; 32])
            .unwrap();
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let device =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let public = hex::encode(device.public_key().as_ref());
        let key_id = key_id_for(device.public_key().as_ref());
        let mut file = svc.snapshot();
        file.device_keys.push(pairing::DeviceKey {
            key_id: key_id.clone(),
            client_id: client.client_id.clone(),
            public_key: public.clone(),
            name: "owner".into(),
            registered_at: 1,
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            enrolled_by: "console".into(),
            owner_approval: hex::encode(
                signer
                    .sign(
                        owner_approval_message(&fp, &client.client_pubkey, client.epoch, &public)
                            .as_bytes(),
                    )
                    .to_bytes(),
            ),
        });
        std::fs::write(
            svc.dir().join("clients.json"),
            serde_json::to_vec(&file).unwrap(),
        )
        .unwrap();
        let svc = Arc::new(
            PairingService::open(dir.path(), fp.clone(), true)
                .unwrap()
                .with_owner_signing_key(signer)
                .with_local_owner_device()
                .with_second_device_enrollment(enabled),
        );
        let state = Arc::new(AppState {
            pairing: Some(svc.clone()),
            ..(*base).clone()
        });
        let admin = create_token(
            &state.identity.node_id().to_hex(),
            &state.jwt_secret,
            vec![Scope::Admin],
        )
        .unwrap();
        let read = create_paired_token(
            &state.identity.node_id().to_hex(),
            &state.jwt_secret,
            vec![Scope::Read],
            &client.client_id,
            client.epoch,
            &fp,
        )
        .unwrap();
        let new_public = hex::encode(SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes());
        let signature = hex::encode(
            client_key
                .sign(format!("bitsov-pair-rotate-v1:{}:{new_public}", client.client_id).as_bytes())
                .to_bytes(),
        );
        let before = serde_json::to_value(svc.snapshot()).unwrap();
        for (method, path, body, token) in [
            (
                "POST",
                "/api/v1/pair/revoke".to_string(),
                Some(json!({"client_id":client.client_id})),
                &admin,
            ),
            (
                "POST",
                "/api/v1/pair/revoke".to_string(),
                Some(json!({"client_id":client.client_id,"keep_pairing":true})),
                &admin,
            ),
            (
                "DELETE",
                format!("/api/v1/pair/device-keys/{key_id}"),
                None,
                &read,
            ),
            (
                "POST",
                "/api/v1/pair/rotate".to_string(),
                Some(
                    json!({"client_id":client.client_id,"new_pubkey":new_public,"signature":signature}),
                ),
                &read,
            ),
        ] {
            let (status, body) = call(&state, method, &path, body, Some(token)).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "enabled={enabled}, {path}: {body}"
            );
            assert!(body.to_string().contains("device revoke"), "{body}");
            assert_eq!(serde_json::to_value(svc.snapshot()).unwrap(), before);
        }
    }
}
