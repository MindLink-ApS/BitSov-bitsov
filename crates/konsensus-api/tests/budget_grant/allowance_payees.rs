//! An allowance the owner restricted to named payees, and operation reads
//! scoped to the pairing that started them. Mocks and disposable data only.

use super::*;
use konsensus_api::pairing::allowance::AllowanceTerms;

/// The fixture node with `[pairing] standing_allowance_v1` on, and a second
/// app paired through a ticket whose allowance names `payees`.
async fn with_payee_allowance(payees: &[String]) -> (Fx, String, SigningKey) {
    let mut fx = fixture().await;
    let fingerprint = fx.service.bound_fingerprint();
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fingerprint, true)
            .unwrap()
            .with_owner_console(Box::new(fx.console.clone()))
            .without_stdout_code()
            .with_standing_allowance(true),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(Arc::clone(&fx.service)),
        ..(*fx.state).clone()
    });
    let key = SigningKey::from_bytes(&[0x71; 32]);
    let now = chrono::Utc::now().timestamp();
    let terms = AllowanceTerms::owner_defaults(now).with_payees(payees, now).unwrap();
    let client = fx
        .service
        .create_ticket_remote_pairing_with_allowance(
            "ai client",
            &hex::encode(key.verifying_key().to_bytes()),
            &[0x72; 32],
            "ai-ticket",
            Some(&terms),
        )
        .unwrap();
    (fx, client.client_id, key)
}

/// The app asks for a window inside the allowance, with `budget` as its
/// proposal; returns a token that carries it.
async fn open_window(fx: &Fx, client: &str, key: &SigningKey, budget: Value) -> String {
    let read = fx.token_as(client, key).await;
    let (status, op) = fx
        .call("POST", "/api/v1/pair/elevation-request", Some(json!({"scopes": ["spend"], "budget": budget})), Some(&read))
        .await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let (_, body) = fx
        .call("GET", &format!("/api/v1/pair/elevation/{}", op["op_id"].as_str().unwrap()), None, Some(&read))
        .await;
    assert_eq!(body["status"], "granted", "the allowance opened the window: {body}");
    fx.token_as(client, key).await
}

fn window_budget() -> Value {
    json!({"budget_msat": 1_000_000, "per_call_max_msat": 700_000, "ttl_secs": 86_400})
}

#[tokio::test]
async fn a_payee_restricted_allowance_refuses_invoice_payments_and_keysend() {
    // The listed payees include the very key paid: the kind of payment is refused.
    let (fx, client, key) = with_payee_allowance(&[OTHER_LN.to_string(), fx_peer_placeholder()]).await;
    let token = open_window(&fx, &client, &key, window_budget()).await;
    let (status, body) = fx.keysend(&token, OTHER_LN, 1_000).await;
    assert_budget_exceeded(status, &body, "direct_payment_not_allowed");
    let (status, body) = fx
        .call("POST", "/api/v1/payments/pay", Some(json!({"request_id": rid(), "bolt11": create_test_bolt11(1_500)})), Some(&token))
        .await;
    assert_budget_exceeded(status, &body, "direct_payment_not_allowed");
    assert_eq!(fx.wallet.money(), 0, "nothing was dispatched");
    let used: u64 = fx.service.snapshot().grants.iter().filter(|g| g.client_id == client).filter_map(|g| g.budget.as_ref()).map(|b| b.used_msat).sum();
    assert_eq!(used, 0, "nothing was debited");
}

/// A key that is never paid in these tests; it only makes the list longer.
fn fx_peer_placeholder() -> String {
    "aa".repeat(32)
}

#[tokio::test]
async fn messages_go_only_to_listed_payees_whatever_the_request_names() {
    let fx = fixture().await;
    let peer = fx.peer.to_hex();
    drop(fx);
    // The peer is listed: a message goes, debited from the window.
    let (fx, client, key) = with_payee_allowance(std::slice::from_ref(&peer)).await;
    let token = open_window(&fx, &client, &key, window_budget()).await;
    let (status, body) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The peer is not listed: refused, and a request naming the peer
    // itself does not open a window that could pay it.
    let (fx, client, key) = with_payee_allowance(&[fx_peer_placeholder()]).await;
    let token = open_window(&fx, &client, &key, window_budget()).await;
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "payee_not_allowed");
    let read = fx.token_as(&client, &key).await;
    let mut widened = window_budget();
    widened["payee_allowlist"] = json!([peer]);
    let (status, op) = fx
        .call("POST", "/api/v1/pair/elevation-request", Some(json!({"scopes": ["spend"], "budget": widened})), Some(&read))
        .await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let (_, body) = fx
        .call("GET", &format!("/api/v1/pair/elevation/{}", op["op_id"].as_str().unwrap()), None, Some(&read))
        .await;
    assert_eq!(body["status"], "pending", "widening takes the owner path: {body}");
    let token = fx.token_as(&client, &key).await;
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "payee_not_allowed");
}

// ── CR-3: an operation is read only by the pairing that started it ──────

#[tokio::test]
async fn a_paired_app_reads_only_its_own_operations() {
    let fx = fixture().await;
    let first = fx.grant(None, GrantTerms::new(100_000)).await;
    let (second_id, second_key) = fx.pair_another(9);
    let second = fx.grant_as(&second_id, &second_key, None, GrantTerms::new(100_000)).await;
    let owner = konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap();

    let operation = uuid::Uuid::new_v4().to_string();
    let (status, sent) = fx
        .call(
            "POST",
            "/api/v1/messages/compose",
            Some(json!({"operation_id": operation, "recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "mine", "wait_ack_ms": 0})),
            Some(&first),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let uri = format!("/api/v1/messages/operations/{operation}");

    let (status, view) = fx.call("GET", &uri, None, Some(&first)).await;
    assert_eq!(status, StatusCode::OK, "the app that started it: {view}");
    assert_eq!(view["operation_id"], operation);
    let (status, view) = fx.call("GET", &uri, None, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "the owner: {view}");

    // Another pairing: exactly like an operation that does not exist.
    let (status, theirs) = fx.call("GET", &uri, None, Some(&second)).await;
    let (missing_status, missing) = fx.call("GET", &format!("/api/v1/messages/operations/{}", uuid::Uuid::new_v4()), None, Some(&second)).await;
    assert_eq!((status, &theirs), (missing_status, &missing), "{theirs}");
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!theirs.to_string().contains(&fx.peer.to_hex()), "no detail of the operation leaks");

    // An operation the owner started is not readable by a paired app either.
    let mine = uuid::Uuid::new_v4().to_string();
    let (status, sent) = fx
        .call(
            "POST",
            "/api/v1/messages/compose",
            Some(json!({"operation_id": mine, "recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "owner", "wait_ack_ms": 0})),
            Some(&owner),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let (status, _) = fx.call("GET", &format!("/api/v1/messages/operations/{mine}"), None, Some(&first)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fx.call("GET", &format!("/api/v1/messages/operations/{mine}"), None, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK);
}
