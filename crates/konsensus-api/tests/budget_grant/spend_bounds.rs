//! The spend bounds in effect, as a paired app reads them: mocks and
//! disposable data only.

use super::*;
use konsensus_api::spend_budget::{SpendBounds, SPEND_BOUNDS_CAPABILITY};

/// The fixture node, restarted with `[spend]` bounds.
pub(super) fn restart_with(fx: &mut Fx, bounds: SpendBounds) {
    let fingerprint = fx.service.bound_fingerprint();
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fingerprint, true)
            .unwrap()
            .with_owner_console(Box::new(fx.console.clone()))
            .without_stdout_code()
            .with_spend_bounds(bounds),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(Arc::clone(&fx.service)),
        ..(*fx.state).clone()
    });
}

async fn bounds_seen(fx: &Fx) -> Value {
    let token = fx.token().await;
    let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["spend_bounds"].clone()
}

#[tokio::test]
async fn a_box_without_spend_settings_reports_the_defaults() {
    let fx = fixture().await;
    let (status, body) = fx
        .call("GET", "/api/v1/status", None, Some(auth_header(&fx.state).trim_start_matches("Bearer ")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["api_capabilities"].as_array().unwrap().contains(&json!(SPEND_BOUNDS_CAPABILITY)));
    assert_eq!(
        bounds_seen(&fx).await,
        json!({
            "per_payment_max_msat": 2_500_000,
            "daily_max_msat": 2_500_000,
            "weekly_max_msat": 17_500_000,
            "max_msat_per_10_minutes": 1_000_000,
        })
    );
}

#[tokio::test]
async fn a_box_with_raised_spend_settings_reports_them() {
    let mut fx = fixture().await;
    restart_with(
        &mut fx,
        SpendBounds::from_sats(Some(6_010), Some(25_000), Some(25_000), Some(12_100)).unwrap(),
    );
    assert_eq!(
        bounds_seen(&fx).await,
        json!({
            "per_payment_max_msat": 6_010_000,
            "daily_max_msat": 25_000_000,
            "weekly_max_msat": 25_000_000,
            "max_msat_per_10_minutes": 12_100_000,
        })
    );
}

/// A paired app that may not read money (`messages_read` only: `read` would
/// widen to `wallet_read`), and a token that is not a paired app, get no
/// bounds.
#[tokio::test]
async fn without_the_wallet_read_scope_nothing_is_reported() {
    let fx = fixture().await;
    let key = SigningKey::from_bytes(&[0x71; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    fx.service.open_pairing_window(std::time::Duration::from_secs(60));
    let outcome = fx.service.request_pairing("read-only app", &pubkey).unwrap();
    let challenge =
        std::fs::read(fx.service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let sig = hex::encode(
        key.sign(&PairingService::proof_message(&outcome.pair_id, &pubkey, &challenge))
            .to_bytes(),
    );
    let client = fx
        .service
        .confirm_pairing(&outcome.pair_id, &sig, vec![Scope::MessagesRead])
        .unwrap();
    let token = fx.token_as(&client.client_id, &key).await;
    let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(&token)).await;
    assert!(status.is_client_error(), "{status} {body}");
    assert!(body.get("spend_bounds").is_none(), "{body}");

    let owner = auth_header(&fx.state);
    let (status, body) = fx
        .call("GET", "/api/v1/pair/grant", None, Some(owner.trim_start_matches("Bearer ")))
        .await;
    assert!(status.is_client_error(), "{status} {body}");
    assert!(body.get("spend_bounds").is_none(), "{body}");
}
