//! Cached offers must be validated before any money operation.
#![allow(dead_code)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use konsensus_api::auth::{self, Scope};
use konsensus_api::handlers::introduction::IntroductionSettings;
use konsensus_api::state::AppState;
use konsensus_core::catalogue_offer::{CatalogueOffer, CatalogueOfferFields, DOMAIN_V1};
use konsensus_core::front_door::{
    FrontDoorCard, FrontDoorFields, FrontDoorPrices, FrontDoorProfile, ProfileKind,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use common::*;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fields() -> CatalogueOfferFields {
    CatalogueOfferFields {
        network: "regtest".into(),
        name: "demo".into(),
        version: "1.0.0".into(),
        source: "https://example.org/demo".into(),
        licence: "MIT".into(),
        artifact_sha256: "ab".repeat(32),
        path: "/offer-demo.txt".into(),
        price_msat: 1_000,
        issued_at: now(),
    }
}

fn offer() -> CatalogueOffer {
    CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), fields()).unwrap()
}

fn resign(offer: &mut CatalogueOffer, key: &SigningKey) {
    let mut bytes = DOMAIN_V1.to_vec();
    bytes.extend_from_slice(&offer.canonical_json().unwrap());
    offer.sig = hex::encode(key.sign(blake3::hash(&bytes).as_bytes()).to_bytes());
}

fn fixture() -> (Arc<AppState>, Arc<CountingLightning>, tempfile::TempDir) {
    let wallet = Arc::new(CountingLightning::default());
    let base = test_state_with_lightning(wallet.clone());
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(AppState {
        introduction: IntroductionSettings::fixed(Some("regtest"), None),
        content_dir: Some(dir.path().join("pages")),
        ..(*base).clone()
    });
    (state, wallet, dir)
}

async fn call(
    state: &Arc<AppState>,
    route: &str,
    body: Value,
    scopes: Vec<Scope>,
) -> (StatusCode, Value) {
    let token = auth::create_token(
        &state.identity.node_id().to_hex(),
        &state.jwt_secret,
        scopes,
    )
    .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(route)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)})),
    )
}

async fn refused(state: &Arc<AppState>, wallet: &CountingLightning, body: Value) {
    let before = (wallet.money(), wallet.invoices());
    let (status, reply) = call(state, "/api/v1/catalogue/buy", body, vec![Scope::Spend]).await;
    assert!(status.is_client_error(), "{status}: {reply}");
    assert_eq!(reply["reason"], "offer_invalid", "{reply}");
    assert!(
        reply["error"].as_str().is_some_and(|s| !s.is_empty()),
        "{reply}"
    );
    assert_eq!(
        (wallet.money(), wallet.invoices()),
        before,
        "no payment or invoice on refusal"
    );
}

#[tokio::test]
async fn tampering_other_key_and_signed_non_oss_never_spend() {
    let (state, wallet, _dir) = fixture();
    for (field, value) in [
        ("price_msat", json!(2_000)),
        ("artifact_sha256", json!("cd".repeat(32))),
        ("licence", json!("ISC")),
        ("path", json!("/other.txt")),
    ] {
        let mut tampered = serde_json::to_value(offer()).unwrap();
        tampered[field] = value;
        refused(&state, &wallet, json!({"offer": tampered})).await;
    }
    let mut forged = offer();
    resign(&mut forged, &SigningKey::from_bytes(&[8; 32]));
    refused(&state, &wallet, json!({"offer": forged})).await;
    let mut non_oss = offer();
    non_oss.licence = "LicenseRef-demo".into();
    resign(&mut non_oss, &SigningKey::from_bytes(&[7; 32]));
    refused(&state, &wallet, json!({"offer": non_oss})).await;
    assert_eq!(wallet.money(), 0);
}

#[tokio::test]
async fn expiry_network_caps_and_malformed_offers_never_spend() {
    let (state, wallet, _dir) = fixture();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut f = fields();
    f.issued_at = now() - konsensus_core::catalogue_offer::LIFETIME_SECS - 1;
    refused(
        &state,
        &wallet,
        json!({"offer": CatalogueOffer::issue_with_key(&key, f).unwrap()}),
    )
    .await;
    let mut f = fields();
    f.network = "bitcoin".into();
    refused(
        &state,
        &wallet,
        json!({"offer": CatalogueOffer::issue_with_key(&key, f).unwrap()}),
    )
    .await;
    refused(
        &state,
        &wallet,
        json!({"offer": offer(), "max_total_msat": 999}),
    )
    .await;
    let mut oversized = offer();
    oversized.name = "x".repeat(konsensus_core::catalogue_offer::MAX_OFFER_BYTES);
    refused(&state, &wallet, json!({"offer": oversized})).await;
    let mut unknown = serde_json::to_value(offer()).unwrap();
    unknown["extra"] = json!(true);
    refused(&state, &wallet, json!({"offer": unknown})).await;
    refused(&state, &wallet, json!({"offer": {}})).await;
}

#[tokio::test]
async fn cached_card_refuses_impersonation_and_seller_hex_case() {
    let (state, wallet, _dir) = fixture();
    let victim = SigningKey::from_bytes(&[7; 32]);
    let card = FrontDoorCard::issue_with_key(
        &victim,
        FrontDoorFields {
            network: "regtest".into(),
            endpoint: "node.example.org:9000".into(),
            seq: 1,
            issued_at: now(),
            prices: FrontDoorPrices {
                admission_msat: 2_000,
                message_msat: 2_000,
                page_msat: 1_000,
                price_epoch: 0,
            },
            profile: FrontDoorProfile {
                kind: ProfileKind::Person,
                display_name: "Seller".into(),
                tagline: String::new(),
                about: String::new(),
                avatar: None,
            },
            cv: None,
            media: vec![],
            site: None,
            links: vec![],
        },
    )
    .unwrap();
    state
        .front_door
        .known
        .lock()
        .await
        .offer(card.clone())
        .unwrap();
    let mut forged = offer();
    assert_eq!(forged.seller, card.node_id);
    resign(&mut forged, &SigningKey::from_bytes(&[8; 32]));
    refused(&state, &wallet, json!({"offer": forged})).await;
    // The same public key spelled in uppercase is not a valid offer: only
    // lowercase hex is accepted, so it is refused before any payment.
    let mut upper = offer();
    upper.seller = upper.seller.to_ascii_uppercase();
    assert_ne!(upper.seller, card.node_id);
    resign(&mut upper, &victim);
    assert!(upper.verify(now(), "regtest").is_err());
    refused(&state, &wallet, json!({"offer": upper})).await;
    for field in ["sig", "artifact_sha256"] {
        let mut flipped = serde_json::to_value(offer()).unwrap();
        flipped[field] = json!(flipped[field].as_str().unwrap().to_ascii_uppercase());
        refused(&state, &wallet, json!({"offer": flipped})).await;
    }
    assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
    assert_eq!(
        state.front_door.known.lock().await.get(&card.node_id),
        Some(&card)
    );
}

fn publish_body() -> Value {
    json!({"name": "demo", "version": "1.0.0", "source": "https://example.org/demo", "licence": "MIT", "artifact_sha256": "ab".repeat(32), "path": "/offer-demo.txt", "price_msat": 1_000})
}

#[tokio::test]
async fn write_refuses_non_oss_and_unsafe_paths_without_creating_content() {
    let (state, wallet, _dir) = fixture();
    let mut body = publish_body();
    body["licence"] = json!("proprietary");
    let (status, reply) = call(&state, "/api/v1/catalogue/offers", body, vec![Scope::Admin]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert_eq!(reply["reason"], "offer_licence_not_oss");
    for path in ["/offer.md", "/nested/offer.txt", "/../offer.txt"] {
        let mut body = publish_body();
        body["path"] = json!(path);
        assert_eq!(
            call(&state, "/api/v1/catalogue/offers", body, vec![Scope::Admin])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(!state.content_dir.as_ref().unwrap().exists());
    assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
}

#[tokio::test]
async fn owner_publish_writes_exact_signed_offer_and_refusal_preserves_it() {
    let (state, wallet, _dir) = fixture();
    let (status, reply) = call(
        &state,
        "/api/v1/catalogue/offers",
        publish_body(),
        vec![Scope::Admin],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let offer: CatalogueOffer = serde_json::from_value(reply["offer"].clone()).unwrap();
    offer.verify(now(), "regtest").unwrap();
    assert_eq!(offer.seller, state.identity.node_id().to_hex());
    assert_eq!(reply["offer_id"], offer.offer_id().unwrap());
    let path = state.content_dir.as_ref().unwrap().join("offer-demo.txt");
    let saved = std::fs::read(&path).unwrap();
    assert_eq!(saved, offer.signed_canonical_bytes().unwrap());
    let mut invalid = publish_body();
    invalid["licence"] = json!("MIT OR proprietary");
    assert_eq!(
        call(
            &state,
            "/api/v1/catalogue/offers",
            invalid,
            vec![Scope::Admin]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(std::fs::read(path).unwrap(), saved);
    assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
}

#[tokio::test]
async fn valid_offer_reaches_browse_preflight_and_routes_require_their_scopes() {
    let (state, wallet, _dir) = fixture();
    let (status, reply) = call(
        &state,
        "/api/v1/catalogue/buy",
        json!({"offer": offer()}),
        vec![Scope::Spend],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["reason"], "porch_unreachable");
    for (route, body, scopes) in [
        (
            "/api/v1/catalogue/buy",
            json!({"offer": offer()}),
            vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead],
        ),
        (
            "/api/v1/catalogue/buy",
            json!({"offer": offer()}),
            vec![Scope::Admin],
        ),
        (
            "/api/v1/catalogue/offers",
            publish_body(),
            vec![Scope::Spend],
        ),
        (
            "/api/v1/catalogue/offers",
            publish_body(),
            vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead],
        ),
    ] {
        assert_eq!(
            call(&state, route, body, scopes).await.0,
            StatusCode::FORBIDDEN,
            "{route}"
        );
    }
    assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
}

#[tokio::test]
async fn publish_refuses_price_below_current_page_tariff_and_gate_floor() {
    let (base, wallet, _dir) = fixture();
    for (tariff, floor, required) in [(2_000, 1, 2_000), (1_000, 3_000, 3_000)] {
        let state = Arc::new(AppState {
            pricing: Arc::new(konsensus_pricing::StaticPricingEngine::new(
                konsensus_pricing::StaticPricingConfig {
                    web_content_msat: tariff,
                    ..Default::default()
                },
            )),
            gate: Arc::new(konsensus_core::PaymentGate::with_config(
                konsensus_core::gate::GateConfig {
                    min_admission_cost_msat: floor,
                    ..Default::default()
                },
            )),
            ..(*base).clone()
        });
        let mut body = publish_body();
        body["price_msat"] = json!(required);
        let (status, published) = call(
            &state,
            "/api/v1/catalogue/offers",
            body.clone(),
            vec![Scope::Admin],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{published}");
        let path = state.content_dir.as_ref().unwrap().join("offer-demo.txt");
        let saved = std::fs::read(&path).unwrap();
        body["price_msat"] = json!(required - 1);
        let (status, refused) =
            call(&state, "/api/v1/catalogue/offers", body, vec![Scope::Admin]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["reason"], "offer_price_below_tariff");
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
    }
}

#[tokio::test]
async fn public_bodies_reject_internal_principal_ceiling() {
    let (state, wallet, _dir) = fixture();
    for (route, mut body) in [
        (
            "/api/v1/browse/fetch",
            json!({"node_id": offer().seller, "path": "/offer-demo.txt"}),
        ),
        (
            "/api/v1/messages/compose",
            json!({"recipient": offer().seller, "kind": 500, "plaintext": "page"}),
        ),
    ] {
        for value in [json!(1_000), Value::Null] {
            body["principal_ceiling_msat"] = value;
            let (status, reply) = call(&state, route, body.clone(), vec![Scope::Spend]).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{route}: {reply}");
            assert!(reply.to_string().contains("unknown field"), "{reply}");
            assert!(
                reply.to_string().contains("principal_ceiling_msat"),
                "{reply}"
            );
        }
    }
    assert_eq!((wallet.money(), wallet.invoices()), (0, 0));
}
