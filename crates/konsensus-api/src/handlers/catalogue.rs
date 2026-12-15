//! Publish signed offers and validate cached copies before buying one porch read.

use std::future::Future;
use std::sync::Arc;

use axum::extract::{rejection::JsonRejection, State};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use konsensus_core::catalogue_offer::{CatalogueOffer, CatalogueOfferError, CatalogueOfferFields};
use konsensus_core::front_door::FrontDoorCard;
use konsensus_core::payloads::content::PageStatus;
use konsensus_core::traits::lightning::RoutingFeePolicy;

use crate::auth::scoped::{Admin, ScopedAuth};
use crate::error::ApiError;
use crate::handlers::browse::{fetch_for, FetchRequest, FetchResponse};
use crate::metered::MeteredSpend;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub name: String,
    pub version: String,
    pub source: String,
    pub licence: String,
    pub artifact_sha256: String,
    pub path: String,
    pub price_msat: u64,
}

#[derive(Debug, Serialize)]
pub struct PublishResponse {
    pub offer: CatalogueOffer,
    pub offer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuyRequest {
    pub offer: CatalogueOffer,
    pub max_total_msat: Option<u64>,
    pub max_routing_fee_msat: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct BuyResponse {
    pub offer_id: String,
    pub seller: String,
    pub path: String,
    pub amount_msat: u64,
    pub message_id: String,
    pub offer_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer_mismatch_reason: Option<String>,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/catalogue/offers", post(publish_offer))
        .route("/api/v1/catalogue/buy", post(buy))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn invalid(detail: impl std::fmt::Display) -> ApiError {
    ApiError::BadRequest(format!("offer_invalid: {detail}; nothing paid"))
        .with_reason("offer_invalid")
}

async fn publish_offer(
    _auth: ScopedAuth<Admin>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PublishRequest>,
) -> Result<Json<PublishResponse>, ApiError> {
    let network = state
        .introduction
        .network
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("offer network is not configured".into()))?;
    let offer = CatalogueOffer::issue(
        &state.identity,
        CatalogueOfferFields {
            network: network.into(),
            name: req.name,
            version: req.version,
            source: req.source,
            licence: req.licence,
            artifact_sha256: req.artifact_sha256,
            path: req.path,
            price_msat: req.price_msat,
            issued_at: now_unix(),
        },
    )
    .map_err(|error| {
        let reason = if error == CatalogueOfferError::LicenceNotOss {
            "offer_licence_not_oss"
        } else {
            "offer_invalid"
        };
        ApiError::BadRequest(error.to_string()).with_reason(reason)
    })?;
    let tariff = super::front_door::porch_page_price(state.pricing.as_ref(), &state.gate).await?;
    if offer.price_msat < tariff {
        return Err(ApiError::BadRequest(format!(
            "offer price {} msat is below the current porch tariff {tariff} msat",
            offer.price_msat
        ))
        .with_reason("offer_price_below_tariff"));
    }
    let bytes = offer
        .signed_canonical_bytes()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let offer_id = offer
        .offer_id()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let dir = state
        .content_dir
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("content server is not enabled".into()))?;
    // Issuance has checked the flat .txt porch path before any filesystem write.
    std::fs::create_dir_all(dir)
        .map_err(|e| ApiError::Internal(format!("failed to create content directory: {e}")))?;
    write_atomically(&dir.join(&offer.path[1..]), &bytes)
        .map_err(|e| ApiError::Internal(format!("failed to write offer: {e}")))?;
    Ok(Json(PublishResponse { offer, offer_id }))
}

/// Write a temporary file in the target's directory, then rename it over the
/// target, so a concurrent porch read sees the old offer or the new one, never
/// a partial file. The temporary name ends in `.tmp`, which the porch never
/// serves, and the file is removed if any step fails.
fn write_atomically(target: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = target
        .parent()
        .ok_or_else(|| std::io::Error::other("offer path has no parent directory"))?;
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::other("offer path has no file name"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp = dir.join(format!(
        ".{}.{}.{nanos}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, target)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

async fn buy(
    auth: MeteredSpend,
    State(state): State<Arc<AppState>>,
    request: Result<Json<BuyRequest>, JsonRejection>,
) -> Result<Json<BuyResponse>, ApiError> {
    let Json(req) = request.map_err(|e| invalid(e.body_text()))?;
    let network = state
        .introduction
        .network
        .clone()
        .ok_or_else(|| invalid("offer network is not configured"))?;
    let held = state
        .front_door
        .known
        .lock()
        .await
        .get(&req.offer.seller.to_ascii_lowercase())
        .cloned();
    let routing_policy = state.lightning.routing_fee_policy();
    buy_offer(
        req,
        now_unix(),
        &network,
        held.as_ref(),
        routing_policy,
        |fetch| fetch_for(auth, state, fetch),
    )
    .await
    .map(Json)
}

/// Keep validation ahead of the paid read, including when a cached card is supplied.
async fn buy_offer<F, Fut>(
    req: BuyRequest,
    now: u64,
    network: &str,
    held: Option<&FrontDoorCard>,
    routing_policy: RoutingFeePolicy,
    read: F,
) -> Result<BuyResponse, ApiError>
where
    F: FnOnce(FetchRequest) -> Fut,
    Fut: Future<Output = Result<Json<FetchResponse>, ApiError>>,
{
    req.offer.verify(now, network).map_err(invalid)?;
    if req
        .max_total_msat
        .is_some_and(|cap| req.offer.price_msat > cap)
    {
        return Err(invalid("offer price exceeds max_total_msat"));
    }
    if held.is_some_and(|card| !card.node_id.eq_ignore_ascii_case(&req.offer.seller)) {
        return Err(invalid("cached card node_id does not match offer seller"));
    }
    let signed = req.offer.identity_bytes().map_err(invalid)?;
    let offer_id = req.offer.offer_id().map_err(invalid)?;
    // Reuse browse/compose's routing policy for the signed principal; a caller's
    // fee cap may tighten, never widen, it. Bound the principal separately so
    // a lower routing fee cannot subsidize a tariff above the signed price.
    // Browse/compose's price_cap_exceeded error and any reason pass through.
    let routing_ceiling = routing_policy.ceiling(req.offer.price_msat, req.max_routing_fee_msat);
    let signed_cap = req
        .offer
        .price_msat
        .checked_add(routing_ceiling)
        .ok_or_else(|| invalid("offer price plus routing ceiling overflows"))?;
    let total_cap = req
        .max_total_msat
        .map_or(signed_cap, |cap| cap.min(signed_cap));
    let Json(fetched) = read(FetchRequest {
        principal_ceiling_msat: Some(req.offer.price_msat),
        node_id: req.offer.seller.clone(),
        path: req.offer.path.clone(),
        max_total_msat: Some(total_cap),
        max_routing_fee_msat: req.max_routing_fee_msat,
    })
    .await?;

    // A changed or invalid served document can only be detected after the paid
    // read. Return the payment evidence even when the cached copy no longer matches.
    let mismatch = if fetched.status != PageStatus::Ok {
        Some(format!("served page status: {:?}", fetched.status))
    } else {
        match CatalogueOffer::parse(&fetched.body).and_then(|served| {
            served.verify_signature()?;
            served.identity_bytes()
        }) {
            Ok(bytes) if bytes == signed => None,
            Ok(_) => Some("served offer differs from presented signed offer".into()),
            Err(error) => Some(format!("served offer invalid: {error}")),
        }
    };
    Ok(BuyResponse {
        offer_id,
        seller: req.offer.seller,
        path: req.offer.path,
        amount_msat: fetched.amount_msat,
        message_id: fetched.message_id,
        offer_valid: mismatch.is_none(),
        offer_mismatch_reason: mismatch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use konsensus_core::front_door::{
        FrontDoorFields, FrontDoorPrices, FrontDoorProfile, ProfileKind,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    const NOW: u64 = 1_700_000_000;

    fn offer() -> CatalogueOffer {
        CatalogueOffer::issue_with_key(
            &SigningKey::from_bytes(&[7; 32]),
            CatalogueOfferFields {
                network: "regtest".into(),
                name: "demo".into(),
                version: "1.0.0".into(),
                source: "https://example.org/demo".into(),
                licence: "MIT".into(),
                artifact_sha256: "ab".repeat(32),
                path: "/offer-demo.txt".into(),
                price_msat: 1_000,
                issued_at: NOW,
            },
        )
        .unwrap()
    }

    fn request() -> BuyRequest {
        BuyRequest {
            offer: offer(),
            max_total_msat: Some(1_000),
            max_routing_fee_msat: Some(0),
        }
    }

    #[tokio::test]
    async fn paid_read_cap_is_signed_price_plus_routing_ceiling_or_lower_caller_cap() {
        let policy = RoutingFeePolicy {
            minimum_msat: 7,
            proportional_millionths: 40_000,
            maximum_msat: 30,
        };
        for (total, routing, expected) in [
            (None, Some(0), 1_000),
            (None, Some(10), 1_010),
            (None, Some(40), 1_030),
            (None, Some(50_000), 1_030),
            (Some(1_010), Some(40), 1_010),
            (Some(2_000), Some(40), 1_030),
            (None, None, 1_030),
            (Some(1_010), None, 1_010),
        ] {
            let mut req = request();
            req.max_total_msat = total;
            req.max_routing_fee_msat = routing;
            let reads = AtomicUsize::new(0);
            let counter = &reads;
            let result = buy_offer(req, NOW, "regtest", None, policy, |fetch| async move {
                counter.fetch_add(1, Ordering::SeqCst);
                assert_eq!(fetch.max_total_msat, Some(expected));
                assert_eq!(fetch.max_routing_fee_msat, routing);
                assert_eq!(fetch.principal_ceiling_msat, Some(1_000));
                Err(ApiError::PriceCapExceeded("quote above cap".into())
                    .with_reason("quote_above_cap"))
            })
            .await;
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert!(matches!(
                result,
                Err(ApiError::Reasoned {
                    reason: "quote_above_cap",
                    ..
                })
            ));
        }
    }

    #[tokio::test]
    async fn caller_cap_below_signed_price_never_reaches_paid_read() {
        let mut req = request();
        req.max_total_msat = Some(req.offer.price_msat - 1);
        let result = buy_offer(
            req,
            NOW,
            "regtest",
            None,
            RoutingFeePolicy::default(),
            |_| async { panic!("a cap below the signed price must refuse before the read") },
        )
        .await;
        assert!(matches!(
            result,
            Err(ApiError::Reasoned {
                reason: "offer_invalid",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn overflowing_signed_total_never_reaches_paid_read() {
        let mut req = request();
        req.max_total_msat = None;
        req.max_routing_fee_msat = Some(u64::MAX);
        // Permit the fee at the policy layer so the signed-total overflow is reached.
        let policy = RoutingFeePolicy {
            minimum_msat: u64::MAX,
            proportional_millionths: 0,
            maximum_msat: u64::MAX,
        };
        let result = buy_offer(req, NOW, "regtest", None, policy, |_| async {
            panic!("an overflowing total must refuse before the read")
        })
        .await;
        assert!(matches!(
            result,
            Err(ApiError::Reasoned {
                reason: "offer_invalid",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn cached_card_mismatch_never_reaches_paid_read() {
        // The public card cache keys cards by their signed node_id, so it cannot
        // hold this inconsistency. Exercise the same buy flow with a wrong card.
        let card = FrontDoorCard::issue_with_key(
            &SigningKey::from_bytes(&[8; 32]),
            FrontDoorFields {
                network: "regtest".into(),
                endpoint: "node.example.org:9000".into(),
                seq: 1,
                issued_at: NOW,
                prices: FrontDoorPrices {
                    admission_msat: 2_000,
                    message_msat: 2_000,
                    page_msat: 1_000,
                    price_epoch: 0,
                },
                profile: FrontDoorProfile {
                    kind: ProfileKind::Person,
                    display_name: "Other seller".into(),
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
        let paid_reads = AtomicUsize::new(0);
        let result = buy_offer(
            request(),
            NOW,
            "regtest",
            Some(&card),
            RoutingFeePolicy::default(),
            |_| async {
                paid_reads.fetch_add(1, Ordering::SeqCst);
                Err(ApiError::Internal("unexpected paid read".into()))
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(ApiError::Reasoned {
                reason: "offer_invalid",
                ..
            })
        ));
        assert_eq!(paid_reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hex_case_flips_never_reach_paid_read() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let resign = |offer: &mut CatalogueOffer| {
            let mut bytes = konsensus_core::catalogue_offer::DOMAIN_V1.to_vec();
            bytes.extend_from_slice(&offer.canonical_json().unwrap());
            offer.sig = hex::encode(key.sign(blake3::hash(&bytes).as_bytes()).to_bytes());
        };
        let mut sig = offer();
        sig.sig = sig.sig.to_ascii_uppercase();
        let mut seller = offer();
        seller.seller = seller.seller.to_ascii_uppercase();
        resign(&mut seller);
        let mut sha = offer();
        sha.artifact_sha256 = sha.artifact_sha256.to_ascii_uppercase();
        resign(&mut sha);
        for flipped in [sig, seller, sha] {
            let paid_reads = AtomicUsize::new(0);
            let mut req = request();
            req.offer = flipped;
            let result = buy_offer(
                req,
                NOW,
                "regtest",
                None,
                RoutingFeePolicy::default(),
                |_| async {
                    paid_reads.fetch_add(1, Ordering::SeqCst);
                    Err(ApiError::Internal("unexpected paid read".into()))
                },
            )
            .await;
            assert!(matches!(
                result,
                Err(ApiError::Reasoned {
                    reason: "offer_invalid",
                    ..
                })
            ));
            assert_eq!(paid_reads.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn offer_write_replaces_whole_file_and_leaves_no_temporary() {
        let dir = std::env::temp_dir().join(format!(
            "catalogue-write-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("offer-demo.txt");
        let listing = || {
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        write_atomically(&target, b"first").unwrap();
        write_atomically(&target, b"second offer").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second offer");
        assert_eq!(listing(), ["offer-demo.txt"]);
        // A failed rename (the target is a non-empty directory) keeps what was
        // there and removes the temporary file.
        let blocked = dir.join("blocked.txt");
        std::fs::create_dir_all(blocked.join("inside")).unwrap();
        assert!(write_atomically(&blocked, b"never").is_err());
        assert!(blocked.join("inside").is_dir());
        assert_eq!(listing(), ["blocked.txt", "offer-demo.txt"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn post_read_comparisons_keep_payment_evidence_and_caps() {
        let original = offer();
        let mut changed = original.clone();
        changed.price_msat += 1_000;
        let mut bytes = konsensus_core::catalogue_offer::DOMAIN_V1.to_vec();
        bytes.extend_from_slice(&changed.canonical_json().unwrap());
        changed.sig = hex::encode(
            SigningKey::from_bytes(&[7; 32])
                .sign(blake3::hash(&bytes).as_bytes())
                .to_bytes(),
        );
        changed.verify_signature().unwrap();
        let mut invalid_sig = original.clone();
        invalid_sig.sig = "00".repeat(64);
        let mut upper_sig = original.clone();
        upper_sig.sig = upper_sig.sig.to_ascii_uppercase();
        for (status, body, valid) in [
            (
                PageStatus::Ok,
                serde_json::to_string_pretty(&original).unwrap(),
                true,
            ),
            (
                PageStatus::Ok,
                serde_json::to_string(&changed).unwrap(),
                false,
            ),
            (
                PageStatus::Ok,
                serde_json::to_string(&invalid_sig).unwrap(),
                false,
            ),
            (
                PageStatus::Ok,
                serde_json::to_string(&upper_sig).unwrap(),
                false,
            ),
            (PageStatus::Ok, "not an offer".into(), false),
            (PageStatus::NotFound, String::new(), false),
        ] {
            let paid_reads = AtomicUsize::new(0);
            let counter = &paid_reads;
            let expected = &original;
            let response = buy_offer(
                request(),
                NOW,
                "regtest",
                None,
                RoutingFeePolicy::default(),
                |fetch| async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(fetch.node_id, expected.seller);
                    assert_eq!(fetch.path, expected.path);
                    assert_eq!(fetch.max_total_msat, Some(1_000));
                    assert_eq!(fetch.max_routing_fee_msat, Some(0));
                    Ok(Json(FetchResponse {
                        node_id: fetch.node_id,
                        path: fetch.path,
                        status,
                        content_type: "text/plain".into(),
                        body,
                        amount_msat: 1_000,
                        readmission_msat: None,
                        message_id: "ab".repeat(32),
                        card: None,
                    }))
                },
            )
            .await
            .unwrap();
            assert_eq!(paid_reads.load(Ordering::SeqCst), 1);
            assert_eq!(response.offer_id, original.offer_id().unwrap());
            assert_eq!(response.offer_valid, valid);
            assert_eq!(response.offer_mismatch_reason.is_some(), !valid);
            assert_eq!(response.amount_msat, 1_000);
            assert_eq!(response.message_id, "ab".repeat(32));
        }
    }
}
