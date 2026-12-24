//! konsensus-api — Axum REST + WebSocket API for the BitSov v2 node.
//!
//! This crate provides the HTTP/WebSocket interface that frontends and
//! external clients use to interact with a running node. All endpoints
//! are authenticated via JWT and rate-limited.

#![forbid(unsafe_code)]
//!
//! # Architecture
//!
//! The API server is stateless — all state lives in the shared [`AppState`],
//! which holds references to the node's components (storage, transport,
//! lightning, etc.). Handlers are thin wrappers that delegate to the
//! underlying crate implementations.
//!
//! # Auth gating (L7b)
//!
//! Every handler that touches user state, identity material, payments,
//! peers, or chain data takes the [`auth::AuthUser`] extractor and so
//! returns `401 Unauthorized` for callers without a valid JWT. The
//! `auth_gate` integration tests in `tests/auth_tests.rs` and
//! `tests/payment_tests.rs` lock this in.
//!
//! The router intentionally exposes a small set of routes without the
//! `AuthUser` extractor. Each is documented at the registration site
//! and re-summarised here so the carve-outs are auditable in one place:
//!
//! - `GET  /metrics` — Prometheus exposition format. Scrapers do not
//!   carry JWTs; restrict via network ACL / VPC.
//! - `GET  /api/v1/health` — UNAUTHENTICATED, redacted liveness probe (status
//!   plus non-sensitive counters/flags only), so deploy tooling and the
//!   `NodeOffline` UI can detect a reachable but un-tokened node. Identity,
//!   peer IDs, wallet balance, and LN pubkey are owner-only at `/api/v1/status`.
//! - `GET  /api/v1/status` — owner-only full node status (behind `AuthUser`).
//! - `GET  /api/v1/owner/claim-code` — authenticated, and additionally bound to
//!   a loopback source, the local Host/Origin allowlist, and an owner actor;
//!   absent from the remote router.
//! - `GET  /api/v1/preflight` and `GET /livez` — cheap operator liveness
//!   probes mounted only when `AppState::operator_probes_enabled` is true.
//!   They do not query Lightning, chain, storage, peers, or user state.
//! - `GET  /api/v1/auth/challenge` — emits a short-lived single-use
//!   Ed25519 challenge. Cannot require a JWT to issue one. On the local
//!   listener, Host and Origin use the same admission as local token minting.
//! - `POST /api/v1/auth/token` — JWT bootstrap via Ed25519 signature over
//!   that challenge. Cannot require a JWT to issue one.
//! - `POST /api/v1/auth/local` — JWT bootstrap restricted to loopback
//!   callers via `ConnectInfo`. The loopback check is the auth gate.
//! - `POST /api/v1/pair/request`, `POST /api/v1/pair/confirm`,
//!   `GET /api/v1/pair/challenge`, `POST /api/v1/pair/token`,
//!   `POST /api/v1/pair/rotate` — the pairing ceremony (#76). A client cannot
//!   hold a token before it is paired, so the gate is not authentication but
//!   **read access to the node's data directory**: confirming a pairing
//!   requires signing a 32-byte challenge that exists only in a `0600` file
//!   under `data_dir`. See `pairing.rs`.
//! - `GET  /api/v1/ws` — WebSocket upgrade. Validates the JWT inline
//!   from the `?token=<jwt>` query parameter inside `ws_handler`
//!   (browsers cannot set `Authorization` on the WS handshake).
//!   Functionally gated; see `ws.rs`.
//! - `GET  /api/v1/calls/:call_id/media` — binary media WebSocket (M6 N2).
//!   Validates the JWT inline like `/ws`, then requires a live pairing
//!   binding, the `spend` scope, the owner subject and an admitted call.
//!   Functionally gated; see `call_media.rs`.

// Reuse the integration fixtures for tests of private message state helpers.
#[cfg(test)]
extern crate self as konsensus_api;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
pub(crate) mod test_common;

pub mod audit;
pub mod auth;
pub mod auth_challenge;
pub mod bootstrap;
pub mod call_media;
pub mod calls;
pub mod compound_readiness;
pub mod control;
pub mod custody;
pub mod error;
pub mod file_staging;
pub mod freshness;
pub mod handlers;
pub mod invoice_refusal;
pub mod locked;
pub mod metered;
pub mod metrics;
pub mod pairing;
pub mod peer_validation;
pub mod rate_limit;
pub mod remote_access;
pub mod room_binding;
mod session_setup;
mod block_times;
mod shown_height;
pub mod spend_budget;
pub mod state;
pub mod ws;
// N2 membrane ring (declared last to stay clear of neighbouring module additions).
mod local_read;
mod local_request;
pub mod membrane;

pub use audit::AuditLog;
pub use auth_challenge::AuthChallenges;
pub use rate_limit::RateLimiter;
pub use state::{AppState, InvoiceResponseData, WsMessage};

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{header, HeaderValue};
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use tokio::sync::watch;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

/// Serve Prometheus metrics in text exposition format.
///
/// This endpoint is intentionally unauthenticated — Prometheus scrapers
/// do not carry JWT tokens.  Access should be restricted at the network
/// level (firewall / VPC) to prevent metric data from leaking publicly.
async fn metrics_handler() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        metrics::render(),
    )
}

/// Build the Axum router with all routes and middleware.
pub fn build_router(state: Arc<AppState>) -> Router {
    build_router_for_addr(state, SocketAddr::from(([127, 0, 0, 1], 3141)))
}

/// Build a local router whose trusted Host values use this listener's address.
/// Pass the bound address (not port zero) when serving an ephemeral listener.
pub fn build_router_for_addr(state: Arc<AppState>, addr: SocketAddr) -> Router {
    let origins = if state.cors_enabled {
        cors_allowed_origins()
    } else {
        Vec::new()
    };
    let policy = local_request::LocalRequestPolicy::new(addr, origins);
    let limiter = Arc::clone(&state.rate_limiter);
    build_router_with_options(state, limiter, true, false).layer(axum::Extension(policy))
}

/// Build the ordinary API behind the encrypted remote tunnel, without the
/// loopback-only token mint, public probes, metrics, or first-pair ceremony.
/// Its limiter always has buckets independent from the owner-local API.
pub fn build_remote_router(state: Arc<AppState>) -> Router {
    let limiter = Arc::new(state.rate_limiter.independent());
    build_remote_router_with_limiter(state, limiter)
}

/// Build the remote router with an explicitly dedicated limiter.
pub fn build_remote_router_with_limiter(state: Arc<AppState>, limiter: Arc<RateLimiter>) -> Router {
    build_router_with_options(state, limiter, false, true)
}

fn build_router_with_options(
    state: Arc<AppState>,
    rate_limiter: Arc<RateLimiter>,
    local_auth_enabled: bool,
    remote: bool,
) -> Router {
    let cors = if state.cors_enabled {
        CorsLayer::new()
            .allow_origin(cors_allowed_origins())
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::PUT,
                axum::http::Method::DELETE,
                axum::http::Method::OPTIONS,
            ])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
    } else {
        CorsLayer::new()
    };

    let health_routes = if remote {
        handlers::health::status_routes()
    } else {
        handlers::health::routes(state.operator_probes_enabled)
    };
    let mut pairing_routes = if remote {
        handlers::pairing_routes::remote_routes(state.pairing.is_some())
    } else {
        handlers::pairing_routes::routes(state.pairing.is_some())
    };
    if remote
        && state
            .pairing
            .as_ref()
            .is_some_and(|p| p.second_device_enrollment_enabled())
    {
        pairing_routes = pairing_routes
            .route(
                "/api/v1/health",
                axum::routing::get(handlers::health::health),
            )
            .route(
                "/api/v1/pair/device-key/:op_id/second-device/approve",
                axum::routing::post(handlers::owner_device_routes::second_approve),
            )
            .route(
                "/api/v1/pair/device-key/:op_id/second-device/reject",
                axum::routing::post(handlers::owner_device_routes::second_reject),
            );
        pairing_routes = pairing_routes.layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ));
    }

    let router = Router::new()
        .merge(health_routes)
        .merge(handlers::messages::routes())
        .merge(handlers::calls::routes())
        .merge(handlers::rooms::routes())
        .merge(handlers::peers::routes())
        .merge(handlers::payments::routes())
        .merge(handlers::identity::routes(
            state.sensitive_identity_routes_enabled,
        ))
        .merge(handlers::auth_routes::routes(
            state.sensitive_identity_routes_enabled && local_auth_enabled,
        ))
        .merge(pairing_routes)
        .merge(handlers::sessions::routes())
        .merge(handlers::files::routes())
        .merge(handlers::pricing::routes())
        .merge(handlers::routing::routes())
        .merge(handlers::chain::routes())
        .merge(handlers::calendar::routes())
        .merge(handlers::content::routes())
        .merge(handlers::export::routes())
        .merge(handlers::hosting::routes())
        .merge(handlers::invite::routes())
        .merge(handlers::invites::routes())
        .merge(handlers::introduction::routes())
        .merge(handlers::front_door::routes())
        .merge(handlers::browse::routes())
        .merge(handlers::catalogue::routes())
        .merge(handlers::sponsor::routes())
        .merge(handlers::onboarding::routes())
        .merge(handlers::starter_hub::routes())
        .merge(handlers::starter_channel::routes())
        .merge(handlers::organism::routes())
        .merge(handlers::gossip::routes())
        .merge(ws::routes())
        .merge(call_media::routes());
    let router = if remote {
        router.layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enrollment_routes_only,
        ))
    } else {
        // Prometheus scrape endpoint — unauthenticated, restrict via network ACL.
        router
            .route("/metrics", get(metrics_handler))
            // Owner-local only: never mounted behind the tunnel (`remote` above).
            // Every response of the route, refusals included, is `no-store`.
            .merge(
                Router::new()
                    .route(
                        "/api/v1/owner/claim-code",
                        get(handlers::owner_claim_code::show)
                            .layer(middleware::from_fn(local_request::guard)),
                    )
                    .layer(middleware::map_response(
                        |mut response: axum::response::Response| async move {
                            response.headers_mut().insert(
                                header::CACHE_CONTROL,
                                HeaderValue::from_static("no-store"),
                            );
                            response
                        },
                    )),
            )
    };
    router
        .layer(middleware::from_fn_with_state(
            rate_limiter,
            rate_limit::rate_limit_middleware,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                let target = traced_http_request(request.method(), request.uri());
                tracing::info_span!("http", request = %target)
            }),
        )
        .layer(cors)
        .layer(middleware::from_fn(
            handlers::device_routes::log_relation_intent_refusal,
        ))
        .with_state(state)
}

fn cors_allowed_origins() -> Vec<HeaderValue> {
    parse_cors_allowed_origins(
        &std::env::var("KONSENSUS_CORS_ALLOWED_ORIGINS").unwrap_or_else(|_| {
            [
                "http://localhost:1420",
                "http://127.0.0.1:1420",
                "http://localhost:4173",
                "http://127.0.0.1:4173",
            ]
            .join(",")
        }),
    )
}

/// Method and path for HTTP traces. The query string is omitted because
/// WebSocket clients may still pass `?token=`.
pub(crate) fn traced_http_request(method: &axum::http::Method, uri: &axum::http::Uri) -> String {
    format!("{method} {}", uri.path())
}

fn cors_origin_token_ok(origin: &str) -> bool {
    !origin.is_empty() && origin != "*" && !origin.eq_ignore_ascii_case("null")
}

fn parse_cors_allowed_origins(raw: &str) -> Vec<HeaderValue> {
    raw.split(',')
        .filter_map(|origin| {
            let origin = origin.trim();
            if !cors_origin_token_ok(origin) {
                return None;
            }
            HeaderValue::from_str(origin).ok()
        })
        .collect()
}

/// How often outbox recovery runs.
pub const OPERATION_RECOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Outbox recovery, every [`OPERATION_RECOVERY_INTERVAL`] until `shutdown`
/// changes. It polls recorded payments and queues their encrypted envelopes,
/// and delivers held messages whose recipient is reachable again: the only
/// recovery path that pays, once, within the sender's caps. The returned
/// receiver counts completed sweeps.
pub fn spawn_operation_recovery(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> watch::Receiver<u64> {
    let (swept, sweeps) = watch::channel(0u64);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(OPERATION_RECOVERY_INTERVAL);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(error) = handlers::messages::reconcile_operations(&state).await {
                        tracing::warn!(%error, "outbox operation reconciliation failed");
                    }
                    swept.send_modify(|count| *count += 1);
                }
                _ = shutdown.changed() => break,
            }
        }
    });
    sweeps
}

/// Start the API server.
///
/// Listens on the given address and serves until the shutdown signal fires.
pub async fn serve(
    addr: SocketAddr,
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Opening the pairing store already purges expired grants. Recheck here
    // in case a deadline passed during startup, and fail before binding any
    // listener if durable cleanup cannot complete.
    if let Some(pairing) = &state.pairing {
        pairing.prune_expired_grants()?;
    }

    // Initialise Prometheus metrics recorder (idempotent — safe if called twice).
    if let Err(e) = metrics::init() {
        tracing::warn!(error = %e, "Prometheus metrics recorder init failed — /metrics endpoint will return empty");
    }

    // Start the memory RSS sampler background task (Linux only).
    metrics::spawn_memory_monitor();

    // Start periodic cleanup of expired rate limiter entries
    rate_limit::spawn_cleanup_task(Arc::clone(&state.rate_limiter));

    // Volatile staging is empty after process startup; sweep expired/revoked
    // grants before serving, then throughout this server's lifetime.
    state
        .file_staging
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sweep(&state);
    let staging_state = Arc::clone(&state);
    let mut staging_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = tick.tick() => staging_state.file_staging.lock().unwrap_or_else(|e| e.into_inner()).sweep(&staging_state),
                _ = staging_shutdown.changed() => break,
            }
        }
    });
    // Paid call deadlines are enforced independently of connected apps.
    let call_state = state.clone();
    let mut call_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64).unwrap_or(0);
                    if let Err(error) = calls::maintain_calls(&call_state, now).await {
                        tracing::warn!(%error, "call expiry maintenance failed");
                    }
                },
                _ = call_shutdown.changed() => break,
            }
        }
    });
    spawn_operation_recovery(state.clone(), shutdown_rx.clone());
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let app = build_router_for_addr(state, listener.local_addr()?)
        .into_make_service_with_connect_info::<SocketAddr>();
    info!(%addr, "API server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
            info!("API server shutting down");
        })
        .await?;

    Ok(())
}

// The owner console fixture for handler unit tests (the crate's self
// alias and `test_common` are declared at the top of this file).
#[cfg(test)]
#[path = "../tests/common/owner_console.rs"]
mod owner_console;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cors_origins_are_not_wildcard() {
        let origins = parse_cors_allowed_origins("http://localhost:1420, https://node.example");
        assert!(origins
            .iter()
            .any(|origin| origin == HeaderValue::from_static("http://localhost:1420")));
        assert!(!origins
            .iter()
            .any(|origin| origin == HeaderValue::from_static("*")));
    }

    #[test]
    fn cors_rejects_wildcard_and_null_origin() {
        let origins = parse_cors_allowed_origins("*, null, NULL, http://localhost:1420");
        assert_eq!(
            origins,
            vec![HeaderValue::from_static("http://localhost:1420")]
        );
    }

    #[test]
    fn http_trace_omits_query_token() {
        let uri: axum::http::Uri = "/api/v1/ws?token=super-secret-jwt".parse().unwrap();
        let line = traced_http_request(&axum::http::Method::GET, &uri);
        assert_eq!(line, "GET /api/v1/ws");
        assert!(!line.contains("super-secret-jwt"));
        assert!(!line.contains('?'));
    }
}

/// Local claim codes and versioned short authentication strings.
pub mod sas;
