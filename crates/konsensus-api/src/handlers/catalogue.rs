//! Catalogue v0 (`docs/design/CATALOGUE-V0.md`): the owner reads the
//! open-source entries this node publishes and the ones its settled contacts
//! sent it. Read only; nothing here buys, pays or contacts a seller.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use konsensus_core::catalogue::ListedEntry;

use crate::auth::scoped::{Read, ScopedAuth};
use crate::error::ApiError;
use crate::state::AppState;

/// Advertised in `/status` only while the owner has turned the catalogue on.
pub const CAPABILITY: &str = "catalogue_v0";

/// `GET /api/v1/catalogue`.
#[derive(Debug, Serialize)]
pub struct CatalogueResponse {
    /// `[catalogue] enabled` and a test network: entries are kept.
    pub enabled: bool,
    /// `[catalogue] publish`: our own entries go to settled contacts.
    pub publishing: bool,
    /// Own entries first, then contacts' entries, newest seller first.
    pub entries: Vec<ListedEntry>,
    /// Distinct sellers whose entries are marked `outside`.
    pub outside_sellers: usize,
}

async fn get_catalogue(
    _auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let entries = state.catalogue.list();
    let mut outside: Vec<&str> = entries
        .iter()
        .filter(|l| l.outside)
        .map(|l| l.entry.seller.as_str())
        .collect();
    outside.sort_unstable();
    outside.dedup();
    let body = CatalogueResponse {
        enabled: state.catalogue.enabled(),
        publishing: state.catalogue.publishing(),
        outside_sellers: outside.len(),
        entries,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(body)))
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/catalogue", get(get_catalogue))
}
