//! Sovereign browser content payloads — page requests, responses, and manifests.
//!
//! These structs are serialized to JSON, encrypted via Double Ratchet, and
//! transported as UKM envelopes with kinds 500-599 (WebContent category).
//!
//! # Security model
//! - All content travels through the existing E2EE pipeline (Noise transport +
//!   Double Ratchet). No plaintext content at any layer.
//! - All page requests go through the payment gate (fail-closed). No payment,
//!   no page.
//! - No JavaScript execution from remote nodes. Content is markdown only,
//!   rendered locally by the requesting node's frontend.
//! - Path traversal attacks are defended at the ContentServer layer (S3), but
//!   the path field here is validated to reject obvious traversal patterns.

use serde::{Deserialize, Serialize};

/// Advertised by a node that answers porch reads (docs/protocol/BROWSE.md): as
/// `Capability::Custom` in its federation Hello (peers see it in
/// `GET /api/v1/peers` as `Custom("porch_read_v1")`) and in its own `/status`
/// `api_capabilities`, where it also means `POST /api/v1/browse/fetch` exists.
/// An older node leaves a paid `/front-door.json` read unanswered, so apps must
/// not send it one.
pub const PORCH_READ_CAPABILITY: &str = "porch_read_v1";
/// Path-specific metadata quotes before paid reads.
pub const PORCH_QUOTE_CAPABILITY: &str = "porch_quote_v1";

/// Porch path of the owner's published front-door card (BROWSE.md §4).
pub const PORCH_CARD_PATH: &str = "/front-door.json";

/// Largest reply body one porch read returns (BROWSE.md §6).
pub const MAX_PORCH_BODY_BYTES: usize = 256 * 1024;

/// Longest porch request path, leading `/` included.
pub const MAX_PORCH_PATH_LEN: usize = 128;

/// A site page on the porch: `/` plus one flat, visible `.md` or `.txt` name —
/// the same shape the owner's page API writes. No subdirectories, no hidden
/// files, no other extensions.
pub fn is_site_page(path: &str) -> bool {
    let Some(name) = path.strip_prefix('/') else {
        return false;
    };
    path.len() <= MAX_PORCH_PATH_LEN
        && !name.starts_with('.')
        && (name.ends_with(".md") || name.ends_with(".txt"))
        && !name.contains("..")
        && !name.chars().any(|c| matches!(c, '/' | '\\' | '%') || c.is_control())
}

/// Every path a porch answers with content: the card, a site page, or the
/// mesh-surf bundle.
pub fn is_porch_path(path: &str) -> bool {
    path == PORCH_CARD_PATH || path == SURF_BUNDLE_PATH || is_site_page(path)
}

// ---------------------------------------------------------------------------
// Mesh surf v0 (docs/design/MESH-SURF-V0.md): one static page bundle per node,
// served to its contacts as one paid porch read. Off by default on the serving
// node (`[web.surf] enabled = false`).
// ---------------------------------------------------------------------------

/// Porch path of the node's surf bundle.
pub const SURF_BUNDLE_PATH: &str = "/surf.json";

/// Content type of a served bundle (its pages carry their own types).
pub const SURF_BUNDLE_CONTENT_TYPE: &str = "application/json";

/// Bundle format version this code reads and writes.
pub const SURF_BUNDLE_VERSION: u32 = 0;

/// The page a reader opens first. Every bundle has one.
pub const SURF_INDEX_PATH: &str = "/index.md";

/// Most pages in one bundle.
pub const MAX_SURF_PAGES: usize = 32;

/// Longest bundle title, bytes.
pub const MAX_SURF_TITLE_BYTES: usize = 80;

/// The only page content types a bundle may carry. Both are text that the
/// reader renders itself; there is no HTML, script, style or remote resource.
pub const SURF_PAGE_TYPES: [&str; 2] = ["text/markdown", "text/plain"];

/// The content type a flat page name implies, or `None` for any other name.
pub fn surf_page_type(path: &str) -> Option<&'static str> {
    if !is_site_page(path) {
        return None;
    }
    if path.ends_with(".md") {
        Some(SURF_PAGE_TYPES[0])
    } else {
        Some(SURF_PAGE_TYPES[1])
    }
}

/// One static page inside a bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SurfPage {
    /// A flat page path, as [`is_site_page`].
    pub path: String,
    /// One of [`SURF_PAGE_TYPES`], and the one the path's extension implies.
    pub content_type: String,
    /// The page text.
    pub body: String,
}

/// A node's static site, served whole in one porch read.
///
/// The whole serialized bundle fits one porch reply
/// ([`MAX_PORCH_BODY_BYTES`]), so one payment buys every page in it and the
/// reader moves between pages locally, without paying again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SurfBundle {
    /// [`SURF_BUNDLE_VERSION`].
    pub v: u32,
    /// A short title for the reader's header.
    #[serde(default)]
    pub title: String,
    /// The pages, [`SURF_INDEX_PATH`] first.
    pub pages: Vec<SurfPage>,
}

/// Why a bundle is not one this version serves or shows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SurfBundleError {
    #[error("unknown bundle version {0}")]
    Version(u32),
    #[error("title longer than {MAX_SURF_TITLE_BYTES} bytes")]
    Title,
    #[error("no {SURF_INDEX_PATH} page")]
    NoIndex,
    #[error("more than {MAX_SURF_PAGES} pages")]
    TooManyPages,
    #[error("page path {0:?} is not a flat .md or .txt name")]
    PagePath(String),
    #[error("page {0:?} appears twice")]
    DuplicatePage(String),
    #[error("page {0:?} has a content type its name does not allow")]
    ContentType(String),
    #[error("bundle of {0} bytes exceeds {MAX_PORCH_BODY_BYTES}")]
    TooLarge(usize),
    #[error("bundle is not valid JSON: {0}")]
    Decode(String),
}

impl SurfBundle {
    /// Every limit except the serialized size.
    fn check_shape(&self) -> Result<(), SurfBundleError> {
        if self.v != SURF_BUNDLE_VERSION {
            return Err(SurfBundleError::Version(self.v));
        }
        if self.title.len() > MAX_SURF_TITLE_BYTES {
            return Err(SurfBundleError::Title);
        }
        if self.pages.len() > MAX_SURF_PAGES {
            return Err(SurfBundleError::TooManyPages);
        }
        let mut seen = std::collections::HashSet::new();
        for page in &self.pages {
            let Some(implied) = surf_page_type(&page.path) else {
                return Err(SurfBundleError::PagePath(page.path.clone()));
            };
            if page.content_type != implied {
                return Err(SurfBundleError::ContentType(page.path.clone()));
            }
            if !seen.insert(page.path.as_str()) {
                return Err(SurfBundleError::DuplicatePage(page.path.clone()));
            }
        }
        if self.pages.first().map(|p| p.path.as_str()) != Some(SURF_INDEX_PATH) {
            return Err(SurfBundleError::NoIndex);
        }
        Ok(())
    }

    /// The body one porch read returns: the bundle as JSON, or why it cannot
    /// be served (including a serialized size over the porch reply cap).
    pub fn to_body(&self) -> Result<String, SurfBundleError> {
        self.check_shape()?;
        let body =
            serde_json::to_string(self).map_err(|e| SurfBundleError::Decode(e.to_string()))?;
        if body.len() > MAX_PORCH_BODY_BYTES {
            return Err(SurfBundleError::TooLarge(body.len()));
        }
        Ok(body)
    }

    /// A bundle a peer served, checked against every limit before use.
    pub fn parse(body: &str) -> Result<Self, SurfBundleError> {
        if body.len() > MAX_PORCH_BODY_BYTES {
            return Err(SurfBundleError::TooLarge(body.len()));
        }
        let bundle: Self = crate::wire_json::from_slice_with_large_strings(
            body.as_bytes(),
            &[("body", MAX_PORCH_BODY_BYTES)],
        )
        .map_err(|e| SurfBundleError::Decode(e.to_string()))?;
        bundle.check_shape()?;
        Ok(bundle)
    }

    /// The page at `path`, if the bundle has one.
    pub fn page(&self, path: &str) -> Option<&SurfPage> {
        self.pages.iter().find(|p| p.path == path)
    }
}

/// A browser request for content at a specific path on a peer's node.
///
/// Sent as `KIND_PAGE_REQUEST` (500). The requester includes a unique
/// `request_id` so the response can be correlated (the mesh is async).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageRequest {
    /// Unique identifier for this request (UUID or similar).
    /// Used to correlate the response with the request.
    pub request_id: String,

    /// The content path being requested (e.g., "/index.md", "/blog/post-1.md").
    /// Must not contain path traversal sequences ("..").
    pub path: String,

    /// HTTP-like method. Currently only "GET" is supported.
    /// Reserved for future extension (e.g., "HEAD" for metadata-only).
    #[serde(default = "default_method")]
    pub method: String,

    /// Preferred content types, ordered by preference.
    /// Currently only "text/markdown" is supported.
    #[serde(default)]
    pub accept: Vec<String>,
}

fn default_method() -> String {
    "GET".to_string()
}

/// HTTP-like status codes for page responses.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u16)]
pub enum PageStatus {
    /// Content found and returned.
    Ok = 200,
    /// Content not found at the requested path.
    NotFound = 404,
    /// Access denied (path traversal, restricted content).
    Forbidden = 403,
    /// Content too large to serve.
    PayloadTooLarge = 413,
    /// Server error (IO failure, etc.).
    InternalError = 500,
}

/// A response containing content for a requested page.
///
/// Sent as `KIND_PAGE_RESPONSE` (501). Contains the full page content
/// (or an error status) correlated to the original request via `request_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageResponse {
    /// Matches the `request_id` from the corresponding `PageRequest`.
    pub request_id: String,

    /// HTTP-like status code.
    pub status: PageStatus,

    /// MIME type of the body (e.g., "text/markdown", "text/plain").
    /// Empty on error responses.
    #[serde(default)]
    pub content_type: String,

    /// The page content. Markdown text for successful responses,
    /// error message for error responses.
    #[serde(default)]
    pub body: String,

    /// Cache control hint: how many seconds the requester may cache this page.
    /// 0 = do not cache.
    #[serde(default)]
    pub cache_seconds: u64,

    /// Whether this is the complete response or a chunk.
    /// For Phase 1 MVP, always `true` (no chunking).
    #[serde(default = "default_true")]
    pub is_complete: bool,

    /// Chunk index (0-based) if response is chunked.
    #[serde(default)]
    pub chunk_index: u32,

    /// Total number of chunks. 1 for non-chunked responses.
    #[serde(default = "default_one")]
    pub total_chunks: u32,
}

impl PageResponse {
    /// Decode a peer reply with the porch body budget, including fully escaped
    /// Unicode, while retaining ordinary bounds on metadata and wrong types.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, crate::wire_json::DecodeError> {
        crate::wire_json::from_slice_with_large_strings(bytes, &[("body", MAX_PORCH_BODY_BYTES)])
    }
}

fn default_true() -> bool {
    true
}

fn default_one() -> u32 {
    1
}

/// A single page entry in a web manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestPage {
    /// The path to this page (e.g., "/index.md").
    pub path: String,

    /// Human-readable title.
    pub title: String,

    /// Optional description / excerpt.
    #[serde(default)]
    pub description: String,

    /// Price override in millisatoshis for this specific page.
    /// If `None`, the default `page_price_msat` applies.
    #[serde(default)]
    pub price_msat: Option<u64>,
}

/// A manifest advertising what content a node serves and at what price.
///
/// Sent as `KIND_WEB_MANIFEST` (510). Peers can request this to discover
/// available content before browsing. The manifest also declares which
/// paths are free (no payment required beyond the manifest request itself).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebManifest {
    /// Human-readable site name.
    pub site_name: String,

    /// Available pages with metadata.
    pub pages: Vec<ManifestPage>,

    /// Default price per page in millisatoshis.
    pub default_price_msat: u64,

    /// Always empty: there are no free reads (BROWSE.md §3). Kept for wire
    /// compatibility; requesters ignore it.
    #[serde(default)]
    pub free_paths: Vec<String>,

    /// Block height at the time this manifest was generated.
    /// Used for staleness detection.
    #[serde(default)]
    pub block_height: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_request_roundtrip() {
        let req = PageRequest {
            request_id: "req-001".to_string(),
            path: "/blog/hello-world.md".to_string(),
            method: "GET".to_string(),
            accept: vec!["text/markdown".to_string()],
        };

        let json = serde_json::to_string(&req).unwrap();
        let decoded: PageRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn page_request_default_method() {
        let json = r#"{"request_id":"r1","path":"/index.md"}"#;
        let req: PageRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.method, "GET");
        assert!(req.accept.is_empty());
    }

    #[test]
    fn page_response_ok_roundtrip() {
        let resp = PageResponse {
            request_id: "req-001".to_string(),
            status: PageStatus::Ok,
            content_type: "text/markdown".to_string(),
            body: "# Hello\n\nWelcome to my sovereign page.".to_string(),
            cache_seconds: 300,
            is_complete: true,
            chunk_index: 0,
            total_chunks: 1,
        };

        let json = serde_json::to_string(&resp).unwrap();
        let decoded: PageResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, decoded);
    }

    #[test]
    fn page_response_not_found() {
        let resp = PageResponse {
            request_id: "req-002".to_string(),
            status: PageStatus::NotFound,
            content_type: String::new(),
            body: "Page not found".to_string(),
            cache_seconds: 0,
            is_complete: true,
            chunk_index: 0,
            total_chunks: 1,
        };

        let json = serde_json::to_string(&resp).unwrap();
        let decoded: PageResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.status, PageStatus::NotFound);
    }

    #[test]
    fn page_response_defaults() {
        let json = r#"{"request_id":"r1","status":"Ok"}"#;
        let resp: PageResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.content_type, "");
        assert_eq!(resp.body, "");
        assert_eq!(resp.cache_seconds, 0);
        assert!(resp.is_complete);
        assert_eq!(resp.chunk_index, 0);
        assert_eq!(resp.total_chunks, 1);
    }

    #[test]
    fn web_manifest_roundtrip() {
        let manifest = WebManifest {
            site_name: "Alice's Blog".to_string(),
            pages: vec![
                ManifestPage {
                    path: "/index.md".to_string(),
                    title: "Home".to_string(),
                    description: "Welcome page".to_string(),
                    price_msat: None,
                },
                ManifestPage {
                    path: "/blog/post-1.md".to_string(),
                    title: "First Post".to_string(),
                    description: "My first sovereign blog post".to_string(),
                    price_msat: Some(100),
                },
            ],
            default_price_msat: 50,
            free_paths: vec!["/index.md".to_string()],
            block_height: 942_000,
        };

        let json = serde_json::to_string(&manifest).unwrap();
        let decoded: WebManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest, decoded);
        assert_eq!(decoded.pages.len(), 2);
        assert_eq!(decoded.free_paths, vec!["/index.md"]);
    }

    #[test]
    fn manifest_page_price_override() {
        let page = ManifestPage {
            path: "/premium.md".to_string(),
            title: "Premium Content".to_string(),
            description: String::new(),
            price_msat: Some(500),
        };
        assert_eq!(page.price_msat, Some(500));

        let free_page = ManifestPage {
            path: "/about.md".to_string(),
            title: "About".to_string(),
            description: String::new(),
            price_msat: None,
        };
        assert_eq!(free_page.price_msat, None);
    }

    #[test]
    fn page_status_serialization() {
        // Verify status codes serialize as strings (serde default for enums)
        let ok = serde_json::to_string(&PageStatus::Ok).unwrap();
        assert_eq!(ok, "\"Ok\"");
        let not_found = serde_json::to_string(&PageStatus::NotFound).unwrap();
        assert_eq!(not_found, "\"NotFound\"");
        let forbidden = serde_json::to_string(&PageStatus::Forbidden).unwrap();
        assert_eq!(forbidden, "\"Forbidden\"");
    }

    #[test]
    fn porch_paths_are_the_card_and_flat_visible_pages() {
        for ok in ["/front-door.json", "/index.md", "/cv.txt", "/my notes.md"] {
            assert!(is_porch_path(ok), "{ok}");
        }
        for bad in [
            "", "/", "index.md", "/.md", "/.draft.md", "/blog/post.md", "/../x.md",
            "/a..b.md", "/x%2e.md", "/a\\b.md", "/a\0.md", "/page.html",
            "/front-door.seq", "/front-door.json.tmp", "/cards/abc.json",
        ] {
            assert!(!is_porch_path(bad), "{bad:?}");
        }
        let long = format!("/{}.md", "a".repeat(MAX_PORCH_PATH_LEN));
        assert!(!is_site_page(&long));
    }

    fn surf_page(path: &str, body: &str) -> SurfPage {
        SurfPage {
            path: path.into(),
            content_type: surf_page_type(path).unwrap().into(),
            body: body.into(),
        }
    }

    fn surf_bundle(pages: Vec<SurfPage>) -> SurfBundle {
        SurfBundle {
            v: SURF_BUNDLE_VERSION,
            title: "Carol".into(),
            pages,
        }
    }

    #[test]
    fn surf_path_is_a_porch_path_but_not_a_site_page() {
        assert!(is_porch_path(SURF_BUNDLE_PATH));
        assert!(!is_site_page(SURF_BUNDLE_PATH));
        assert_eq!(surf_page_type(SURF_BUNDLE_PATH), None);
        assert_eq!(surf_page_type("/index.md"), Some("text/markdown"));
        assert_eq!(surf_page_type("/notes.txt"), Some("text/plain"));
        assert_eq!(surf_page_type("/page.html"), None);
    }

    #[test]
    fn surf_bundle_round_trips_and_finds_pages() {
        let bundle = surf_bundle(vec![
            surf_page("/index.md", "# Carol\n\nSee [about](/about.md)."),
            surf_page("/about.txt", "plain words"),
        ]);
        let body = bundle.to_body().unwrap();
        let back = SurfBundle::parse(&body).unwrap();
        assert_eq!(back, bundle);
        assert_eq!(back.page("/about.txt").unwrap().body, "plain words");
        assert!(back.page("/missing.md").is_none());
    }

    #[test]
    fn surf_bundle_refuses_oversize_on_both_ends() {
        let big = "a".repeat(MAX_PORCH_BODY_BYTES);
        let bundle = surf_bundle(vec![surf_page("/index.md", &big)]);
        assert!(matches!(bundle.to_body(), Err(SurfBundleError::TooLarge(_))));
        let raw = format!(
            r#"{{"v":0,"title":"","pages":[{{"path":"/index.md","content_type":"text/markdown","body":"{big}"}}]}}"#
        );
        assert!(matches!(SurfBundle::parse(&raw), Err(SurfBundleError::TooLarge(_))));
    }

    #[test]
    fn surf_bundle_refuses_active_or_unknown_content() {
        let mut html = surf_page("/index.md", "x");
        html.content_type = "text/html".into();
        assert_eq!(
            surf_bundle(vec![html]).to_body(),
            Err(SurfBundleError::ContentType("/index.md".into()))
        );
        for bad in ["/app.js", "/page.html", "/sub/page.md", "/.hidden.md", "/../x.md"] {
            let page = SurfPage {
                path: bad.into(),
                content_type: "text/markdown".into(),
                body: "x".into(),
            };
            let bundle = surf_bundle(vec![surf_page("/index.md", "x"), page]);
            assert_eq!(bundle.to_body(), Err(SurfBundleError::PagePath(bad.into())), "{bad}");
        }
        let unknown_field = r#"{"v":0,"title":"","pages":[{"path":"/index.md","content_type":"text/markdown","body":"x","script":"alert(1)"}]}"#;
        assert!(matches!(SurfBundle::parse(unknown_field), Err(SurfBundleError::Decode(_))));
    }

    #[test]
    fn surf_bundle_needs_index_first_unique_pages_and_bounds() {
        assert_eq!(surf_bundle(vec![]).to_body(), Err(SurfBundleError::NoIndex));
        assert_eq!(
            surf_bundle(vec![surf_page("/about.md", "x"), surf_page("/index.md", "x")]).to_body(),
            Err(SurfBundleError::NoIndex)
        );
        assert_eq!(
            surf_bundle(vec![surf_page("/index.md", "x"), surf_page("/index.md", "y")]).to_body(),
            Err(SurfBundleError::DuplicatePage("/index.md".into()))
        );
        let mut many = vec![surf_page("/index.md", "x")];
        many.extend((0..MAX_SURF_PAGES).map(|i| surf_page(&format!("/p{i}.md"), "x")));
        assert_eq!(surf_bundle(many).to_body(), Err(SurfBundleError::TooManyPages));
        let mut titled = surf_bundle(vec![surf_page("/index.md", "x")]);
        titled.title = "t".repeat(MAX_SURF_TITLE_BYTES + 1);
        assert_eq!(titled.to_body(), Err(SurfBundleError::Title));
        titled.title.clear();
        titled.v = 1;
        assert_eq!(titled.to_body(), Err(SurfBundleError::Version(1)));
    }

    #[test]
    fn web_manifest_defaults() {
        let json = r#"{"site_name":"Test","pages":[],"default_price_msat":10}"#;
        let manifest: WebManifest = serde_json::from_str(json).unwrap();
        assert!(manifest.free_paths.is_empty());
        assert_eq!(manifest.block_height, 0);
    }
}
