//! Sovereign browser content server — serves static markdown pages from disk.
//!
//! The `ContentServer` reads markdown files from a configurable directory and
//! responds to [`PageRequest`] messages with [`PageResponse`] messages. All
//! content flows through the existing E2EE pipeline and payment gate.
//!
//! # Security
//! - Path traversal is rejected (no `..`, symlinks outside root)
//! - Only flat, visible `.md` / `.txt` pages are served (BROWSE.md §4): never
//!   subdirectories, hidden files, `front-door.seq` or other extensions
//! - Max file size is enforced and never above the porch body cap (256 KiB)
//! - Only regular files are served
//! - Content type is inferred from extension, not trusted from the requester

use std::io::Read;
use std::path::{Path, PathBuf};

use tracing::{debug, warn};

use konsensus_core::front_door::FrontDoorCard;
use konsensus_core::payloads::content::{
    is_site_page, surf_page_type, ManifestPage, PageRequest, PageResponse, PageStatus,
    SurfBundle, SurfBundleError, SurfPage, WebManifest, MAX_PORCH_BODY_BYTES, MAX_SURF_PAGES,
    MAX_SURF_TITLE_BYTES, SURF_BUNDLE_CONTENT_TYPE, SURF_BUNDLE_VERSION, SURF_INDEX_PATH,
};

/// Default and largest file size served: the porch body cap.
const DEFAULT_MAX_FILE_SIZE: u64 = MAX_PORCH_BODY_BYTES as u64;

/// Maximum number of pages returned in manifest listings.
///
/// Prevents memory exhaustion and I/O amplification if the content directory
/// contains a very large number of files.
const MAX_MANIFEST_PAGES: usize = 1_000;

/// Title extraction is metadata, not a second unbounded page read.
const MAX_TITLE_SCAN_BYTES: usize = 8 * 1024;
const MAX_TITLE_BYTES: usize = 512;

/// Porch reply for a path this node has nothing at. A paid read still gets an
/// answer (BROWSE.md §4).
pub fn not_found(request_id: String) -> PageResponse {
    PageResponse {
        request_id,
        status: PageStatus::NotFound,
        content_type: String::new(),
        body: "Not found".to_string(),
        cache_seconds: 0,
        is_complete: true,
        chunk_index: 0,
        total_chunks: 1,
    }
}

/// Porch reply for [`PORCH_CARD_PATH`]: the owner's published card, cacheable
/// until it expires, or `NotFound` when none is published.
///
/// [`PORCH_CARD_PATH`]: konsensus_core::payloads::content::PORCH_CARD_PATH
pub fn card_response(
    request_id: String,
    card: Option<&FrontDoorCard>,
    now_unix: u64,
) -> PageResponse {
    let Some((card, body)) = card.and_then(|c| serde_json::to_string(c).ok().map(|b| (c, b)))
    else {
        return not_found(request_id);
    };
    PageResponse {
        request_id,
        status: PageStatus::Ok,
        content_type: "application/json".to_string(),
        body,
        cache_seconds: card.expires_at.saturating_sub(now_unix),
        is_complete: true,
        chunk_index: 0,
        total_chunks: 1,
    }
}

/// Configuration for the content server.
#[derive(Debug, Clone)]
pub struct ContentServerConfig {
    /// Root directory for content files.
    pub content_dir: PathBuf,
    /// Maximum file size in bytes.
    pub max_file_size: u64,
    /// Default cache duration in seconds for page responses.
    pub cache_seconds: u64,
    /// Site name for the web manifest.
    pub site_name: String,
    /// Mesh surf v0 (docs/design/MESH-SURF-V0.md): the bundle served to
    /// contacts at `/surf.json`. `None` (the default) serves no bundle.
    pub surf: Option<SurfServeConfig>,
}

/// Where the surf bundle comes from.
#[derive(Debug, Clone)]
pub struct SurfServeConfig {
    /// Directory of flat `.md` / `.txt` pages; `index.md` is required.
    pub dir: PathBuf,
    /// Title shown in the reader's header (cut to the bundle's title cap).
    pub title: String,
}

impl Default for ContentServerConfig {
    fn default() -> Self {
        Self {
            content_dir: PathBuf::from("pages"),
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            cache_seconds: 300,
            site_name: "BitSov Node".to_string(),
            surf: None,
        }
    }
}

/// Serves static content (markdown files) from a local directory.
///
/// The content server handles incoming `PageRequest` messages by reading
/// files from the configured content directory. It enforces:
/// - Path traversal protection (no `..` or symlink escapes)
/// - File size limits
/// - Valid file extension checks
pub struct ContentServer {
    config: ContentServerConfig,
}

impl ContentServer {
    /// Create a new content server with the given configuration.
    ///
    /// The content directory is created if it doesn't exist. A configured
    /// `max_file_size` above the porch body cap is lowered to it.
    pub fn new(mut config: ContentServerConfig) -> std::io::Result<Self> {
        // Ensure content directory exists
        if !config.content_dir.exists() {
            std::fs::create_dir_all(&config.content_dir)?;
        }
        config.max_file_size = config.max_file_size.min(DEFAULT_MAX_FILE_SIZE);
        Ok(Self { config })
    }

    /// Metadata-only preflight. Uses the same path and size limits as GET.
    pub fn page_status(&self, path: &str) -> PageStatus {
        if let Err(status) = self.validate_path(path) {
            return status;
        }
        if !is_site_page(path) {
            return PageStatus::NotFound;
        }
        let resolved = match self.resolve_path(path) {
            Ok(path) => path,
            Err(status) => return status,
        };
        match std::fs::metadata(resolved) {
            Ok(meta) if meta.is_file() && meta.len() > self.config.max_file_size => {
                PageStatus::PayloadTooLarge
            }
            Ok(meta) if meta.is_file() && meta.len() > 0 => PageStatus::Ok,
            _ => PageStatus::NotFound,
        }
    }

    /// Handle a page request and return a page response.
    ///
    /// This is the core entry point. It validates the path, reads the file,
    /// and returns the content or an appropriate error status.
    pub fn handle_request(&self, request: &PageRequest) -> PageResponse {
        let request_id = request.request_id.clone();

        // Validate path — reject traversal attempts
        if let Err(status) = self.validate_path(&request.path) {
            return PageResponse {
                request_id,
                status,
                content_type: String::new(),
                body: match status {
                    PageStatus::Forbidden => "Forbidden: path traversal detected".to_string(),
                    _ => "Bad request".to_string(),
                },
                cache_seconds: 0,
                is_complete: true,
                chunk_index: 0,
                total_chunks: 1,
            };
        }

        if !is_site_page(&request.path) {
            return not_found(request_id);
        }

        // Resolve path to filesystem
        let resolved = match self.resolve_path(&request.path) {
            Ok(p) => p,
            Err(status) => {
                return PageResponse {
                    request_id,
                    status,
                    content_type: String::new(),
                    body: match status {
                        PageStatus::Forbidden => "Forbidden".to_string(),
                        PageStatus::NotFound => "Not found".to_string(),
                        _ => "Error".to_string(),
                    },
                    cache_seconds: 0,
                    is_complete: true,
                    chunk_index: 0,
                    total_chunks: 1,
                };
            }
        };

        // Check file size
        let metadata = match std::fs::metadata(&resolved) {
            Ok(m) => m,
            Err(_) => {
                return PageResponse {
                    request_id,
                    status: PageStatus::NotFound,
                    content_type: String::new(),
                    body: "Not found".to_string(),
                    cache_seconds: 0,
                    is_complete: true,
                    chunk_index: 0,
                    total_chunks: 1,
                };
            }
        };

        if !metadata.is_file() {
            return PageResponse {
                request_id,
                status: PageStatus::NotFound,
                content_type: String::new(),
                body: "Not a file".to_string(),
                cache_seconds: 0,
                is_complete: true,
                chunk_index: 0,
                total_chunks: 1,
            };
        }

        if metadata.len() > self.config.max_file_size {
            warn!(
                path = %request.path,
                size = metadata.len(),
                max = self.config.max_file_size,
                "page too large to serve"
            );
            return PageResponse {
                request_id,
                status: PageStatus::PayloadTooLarge,
                content_type: String::new(),
                body: "Content too large".to_string(),
                cache_seconds: 0,
                is_complete: true,
                chunk_index: 0,
                total_chunks: 1,
            };
        }

        // Read file
        let body = match std::fs::read_to_string(&resolved) {
            Ok(content) => content,
            Err(e) => {
                warn!(path = %request.path, error = %e, "failed to read content file");
                return PageResponse {
                    request_id,
                    status: PageStatus::InternalError,
                    content_type: String::new(),
                    body: "Internal error".to_string(),
                    cache_seconds: 0,
                    is_complete: true,
                    chunk_index: 0,
                    total_chunks: 1,
                };
            }
        };

        // Determine content type from extension
        let content_type = self.content_type_for_path(&resolved);

        debug!(
            path = %request.path,
            content_type = %content_type,
            size = body.len(),
            "serving page"
        );

        PageResponse {
            request_id,
            status: PageStatus::Ok,
            content_type,
            body,
            cache_seconds: self.config.cache_seconds,
            is_complete: true,
            chunk_index: 0,
            total_chunks: 1,
        }
    }

    /// Build a web manifest listing all available pages.
    ///
    /// Scans the content directory for markdown files and returns a manifest
    /// with their paths, titles (extracted from H1 headings), and sizes.
    pub fn build_manifest(&self, block_height: u64, default_price_msat: u64) -> WebManifest {
        let mut candidates = Vec::new();

        if let Ok(entries) = std::fs::read_dir(&self.config.content_dir) {
            for entry in entries.flatten() {
                if candidates.len() >= MAX_MANIFEST_PAGES {
                    warn!(
                        limit = MAX_MANIFEST_PAGES,
                        "manifest page listing truncated at limit"
                    );
                    break;
                }

                let filename = entry.file_name().to_string_lossy().to_string();
                let web_path = format!("/{filename}");
                if !is_site_page(&web_path) {
                    continue;
                }
                // Apply the exact canonical-containment and regular-file policy
                // used by page reads. DirectoryEntry::is_file follows symlinks
                // and by itself can expose an H1 from outside the public root.
                let Ok(path) = self.resolve_path(&web_path) else {
                    continue;
                };
                let Ok(metadata) = std::fs::metadata(&path) else {
                    continue;
                };
                if !metadata.is_file() || metadata.len() > self.config.max_file_size {
                    continue;
                }

                let title = self
                    .extract_title(&path)
                    .unwrap_or_else(|| truncate_utf8(&filename, MAX_TITLE_BYTES));
                candidates.push(ManifestPage {
                    path: web_path,
                    title,
                    description: String::new(),
                    price_msat: None,
                });
            }
        }

        // Sort by path for deterministic output
        candidates.sort_by(|a, b| a.path.cmp(&b.path));

        let mut manifest = WebManifest {
            site_name: truncate_utf8(&self.config.site_name, MAX_TITLE_BYTES),
            pages: Vec::new(),
            default_price_msat,
            free_paths: Vec::new(),
            block_height,
        };
        let mut serialized_len = serde_json::to_vec(&manifest)
            .map(|bytes| bytes.len())
            .unwrap_or(MAX_PORCH_BODY_BYTES);
        for page in candidates {
            let page_len = match serde_json::to_vec(&page) {
                Ok(bytes) => bytes.len(),
                Err(error) => {
                    warn!(%error, "manifest page serialization failed");
                    continue;
                }
            };
            let separator_len = usize::from(!manifest.pages.is_empty());
            if serialized_len
                .saturating_add(separator_len)
                .saturating_add(page_len)
                > MAX_PORCH_BODY_BYTES
            {
                warn!(
                    limit = MAX_PORCH_BODY_BYTES,
                    "manifest byte listing truncated at porch body limit"
                );
                break;
            }
            serialized_len += separator_len + page_len;
            manifest.pages.push(page);
        }
        manifest
    }

    /// Mesh surf v0: the bundle this node serves, built fresh from its
    /// directory, or the status a read of it gets. Metadata is checked before
    /// any file is read, so an oversize directory is refused without reading
    /// it; at most one porch reply's worth of bytes is ever read.
    ///
    /// `NotFound` when surf is off, the directory is missing, or there is no
    /// `index.md`; `PayloadTooLarge` when the pages do not fit one porch reply
    /// or there are more than [`MAX_SURF_PAGES`].
    pub fn surf_bundle(&self) -> Result<SurfBundle, PageStatus> {
        let Some(surf) = &self.config.surf else {
            return Err(PageStatus::NotFound);
        };
        let Ok(entries) = std::fs::read_dir(&surf.dir) else {
            return Err(PageStatus::NotFound);
        };
        // Pass 1, metadata only: which pages, and do their raw bytes fit?
        let mut found: Vec<(String, PathBuf)> = Vec::new();
        let mut raw_total: u64 = 0;
        for entry in entries.flatten() {
            let path = format!("/{}", entry.file_name().to_string_lossy());
            if surf_page_type(&path).is_none() {
                continue;
            }
            let Ok(resolved) = resolve_in(&surf.dir, &path) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&resolved) else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            if found.len() >= MAX_SURF_PAGES {
                return Err(PageStatus::PayloadTooLarge);
            }
            raw_total = raw_total.saturating_add(meta.len());
            if raw_total > MAX_PORCH_BODY_BYTES as u64 {
                return Err(PageStatus::PayloadTooLarge);
            }
            found.push((path, resolved));
        }
        // The index first, the rest by name, so the bundle is deterministic.
        found.sort_by(|(a, _), (b, _)| {
            (a != SURF_INDEX_PATH, a.as_str()).cmp(&(b != SURF_INDEX_PATH, b.as_str()))
        });
        if found.first().map(|(p, _)| p.as_str()) != Some(SURF_INDEX_PATH) {
            return Err(PageStatus::NotFound);
        }
        // Pass 2: read the pages (together at most one porch reply).
        let mut pages = Vec::with_capacity(found.len());
        for (path, resolved) in found {
            let mut body = String::new();
            let read = std::fs::File::open(&resolved).and_then(|f| {
                f.take(MAX_PORCH_BODY_BYTES as u64 + 1)
                    .read_to_string(&mut body)
            });
            if let Err(error) = read {
                warn!(%path, %error, "surf page unreadable");
                return Err(PageStatus::InternalError);
            }
            let content_type = surf_page_type(&path).unwrap_or("text/plain").to_string();
            pages.push(SurfPage {
                path,
                content_type,
                body,
            });
        }
        let bundle = SurfBundle {
            v: SURF_BUNDLE_VERSION,
            title: truncate_utf8(&surf.title, MAX_SURF_TITLE_BYTES),
            pages,
        };
        match bundle.to_body() {
            Ok(_) => Ok(bundle),
            Err(SurfBundleError::TooLarge(_) | SurfBundleError::TooManyPages) => {
                Err(PageStatus::PayloadTooLarge)
            }
            Err(error) => {
                warn!(%error, "surf bundle not servable");
                Err(PageStatus::InternalError)
            }
        }
    }

    /// Mesh surf v0 availability for one reader, before payment. Contacts
    /// only: a reader the owner has not listed is `Forbidden`, without
    /// reading the directory.
    pub fn surf_status(&self, is_contact: bool) -> PageStatus {
        if self.config.surf.is_none() {
            return PageStatus::NotFound;
        }
        if !is_contact {
            return PageStatus::Forbidden;
        }
        match self.surf_bundle() {
            Ok(_) => PageStatus::Ok,
            Err(status) => status,
        }
    }

    /// Mesh surf v0 reply to a paid read of the bundle. A reader that is not
    /// a contact, or a bundle that stopped fitting after the quote, gets the
    /// status and no pages.
    pub fn surf_response(&self, request_id: String, is_contact: bool) -> PageResponse {
        let refusal = |status: PageStatus, body: &str| PageResponse {
            request_id: request_id.clone(),
            status,
            content_type: String::new(),
            body: body.to_string(),
            cache_seconds: 0,
            is_complete: true,
            chunk_index: 0,
            total_chunks: 1,
        };
        if self.config.surf.is_none() {
            return not_found(request_id);
        }
        if !is_contact {
            return refusal(PageStatus::Forbidden, "Contacts only");
        }
        let bundle = match self.surf_bundle() {
            Ok(bundle) => bundle,
            Err(PageStatus::NotFound) => return not_found(request_id),
            Err(PageStatus::PayloadTooLarge) => {
                return refusal(PageStatus::PayloadTooLarge, "Content too large")
            }
            Err(status) => return refusal(status, "Internal error"),
        };
        match bundle.to_body() {
            Ok(body) => PageResponse {
                request_id,
                status: PageStatus::Ok,
                content_type: SURF_BUNDLE_CONTENT_TYPE.to_string(),
                body,
                cache_seconds: self.config.cache_seconds,
                is_complete: true,
                chunk_index: 0,
                total_chunks: 1,
            },
            Err(_) => refusal(PageStatus::PayloadTooLarge, "Content too large"),
        }
    }

    /// Validate a request path for traversal attacks.
    ///
    /// Defense-in-depth: checks for `..` in both raw and percent-decoded forms.
    /// The primary defense is `resolve_path()`'s `canonicalize()` check, but
    /// rejecting traversal patterns early avoids unnecessary filesystem calls.
    fn validate_path(&self, path: &str) -> Result<(), PageStatus> {
        // Reject empty paths
        if path.is_empty() {
            return Err(PageStatus::NotFound);
        }

        // Reject path traversal sequences (raw and percent-decoded)
        // Paths arrive via JSON deserialization so %2e is literal, but
        // defense-in-depth protects against future callers that may URL-decode.
        if path.contains("..") {
            warn!(path = %path, "path traversal attempt blocked");
            return Err(PageStatus::Forbidden);
        }

        // Reject percent-encoded traversal: %2e%2e, %2E%2E, or mixed case
        let lower = path.to_ascii_lowercase();
        if lower.contains("%2e") {
            warn!(path = %path, "percent-encoded traversal attempt blocked");
            return Err(PageStatus::Forbidden);
        }

        // Reject null bytes (raw and encoded)
        if path.contains('\0') || lower.contains("%00") {
            warn!("null byte in path");
            return Err(PageStatus::Forbidden);
        }

        // Reject absolute paths that don't start with /
        // (the leading / is expected and stripped during resolution)
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return Err(PageStatus::NotFound);
        }

        // Reject backslash (Windows path traversal, raw and encoded)
        if normalized.contains('\\') || lower.contains("%5c") {
            return Err(PageStatus::Forbidden);
        }

        Ok(())
    }

    /// Resolve a request path to a filesystem path, verifying it stays
    /// within the content directory.
    fn resolve_path(&self, path: &str) -> Result<PathBuf, PageStatus> {
        resolve_in(&self.config.content_dir, path)
    }

    /// Extract the H1 title from a markdown file.
    fn extract_title(&self, path: &Path) -> Option<String> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "failed to read file for title extraction");
                return None;
            }
        };
        let mut bytes = Vec::with_capacity(MAX_TITLE_SCAN_BYTES);
        if let Err(e) = file
            .take(MAX_TITLE_SCAN_BYTES as u64)
            .read_to_end(&mut bytes)
        {
            warn!(path = %path.display(), error = %e, "failed to scan file for title extraction");
            return None;
        }
        let content = String::from_utf8_lossy(&bytes);
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(title) = trimmed.strip_prefix("# ") {
                return Some(truncate_utf8(title.trim(), MAX_TITLE_BYTES));
            }
        }
        None
    }

    /// Determine content type from file extension.
    fn content_type_for_path(&self, path: &Path) -> String {
        match path.extension().and_then(|e| e.to_str()) {
            Some("md") => "text/markdown".to_string(),
            _ => "text/plain".to_string(),
        }
    }
}

/// Resolve a request path to a file under `root`, verifying it stays within
/// `root` after symlinks are followed.
fn resolve_in(root_dir: &Path, path: &str) -> Result<PathBuf, PageStatus> {
    let normalized = path.trim_start_matches('/');

    // Build the candidate path
    let candidate = root_dir.join(normalized);

    // Canonicalize both paths and verify containment
    let root = match root_dir.canonicalize() {
        Ok(r) => r,
        Err(_) => return Err(PageStatus::InternalError),
    };

    let resolved = match candidate.canonicalize() {
        Ok(r) => r,
        Err(_) => {
            // If the candidate is a symlink that can't be resolved
            // (broken symlink or target doesn't exist), treat as
            // Forbidden — it's a symlink pointing outside or to a
            // non-existent target, not a missing content file.
            if candidate.is_symlink() {
                warn!(
                    path = %path,
                    candidate = %candidate.display(),
                    "symlink target unresolvable — blocked"
                );
                return Err(PageStatus::Forbidden);
            }
            return Err(PageStatus::NotFound);
        }
    };

    if !resolved.starts_with(&root) {
        warn!(
            path = %path,
            resolved = %resolved.display(),
            root = %root.display(),
            "path resolved outside content root — blocked"
        );
        return Err(PageStatus::Forbidden);
    }

    Ok(resolved)
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[cfg(test)]
#[path = "tests/content_server.rs"]
mod tests;
