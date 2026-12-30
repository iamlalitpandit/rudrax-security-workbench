//! Serving of the compiled frontend from inside the binary.
//!
//! The frontend build output is embedded at compile time, so production needs
//! one file: no Node runtime, no asset directory to keep in sync with the
//! binary. Hashed asset filenames are cached hard; the HTML shell never is, so
//! an upgrade cannot leave a stale shell pointing at missing bundles.

use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../frontend/dist/"]
#[prefix = ""]
struct Assets;

/// Serve a built asset, falling back to the SPA shell for client-side routes.
pub async fn handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');

    // A request for an actual file is answered directly.
    if !path.is_empty() {
        if let Some(res) = serve(path) {
            return res;
        }
        // Anything that looks like a missing asset must 404 rather than return
        // the HTML shell: serving HTML for a missing .js makes debugging an
        // upgrade much harder than a plain 404 does.
        if path.starts_with("assets/") || path.rsplit('.').next().is_some_and(is_asset_extension) {
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
    }

    // Client-side route: hand back the shell and let the router resolve it.
    serve("index.html").unwrap_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The RudraX frontend bundle is not embedded in this binary. \
             Build the frontend (npm run build in frontend/) and recompile.",
        )
            .into_response()
    })
}

fn is_asset_extension(ext: &str) -> bool {
    matches!(
        ext,
        "js" | "mjs" | "css" | "map" | "svg" | "png" | "jpg" | "jpeg" | "webp" | "ico" | "woff"
            | "woff2" | "ttf" | "json" | "txt" | "webmanifest"
    )
}

fn serve(path: &str) -> Option<Response> {
    let file = Assets::get(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();

    // Vite emits content-hashed names under assets/, so those are immutable.
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let etag = format!("\"{:x}\"", u128::from_be_bytes(file.metadata.sha256_hash()[..16].try_into().ok()?));

    let mut res = (StatusCode::OK, file.data.to_vec()).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref()).ok()?,
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    Some(res)
}

/// Whether a frontend build is present in this binary. Reported at startup so a
/// backend-only build is obvious in the logs instead of at first page load.
pub fn is_embedded() -> bool {
    Assets::get("index.html").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_extensions_cover_what_vite_emits() {
        for ext in ["js", "css", "woff2", "svg", "map"] {
            assert!(is_asset_extension(ext), "{ext} should be treated as an asset");
        }
        // A client-side route segment must not be mistaken for a file.
        assert!(!is_asset_extension("findings"));
        assert!(!is_asset_extension("projects"));
    }
}
