//! The 3.0 interface, served at `/next/` on the web listener when
//! `[web].next_ui = true`.
//!
//! Plain ES modules embedded in the binary: no build step, no npm toolchain, and
//! nothing loaded from another host. The API is mounted under `/api` on the same
//! listener, so the page needs neither CORS nor a second certificate. The
//! content security policy allows scripts and styles only from this origin and
//! forbids turning strings into HTML (`require-trusted-types-for`), so a cracked
//! password or a hash name cannot become markup.
use axum::extract::Path;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use sha2::{Digest, Sha256};

use crate::state::AppState;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
    base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'";

struct Asset {
    path: &'static str,
    bytes: &'static [u8],
}

macro_rules! assets {
    ($($path:literal),* $(,)?) => {
        &[$(Asset { path: $path, bytes: include_bytes!(concat!("web/next/", $path)) }),*]
    };
}

const ASSETS: &[Asset] = assets![
    "index.html",
    "app.css",
    "app.js",
    "favicon.svg",
    "lib/api.js",
    "lib/attacks.js",
    "lib/format.js",
    "lib/icons.js",
    "lib/live.js",
    "lib/look.js",
    "lib/router.js",
    "lib/ui.js",
    "views/fleet.js",
    "views/files.js",
    "views/job.js",
    "views/job-dialogs.js",
    "views/jobs.js",
    "views/login.js",
    "views/new-job.js",
    "views/results.js",
    "views/settings.js",
    "views/settings-directory.js",
    "vendor/preact.js",
    "vendor/hooks.js",
    "vendor/htm.js",
    "vendor/preact-LICENSE.txt",
    "vendor/htm-LICENSE.txt",
    "fonts/barlow-400.woff2",
    "fonts/barlow-500.woff2",
    "fonts/barlow-600.woff2",
    "fonts/wordmark.woff2",
    "fonts/barlow-LICENSE.txt",
    "fonts/unifrakturcook-LICENSE.txt",
];

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/next", get(|| async { Redirect::permanent("/next/") }))
        .route(
            "/next/",
            get(|h: HeaderMap| async move { serve("index.html", &h) }),
        )
        .route("/next/config.json", get(config))
        .route(
            "/next/*path",
            get(|Path(p): Path<String>, h: HeaderMap| async move { serve(&p, &h) }),
        )
        .route("/api/openapi.json", get(openapi))
        .nest("/api", crate::routes::api_router(state))
}

/// What the page needs to know before anyone signs in.
async fn config() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uploadLimit": crate::routes::MAX_FILE_UPLOAD_BYTES,
        })),
    )
}

/// The API document, saying that its paths start at `/api` here.
async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    let mut doc = crate::openapi::document();
    doc.servers = Some(vec![utoipa::openapi::Server::new("/api")]);
    Json(doc)
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        _ => "text/plain; charset=utf-8",
    }
}

/// Assets are looked up in a fixed table, never on disk. `no-cache` with an ETag
/// makes a browser check after an upgrade instead of mixing old and new modules.
fn serve(path: &str, headers: &HeaderMap) -> Response {
    let Some(asset) = ASSETS.iter().find(|a| a.path == path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let etag = format!("\"{}\"", hex::encode(&Sha256::digest(asset.bytes)[..12]));
    let mut res = if headers
        .get(header::IF_NONE_MATCH)
        .is_some_and(|v| v.as_bytes() == etag.as_bytes())
    {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        asset.bytes.into_response()
    };
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(path)),
    );
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    for (name, value) in [
        (header::CACHE_CONTROL, "no-cache"),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(a: &Asset) -> &'static str {
        std::str::from_utf8(a.bytes).unwrap()
    }

    /// Every relative import resolves to an embedded file, so a module left out of
    /// the table fails here and not as a blank page.
    #[test]
    fn every_import_is_embedded() {
        for a in ASSETS.iter().filter(|a| a.path.ends_with(".js")) {
            let dir = a.path.rsplit_once('/').map_or("", |(d, _)| d);
            for quote in ["from \"", "from\"", "import \""] {
                for (at, _) in text(a).match_indices(quote) {
                    let spec = text(a)[at + quote.len()..].split('"').next().unwrap();
                    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
                    for p in spec.split('/') {
                        match p {
                            "." => {}
                            ".." => {
                                parts.pop();
                            }
                            p => parts.push(p),
                        }
                    }
                    let want = parts.join("/");
                    assert!(
                        ASSETS.iter().any(|x| x.path == want),
                        "{} imports {spec}, which is not embedded",
                        a.path
                    );
                }
            }
        }
    }

    /// Nothing writes HTML from a string or loads from another host.
    #[test]
    fn no_html_from_strings_and_no_external_hosts() {
        for a in ASSETS
            .iter()
            .filter(|a| !a.path.starts_with("vendor/") && !a.path.starts_with("fonts/"))
        {
            for bad in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "https://",
            ] {
                assert!(!text(a).contains(bad), "{} contains {bad}", a.path);
            }
        }
    }

    /// Colors are tokens, so a color-vision mode can replace them all in one place,
    /// and each mode listed in look.js has both of its palettes.
    #[test]
    fn colors_are_tokens_and_every_vision_mode_has_a_palette() {
        let file = |p: &str| text(ASSETS.iter().find(|a| a.path == p).unwrap());
        let css = file("app.css");
        for (n, line) in css.lines().enumerate() {
            if line.trim_start().starts_with("--") || line.trim_start().starts_with(":root") {
                continue;
            }
            let hex = line.match_indices('#').any(|(i, _)| {
                line[i + 1..]
                    .bytes()
                    .take_while(u8::is_ascii_hexdigit)
                    .count()
                    >= 3
            });
            assert!(!hex, "app.css:{}: use a token: {line}", n + 1);
        }
        let look = file("lib/look.js");
        let list = look.split("VISIONS = [").nth(1).unwrap();
        let list = list.split("];").next().unwrap();
        for id in list
            .split("id: \"")
            .skip(1)
            .map(|s| s.split('"').next().unwrap())
        {
            if id == "standard" {
                continue;
            }
            for sel in [
                format!(":root[data-vision=\"{id}\"] {{"),
                format!(":root[data-look=\"dark\"][data-vision=\"{id}\"] {{"),
            ] {
                assert!(css.contains(&sel), "app.css has no {sel}");
            }
        }
    }

    /// The vendored libraries are the reviewed copies.
    #[test]
    fn vendored_files_are_unchanged() {
        for (path, want) in [
            (
                "vendor/preact.js",
                "25a5df7e9f628a587743c4641a368737a3b218f28ef738ba0376a2d5bdfc948c",
            ),
            (
                "vendor/hooks.js",
                "3b5febe57b6eebec5285fc25b33c9019e53e31641df0fad7d8f9e64ca8661592",
            ),
            (
                "vendor/htm.js",
                "ab33dd3f38059b9be4d5f5350128eefb2356639c4e0bbe9d9e8b3ba75847e9e4",
            ),
        ] {
            let a = ASSETS.iter().find(|a| a.path == path).unwrap();
            assert_eq!(hex::encode(Sha256::digest(a.bytes)), want, "{path}");
        }
    }
}
