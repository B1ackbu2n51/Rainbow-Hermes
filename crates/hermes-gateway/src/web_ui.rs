//! Eingebettete Web-/Desktop-UI (Single Source of Truth aus `crates/hermes-desktop/ui/`),
//! sodass sowohl `hermes-desktop` als auch `hermes serve` / `hermes gateway` das vollständige UI ausliefern.

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use mime_guess::from_path;
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "../hermes-desktop/ui/"]
struct Asset;

/// v0.5.19: Strenge statische Allowlist für offline eingebettete Sandbox-Vorschau-Bibliotheken
/// (`GET /api/artifacts/preview-libs/{nonce}/{file}`, ausschließlich read-only Open-Source-JS-Bundles).
pub const ALLOWED_PREVIEW_LIB_FILES: &[&str] = &[
    "three.module.min.js",
    "three.core.min.js",
    "OrbitControls.js",
    "mermaid.min.js",
    "p5.min.js",
];

/// Per-Prozess 128-Bit-CSPRNG-Hex-Nonce für `/api/artifacts/preview-libs/{nonce}/{file}`
/// (verhindert Cross-Site-Localhost-Fingerprinting auf Loopback und erlaubt sichere LAN-Vorschauen).
pub fn preview_libs_boot_nonce() -> &'static str {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::sync::OnceLock;
    static NONCE: OnceLock<String> = OnceLock::new();
    NONCE
        .get_or_init(|| {
            let mut buf = [0u8; 16];
            if SystemRandom::new().fill(&mut buf).is_err() {
                let u = uuid::Uuid::new_v4();
                buf.copy_from_slice(u.as_bytes());
            }
            let mut out = String::with_capacity(32);
            for b in buf {
                use std::fmt::Write;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        })
        .as_str()
}

pub fn is_valid_preview_lib_request(nonce: &str, filename: &str) -> bool {
    let expected = preview_libs_boot_nonce().as_bytes();
    let got = nonce.as_bytes();
    if got.len() != expected.len() {
        return false;
    }
    let diff = got
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    diff == 0 && ALLOWED_PREVIEW_LIB_FILES.contains(&filename)
}

pub fn get_embedded_preview_lib(filename: &str) -> Option<std::borrow::Cow<'static, [u8]>> {
    if !ALLOWED_PREVIEW_LIB_FILES.contains(&filename) {
        return None;
    }
    Asset::get(&format!("preview-libs/{filename}")).map(|f| f.data)
}

const UI_CSP: &str = "default-src 'self' http://127.0.0.1:* http://localhost:*; script-src 'self' http://127.0.0.1:* http://localhost:*; style-src 'self' 'unsafe-inline' http://127.0.0.1:* http://localhost:*; img-src 'self' data: blob: http://127.0.0.1:* http://localhost:*; font-src 'self' data: http://127.0.0.1:* http://localhost:*; connect-src 'self' http://127.0.0.1:* ws://127.0.0.1:* http://localhost:* ws://localhost:*; frame-src 'self' blob: data: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

fn apply_ui_security_headers(res: &mut Response) {
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
}

/// Liefert statische UI-Dateien aus oder fällt für SPA-Routen auf `index.html` zurück.
pub async fn static_or_index_handler(req: Request) -> impl IntoResponse {
    let raw_path = req.uri().path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    match Asset::get(path) {
        Some(content) => {
            let mime = from_path(path).first_or_octet_stream();
            let mut res = Response::new(Body::from(content.data));
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(mime.as_ref())
                    .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
            );
            apply_ui_security_headers(&mut res);
            res
        }
        None => {
            if let Some(index) = Asset::get("index.html") {
                let mut res = Response::new(Body::from(index.data));
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                apply_ui_security_headers(&mut res);
                res
            } else {
                (StatusCode::NOT_FOUND, "404 Nicht gefunden").into_response()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn serves_index_css_and_spa_fallback() {
        let req_root = Request::builder().uri("/").body(Body::empty()).unwrap();
        let res_root = static_or_index_handler(req_root).await.into_response();
        assert_eq!(res_root.status(), StatusCode::OK);
        let hdrs_root = res_root.headers().clone();
        let ct_root = hdrs_root.get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct_root.contains("text/html"), "unexpected content-type: {ct_root}");
        let body_root = to_bytes(res_root.into_body(), 1024 * 1024).await.unwrap();
        assert!(std::str::from_utf8(&body_root).unwrap().contains("RAINBOW HERMES"));

        let req_js = Request::builder().uri("/js/app-core.js").body(Body::empty()).unwrap();
        let res_js = static_or_index_handler(req_js).await.into_response();
        assert_eq!(res_js.status(), StatusCode::OK);
        let ct_js = res_js.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct_js.contains("javascript"), "unexpected js content-type: {ct_js}");

        let req_css = Request::builder().uri("/css/app.css").body(Body::empty()).unwrap();
        let res_css = static_or_index_handler(req_css).await.into_response();
        assert_eq!(res_css.status(), StatusCode::OK);
        let ct_css = res_css.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct_css.contains("css"), "unexpected css content-type: {ct_css}");

        let req_spa = Request::builder().uri("/settings/unknown").body(Body::empty()).unwrap();
        let res_spa = static_or_index_handler(req_spa).await.into_response();
        assert_eq!(res_spa.status(), StatusCode::OK);
        let hdrs_spa = res_spa.headers().clone();
        let ct_spa = hdrs_spa.get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct_spa.contains("text/html"));

        // Both static root and SPA fallback must carry strict CSP (no https: in img-src) & security headers.
        for (label, hdrs) in [("root", &hdrs_root), ("spa", &hdrs_spa)] {
            assert_eq!(
                hdrs.get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
                Some("nosniff"),
                "{label} missing nosniff"
            );
            assert_eq!(
                hdrs.get(header::X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
                Some("DENY"),
                "{label} missing DENY"
            );
            assert_eq!(
                hdrs.get(header::REFERRER_POLICY).and_then(|v| v.to_str().ok()),
                Some("no-referrer"),
                "{label} missing no-referrer"
            );
            let csp = hdrs
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(csp.contains("img-src 'self' data: blob:"), "{label} CSP: {csp}");
            assert!(!csp.contains("https:"), "{label} CSP must not allow external https: images: {csp}");
            assert!(csp.contains("object-src 'none'"), "{label} CSP: {csp}");
            assert!(csp.contains("script-src 'self'"), "{label} CSP missing script-src 'self': {csp}");
            assert!(
                !csp.contains("script-src 'self' 'unsafe-inline'"),
                "{label} CSP must not allow unsafe-inline in script-src: {csp}"
            );
            let script_directive = csp
                .split(';')
                .map(str::trim)
                .find(|d| d.starts_with("script-src "))
                .unwrap_or("");
            assert!(
                !script_directive.contains("'unsafe-inline'"),
                "{label} script-src must not contain 'unsafe-inline': {script_directive}"
            );
        }
    }
}
