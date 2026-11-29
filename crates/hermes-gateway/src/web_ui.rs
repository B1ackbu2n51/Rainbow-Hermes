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
            res
        }
        None => {
            if let Some(index) = Asset::get("index.html") {
                let mut res = Response::new(Body::from(index.data));
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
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
        let ct_root = res_root.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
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
        let ct_spa = res_spa.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct_spa.contains("text/html"));
    }
}
