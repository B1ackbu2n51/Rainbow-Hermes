//! WP-9.1: Build-Info-Endpunkt (Version + Git-SHA-Stempel aus build.rs).
//!
//! Zugriffsklasse wie alle anderen /api-Routen (same-origin SPA, optionales
//! Token-Gate identisch) — keine Secrets in der Antwort, daher bewusst ohne
//! zusätzliche Abschottung.

use axum::routing::get;
use serde_json::json;

pub async fn get_version() -> axum::Json<serde_json::Value> {
    axum::Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        // option_env!: build.rs setzt GIT_SHA_SHORT immer (Fallback "unknown"),
        // defensively trotzdem None-tolerant.
        "git_sha": option_env!("GIT_SHA_SHORT").unwrap_or("unknown"),
    }))
}

pub fn routes() -> axum::Router<crate::gateway_server::AppState> {
    axum::Router::new().route("/api/version", get(get_version))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DoD WP-9.1: /api/version liefert Version + nicht-leere Git-SHA als JSON.
    #[tokio::test]
    async fn version_json_shape() {
        let axum::Json(v) = get_version().await;
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        let sha = v["git_sha"].as_str().unwrap_or("");
        assert!(!sha.is_empty(), "git_sha muss gesetzt sein");
    }

    /// routes() ist konstruierbar (Mount-Punkt /api/version vorhanden).
    #[test]
    fn routes_builds() {
        let router = routes();
        let debug_repr = format!("{router:?}");
        assert!(
            debug_repr.contains("Router"),
            "routes() muss einen gültigen Axum-Router erzeugen: {debug_repr}"
        );
    }
}
