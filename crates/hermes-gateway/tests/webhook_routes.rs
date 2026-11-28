//! WP-8.3a — Integrationstests für die Webhook-Route-CRUD (GatewayRig-Pattern).
//! - `POST /api/webhooks/routes` (Upsert + KV-Persistenz), `GET .../routes` (maskierte Liste),
//!   `DELETE .../routes/{name}`.
//! - Ingress-Wiring: eine erstellte Route (`INSECURE_NO_AUTH`) akzeptiert Deliveries und
//!   landet im Event-Ring — CRUD wirkt also auf die reale Signaturprüfung, nicht nur auf Storage.

use hermes_testkit::GatewayRig;
use serde_json::{Value, json};

#[tokio::test]
async fn crud_create_list_delete_roundtrip() {
    let rig = GatewayRig::start().await.expect("rig");
    let client = reqwest::Client::new();

    // Create → ok.
    let v: Value = client
        .post(format!("{}/api/webhooks/routes", rig.base_url))
        .json(&json!({ "name": "probe", "secret": "s3cr3t" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");

    // List → vorhanden; Secret NICHT im Klartext (Maskierungs-Vertrag).
    let v: Value = client
        .get(format!("{}/api/webhooks/routes", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");
    let routes = v["routes"].as_array().expect("routes-Array");
    let probe = routes
        .iter()
        .find(|r| r["name"] == "probe")
        .expect("probe in Liste");
    assert_eq!(probe["has_secret"], true, "{v}");
    assert_ne!(
        probe.get("secret"),
        Some(&json!("s3cr3t")),
        "Klartext-Secret darf nicht geantwortet werden: {v}"
    );

    // Delete → ok; zweites Mal → ehrlicher Fehler (unknown route).
    let v: Value = client
        .delete(format!("{}/api/webhooks/routes/probe", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");
    let v: Value = client
        .delete(format!("{}/api/webhooks/routes/probe", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");

    // List → leer.
    let v: Value = client
        .get(format!("{}/api/webhooks/routes", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert!(
        v["routes"]
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "Liste nach Delete leer: {v}"
    );
    rig.shutdown().await.ok();
}

#[tokio::test]
async fn create_rejects_invalid_missing_secret_and_reserved_names() {
    let rig = GatewayRig::start().await.expect("rig");
    let client = reqwest::Client::new();

    // Leerer Name → ehrliche 400-artige Ablehnung.
    let v: Value = client
        .post(format!("{}/api/webhooks/routes", rig.base_url))
        .json(&json!({ "name": "", "secret": "x" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");

    // Fehlendes Secret → Ablehnung (Sentinel muss explizit genannt werden).
    let v: Value = client
        .post(format!("{}/api/webhooks/routes", rig.base_url))
        .json(&json!({ "name": "no-secret" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");

    // Reservierter Name (statische CRUD-Route verdeckte den Ingress).
    let v: Value = client
        .post(format!("{}/api/webhooks/routes", rig.base_url))
        .json(&json!({ "name": "outbound", "secret": "x" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");

    // Nichts davon darf gelandet sein.
    let v: Value = client
        .get(format!("{}/api/webhooks/routes", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert!(
        v["routes"]
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "{v}"
    );
    rig.shutdown().await.ok();
}

#[tokio::test]
async fn created_route_wires_into_ingress_and_event_ring() {
    let rig = GatewayRig::start().await.expect("rig");
    let client = reqwest::Client::new();

    // Route mit Sentinel (Validierung deaktiviert) erstellen.
    let v: Value = client
        .post(format!("{}/api/webhooks/routes", rig.base_url))
        .json(&json!({ "name": "probe2", "secret": "INSECURE_NO_AUTH" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");

    // Unsignierte Delivery an die frisch erzeugte Route → akzeptiert.
    let v: Value = client
        .post(format!("{}/api/webhooks/probe2", rig.base_url))
        .body(r#"{"event":"ping","n":1}"#)
        .header("content-type", "application/json")
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");

    // Event-Ring zeigt die Delivery der neuen Route (CRUD wirkt auf den Ingress).
    let v: Value = client
        .get(format!("{}/api/webhooks/events", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");
    let events = v["events"].as_array().expect("events-Array");
    assert!(
        events.iter().any(|e| e["route"] == "probe2"),
        "Event-Ring enthält probe2-Delivery: {v}"
    );

    // Nach Delete lehnt der Ingress die Route ehrlich ab (unknown route).
    let v: Value = client
        .delete(format!("{}/api/webhooks/routes/probe2", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");
    let v: Value = client
        .post(format!("{}/api/webhooks/probe2", rig.base_url))
        .body(r#"{"event":"ping"}"#)
        .header("content-type", "application/json")
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");
    rig.shutdown().await.ok();
}
