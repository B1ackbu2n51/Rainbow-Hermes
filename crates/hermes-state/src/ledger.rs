//! Host-weites Gateway-Discovery-Ledger (`spawn-ledger.json`), angelehnt an Upstream `backend-discovery.ts`.
//!
//! Ermöglicht CLI (`serve`, `gateway`, `tui`, `status`, `doctor`) und Desktop (`hermes-desktop`),
//! ein bereits laufendes Host-Gateway zu finden und sich daran anzuhängen, statt einen zweiten
//! AgentLoop-/Cron-Prozess auf einem Ausweichport zu starten.

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const SPAWN_LEDGER_FILENAME: &str = "spawn-ledger.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostBackendRecord {
    pub pid: u32,
    pub port: u16,
    pub host: String,
    pub profile: String,
    pub purpose: String,
    #[serde(default)]
    pub isolated: bool,
    pub started_at: String,
}

impl HostBackendRecord {
    pub fn new(port: u16, host: impl Into<String>, purpose: impl Into<String>, isolated: bool) -> Self {
        let profile = std::env::var("RUSTY_HERMES_PROFILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());
        Self {
            pid: std::process::id(),
            port,
            host: host.into(),
            profile,
            purpose: purpose.into(),
            isolated,
            started_at: Utc::now().to_rfc3339(),
        }
    }

    /// Loopback-URL für lokale Clients (`0.0.0.0` / `::` / leer -> `127.0.0.1`).
    pub fn dial_url(&self) -> String {
        let h = self.host.trim();
        let host = if h.is_empty() || h == "0.0.0.0" || h == "::" || h == "localhost" {
            "127.0.0.1"
        } else {
            h
        };
        format!("http://{host}:{}", self.port)
    }
}

/// Standard-Pfad zu `spawn-ledger.json` neben `hermes.db` (`%LOCALAPPDATA%\rusty-hermes\spawn-ledger.json`).
pub fn default_ledger_path() -> PathBuf {
    crate::StateDb::default_db_path()
        .parent()
        .map(|p| p.join(SPAWN_LEDGER_FILENAME))
        .unwrap_or_else(|| PathBuf::from(SPAWN_LEDGER_FILENAME))
}

/// Liest alle Einträge aus einer Ledger-Datei (korrupte/fehlende Datei -> leere Liste).
pub fn read_records_from(path: &Path) -> Vec<HostBackendRecord> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<HostBackendRecord>>(&raw).unwrap_or_default()
}

fn write_records_atomic(path: &Path, records: &[HostBackendRecord]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let json = serde_json::to_string_pretty(records)?;
    std::fs::write(&tmp, json)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn tcp_port_open(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

/// Registriert ein aktives Gateway atomar im Ledger und bereinigt offensichtlich tote Einträge.
pub fn register_in(path: &Path, record: HostBackendRecord) -> Result<()> {
    let mut records = read_records_from(path);
    records.retain(|r| {
        r.pid != record.pid
            && r.port != record.port
            && r.port > 0
            && tcp_port_open(r.port)
    });
    records.push(record);
    write_records_atomic(path, &records)
}

/// Entfernt den Eintrag für `(pid, port)` aus dem Ledger.
pub fn unregister_in(path: &Path, pid: u32, port: u16) {
    let mut records = read_records_from(path);
    let before = records.len();
    records.retain(|r| !(r.pid == pid && r.port == port));
    if records.len() != before {
        let _ = write_records_atomic(path, &records);
    }
}

/// Liefert alle nicht-isolierten, auf Loopback potenziell erreichbaren Einträge (neuester zuerst).
pub fn list_attachable_in(path: &Path) -> Vec<HostBackendRecord> {
    let mut records: Vec<HostBackendRecord> = read_records_from(path)
        .into_iter()
        .filter(|r| !r.isolated && r.port > 0)
        .collect();
    records.reverse();
    records
}

pub fn list_attachable() -> Vec<HostBackendRecord> {
    list_attachable_in(&default_ledger_path())
}

/// RAII-Guard, der den eigenen Ledger-Eintrag beim Beenden automatisch aufräumt.
pub struct LedgerGuard {
    path: PathBuf,
    pid: u32,
    port: u16,
}

impl LedgerGuard {
    pub fn register(port: u16, host: &str, purpose: &str, isolated: bool) -> Option<Self> {
        let path = default_ledger_path();
        let rec = HostBackendRecord::new(port, host, purpose, isolated);
        let pid = rec.pid;
        if register_in(&path, rec).is_ok() {
            Some(Self { path, pid, port })
        } else {
            None
        }
    }
}

impl Drop for LedgerGuard {
    fn drop(&mut self) {
        unregister_in(&self.path, self.pid, self.port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn register_filters_isolated_and_unregisters_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("spawn-ledger.json");

        let host_rec = HostBackendRecord {
            pid: 1001,
            port: 8808,
            host: "0.0.0.0".into(),
            profile: "default".into(),
            purpose: "serve".into(),
            isolated: false,
            started_at: "2026-11-17T00:00:00Z".into(),
        };
        let iso_rec = HostBackendRecord {
            pid: 1002,
            port: 9911,
            host: "127.0.0.1".into(),
            profile: "test".into(),
            purpose: "serve".into(),
            isolated: true,
            started_at: "2026-11-17T00:00:01Z".into(),
        };

        register_in(&path, host_rec.clone()).unwrap();
        // Zweiter Register-Aufruf würde ohne offenen TCP-Port host_rec als tot werten —
        // daher testen wir direkt write_records_atomic + list_attachable_in für beide Einträge:
        write_records_atomic(&path, &[host_rec, iso_rec]).unwrap();

        let attachable = list_attachable_in(&path);
        assert_eq!(attachable.len(), 1);
        assert_eq!(attachable[0].port, 8808);
        assert_eq!(attachable[0].dial_url(), "http://127.0.0.1:8808");

        unregister_in(&path, 1001, 8808);
        assert!(list_attachable_in(&path).is_empty());
    }

    #[test]
    fn corrupt_ledger_returns_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("spawn-ledger.json");
        std::fs::write(&path, "{not-valid-json").unwrap();
        assert!(read_records_from(&path).is_empty());
        assert!(list_attachable_in(&path).is_empty());
    }
}
