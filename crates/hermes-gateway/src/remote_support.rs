use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Status einer Remote-Support-Session
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Token wurde erstellt, wartet auf Verbindung des Zielrechners
    Pending,
    /// Zielrechner hat sich verbunden, wartet auf explizite Freigabe des Benutzers
    AwaitingConsent,
    /// Benutzer hat zugestimmt, Remote-Agent ist aktiv verbunden
    Active,
    /// Durch Benutzer, Agent oder Timeout beendet / abgebrochen
    Terminated,
}

/// Struktur für Aktivitäts-Ereignisse (für Laien verständlich formuliert)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    /// Laienverständliche Aktion (z. B. "Hermes liest Datei...", "Befehl ausgeführt...")
    pub title: String,
    /// Detailinformationen oder Pfad/Befehl
    pub details: String,
    /// Kategorie: "info", "warning", "exec", "fs", "alert"
    pub level: String,
}

/// Struktur für Remote-Terminalbefehle auf dem Zielrechner
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCommand {
    pub id: String,
    pub command: String,
    pub dir: Option<String>,
    pub created_at: DateTime<Utc>,
    pub status: String, // "pending", "running", "completed", "failed"
    pub output: Option<String>,
    pub exit_code: Option<i32>,
}

/// Ergebnis eines ausgeführten Remote-Befehls
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCommandResult {
    pub id: String,
    pub output: String,
    pub exit_code: i32,
}

/// Repräsentiert eine Remote-Support-Verbindungssitzung mit Einmal-Token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSession {
    /// Einmaliger Token (z.B. "HERMES-7F4A-98K2")
    pub token: String,
    /// Status der Sitzung
    pub status: SessionStatus,
    /// Wann der Token generiert wurde
    pub created_at: DateTime<Utc>,
    /// Gültigkeit des Tokens (in Sekunden, z. B. 600 = 10 Minuten)
    pub expires_in_seconds: u64,
    /// Wurde die Zustimmung auf dem Zielrechner erteilt?
    pub consent_granted: bool,
    /// Rechnername / OS des Zielsystems
    pub target_hostname: Option<String>,
    pub target_os: Option<String>,
    /// Audit- und Aktivitäts-Logbuch in Echtzeit
    pub activity_log: Vec<ActivityEvent>,
    /// Aktueller ausstehender Befehl für den Zielrechner
    pub pending_command: Option<RemoteCommand>,
    /// Historie ausgeführter Befehle
    pub command_history: Vec<RemoteCommand>,
    /// Grund für den Abbruch, falls beendet
    pub termination_reason: Option<String>,
}

impl RemoteSession {
    pub fn new(token: String) -> Self {
        Self {
            token,
            status: SessionStatus::Pending,
            created_at: Utc::now(),
            expires_in_seconds: 600, // 10 Minuten
            consent_granted: false,
            target_hostname: None,
            target_os: None,
            activity_log: vec![ActivityEvent {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                title: "Einmal-Token erstellt".to_string(),
                details: "Sitzung wartet auf Autorisierung durch den Zielrechner.".to_string(),
                level: "info".to_string(),
            }],
            pending_command: None,
            command_history: Vec::new(),
            termination_reason: None,
        }
    }

    pub fn is_expired(&self) -> bool {
        let elapsed = Utc::now()
            .signed_duration_since(self.created_at)
            .num_seconds();
        elapsed > self.expires_in_seconds as i64
    }

    pub fn log_activity(
        &mut self,
        title: impl Into<String>,
        details: impl Into<String>,
        level: impl Into<String>,
    ) {
        self.activity_log.push(ActivityEvent {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            title: title.into(),
            details: details.into(),
            level: level.into(),
        });
    }
}

/// Thread-sicherer Manager für Remote-Unterstützungs-Sitzungen
#[derive(Clone, Default)]
pub struct RemoteSessionManager {
    sessions: Arc<RwLock<HashMap<String, RemoteSession>>>,
    command_responders:
        Arc<RwLock<HashMap<String, tokio::sync::oneshot::Sender<RemoteCommandResult>>>>,
}

impl RemoteSessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            command_responders: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Generiert einen neuen kryptografisch zufälligen Einmal-Token im lesbaren Format.
    /// H-06: 15 Zeichen aus einem 30er-Alphabet (ohne verwechselbare Zeichen I/L/O/U/0/1)
    /// ≈ 73.6 Bit gleichverteilte CSPRNG-Entropie statt der früheren 8 Hex-Zeichen (32 Bit).
    pub async fn create_token(&self) -> RemoteSession {
        use ring::rand::{SecureRandom, SystemRandom};
        const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789"; // 30 Zeichen (ohne I/L/O/U/0/1)
        let rng = SystemRandom::new();
        let mut c: Vec<char> = Vec::with_capacity(15);
        let mut buf = [0u8; 32];
        while c.len() < 15 {
            if rng.fill(&mut buf).is_err() {
                let u = uuid::Uuid::new_v4();
                for (idx, &b) in u.as_bytes().iter().enumerate() {
                    if idx != 6 && idx != 8 && b < 240 {
                        c.push(ALPHABET[(b % 30) as usize] as char);
                        if c.len() == 15 {
                            break;
                        }
                    }
                }
                continue;
            }
            for &b in &buf {
                if b < 240 {
                    // 240 == 30 * 8 → exaktes Rejection-Sampling ohne Modulo-Bias.
                    c.push(ALPHABET[(b % 30) as usize] as char);
                    if c.len() == 15 {
                        break;
                    }
                }
            }
        }
        // Format: HERMES-XXXXX-XXXXX-XXXXX (z. B. HERMES-K7QRT-VW3NM-P8ZXA)
        let token = format!(
            "HERMES-{}-{}-{}",
            c[0..5].iter().collect::<String>(),
            c[5..10].iter().collect::<String>(),
            c[10..15].iter().collect::<String>()
        );

        let session = RemoteSession::new(token.clone());
        let mut map = self.sessions.write().await;
        Self::cleanup_stale(&mut map); // L-06: Terminated/abgelaufene Sessions nicht ewig sammeln
        map.insert(token, session.clone());
        session
    }

    /// H-06/L-06: Entfernt beendete oder abgelaufene Sessions nach einer Retention-Zeit (1 h),
    /// damit das Map nicht unbeschränkt wächst.
    fn cleanup_stale(map: &mut HashMap<String, RemoteSession>) {
        let now = Utc::now();
        map.retain(|_token, s| {
            if s.status != SessionStatus::Terminated && !s.is_expired() {
                return true;
            }
            // Beendet/abgelaufen: erst nach 1 h Retention entfernen (UI kann Status noch anzeigen)
            now.signed_duration_since(s.created_at).num_seconds() < 3600
        });
    }

    /// H-06: Expiry wird jetzt bei JEDEM Zugriff geprüft, nicht nur beim Register.
    /// Eine consentierte Session ist damit kein dauerhaftes RCE-Credential mehr.
    fn enforce_expiry(session: &mut RemoteSession) -> Result<(), String> {
        if session.status == SessionStatus::Terminated {
            return Err("Sitzung wurde bereits abgebrochen.".to_string());
        }
        if session.is_expired() {
            session.status = SessionStatus::Terminated;
            session.termination_reason = Some(format!(
                "Einmal-Token abgelaufen ({}-Minuten-Fenster überschritten).",
                session.expires_in_seconds / 60
            ));
            session.pending_command = None;
            return Err("Der Einmal-Token ist abgelaufen.".to_string());
        }
        Ok(())
    }

    /// Zielrechner meldet sich mit dem Einmal-Token an
    pub async fn register_client(
        &self,
        token: &str,
        hostname: Option<String>,
        os_info: Option<String>,
    ) -> Result<RemoteSession, String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Ungültiger oder nicht vorhandener Einmal-Token.".to_string())?;

        Self::enforce_expiry(session)?;

        session.target_hostname = hostname.clone();
        session.target_os = os_info.clone();
        session.status = SessionStatus::AwaitingConsent;
        session.log_activity(
            "Zielrechner verbunden",
            format!(
                "Verbindung hergestellt von {} ({}). Warte auf Freigabe durch den Nutzer vor Ort.",
                hostname.unwrap_or_else(|| "Unbekannter Rechner".to_string()),
                os_info.unwrap_or_else(|| "Unbekanntes OS".to_string())
            ),
            "info",
        );

        Ok(session.clone())
    }

    /// Nutzer am Zielrechner gibt die Verbindung ausdrücklich frei
    pub async fn grant_consent(
        &self,
        token: &str,
        approved: bool,
    ) -> Result<RemoteSession, String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Sitzung nicht gefunden.".to_string())?;

        Self::enforce_expiry(session)?;

        if session.status != SessionStatus::AwaitingConsent {
            return Err("Zustimmung kann nur für verbundene Sitzungen im Status AwaitingConsent erteilt werden.".to_string());
        }

        if approved {
            session.consent_granted = true;
            session.status = SessionStatus::Active;
            // H-06: Auch die consentierte Session hat eine endliche Lebensdauer (30 Min),
            // statt ein dauerhaftes RCE-Credential zu sein.
            session.expires_in_seconds = 1800;
            session.log_activity(
                "Verbindung autorisiert",
                "Der Benutzer hat der Fernwartung ausdrücklich zugestimmt. Remote Terminal ist bereit (Sitzung läuft max. 30 Minuten).",
                "info"
            );
        } else {
            session.consent_granted = false;
            session.status = SessionStatus::Terminated;
            session.termination_reason =
                Some("Verbindungsanfrage wurde vom Benutzer am Zielrechner abgelehnt.".to_string());
            session.log_activity(
                "Verbindung abgelehnt",
                "Der Benutzer hat die Verbindungsanfrage zurückgewiesen.",
                "warning",
            );
        }

        Ok(session.clone())
    }

    /// Reiht einen Befehl zur Ausführung auf dem Zielrechner ein
    pub async fn queue_command(
        &self,
        token: &str,
        cmd: &str,
        dir: Option<String>,
    ) -> Result<(String, tokio::sync::oneshot::Receiver<RemoteCommandResult>), String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Sitzung nicht gefunden.".to_string())?;

        Self::enforce_expiry(session)?;

        if session.status != SessionStatus::Active || !session.consent_granted {
            return Err("Aktion verweigert: Sitzung ist nicht aktiv autorisiert oder Benutzer-Zustimmung fehlt.".to_string());
        }
        if session.pending_command.is_some() {
            return Err("Ein anderer Befehl wartet in dieser Sitzung bereits auf Ausführung.".to_string());
        }

        let cmd_id = uuid::Uuid::new_v4().to_string();
        let remote_cmd = RemoteCommand {
            id: cmd_id.clone(),
            command: cmd.to_string(),
            dir: dir.clone(),
            created_at: Utc::now(),
            status: "pending".to_string(),
            output: None,
            exit_code: None,
        };

        session.pending_command = Some(remote_cmd.clone());
        session.command_history.push(remote_cmd);

        let details = if let Some(d) = dir {
            format!("Befehl: {} (in {})", cmd, d)
        } else {
            format!("Befehl: {}", cmd)
        };
        session.log_activity("Befehl angefordert", details, "exec");

        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut responders = self.command_responders.write().await;
        responders.insert(cmd_id.clone(), tx);

        Ok((cmd_id, rx))
    }

    /// Zielrechner ruft ausstehende Befehle ab (Polling)
    pub async fn poll_command(&self, token: &str) -> Option<RemoteCommand> {
        let mut map = self.sessions.write().await;
        let session = map.get_mut(token)?;

        // H-06: Abgelaufene/abgebrochene Sessions liefern keine Befehle mehr
        if Self::enforce_expiry(session).is_err() {
            return None;
        }

        if session.status != SessionStatus::Active || !session.consent_granted {
            return None;
        }

        if let Some(cmd) = session.pending_command.take() {
            // In Historie auf running setzen
            for h in session.command_history.iter_mut() {
                if h.id == cmd.id {
                    h.status = "running".to_string();
                    break;
                }
            }
            return Some(cmd);
        }

        None
    }

    /// Zielrechner übermittelt das Ausführungsergebnis des Befehls
    pub async fn complete_command(
        &self,
        token: &str,
        result: RemoteCommandResult,
    ) -> Result<(), String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Sitzung nicht gefunden.".to_string())?;

        // H-06: Ergebnisse für abgelaufene/abgebrochene Sessions werden verworfen
        Self::enforce_expiry(session)?;

        for h in session.command_history.iter_mut() {
            if h.id == result.id {
                h.status = if result.exit_code == 0 {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                };
                h.output = Some(result.output.clone());
                h.exit_code = Some(result.exit_code);
                break;
            }
        }

        let details = format!(
            "Exit Code: {} ({} Zeichen Ausgabe)",
            result.exit_code,
            result.output.len()
        );
        session.log_activity(
            if result.exit_code == 0 {
                "Befehl erfolgreich abgeschlossen"
            } else {
                "Befehl mit Fehler beendet"
            },
            details,
            if result.exit_code == 0 {
                "info"
            } else {
                "warning"
            },
        );

        let mut responders = self.command_responders.write().await;
        if let Some(tx) = responders.remove(&result.id) {
            let _ = tx.send(result);
        }

        Ok(())
    }

    /// Bricht die Sitzung sofort und unumstößlich ab (Kill-Switch / Not-Aus)
    pub async fn abort_session(&self, token: &str, reason: &str) -> Result<RemoteSession, String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Sitzung nicht gefunden.".to_string())?;

        session.status = SessionStatus::Terminated;
        session.termination_reason = Some(reason.to_string());
        session.pending_command = None;
        session.log_activity(
            "🔴 VERBINDUNG SOFORT GETRENNT",
            format!("Not-Aus ausgelöst: {}", reason),
            "alert",
        );

        // Nur wartende Responder dieser Session verwerfen (andere aktive Sessions bleiben unberührt)
        let cmd_ids: std::collections::HashSet<String> = session
            .command_history
            .iter()
            .map(|c| c.id.clone())
            .collect();
        let mut responders = self.command_responders.write().await;
        for cid in &cmd_ids {
            responders.remove(cid);
        }

        Ok(session.clone())
    }

    /// Fügt ein Aktivitäts-Event in verständlicher Sprache hinzu
    pub async fn record_activity(
        &self,
        token: &str,
        title: &str,
        details: &str,
        level: &str,
    ) -> Result<(), String> {
        let mut map = self.sessions.write().await;
        let session = map
            .get_mut(token)
            .ok_or_else(|| "Sitzung nicht gefunden.".to_string())?;

        // H-06: Keine Aktivität mehr nach Expiry/Abbruch
        Self::enforce_expiry(session)?;

        if session.status != SessionStatus::Active {
            return Err("Aktion abgelehnt: Sitzung ist nicht aktiv autorisiert.".to_string());
        }

        session.log_activity(title, details, level);
        Ok(())
    }

    /// Ruft den aktuellen Sitzungsstatus und das Live-Log ab
    pub async fn get_session(&self, token: &str) -> Option<RemoteSession> {
        let map = self.sessions.read().await;
        map.get(token).cloned()
    }

    /// Listet alle aktiven Sitzungen auf (mit Cleanup alter Einträge)
    pub async fn list_sessions(&self) -> Vec<RemoteSession> {
        let mut map = self.sessions.write().await;
        Self::cleanup_stale(&mut map); // L-06: Memory-Leak verhindert
        map.values().cloned().collect()
    }
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

    /// Token-Format prüfen: HERMES-XXXXX-XXXXX-XXXXX aus dem 32er-Alphabet (ohne I/L/O/U/0/1).
    fn assert_token_format(token: &str) {
        let parts: Vec<&str> = token.split('-').collect();
        assert_eq!(parts.len(), 4, "Token muss 4 Strich-Blöcke haben: {token}");
        assert_eq!(parts[0], "HERMES");
        for block in &parts[1..] {
            assert_eq!(block.len(), 5, "Blocklänge 5 erwartet: {token}");
            for c in block.chars() {
                assert!(
                    TOKEN_ALPHABET.contains(&(c as u8)),
                    "Unerwartetes Zeichen '{c}' im Token {token}"
                );
            }
        }
    }

    /// create_token: Format, Entropie (zwei Tokens unterscheiden sich), Initial-State.
    #[tokio::test]
    async fn create_token_format_and_initial_state() {
        let mgr = RemoteSessionManager::new();
        let s1 = mgr.create_token().await;
        let s2 = mgr.create_token().await;
        assert_token_format(&s1.token);
        assert_token_format(&s2.token);
        assert_ne!(s1.token, s2.token, "Tokens müssen eindeutig sein");

        assert_eq!(s1.status, SessionStatus::Pending);
        assert!(!s1.consent_granted);
        assert_eq!(s1.expires_in_seconds, 600);
        assert_eq!(s1.activity_log.len(), 1, "Initial-Event 'Einmal-Token erstellt'");
        assert!(!s1.is_expired());

        // Beide Sessions sind im Manager nachschlagbar.
        let listed = mgr.list_sessions().await;
        assert_eq!(listed.len(), 2);
    }

    /// register_client: Pending → AwaitingConsent, Ziel-Infos + Aktivitäts-Eintrag.
    #[tokio::test]
    async fn register_client_transitions_to_awaiting_consent() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;

        // Unbekannter Token → Fehler (deutsche Meldung).
        assert!(mgr.register_client("HERMES-XXXXX-XXXXX-XXXXX", None, None).await.is_err());

        let reg = mgr
            .register_client(&s.token, Some("Ziel-PC".into()), Some("Windows 11".into()))
            .await
            .expect("registrieren");
        assert_eq!(reg.status, SessionStatus::AwaitingConsent);
        assert_eq!(reg.target_hostname.as_deref(), Some("Ziel-PC"));
        assert_eq!(reg.target_os.as_deref(), Some("Windows 11"));
        assert_eq!(reg.activity_log.len(), 2, "Verbindungs-Eintrag muss geloggt sein");
    }

    /// grant_consent(approved=true): → Active, Zustimmung gesetzt, Laufzeit auf 30 Min verlängert.
    #[tokio::test]
    async fn grant_consent_approved_activates_and_extends_expiry() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;
        mgr.register_client(&s.token, None, None).await.unwrap();

        let active = mgr.grant_consent(&s.token, true).await.expect("consent");
        assert_eq!(active.status, SessionStatus::Active);
        assert!(active.consent_granted);
        assert_eq!(active.expires_in_seconds, 1800, "konsentierte Sitzung: 30-Min-Fenster");
    }

    /// grant_consent(approved=false): → Terminated mit Ablehnungs-Grund; Folgezugriffe verweigert.
    #[tokio::test]
    async fn grant_consent_denied_terminates_session() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;
        mgr.register_client(&s.token, None, None).await.unwrap();

        let denied = mgr.grant_consent(&s.token, false).await.expect("deny");
        assert_eq!(denied.status, SessionStatus::Terminated);
        assert!(!denied.consent_granted);
        assert!(denied.termination_reason.is_some());

        // Abgebrochene Sitzung akzeptiert keine Befehle mehr.
        let err = mgr.queue_command(&s.token, "dir", None).await.unwrap_err();
        assert!(err.contains("abgebrochen"), "{err}");
    }

    /// queue_command: nur in aktiver, konsentierter Sitzung erlaubt; History + Activity-Log.
    #[tokio::test]
    async fn queue_command_requires_active_consent() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;

        // Noch nicht verbunden → verweigert.
        assert!(mgr.queue_command(&s.token, "dir", None).await.is_err());

        mgr.register_client(&s.token, None, None).await.unwrap();
        // Verbunden, aber noch keine Freigabe → weiterhin verweigert.
        let err = mgr.queue_command(&s.token, "dir", None).await.unwrap_err();
        assert!(err.contains("nicht aktiv autorisiert"), "{err}");

        mgr.grant_consent(&s.token, true).await.unwrap();
        let (cmd_id, _rx) = mgr.queue_command(&s.token, "echo hi", Some(r"C:\temp".into())).await.expect("queue");
        assert!(!cmd_id.is_empty());

        let sess = mgr.get_session(&s.token).await.unwrap();
        assert_eq!(sess.pending_command.as_ref().unwrap().command, "echo hi");
        assert_eq!(sess.command_history.len(), 1);
        assert_eq!(sess.command_history[0].status, "pending");
        assert!(sess.activity_log.iter().any(|e| e.level == "exec"));
    }

    /// Vollständiger Befehls-Zyklus: queue → poll (running) → complete (completed/failed + Result an Rx).
    #[tokio::test]
    async fn poll_and_complete_roundtrip_success_and_failure() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;
        mgr.register_client(&s.token, None, None).await.unwrap();
        mgr.grant_consent(&s.token, true).await.unwrap();

        // Erfolg: Exit 0 → "completed", Result über Oneshot-Kanal.
        let (cmd_id, rx) = mgr.queue_command(&s.token, "echo ok", None).await.unwrap();
        let polled = mgr.poll_command(&s.token).await.expect("Befehl muss gepollt werden");
        assert_eq!(polled.id, cmd_id);
        assert!(mgr.poll_command(&s.token).await.is_none(), "zweiter Poll ohne Befehl → None");
        let sess = mgr.get_session(&s.token).await.unwrap();
        assert_eq!(sess.command_history[0].status, "running", "History auf running gesetzt");

        mgr.complete_command(
            &s.token,
            RemoteCommandResult { id: cmd_id.clone(), output: "ok\n".into(), exit_code: 0 },
        )
        .await
        .unwrap();
        let res = rx.await.expect("Responder muss Result liefern");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.output, "ok\n");
        let sess = mgr.get_session(&s.token).await.unwrap();
        assert_eq!(sess.command_history[0].status, "completed");

        // Fehler: Exit 1 → "failed" + Warning-Activity.
        let (cmd_id2, rx2) = mgr.queue_command(&s.token, "false", None).await.unwrap();
        let _ = mgr.poll_command(&s.token).await;
        mgr.complete_command(
            &s.token,
            RemoteCommandResult { id: cmd_id2.clone(), output: "boom".into(), exit_code: 1 },
        )
        .await
        .unwrap();
        assert_eq!(rx2.await.unwrap().exit_code, 1);
        let sess = mgr.get_session(&s.token).await.unwrap();
        assert_eq!(sess.command_history[1].status, "failed");
        assert!(sess.activity_log.iter().any(|e| e.level == "warning"));

        // Unbekannter Befehls-Id in complete_command: History bleibt unverändert, kein Panic.
        mgr.complete_command(
            &s.token,
            RemoteCommandResult { id: "ghost".into(), output: String::new(), exit_code: 0 },
        )
        .await
        .unwrap();
    }

    /// abort_session (Not-Aus): Terminiert sofort, verwirft Pending-Befehl und alle Responders.
    #[tokio::test]
    async fn abort_session_kill_switch_drops_responders() {
        let mgr = RemoteSessionManager::new();
        let s = mgr.create_token().await;
        mgr.register_client(&s.token, None, None).await.unwrap();
        mgr.grant_consent(&s.token, true).await.unwrap();

        let (_cmd_id, rx) = mgr.queue_command(&s.token, "long-running", None).await.unwrap();
        let aborted = mgr.abort_session(&s.token, "Test-Not-Aus").await.expect("abort");
        assert_eq!(aborted.status, SessionStatus::Terminated);
        assert_eq!(aborted.termination_reason.as_deref(), Some("Test-Not-Aus"));
        assert!(aborted.pending_command.is_none());
        assert!(aborted.activity_log.iter().any(|e| e.level == "alert"));

        // Wartender Responder wird verworfen → Receiver erhält Fehler.
        assert!(rx.await.is_err(), "Responder muss durch Abort verworfen werden");

        // Keine Aktivität/Keine Befehle mehr nach dem Abbruch.
        assert!(mgr.record_activity(&s.token, "x", "y", "info").await.is_err());
        assert!(mgr.poll_command(&s.token).await.is_none());
    }

    /// H-06: Expiry wird bei JEDEM Zugriff geprüft — abgelaufene Sessions werden Terminiert.
    #[tokio::test]
    async fn expiry_enforced_on_every_access() {
        let mgr = RemoteSessionManager::new();
        // Alter Session direkt in den Map injizieren (700 s > 600 s Fenster).
        let mut old = RemoteSession::new("HERMES-OLDT-OKEN1-23456".to_string());
        old.created_at = Utc::now() - chrono::Duration::seconds(700);
        {
            let mut map = mgr.sessions.write().await;
            map.insert(old.token.clone(), old.clone());
        }

        // register_client an abgelaufener Sitzung → Fehler + Terminierung.
        let err = mgr.register_client(&old.token, None, None).await.unwrap_err();
        assert!(err.contains("abgelaufen"), "{err}");
        let sess = mgr.get_session(&old.token).await.unwrap();
        assert_eq!(sess.status, SessionStatus::Terminated);
        assert!(sess.termination_reason.is_some());

        // poll/complete/record an abgelaufener Sitzung → keine Wirkung mehr.
        assert!(mgr.poll_command(&old.token).await.is_none());
        assert!(mgr.complete_command(
            &old.token,
            RemoteCommandResult { id: "x".into(), output: String::new(), exit_code: 0 }
        )
        .await
        .is_err());
    }

    /// L-06: Cleanup entfernt beendete/abgelaufene Sessions nach der Retention-Zeit (1 h).
    #[tokio::test]
    async fn list_sessions_cleanup_removes_stale_entries() {
        let mgr = RemoteSessionManager::new();
        // Frische, aktive Sitzung → bleibt.
        let fresh = mgr.create_token().await;

        // Alte, beendete Sitzung (> 1 h Retention) → wird entfernt.
        let mut stale = RemoteSession::new("HERMES-STALE-TOKEN-00000".to_string());
        stale.status = SessionStatus::Terminated;
        stale.created_at = Utc::now() - chrono::Duration::hours(2);
        {
            let mut map = mgr.sessions.write().await;
            map.insert(stale.token.clone(), stale);
        }

        // Junge, beendete Sitzung (< 1 h) → bleibt noch (UI kann Status anzeigen).
        let mut young_terminated = RemoteSession::new("HERMES-YOUNG-TOKEN-0000".to_string());
        young_terminated.status = SessionStatus::Terminated;
        {
            let mut map = mgr.sessions.write().await;
            map.insert(young_terminated.token.clone(), young_terminated.clone());
        }

        let listed = mgr.list_sessions().await;
        let tokens: Vec<&str> = listed.iter().map(|s| s.token.as_str()).collect();
        assert!(tokens.contains(&fresh.token.as_str()), "frische Sitzung bleibt");
        assert!(tokens.contains(&young_terminated.token.as_str()), "junge beendete Sitzung bleibt (Retention)");
        assert!(!tokens.contains(&"HERMES-STALE-TOKEN-00000"), "alte beendete Sitzung muss weg sein");

        // create_token triggert dasselbe Cleanup.
        let _ = mgr.create_token().await;
        let map = mgr.sessions.read().await;
        assert!(!map.contains_key("HERMES-STALE-TOKEN-00000"));
    }

    #[tokio::test]
    async fn token_alphabet_excludes_ambiguous_chars_across_many_tokens() {
        let mgr = RemoteSessionManager::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            let sess = mgr.create_token().await;
            assert!(seen.insert(sess.token.clone()), "duplicate token generated");
            let suffix = sess
                .token
                .strip_prefix("HERMES-")
                .expect("HERMES- prefix missing");
            let parts: Vec<&str> = suffix.split('-').collect();
            assert_eq!(parts.len(), 3, "unexpected token shape: {}", sess.token);
            for part in parts {
                assert_eq!(part.len(), 5, "unexpected block len in {}", sess.token);
                for ch in part.chars() {
                    assert!(
                        !matches!(ch, 'I' | 'L' | 'O' | 'U' | '0' | '1'),
                        "ambiguous char '{ch}' found in {}",
                        sess.token
                    );
                }
            }
        }
    }
}
