use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJob {
    pub id: String,
    pub title: String,
    pub schedule: String, // Cron-Ausdruck z.B. "0 0 * * *" oder Intervall in Minuten ("30")
    pub prompt: String,
    pub target_channel: String, // "chat", "telegram", "discord", "slack"
    pub model: Option<String>,
    pub enabled: bool,
    pub last_run: Option<String>,
    pub last_status: Option<String>, // "success", "error", "running"
    pub last_error: Option<String>,
    pub next_run: Option<String>,
    /// K-03: Nächstes Feuer-Zeit (ISO 8601 UTC) — wird vom echten Scheduler berechnet.
    #[serde(default)]
    pub next_run_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CronUpdatePayload {
    pub id: String,
    pub title: String,
    pub schedule: String,
    pub prompt: String,
    pub target_channel: String,
    #[serde(default)]
    pub model: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronHistoryEntry {
    pub id: String,
    pub job_id: String,
    pub job_title: String,
    pub timestamp: String,
    pub status: String, // "success", "error"
    pub duration_ms: u64,
    pub output_snippet: String,
}

/// K-03: Geparster 5-Feld-Cron-Ausdruck (Minute Stunde Tag Monat Wochentag).
#[derive(Debug, Clone)]
struct CronExpr {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days: Vec<u32>,     // 1-31
    months: Vec<u32>,   // 1-12
    weekdays: Vec<u32>, // 0-6 (Sonntag=0)
}

impl CronExpr {
    /// Parst einen klassischen 5-Feld-Cron-Ausdruck. Unterstützt `*`, `*/n`, `a-b` und Listen `a,b,c`.
    fn parse(expr: &str) -> Option<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return None;
        }

        let parse_field = |f: &str, min: u32, max: u32| -> Option<Vec<u32>> {
            let mut values = Vec::new();
            for part in f.split(',') {
                let (range_part, step) = match part.split_once('/') {
                    Some((r, s)) => (r, s.parse::<u32>().ok().filter(|s| *s > 0)?),
                    None => (part, 1),
                };
                let (start, end) = if range_part == "*" {
                    (min, max)
                } else if let Some((a, b)) = range_part.split_once('-') {
                    let a: u32 = a.parse().ok()?;
                    let b: u32 = b.parse().ok()?;
                    if a < min || b > max || a > b {
                        return None;
                    }
                    (a, b)
                } else {
                    let v: u32 = range_part.parse().ok()?;
                    if v < min || v > max {
                        return None;
                    }
                    (v, v)
                };
                for v in (start..=end).step_by(step as usize) {
                    if !values.contains(&v) {
                        values.push(v);
                    }
                }
            }
            if values.is_empty() {
                return None;
            }
            Some(values)
        };

        Some(CronExpr {
            minutes: parse_field(fields[0], 0, 59)?,
            hours: parse_field(fields[1], 0, 23)?,
            days: parse_field(fields[2], 1, 31)?,
            months: parse_field(fields[3], 1, 12)?,
            weekdays: parse_field(fields[4], 0, 6)?,
        })
    }

    fn matches_dt(&self, dt: &(impl chrono::Datelike + chrono::Timelike)) -> bool {
        self.months.contains(&dt.month())
            && self.days.contains(&dt.day())
            && self.weekdays.contains(&dt.weekday().num_days_from_sunday())
            && self.hours.contains(&dt.hour())
            && self.minutes.contains(&dt.minute())
    }

    /// K-03: Nächstes Feuer-Zeit nach `from` (Minute-Genauigkeit, lokale Zeitzone).
    #[cfg(test)]
    fn next_after(&self, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.next_after_in_tz(from, None)
    }

    /// Nächstes Feuer-Zeit nach `from` in expliziter IANA-Zeitzone (Fallback: System-Local).
    fn next_after_in_tz(&self, from: DateTime<Utc>, tz_name: Option<&str>) -> Option<DateTime<Utc>> {
        let parsed_tz = tz_name.and_then(|s| s.trim().parse::<chrono_tz::Tz>().ok());
        // Starte auf der nächsten Minuten-Grenze ab `from`
        let mut t = if from.second() > 0 || from.nanosecond() > 0 {
            from + chrono::Duration::minutes(1)
        } else {
            // Sekunden sind 0 — Nanosekunden-Rest exakt abziehen (Minuten-Grenze)
            from - chrono::Duration::nanoseconds(from.nanosecond() as i64)
        };

        // Max. ~4 Jahre voranschreiten (deckt auch Feb-29-Jobs ab)
        for _ in 0..(4 * 366 * 24 * 60) {
            let matched = match parsed_tz {
                Some(tz) => self.matches_dt(&t.with_timezone(&tz)),
                None => self.matches_dt(&t.with_timezone(&chrono::Local)),
            };
            if matched {
                return Some(t);
            }
            t += chrono::Duration::minutes(1);
        }
        None
    }
}

/// K-03: Bewertet einen Schedule-Ausdruck.
/// - 5-Feld-Cron → nächster Cron-Termin
/// - reine Zahl → Intervall in Minuten (z.B. "30")
pub fn next_run_for_schedule(schedule: &str, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
    next_run_for_schedule_in_tz(schedule, from, None)
}

/// Bewertet einen Schedule-Ausdruck unter Berücksichtigung einer optionalen IANA-Zeitzone.
pub fn next_run_for_schedule_in_tz(
    schedule: &str,
    from: DateTime<Utc>,
    tz_name: Option<&str>,
) -> Option<DateTime<Utc>> {
    if let Ok(mins) = schedule.trim().parse::<u64>() {
        if mins > 0 {
            return Some(from + chrono::Duration::minutes(mins.min(i64::MAX as u64) as i64));
        }
        return None;
    }
    CronExpr::parse(schedule)?.next_after_in_tz(from, tz_name)
}

#[derive(Clone)]
pub struct CronScheduler {
    jobs: Arc<RwLock<HashMap<String, CronJob>>>,
    history: Arc<RwLock<Vec<CronHistoryEntry>>>,
    /// K-03: Optionale Persistenz in der State-DB (Configs-Tabelle)
    db: Option<Arc<hermes_state::StateDb>>,
}

impl Default for CronScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl CronScheduler {
    /// K-03/L-05: Startet mit leerem Zustand — keine erfundenen Jobs und keine Fake-History.
    pub fn new() -> Self {
        Self {
            jobs: Arc::new(RwLock::new(HashMap::new())),
            history: Arc::new(RwLock::new(Vec::new())),
            db: None,
        }
    }

    /// K-03: Mit Persistenz — Jobs & History überleben Neustarts (Configs-Tabelle der State-DB).
    pub fn with_persistence(db: Arc<hermes_state::StateDb>) -> Self {
        // Bestehende Daten laden (best effort — korrupte Einträge werden verworfen)
        let mut jobs_map = HashMap::new();
        let mut recovered = false;
        if let Ok(Some(jobs_json)) = db.get_config("cron.jobs")
            && let Ok(jobs) = serde_json::from_str::<Vec<CronJob>>(&jobs_json)
        {
            for mut j in jobs {
                if j.last_status.as_deref() == Some("running") {
                    tracing::warn!(
                        job_id = %j.id,
                        title = %j.title,
                        "Verwaister Cron-Job im Status 'running' beim Start auf 'interrupted' zurückgesetzt"
                    );
                    j.last_status = Some("interrupted".to_string());
                    recovered = true;
                }
                jobs_map.insert(j.id.clone(), j);
            }
        }
        if recovered {
            let list: Vec<&CronJob> = jobs_map.values().collect();
            if let Ok(serialized) = serde_json::to_string(&list) {
                let _ = db.set_config("cron.jobs", &serialized);
            }
        }
        let mut hist: Vec<CronHistoryEntry> = Vec::new();
        if let Ok(Some(hist_json)) = db.get_config("cron.history")
            && let Ok(h) = serde_json::from_str::<Vec<CronHistoryEntry>>(&hist_json)
        {
            hist = h;
        }

        Self {
            jobs: Arc::new(RwLock::new(jobs_map)),
            history: Arc::new(RwLock::new(hist)),
            db: Some(db),
        }
    }

    /// K-03: Persistiert Jobs & History (best effort).
    fn persist(&self, jobs: &[CronJob], history: &[CronHistoryEntry]) {
        let Some(db) = &self.db else { return };
        if let Ok(j) = serde_json::to_string(jobs) {
            db.set_config("cron.jobs", &j).ok();
        }
        if let Ok(h) = serde_json::to_string(history) {
            db.set_config("cron.history", &h).ok();
        }
    }

    /// K-03: Persistiert den aktuellen Zustand (wird nach Mutationen aufgerufen).
    pub async fn persist_now(&self) {
        let jobs = self.jobs.read().await.values().cloned().collect::<Vec<_>>();
        let history = self.history.read().await.clone();
        self.persist(&jobs, &history);
    }

    fn configured_timezone(&self) -> Option<String> {
        self.db
            .as_ref()
            .and_then(|db| db.get_config("timezone").ok().flatten())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// K-03: Berechnet next_run/next_run_at für einen Job (streng nach `now`).
    fn update_next_run(j: &mut CronJob, now: DateTime<Utc>, tz_name: Option<&str>) {
        // +1 ms stellt sicher, dass das nächste Feuer-Zeit strikt in der Zukunft liegt
        if let Some(next) =
            next_run_for_schedule_in_tz(&j.schedule, now + chrono::Duration::milliseconds(1), tz_name)
        {
            // Anzeige in konfigurierter IANA-Zeitzone (Fallback: lokal),
            // next_run_at bleibt unambigues UTC für die Due-Prüfung.
            let display = match tz_name.and_then(|s| s.trim().parse::<chrono_tz::Tz>().ok()) {
                Some(tz) => next.with_timezone(&tz).format("%Y-%m-%d %H:%M").to_string(),
                None => next
                    .with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M")
                    .to_string(),
            };
            j.next_run = Some(display);
            j.next_run_at = Some(next.to_rfc3339());
        } else {
            j.next_run = None;
            j.next_run_at = None;
        }
    }

    pub async fn list_jobs(&self) -> Vec<CronJob> {
        let map = self.jobs.read().await;
        let mut list: Vec<CronJob> = map.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub async fn add_job(&self, mut job: CronJob) {
        let tz = self.configured_timezone();
        Self::update_next_run(&mut job, Utc::now(), tz.as_deref());
        self.jobs.write().await.insert(job.id.clone(), job);
        self.persist_now().await; // K-03: Persistenz
    }

    pub async fn update_job(&self, payload: CronUpdatePayload) -> Result<CronJob, String> {
        let tz = self.configured_timezone();
        let mut map = self.jobs.write().await;
        let updated = if let Some(j) = map.get_mut(&payload.id) {
            j.title = payload.title;
            j.schedule = payload.schedule;
            j.prompt = payload.prompt;
            j.target_channel = payload.target_channel;
            if payload.model.is_some() {
                j.model = payload.model;
            }
            j.enabled = payload.enabled;
            if j.enabled {
                Self::update_next_run(j, Utc::now(), tz.as_deref());
            } else {
                j.next_run = Some("Pausiert".to_string());
                j.next_run_at = None;
            }
            j.clone()
        } else {
            return Err(format!("Cron-Job {} nicht gefunden", payload.id));
        };
        drop(map);
        self.persist_now().await;
        Ok(updated)
    }

    pub async fn toggle_job(&self, id: &str, enabled: bool) -> Result<(), String> {
        let tz = self.configured_timezone();
        let mut map = self.jobs.write().await;
        if let Some(j) = map.get_mut(id) {
            j.enabled = enabled;
            if enabled {
                Self::update_next_run(j, Utc::now(), tz.as_deref());
            }
        } else {
            return Err(format!("Cron-Job {} nicht gefunden", id));
        }
        drop(map);
        self.persist_now().await; // K-03: Persistenz
        Ok(())
    }

    pub async fn delete_job(&self, id: &str) -> Result<(), String> {
        let mut map = self.jobs.write().await;
        if map.remove(id).is_some() {
            drop(map);
            self.persist_now().await; // K-03: Persistenz
            Ok(())
        } else {
            Err(format!("Cron-Job {} nicht gefunden", id))
        }
    }

    /// K-03: Fällige Jobs zu `now` (aktiviert, next_run_at <= now, gerade nicht running).
    pub async fn due_jobs(&self, now: DateTime<Utc>) -> Vec<CronJob> {
        let map = self.jobs.read().await;
        map.values()
            .filter(|j| j.enabled)
            .filter(|j| j.last_status.as_deref() != Some("running"))
            .filter(|j| match &j.next_run_at {
                Some(iso) => DateTime::parse_from_rfc3339(iso)
                    .map(|d| d.with_timezone(&Utc) <= now)
                    .unwrap_or(false),
                None => false,
            })
            .cloned()
            .collect()
    }

    /// Atomar einen Job als `running` beanspruchen (`true`), sofern er existiert und aktuell
    /// nicht bereits `running` ist (verhindert Doppel-Ausführung bei Tick vs. manuellem Start).
    pub async fn try_claim_job(&self, id: &str) -> bool {
        let mut map = self.jobs.write().await;
        let Some(j) = map.get_mut(id) else {
            return false;
        };
        if j.last_status.as_deref() == Some("running") {
            return false;
        }
        j.last_status = Some("running".to_string());
        true
    }

    /// K-03: Markiert einen Job als running (verhindert Doppel-Ausführung im Tick-Fenster).
    pub async fn mark_running(&self, id: &str) {
        let mut map = self.jobs.write().await;
        if let Some(j) = map.get_mut(id) {
            j.last_status = Some("running".to_string());
        }
    }

    /// K-03: Nach Ausführung — setzt last_run und berechnet das nächste Feuer-Zeit.
    pub async fn advance_job(&self, id: &str, now: DateTime<Utc>) {
        let tz = self.configured_timezone();
        let updated = {
            let mut map = self.jobs.write().await;
            if let Some(j) = map.get_mut(id) {
                Self::update_next_run(j, now, tz.as_deref());
                true
            } else {
                false
            }
        };
        if updated {
            self.persist_now().await;
        }
    }

    pub async fn list_history(&self) -> Vec<CronHistoryEntry> {
        let hist = self.history.read().await;
        hist.clone()
    }

    pub async fn record_run(
        &self,
        job_id: &str,
        job_title: &str,
        status: &str,
        duration_ms: u64,
        output: &str,
    ) {
        let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let entry = CronHistoryEntry {
            id: format!(
                "hist-{}",
                uuid::Uuid::new_v4()
                    .to_string()
                    .chars()
                    .take(8)
                    .collect::<String>()
            ),
            job_id: job_id.to_string(),
            job_title: job_title.to_string(),
            timestamp: now_str.clone(),
            status: status.to_string(),
            duration_ms,
            output_snippet: output.to_string(),
        };

        {
            let mut hist = self.history.write().await;
            hist.insert(0, entry);
            if hist.len() > 100 {
                hist.truncate(100);
            }
        }

        {
            let mut map = self.jobs.write().await;
            if let Some(j) = map.get_mut(job_id) {
                j.last_run = Some(now_str);
                j.last_status = Some(status.to_string());
                if status == "error" {
                    j.last_error = Some(output.to_string());
                } else {
                    j.last_error = None;
                }
            }
        }

        self.persist_now().await; // K-03: Persistenz (History + Job-Status)
    }
}

/// Native Bot Gateway Abstraktion für Telegram, Discord, Slack und Webhooks
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub running: bool,
    pub token_set: bool,
    pub allowlist: Vec<String>,
    pub webhook_url: Option<String>,
    pub last_activity: Option<String>,
}

#[derive(Clone)]
pub struct MessagingManager {
    platforms: Arc<RwLock<HashMap<String, PlatformInfo>>>,
}

impl Default for MessagingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MessagingManager {
    pub fn new() -> Self {
        let mut map = HashMap::new();

        map.insert(
            "telegram".to_string(),
            PlatformInfo {
                id: "telegram".to_string(),
                name: "Telegram Bot".to_string(),
                enabled: false,
                running: false,
                token_set: false,
                allowlist: vec!["@admin".to_string()],
                webhook_url: None,
                last_activity: None,
            },
        );

        map.insert(
            "discord".to_string(),
            PlatformInfo {
                id: "discord".to_string(),
                name: "Discord Bot".to_string(),
                enabled: false,
                running: false,
                token_set: false,
                allowlist: vec![],
                webhook_url: None,
                last_activity: None,
            },
        );

        for (id, name) in [
            ("slack", "Slack App"),
            ("matrix", "Matrix"),
            ("signal", "Signal"),
            ("email", "Email (IMAP/SMTP)"),
            ("whatsapp", "WhatsApp"),
            ("whatsapp_cloud", "WhatsApp Cloud API"),
            ("teams", "Microsoft Teams"),
            ("google_chat", "Google Chat"),
            ("irc", "IRC"),
            ("line", "LINE Messaging"),
            ("mattermost", "Mattermost"),
            ("ntfy", "ntfy"),
            ("bluebubbles", "BlueBubbles (iMessage)"),
            ("simplex", "SimpleX Chat"),
        ] {
            map.insert(
                id.to_string(),
                PlatformInfo {
                    id: id.to_string(),
                    name: name.to_string(),
                    enabled: false,
                    running: false,
                    token_set: false,
                    allowlist: vec![],
                    webhook_url: None,
                    last_activity: None,
                },
            );
        }

        map.insert(
            "webhooks".to_string(),
            PlatformInfo {
                id: "webhooks".to_string(),
                name: "Webhooks & REST Gateway".to_string(),
                enabled: true,
                running: true,
                token_set: true,
                allowlist: vec!["127.0.0.1".to_string()],
                webhook_url: Some("http://127.0.0.1:8808/api/chat".to_string()),
                last_activity: Some("Bereit".to_string()),
            },
        );

        Self {
            platforms: Arc::new(RwLock::new(map)),
        }
    }

    pub async fn list(&self) -> Vec<PlatformInfo> {
        let map = self.platforms.read().await;
        let mut list: Vec<PlatformInfo> = map.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub async fn update(
        &self,
        id: &str,
        token: Option<String>,
        allowlist: Option<Vec<String>>,
    ) -> Result<(), String> {
        let mut map = self.platforms.write().await;
        if let Some(p) = map.get_mut(id) {
            if let Some(t) = token
                && !t.is_empty()
            {
                p.token_set = true;
            }
            if let Some(al) = allowlist {
                p.allowlist = al;
            }
            Ok(())
        } else {
            Err(format!("Plattform {} nicht gefunden", id))
        }
    }

    pub async fn toggle_daemon(&self, id: &str, running: bool) -> Result<(), String> {
        let mut map = self.platforms.write().await;
        if let Some(p) = map.get_mut(id) {
            p.running = running;
            p.enabled = running;
            if running {
                p.last_activity = Some(Utc::now().format("%H:%M:%S").to_string());
            }
            Ok(())
        } else {
            Err(format!("Plattform {} nicht gefunden", id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Datelike;

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(&format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:00Z",
            y, mo, d, h, mi
        ))
        .unwrap()
        .with_timezone(&Utc)
    }

    #[test]
    fn test_cron_parse_daily_midnight() {
        let expr = CronExpr::parse("0 0 * * *").expect("parse");
        let from = at(2026, 11, 2, 15, 30);
        let next = expr.next_after(from).unwrap();
        // Zeitzone-unabhängig: lokale Uhrzeit muss 00:00 sein und in der Zukunft liegen
        let l = next.with_timezone(&chrono::Local);
        assert_eq!(l.format("%H:%M").to_string(), "00:00");
        assert!(next > from);
        assert!(next <= from + chrono::Duration::hours(25));
    }

    #[test]
    fn test_cron_parse_step() {
        let expr = CronExpr::parse("*/30 * * * *").expect("parse");
        let from = at(2026, 11, 2, 15, 7);
        let next = expr.next_after(from).unwrap();
        // Nächstes :00 oder :30 nach der Referenzminute
        assert!(next > from);
        assert!(next.minute() == 0 || next.minute() == 30);
        assert!(next <= from + chrono::Duration::minutes(24));
    }

    #[test]
    fn test_cron_parse_weekday_range() {
        let expr = CronExpr::parse("0 9 * * 1-5").expect("parse"); // Mo-Fr 09:00 lokal
        let from = at(2026, 11, 2, 8, 0);
        let next = expr.next_after(from).unwrap();
        let l = next.with_timezone(&chrono::Local);
        assert_eq!(l.format("%H:%M").to_string(), "09:00");
        // Wochentag muss Mo-Fr sein (Sonntag=6, Samstag=5 sind ausgeschlossen)
        assert!(l.weekday().num_days_from_sunday() <= 4);
    }

    #[test]
    fn test_cron_parse_invalid() {
        assert!(CronExpr::parse("* * * *").is_none()); // zu wenige Felder
        assert!(CronExpr::parse("60 0 * * *").is_none()); // Minute > 59
        assert!(CronExpr::parse("0 24 * * *").is_none()); // Stunde > 23
    }

    #[test]
    fn test_interval_schedule() {
        let from = at(2026, 11, 2, 15, 0);
        let next = next_run_for_schedule("30", from).unwrap();
        assert_eq!(next, from + chrono::Duration::minutes(30));
    }

    #[test]
    fn test_due_jobs_empty_initially() {
        // K-03/L-05: Neuer Scheduler hat keine Jobs und keine History (kein Fake-Daten)
        let sched = CronScheduler::new();
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert_eq!(rt.block_on(sched.list_jobs()).len(), 0);
        assert_eq!(rt.block_on(sched.list_history()).len(), 0);
    }

    #[test]
    fn test_update_job_and_advance_job_persist() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let sched = CronScheduler::with_persistence(std::sync::Arc::clone(&db));
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            sched
                .add_job(CronJob {
                    id: "job-1".to_string(),
                    title: "Alt".to_string(),
                    schedule: "0 7 * * *".to_string(),
                    prompt: "echo alt".to_string(),
                    target_channel: "chat".to_string(),
                    model: None,
                    enabled: true,
                    last_run: Some("2026-11-20 07:00".to_string()),
                    last_status: Some("success".to_string()),
                    last_error: None,
                    next_run: None,
                    next_run_at: None,
                })
                .await;

            let updated = sched
                .update_job(CronUpdatePayload {
                    id: "job-1".to_string(),
                    title: "Neu".to_string(),
                    schedule: "30".to_string(),
                    prompt: "echo neu".to_string(),
                    target_channel: "telegram".to_string(),
                    model: None,
                    enabled: true,
                })
                .await
                .unwrap();
            assert_eq!(updated.title, "Neu");
            assert_eq!(updated.last_run.as_deref(), Some("2026-11-20 07:00"));
            assert!(updated.next_run_at.is_some());

            let anchor = at(2026, 11, 21, 10, 0);
            sched.advance_job("job-1", anchor).await;
            let raw = db.get_config("cron.jobs").unwrap().unwrap();
            assert!(raw.contains("2026-11-21T10:30:00"), "advance_job should persist updated next_run_at");
        });
    }

    #[test]
    fn test_cron_respects_configured_iana_timezone() {
        // Asia/Tokyo ist UTC+9 ohne Sommerzeit: 09:00 JST entspricht exakt 00:00 UTC.
        let from = at(2026, 11, 2, 23, 0);
        let next = next_run_for_schedule_in_tz("0 9 * * *", from, Some("Asia/Tokyo"))
            .expect("cron in Asia/Tokyo");
        assert_eq!(next, at(2026, 11, 3, 0, 0));

        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("timezone", "Asia/Tokyo").unwrap();
        let sched = CronScheduler::with_persistence(std::sync::Arc::clone(&db));
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            sched
                .add_job(CronJob {
                    id: "tz-job".to_string(),
                    title: "Tokyo Morning".to_string(),
                    schedule: "0 9 * * *".to_string(),
                    prompt: "ping".to_string(),
                    target_channel: "chat".to_string(),
                    model: None,
                    enabled: true,
                    last_run: None,
                    last_status: None,
                    last_error: None,
                    next_run: None,
                    next_run_at: None,
                })
                .await;
            sched.advance_job("tz-job", at(2026, 11, 2, 23, 0)).await;
            let jobs = sched.list_jobs().await;
            let j = jobs.iter().find(|x| x.id == "tz-job").unwrap();
            assert_eq!(j.next_run.as_deref(), Some("2026-11-03 09:00"));
            assert!(
                j.next_run_at
                    .as_deref()
                    .unwrap_or("")
                    .starts_with("2026-11-03T00:00:00"),
                "next_run_at={:?}",
                j.next_run_at
            );
        });
    }
}
