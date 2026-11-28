//! Phase 3: Platform-Sender-Registry — erlaubt Agent-Tools (`send_message`,
//! `react_to_message`), Chat-Plattformen (Telegram/Discord/Slack) zu erreichen,
//! ohne einen Dependency-Zyklus (hermes-platforms → hermes-agent).
//!
//! Das Gateway registriert bei Adapter-Start je Plattform einen Sender; die
//! Agent-Tools greifen über [`find_sender`] darauf zu.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};

/// Sendet eine Nachricht in ein Chat. Liefert die plattformspezifische Message-ID zurück.
pub type SendFn = Arc<
    dyn Fn(&str, &str) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send>>
        + Send
        + Sync,
>;

/// Setzt eine Reaction auf ein Message (chat_id, message_id, emoji).
pub type ReactFn = Arc<
    dyn Fn(&str, &str, &str) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// Ein registrierter Plattform-Sender (vom Gateway beim Adapter-Start gesetzt).
pub struct PlatformSender {
    /// Plattform-Name ("telegram" | "discord" | "slack").
    pub name: &'static str,
    /// Nachricht senden → plattformspezifische Message-ID.
    pub send_fn: SendFn,
    /// Optionale Reaction-Funktion (None = nicht unterstützt).
    pub react_fn: Option<ReactFn>,
}

static PLATFORM_SENDERS: LazyLock<Mutex<HashMap<&'static str, Arc<PlatformSender>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Registriert (oder ersetzt) einen Plattform-Sender. Idempotent pro Plattform-Name.
pub fn register_platform_sender(sender: PlatformSender) {
    let mut map = PLATFORM_SENDERS.lock().unwrap_or_else(|e| e.into_inner());
    map.insert(sender.name, Arc::new(sender));
}

/// Entfernt alle registrierten Sender (Reload/Tests).
#[doc(hidden)]
pub fn clear_platform_senders() {
    PLATFORM_SENDERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Alle aktuell registrierten Plattform-Sender.
pub fn platform_senders() -> Vec<Arc<PlatformSender>> {
    let map = PLATFORM_SENDERS.lock().unwrap_or_else(|e| e.into_inner());
    map.values().cloned().collect()
}

/// Sender nach Name suchen (case-insensitive).
pub fn find_sender(platform: &str) -> Option<Arc<PlatformSender>> {
    let key = platform.trim().to_lowercase();
    if key.is_empty() {
        return None;
    }
    let map = PLATFORM_SENDERS.lock().unwrap_or_else(|e| e.into_inner());
    map.values()
        .find(|s| s.name.eq_ignore_ascii_case(&key))
        .cloned()
}

/// Menschenlesbare Liste der verfügbaren Plattformen (für Tool-Fehlermeldungen).
pub fn available_platform_names() -> String {
    let senders = platform_senders();
    if senders.is_empty() {
        "keine".to_string()
    } else {
        senders
            .iter()
            .map(|s| s.name.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_register_and_find() {
        clear_platform_senders();
        register_platform_sender(PlatformSender {
            name: "telegram",
            send_fn: Arc::new(|chat_id, _content| {
                let chat = chat_id.to_string();
                Box::pin(async move { Ok(format!("tg-{}", chat)) })
            }),
            react_fn: None,
        });

        assert_eq!(available_platform_names(), "telegram");
        let sender = find_sender("Telegram").expect("Sender gefunden");
        let msg_id = (sender.send_fn)("chat-1", "Hallo").await.unwrap();
        assert_eq!(msg_id, "tg-chat-1");
        assert!(find_sender("discord").is_none());

        clear_platform_senders();
        assert_eq!(available_platform_names(), "keine");
    }
}
