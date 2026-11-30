use std::sync::Arc;
use crate::StateDb;

/// WP-4.5: Swappable aktive Profil-Datenbank — Hot-Switch ohne Neustart (multiplex_profiles).
///
/// Soundness: Alle geöffneten Profil-DBs bleiben in `kept` für die Lebensdauer des
/// SwappedDb leben (werden nie dropped), daher zeigen Deref-Referenzen immer auf
/// lebende Allokationen. StateDb nutzt Interior Mutability (eigene Mutex<Connection>),
/// daher sind parallele Shared-References sicher. NICHT tun: verschachtelte `db`-
/// Ausdrücke in einer Statement (zweites Lock desselben Mutex → Deadlock).
#[derive(Clone)]
pub struct SwappedDb {
    /// WP-4.5: Shared Inner — Clones teilen denselben Swap-Zustand.
    inner: Arc<SwappedDbInner>,
}

/// Append-only Pool von `Arc<T>`: Elemente werden niemals entfernt oder ersetzt,
/// sodass einmal zurückgegebene Rohzeiger (`&*Arc::as_ptr(...)`) für die gesamte
/// Lebensdauer von `SwappedDbInner` gültig bleiben, selbst wenn der `Vec` reallokiert.
struct AppendOnlyArcPool<T>(std::sync::Mutex<Vec<Arc<T>>>);

impl<T> AppendOnlyArcPool<T> {
    fn new(initial: Arc<T>) -> Self {
        Self(std::sync::Mutex::new(vec![initial]))
    }

    fn get_cloned(&self, idx: usize) -> Arc<T> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard[idx])
    }

    fn push_if_absent(&self, item: Arc<T>) -> usize {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|d| Arc::ptr_eq(d, &item)) {
            pos
        } else {
            guard.push(item);
            guard.len() - 1
        }
    }

    fn ptr_at(&self, idx: usize) -> *const T {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Arc::as_ptr(guard.get(idx).expect("current index in range"))
    }

    fn ptr_for_arc(&self, item: &Arc<T>) -> *const T {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.iter().find(|d| Arc::ptr_eq(d, item)) {
            Arc::as_ptr(existing)
        } else {
            guard.push(Arc::clone(item));
            Arc::as_ptr(guard.last().expect("just pushed"))
        }
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

struct SwappedDbInner {
    kept: AppendOnlyArcPool<StateDb>,
    current: std::sync::atomic::AtomicUsize,
}

tokio::task_local! {
    /// Stufe 3: Request-/Task-lokaler Profil-DB-Scope für echtes Multi-Profile-Multiplexing.
    pub static TASK_PROFILE_DB: Arc<StateDb>;
}

/// Führt ein Future mit einer festen task-lokalen Profil-DB aus.
pub async fn scope_profile_db<F, R>(db: Arc<StateDb>, fut: F) -> R
where
    F: std::future::Future<Output = R>,
{
    TASK_PROFILE_DB.scope(db, fut).await
}

/// Führt einen synchronen Closure mit einer festen task-lokalen Profil-DB aus.
pub fn sync_scope_profile_db<F, R>(db: Arc<StateDb>, f: F) -> R
where
    F: FnOnce() -> R,
{
    TASK_PROFILE_DB.sync_scope(db, f)
}

/// Liefert den aktuell task-lokal gebundenen DB-Handle, falls ein Request-Scope aktiv ist.
pub fn current_scoped_profile_db() -> Option<Arc<StateDb>> {
    TASK_PROFILE_DB.try_with(|db| db.clone()).ok()
}

impl SwappedDb {
    pub fn new(db: Arc<StateDb>) -> Self {
        Self {
            inner: Arc::new(SwappedDbInner {
                kept: AppendOnlyArcPool::new(db),
                current: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// Aktueller DB-Handle — respektiert einen aktiven `TASK_PROFILE_DB`-Scope vor dem globalen Index.
    pub fn current(&self) -> Arc<StateDb> {
        if let Some(scoped) = current_scoped_profile_db() {
            return scoped;
        }
        let idx = self.inner.current.load(std::sync::atomic::Ordering::SeqCst);
        self.inner.kept.get_cloned(idx)
    }

    /// Verankert einen DB-Handle im `kept`-Pool ohne den globalen Index für andere Tasks umzuschalten.
    pub fn ensure_kept(&self, db: &Arc<StateDb>) {
        self.inner.kept.push_if_absent(Arc::clone(db));
    }

    /// Hot-Swap der aktiven Profil-DB; die alte bleibt in `kept` (keine UAF).
    /// Bereits geöffnete DBs werden per Pointer wiederverwendet (keine doppelte Verbindung).
    pub fn swap(&self, new_db: Arc<StateDb>) {
        let pos = self.inner.kept.push_if_absent(new_db);
        self.inner.current.store(pos, std::sync::atomic::Ordering::SeqCst);
    }

    /// Anzahl der geöffneten Profil-DBs (Diagnostics).
    pub fn opened_count(&self) -> usize {
        self.inner.kept.len()
    }
}

impl std::ops::Deref for SwappedDb {
    type Target = StateDb;
    fn deref(&self) -> &StateDb {
        // SAFETY: `AppendOnlyArcPool` erlaubt nur das Hinzufügen (nie Entfernen/Überschreiben)
        // von `Arc<StateDb>`. Die `Arc`-Allokation bleibt daher für die gesamte Lebensdauer von
        // `SwappedDbInner` gültig (unabhängig von `Vec`-Reallokationen). `StateDb` nutzt nur
        // Interior Mutability (`Mutex<Connection>`).
        if let Some(scoped) = current_scoped_profile_db() {
            return unsafe { &*self.inner.kept.ptr_for_arc(&scoped) };
        }
        let idx = self.inner.current.load(std::sync::atomic::Ordering::SeqCst);
        unsafe { &*self.inner.kept.ptr_at(idx) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn swapped_db_isolates_concurrent_scoped_tasks_and_keeps_deref_stable() {
        let db0 = Arc::new(StateDb::open_in_memory().unwrap());
        let db1 = Arc::new(StateDb::open_in_memory().unwrap());
        let db2 = Arc::new(StateDb::open_in_memory().unwrap());
        db0.set_config("profile.tag", "zero").unwrap();
        db1.set_config("profile.tag", "one").unwrap();
        db2.set_config("profile.tag", "two").unwrap();

        let swapped = SwappedDb::new(Arc::clone(&db0));
        let held_ref: &StateDb = &swapped;
        assert_eq!(held_ref.get_config("profile.tag").unwrap().as_deref(), Some("zero"));

        // Force many swaps so AppendOnlyArcPool Vec reallocates while held_ref remains live.
        for i in 0..40 {
            let extra = Arc::new(StateDb::open_in_memory().unwrap());
            extra.set_config("extra", &i.to_string()).unwrap();
            swapped.swap(extra);
        }
        swapped.swap(Arc::clone(&db0)); // Duplicate pointer must be reused
        assert_eq!(held_ref.get_config("profile.tag").unwrap().as_deref(), Some("zero"));
        assert_eq!(swapped.opened_count(), 41);

        let s1 = swapped.clone();
        let s2 = swapped.clone();
        let h1 = tokio::spawn(scope_profile_db(Arc::clone(&db1), async move {
            tokio::task::yield_now().await;
            (
                s1.current().get_config("profile.tag").unwrap(),
                s1.get_config("profile.tag").unwrap(),
            )
        }));
        let h2 = tokio::spawn(scope_profile_db(Arc::clone(&db2), async move {
            tokio::task::yield_now().await;
            (
                s2.current().get_config("profile.tag").unwrap(),
                s2.get_config("profile.tag").unwrap(),
            )
        }));

        let (c1, d1) = h1.await.unwrap();
        let (c2, d2) = h2.await.unwrap();
        assert_eq!(c1.as_deref(), Some("one"));
        assert_eq!(d1.as_deref(), Some("one"));
        assert_eq!(c2.as_deref(), Some("two"));
        assert_eq!(d2.as_deref(), Some("two"));
    }
}
