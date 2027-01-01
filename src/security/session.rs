use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub data: HashMap<String, String>,
    pub user_id: Option<String>,
    pub last_accessed: Instant,
}

impl Session {
    /// Expose a proxy get method to read directly from the data hashmap
    pub fn get(&self, key: &str) -> Option<&String> {
        self.data.get(key)
    }
}

/// In-memory session table: a plain `RwLock<HashMap>`. Session counts in
/// practice are modest (one entry per browser client), so a sharded
/// concurrent map would buy nothing here — reads clone the `Arc` out
/// under a short-lived read lock, and the brief write lock on
/// insert/remove/rotate is not on any hot path.
pub struct SessionStore {
    sessions: RwLock<HashMap<String, Arc<Mutex<Session>>>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<Mutex<Session>>> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    pub fn insert(&self, id: String, session: Arc<Mutex<Session>>) {
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, session);
    }

    pub fn remove(&self, id: &str) -> Option<Arc<Mutex<Session>>> {
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
    }

    pub fn get_or_create(&self, id: Option<String>) -> (Arc<Mutex<Session>>, bool) {
        if let Some(sid) = id {
            if let Some(session) = self.get(&sid) {
                // Update last_accessed so the reaper doesn't kill an active user
                session.lock().unwrap().last_accessed = Instant::now();
                return (session, false);
            }
        }

        let new_id = Uuid::new_v4().to_string();
        let new_session = Arc::new(Mutex::new(Session {
            id: new_id.clone(),
            data: HashMap::new(),
            user_id: None,
            last_accessed: Instant::now(),
        }));

        self.insert(new_id, Arc::clone(&new_session));
        (new_session, true)
    }

    pub fn spawn_reaper(store: Arc<SessionStore>, timeout: Duration) {
        thread::spawn(move || {
            loop {
                // Sleep first to avoid high CPU usage
                thread::sleep(Duration::from_secs(60));

                let now = Instant::now();

                // Snapshot under a short read lock, then evict outside it:
                // no lock is held while taking per-session locks, and live
                // requests are not blocked behind the scan.
                let snapshot: Vec<(String, Arc<Mutex<Session>>)> = store
                    .sessions
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .map(|(id, s)| (id.clone(), s.clone()))
                    .collect();

                for (id, session_ptr) in &snapshot {
                    let expired =
                        now.duration_since(session_ptr.lock().unwrap().last_accessed) > timeout;
                    if expired {
                        // Re-check identity: a rotation may have evicted and
                        // replaced this id since the snapshot.
                        let still_same = store
                            .get(id)
                            .is_some_and(|current| Arc::ptr_eq(&current, session_ptr));
                        if still_same {
                            store.remove(id);
                            println!("[REAPER] Cleaning up expired session: {}", id);
                        }
                    }
                }
            }
        });
    }
}
