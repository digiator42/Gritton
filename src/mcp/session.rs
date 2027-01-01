use crate::http::sse::SseStream;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Sessions idle for longer than this are reaped.
const DEFAULT_TTL: Duration = Duration::from_secs(900);

/// Hard ceiling on concurrent sessions, so a client looping
/// `GET /mcp/sse` cannot exhaust file descriptors or memory.
const DEFAULT_MAX_SESSIONS: usize = 512;

/// The negotiated state of one connected MCP client.
pub struct McpSession {
    pub id: String,
    pub created_at: String,
    /// The protocol revision agreed during `initialize`.
    protocol_version: Mutex<Option<String>>,
    /// The client's reported identity, from the `initialize` handshake.
    client_info: Mutex<Option<Value>>,
    /// Whether `initialize` has completed.
    pub initialized: AtomicBool,
    /// Monotonic count of requests served on this session.
    request_count: AtomicU64,
    /// Creation instant, used for TTL reaping.
    born: Instant,
    /// The outbound frame channel for this session.
    stream: SseStream,
}

impl McpSession {
    fn new(id: String) -> Self {
        Self {
            created_at: chrono::Local::now().to_rfc3339(),
            id,
            protocol_version: Mutex::new(None),
            client_info: Mutex::new(None),
            initialized: AtomicBool::new(false),
            request_count: AtomicU64::new(0),
            born: Instant::now(),
            stream: SseStream::new(),
        }
    }

    pub fn set_protocol_version(&self, version: &str) {
        if let Ok(mut slot) = self.protocol_version.lock() {
            *slot = Some(version.to_string());
        }
    }

    pub fn protocol_version(&self) -> Option<String> {
        self.protocol_version.lock().ok().and_then(|v| v.clone())
    }

    pub fn set_client_info(&self, info: Value) {
        if let Ok(mut slot) = self.client_info.lock() {
            *slot = Some(info);
        }
    }

    pub fn client_info(&self) -> Option<Value> {
        self.client_info.lock().ok().and_then(|v| v.clone())
    }

    pub fn record_request(&self) {
        self.request_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::Relaxed)
    }

    pub fn age(&self) -> Duration {
        self.born.elapsed()
    }

    /// Push a JSON-RPC payload onto the session's SSE stream.
    pub fn push(&self, event: &str, payload: &Value) -> Result<usize, String> {
        self.stream.send_json(event, payload)
    }

    pub fn stream(&self) -> SseStream {
        self.stream.clone()
    }

    /// The handshake frame announcing where to POST messages.
    pub fn endpoint_path(&self, prefix: &str) -> String {
        format!(
            "{}/message?session_id={}",
            prefix.trim_end_matches('/'),
            self.id
        )
    }
}

/// The process-wide session table. A plain `RwLock<HashMap>` suffices:
/// the table is capped (512 by default) and every operation is a brief
/// lookup or insert, so a sharded concurrent map would buy nothing.
pub struct McpSessionStore {
    sessions: RwLock<HashMap<String, Arc<McpSession>>>,
    ttl: Duration,
    max_sessions: usize,
}

impl McpSessionStore {
    pub fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            ttl,
            max_sessions,
        }
    }

    /// Mint a new session, evicting the oldest idle one if the table is full.
    pub fn create(&self) -> Arc<McpSession> {
        self.prune();

        loop {
            let oldest = {
                let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
                if map.len() < self.max_sessions {
                    None
                } else {
                    map.iter()
                        .max_by_key(|(_, session)| session.age())
                        .map(|(key, _)| key.clone())
                }
            };
            match oldest {
                Some(key) => {
                    self.sessions
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&key);
                }
                None => break,
            }
        }

        let session = Arc::new(McpSession::new(uuid::Uuid::new_v4().to_string()));
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session.id.clone(), Arc::clone(&session));
        session
    }

    pub fn get(&self, id: &str) -> Option<Arc<McpSession>> {
        let session = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)?
            .clone();
        if session.age() > self.ttl {
            self.remove(id);
            return None;
        }
        Some(session)
    }

    pub fn remove(&self, id: &str) -> Option<Arc<McpSession>> {
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
    }

    pub fn len(&self) -> usize {
        self.sessions.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    pub fn ids(&self) -> Vec<String> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Drop every expired session. Returns how many were reaped.
    pub fn prune(&self) -> usize {
        let ttl = self.ttl;
        let expired: Vec<String> = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, session)| session.age() > ttl)
            .map(|(key, _)| key.clone())
            .collect();

        let mut reaped = 0;
        for id in &expired {
            if self.remove(id).is_some() {
                reaped += 1;
            }
        }

        reaped
    }
}

impl Default for McpSessionStore {
    fn default() -> Self {
        Self::new(DEFAULT_TTL, DEFAULT_MAX_SESSIONS)
    }
}

lazy_static::lazy_static! {
    static ref MCP_SESSIONS: McpSessionStore = McpSessionStore::default();
}

/// The process-wide session table.
pub fn sessions() -> &'static McpSessionStore {
    &MCP_SESSIONS
}
