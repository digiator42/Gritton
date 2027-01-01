use crate::http::form::FormData;
use crate::http::request::Request;
use crate::http::response::{Cookie, SameSite};
use crate::routing::infra::Infra;
use crate::routing::ShieldResult;
use crate::security::cookies::CookieJar;
use crate::security::errors::ShieldError;
use crate::security::jwt::Claims;
use crate::security::sanitizer::GritSanitizable;
use crate::security::session::{Session, SessionStore};
use crate::security::xss::{UntrustedBytes, UntrustedJson, UntrustedString};
use crate::{debug, error, trace, warn};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct RequestContext {
    /// App-scoped infrastructure (DI containers, db, event bus, job queue,
    /// telemetry, role inheritance), shared across requests. Dereferenced
    /// by this struct, so `ctx.db` / `ctx.resolve::<…>()` keep working;
    /// handlers may also take `Infra` directly instead of the full context.
    pub infra: Arc<Infra>,
    pub req: Request,
    pub params: HashMap<String, UntrustedString>, // Dynamic route path params (e.g. /users/:id)
    pub peer_addr: SocketAddr,
    /// Networks allowed to supply forwarded client identity
    /// (`X-Forwarded-For`); copied from the router per request. Empty means
    /// no peer is trusted — see `resolve_client_ip`.
    pub trusted_proxies: Vec<(IpAddr, u8)>,
    /// Name of the cookie carrying `session.id` for this request's auth
    /// layer (`GSESSION_ID` by default; set by the auth middleware/filter
    /// that minted or loaded the session). Rotation/logout re-issue or
    /// clear the cookie under this name.
    pub session_cookie_name: String,
    /// Store that owns `session`, when an auth layer has identified one.
    /// Rotation/removal go through this store; falls back to the shared
    /// global store when unset.
    pub session_store: Option<Arc<SessionStore>>,
    pub headers: HashMap<String, Vec<UntrustedString>>, // Multi-value headers (client-sent values are tainted; see Request)
    pub claims: Option<Claims>,
    pub query: HashMap<String, Vec<UntrustedString>>, // Multi-value query params
    pub session: Option<Arc<Mutex<Session>>>,
    pub form: FormData,
    pub raw_body: UntrustedBytes,
    pub content_type: Option<UntrustedString>,
    pub cookies: Arc<Mutex<CookieJar>>,
    pub start_time: std::time::Instant,
}

impl std::fmt::Debug for RequestContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestContext")
            .field("infra", &self.infra)
            .field("req", &self.req)
            .field("params", &self.params)
            .field("peer_addr", &self.peer_addr)
            .field("claims", &self.claims)
            .field("start_time", &self.start_time)
            .finish()
    }
}

/// `RequestContext` derefs to its `Infra`: `ctx.db`, `ctx.telemetry`,
/// `ctx.resolve_strict::<…>()` etc. resolve through the shared
/// infrastructure exactly as before the split. (Container resolution
/// methods live on `Infra`.)
impl std::ops::Deref for RequestContext {
    type Target = Infra;

    fn deref(&self) -> &Infra {
        &self.infra
    }
}

/// Whether `ip` falls inside the `network/prefix` subnet. IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`, as socket peers often arrive) compare as
/// their embedded IPv4.
fn ip_in_subnet(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    fn bits(ip: IpAddr) -> (u128, u32) {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) as u128, 32),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => (u32::from(v4) as u128, 32),
                None => (u128::from(v6), 128),
            },
        }
    }
    let (ip_val, ip_bits) = bits(ip);
    let (net_val, net_bits) = bits(network);
    if ip_bits != net_bits || u32::from(prefix) > ip_bits {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let shift = ip_bits - prefix as u32;
    (ip_val >> shift) == (net_val >> shift)
}

impl RequestContext {
    /// Mutable access to the shared infrastructure, cloning the `Arc` first
    /// if it is currently shared (`Arc::make_mut`). Prefer building the
    /// desired `Infra` up front (router/test setup) over mutating per request.
    pub fn infra_mut(&mut self) -> &mut Infra {
        Arc::make_mut(&mut self.infra)
    }

    pub fn new() -> Self {
        Self {
            infra: Arc::new(Infra::default()),
            req: Request::new(),
            params: HashMap::new(),
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080),
            trusted_proxies: Vec::new(),
            session_cookie_name: "GSESSION_ID".to_string(),
            session_store: None,
            headers: HashMap::new(),
            claims: None,
            query: HashMap::new(),
            session: None,
            form: FormData::new(),
            raw_body: UntrustedBytes::default(),
            content_type: None,
            cookies: Arc::new(Mutex::new(CookieJar::new(None, String::new()))),
            start_time: std::time::Instant::now(),
        }
    }

    /// Get the first value of a header (case-insensitive lookup).
    /// The value is still raw network input — encode/parse it before use
    /// (see SKILL.md §1).
    pub fn header(&self, key: &str) -> Option<&UntrustedString> {
        self.headers.get(&key.to_lowercase()).and_then(|v| v.first())
    }

    /// Get all values associated with a header
    pub fn header_all(&self, key: &str) -> Option<&[UntrustedString]> {
        self.headers.get(&key.to_lowercase()).map(|v| v.as_slice())
    }

    /// Get the first value of a query parameter
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .get(key)
            .and_then(|v| v.first().map(|s| s.as_str()))
    }

    /// Get all values associated with a query parameter
    pub fn query_all(&self, key: &str) -> Option<&[UntrustedString]> {
        self.query.get(key).map(|v| v.as_slice())
    }

    /// Get a dynamic route path parameter (e.g., /user/:id)
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(|s| s.as_str())
    }

    /// The remainder captured by a trailing catch-all route (`/**` or `:*`):
    pub fn catch_all(&self) -> Option<&str> {
        self.params
            .get(crate::routing::CATCH_ALL_PARAM)
            .map(|s| s.as_str())
    }

    /// [`catch_all`](Self::catch_all) split into segments: `"/a/b"` remainder
    /// `"a/b"` → `["a", "b"]`; an empty remainder (or no catch-all) → `[]`.
    pub fn catch_all_segments(&self) -> Vec<&str> {
        match self.catch_all() {
            Some(rest) if !rest.is_empty() => rest.split('/').collect(),
            _ => Vec::new(),
        }
    }

    /// Whether the immediate peer is a configured trusted proxy
    /// (`Router::trusted_proxies` / `GRIT_TRUSTED_PROXIES`). Only trusted
    /// peers may supply forwarded client identity.
    pub fn is_trusted_proxy(&self) -> bool {
        let peer = self.peer_addr.ip();
        self.trusted_proxies
            .iter()
            .any(|(net, prefix)| ip_in_subnet(peer, *net, *prefix))
    }

    /// Resolves the client IP for rate limiting, blacklists and audit logs.
    ///
    /// `X-Forwarded-For` is client-controlled text unless the immediate
    /// peer is a trusted proxy, so it is honored **only** when
    /// [`is_trusted_proxy`](Self::is_trusted_proxy) — and only when its
    /// first hop actually parses as an IP. In every other case the
    /// verified socket peer is the identity. Behind a TLS-terminating
    /// proxy, configure `trusted_proxies` with that proxy's addresses;
    /// a directly exposed app needs no configuration and cannot be spoofed
    /// by a forged header.
    pub fn resolve_client_ip(&self) -> String {
        if self.is_trusted_proxy() {
            if let Some(values) = self.req.headers.get("x-forwarded-for") {
                if let Some(forwarded_header) = values.first() {
                    // X-Forwarded-For can look like: "203.0.113.195, 70.41.3.18, 150.172.238.178"
                    // The very first value on the left is the actual client identity.
                    if let Some(real_ip) = forwarded_header.as_str().split(',').next() {
                        if let Ok(parsed) = real_ip.trim().parse::<IpAddr>() {
                            return parsed.to_string();
                        }
                    }
                }
            }
        }

        // The verified physical socket connection IP (port dropped so the
        // identity tracks the host computer, not the ephemeral port).
        self.peer_addr.ip().to_string()
    }

    pub fn start_session(store: &SessionStore) -> Arc<Mutex<Session>> {
        let (ptr, _) = store.get_or_create(None);
        ptr
    }

    /// Returns true if the user's browser sent a session cookie but it was
    /// rejected or evicted by the framework because it expired on the server.
    pub fn is_session_expired(&self) -> bool {
        // If the browser sent a cookie header, but the AuthMiddleware stripped
        // it out and left the active context session empty, it means the session expired!
        let had_cookie = self
            .req
            .header("cookie")
            .map(|val| val.iter().any(|v| v.as_str().contains("GSESSION_ID")))
            .unwrap_or(false);

        had_cookie && self.session.is_none()
    }

    /// Parses the raw byte request body as JSON.
    ///
    /// The body measured in bytes arrives as [`UntrustedBytes`]; the parsed
    /// value is wrapped in [`UntrustedJson`] — structured, but still
    /// attacker-controlled. It derefs to `serde_json::Value` and
    /// `into_value()` is there for callers who know what they are doing;
    /// for handler input prefer the sanitizing `json::<T>()` path (§2).
    pub async fn json_body(&self) -> Option<UntrustedJson> {
        let body_str = match str::from_utf8(&self.raw_body) {
            Ok(s) => s,
            Err(_) => return None,
        };

        serde_json::from_str(body_str).ok().map(UntrustedJson::new)
    }

    /// Deserializes JSON request body and automatically executes in-place payload sanitization.
    pub async fn json<T>(&self) -> Result<T, ShieldError>
    where
        T: serde::de::DeserializeOwned + GritSanitizable,
    {
        let content_type = self
            .content_type
            .as_ref()
            .map(|c| c.as_str())
            .unwrap_or("");
        if !content_type.starts_with("application/json") {
            return Err(ShieldError::BadRequest(
                "Content-Type must be application/json".to_string(),
            ));
        }

        // Serde Deserialization
        let mut payload: T = serde_json::from_slice(&self.raw_body)
            .map_err(|e| ShieldError::BadRequest(format!("Failed to parse JSON body: {}", e)))?;

        // Active Defense Payload Sanitization
        payload.sanitize();

        Ok(payload)
    }

    /// Optional helper for developers using the `validator` crate.
    /// Deserializes -> Sanitizes in-place -> Validates structural rules.
    #[cfg(feature = "validator")]
    pub async fn validated_json<T>(&self) -> Result<T, ShieldError>
    where
        T: serde::de::DeserializeOwned + GritSanitizable + validator::Validate,
    {
        let payload = self.json::<T>().await?;

        // Validator after sanitization
        payload
            .validate()
            .map_err(|e| ShieldError::BadRequest(format!("Payload validation failed: {}", e)))?;

        Ok(payload)
    }

    /// Zero-boilerplate helper to read a standard, unsigned cookie
    pub fn get_cookie(&self, name: &str) -> Option<String> {
        self.cookies.lock().ok()?.get(name).cloned()
    }

    /// Handles the Mutex lock internally and yields an immediate Option<String>.
    pub fn get_signed_cookie(&self, name: &str) -> Option<String> {
        // Lock the internal mutex safelIf it fails, return None.
        let jar = self.cookies.lock().ok()?;
        // Call the inner CookieJar method
        jar.get_signed(name)
    }

    /// Premium helper to inject or update a cookie directly without manual locking
    pub fn set_cookie(&self, cookie: Cookie) {
        if let Ok(mut jar) = self.cookies.lock() {
            jar.add(cookie);
        }
    }

    /// Premium helper to inject a secure, cryptographically signed cookie
    pub fn set_signed_cookie(&self, cookie: Cookie) {
        if let Ok(mut jar) = self.cookies.lock() {
            jar.add_signed(cookie);
        }
    }

    /// Premium helper to instruct the browser to instantly shred a cookie
    pub fn remove_cookie(&self, name: &str) {
        if let Ok(mut jar) = self.cookies.lock() {
            jar.remove(name);
        }
    }

    /// Write a key-value attribute directly into the active session instance
    pub fn set_session_data(&self, key: &str, value: &str) {
        match &self.session {
            Some(session_arc) => match session_arc.lock() {
                Ok(mut session) => {
                    session.data.insert(key.to_string(), value.to_string());
                    println!(
                        "[SESSION] Set key '{}' = '{}' in session {}",
                        key, value, session.id
                    );
                }
                Err(e) => {
                    error!("[SESSION ERROR] Failed to lock session for write: {}", e);
                }
            },
            None => {
                error!(
                    "[SESSION ERROR] Cannot set session data: session is None\
                     This usually means the middleware didn't initialize it properly."
                );
            }
        }
    }

    pub fn get_session_data(&self, key: &str) -> Option<String> {
        let session_arc = self.session.as_ref()?;
        match session_arc.lock() {
            Ok(session) => {
                let value = session.data.get(key).cloned();
                if value.is_some() {
                    debug!("[SESSION] Read key '{}' from session", key);
                } else {
                    debug!("[SESSION] Key '{}' not found in session", key);
                }
                value
            }
            Err(e) => {
                error!("[SESSION ERROR] Failed to lock session for read: {}", e);
                None
            }
        }
    }

    pub fn get_user_id(&self) -> Option<String> {
        debug!("[AUTH] Attempting to get ID");
        // Try session, then JWT claims
        if let Some(session) = &self.session {
            if let Ok(s) = session.lock() {
                if let Some(uid) = s.data.get("user_id") {
                    return Some(uid.clone());
                }
            }
        }
        if let Some(claims) = &self.claims {
            return Some(claims.sub.clone());
        }
        None
    }

    /// The store that owns this request's session: the one an auth layer
    /// recorded on the context, or the shared global store as fallback.
    fn session_store_ref(&self) -> Arc<SessionStore> {
        self.session_store
            .clone()
            .unwrap_or_else(|| crate::middleware::auth::get_session_store().clone())
    }

    /// Rotates the session id (session-fixation defense): the old id is
    /// evicted from the store, the same session object continues under a
    /// fresh id, and the replacement is sent as a signed cookie under
    /// `session_cookie_name`. Call after any privilege change (login,
    /// role elevation). Returns the new session id, or `None` when this
    /// request has no session.
    pub fn rotate_session(&self) -> Option<String> {
        let session_arc = self.session.as_ref()?;
        let store = self.session_store_ref();

        let old_id = {
            let guard = session_arc.lock().ok()?;
            guard.id.clone()
        };
        let new_id = uuid::Uuid::new_v4().to_string();
        store.sessions.remove(&old_id);
        {
            let mut guard = session_arc.lock().ok()?;
            guard.id = new_id.clone();
        }
        store.sessions.insert(new_id.clone(), session_arc.clone());

        let cookie = Cookie::new(&self.session_cookie_name, &new_id)
            .set_secure(crate::core::env::cookies_secure())
            .set_same_site(SameSite::Lax);
        self.set_signed_cookie(cookie);
        debug!("[AUTH] Session rotated: {} -> {}", old_id, new_id);
        Some(new_id)
    }

    /// Ends the login for this request: evicts the session from its store,
    /// drops the authenticated identity and CSRF token from the session
    /// object, and stages a tombstone cookie. Prefer this over hand-rolled
    /// `/logout` cleanup in handlers.
    pub fn logout(&self) {
        if let Some(session_arc) = &self.session {
            let store = self.session_store_ref();
            if let Ok(mut guard) = session_arc.lock() {
                let old_id = guard.id.clone();
                guard.user_id = None;
                guard.data.remove("user_id");
                guard.data.remove("csrf_token");
                store.sessions.remove(&old_id);
                debug!("[AUTH] Logged out; session {} evicted", old_id);
            }
        }
        self.remove_cookie(&self.session_cookie_name);
    }

    /// Explicitly tag the session as authenticated to a specific User Entity ID.
    ///
    /// On success the session id is rotated (fixation defense: any id a
    /// client/attacker planted before login stops resolving) and the CSRF
    /// token is regenerated, so pre-login form tokens do not survive.
    pub fn login_user_id(&self, user_id: &str) {
        debug!("[AUTH] Attempting to login user: {}", user_id);
        debug!("[DEBUG] ctx.session is: {:?}", self.session.is_some());

        match &self.session {
            Some(session_arc) => {
                match session_arc.lock() {
                    Ok(mut session) => {
                        // Set in both places for redundancy
                        session.user_id = Some(user_id.to_string());
                        session
                            .data
                            .insert("user_id".to_string(), user_id.to_string());

                        debug!(
                            "[AUTH] ✓ Successfully logged in user {} to session {}",
                            user_id, session.id
                        );
                    }
                    Err(e) => {
                        error!("[AUTH ERROR] Failed to lock session during login: {}", e);
                        return;
                    }
                }

                // Fixation defense: privilege change => fresh sid + CSRF token.
                if self.rotate_session().is_some() {
                    if let Ok(mut session) = session_arc.lock() {
                        session
                            .data
                            .insert("csrf_token".to_string(), uuid::Uuid::new_v4().to_string());
                    }
                }
            }
            None => {
                error!(
                    "[AUTH ERROR] CRITICAL: Cannot login user - ctx.session is None! \
                     The middleware MUST initialize a session before handler execution."
                );
            }
        }
    }

    /// Explicitly check if the current request context belongs to a logged-in user
    pub fn is_user_authenticated(&self) -> bool {
        match &self.session {
            Some(session_arc) => match session_arc.lock() {
                Ok(session) => {
                    let has_user_id = session.user_id.is_some();
                    let has_user_data = session.data.get("user_id").is_some();

                    if has_user_id || has_user_data {
                        debug!("[AUTH] User authenticated in session {}", session.id);
                        return true;
                    }

                    debug!("[AUTH] Session {} has no user_id", session.id);
                    false
                }
                Err(e) => {
                    error!("[AUTH ERROR] Failed to lock session for auth check: {}", e);
                    false
                }
            },
            None => {
                warn!("[AUTH] No session available - user is not authenticated");
                false
            }
        }
    }

    /// Extracts the cached role string natively out of Gritton's hybrid state store.
    /// Prioritizes stateful session storage, falling back seamlessly to stateless JWT claims.
    pub fn get_user_role(&self) -> Option<String> {
        // Check stateful session storage first
        if let Some(ref session_arc) = self.session {
            match session_arc.lock() {
                Ok(session) => {
                    if let Some(role) = session.data.get("role") {
                        debug!("[RBAC] Retrieved role '{}' from session", role);
                        return Some(role.clone());
                    }
                }
                Err(e) => {
                    error!("[RBAC ERROR] Failed to lock session for role check: {}", e);
                }
            }
        }

        // Stateless Fallback: Read the role field embedded inside the cryptographically validated JWT
        if let Some(ref claims) = self.claims {
            debug!("[RBAC] Retrieved role '{}' from JWT claims", claims.role);
            return Some(claims.role.clone());
        }

        warn!("[RBAC] No role found in session or claims");
        None
    }

    /// Fallback for dynamic role checking, if set in session it grants access as SuperAdmin
    pub fn has_super_admin_role(&self, user_role: &str, target_role: &str) -> bool {
        match (user_role, target_role) {
            ("SuperAdmin", _) => true, // Global framework override
            _ => false,
        }
    }

    /// Non-blocking check evaluating security roles using hierarchical permissions
    /// Checks for Admin => Operator => Auditor fixed hierarchy
    pub fn has_fixed_role(&self, target_role: &str) -> bool {
        match self.get_user_role() {
            Some(role) => {
                // If an exact match is found, allow entry immediately
                if role == target_role {
                    println!("[RBAC] Role '{}' matches target '{}'", role, target_role);
                    return true;
                }

                // Hierarchical authorization structure bypass rules
                let allowed = match (role.as_str(), target_role) {
                    ("Admin", _) => true, // Admins bypass all lower operational barriers
                    ("Operator", "Admin") => false,
                    ("Operator", _) => true, // Operators access standard and low tier pathways
                    ("Auditor", "Auditor") => true,
                    _ => false,
                };

                if allowed {
                    println!(
                        "[RBAC] Role '{}' is permitted access to '{}'",
                        role, target_role
                    );
                } else {
                    println!(
                        "[RBAC] Role '{}' is DENIED access to '{}'",
                        role, target_role
                    );
                }

                allowed
            }
            None => {
                println!("[RBAC] No role found - access to '{}' denied", target_role);
                false
            }
        }
    }

    /// Dynamic recursive tree climber to check if a user role inherits the target role
    fn check_inheritance(&self, current_role: &str, target_role: &str) -> bool {
        trace!(
            "[RBAC TREE] Checking if '{}' inherits '{}'",
            current_role,
            target_role
        );

        if current_role == target_role {
            trace!(
                "[RBAC TREE] ✓ Direct match: '{}' == '{}'",
                current_role,
                target_role
            );
            return true;
        }

        // Search the map stored natively inside the request context
        if let Some(children) = self.role_inheritance.get(current_role) {
            trace!(
                "[RBAC TREE] Found {} children for role '{}'",
                children.len(),
                current_role
            );

            for child in children {
                if child == target_role {
                    trace!("[RBAC TREE] ✓ Found direct child match: '{}'", child);
                    return true;
                }

                if self.check_inheritance(child, target_role) {
                    trace!("[RBAC TREE] ✓ Found inherited match through '{}'", child);
                    return true;
                }
            }
        }

        trace!(
            "[RBAC TREE] ✗ No inheritance path from '{}' to '{}'",
            current_role,
            target_role
        );
        false
    }

    /// Evaluates BOTH Dynamic Graph Trees AND Fixed SuperAdmin role
    /// Prioritizes runtime user-defined inheritance graphs first, falling back to core system rules.
    pub fn has_role(&self, target_role: &str) -> bool {
        let user_role = match self.get_user_role() {
            Some(role) => role,
            None => return false, // No role found in session/JWT -> Denied immediately
        };

        // Direct Match Check
        if user_role == target_role {
            return true;
        }

        // Dynamic Tree Inheritance Check
        if self.check_inheritance(&user_role, target_role) {
            return true;
        }

        // Strict Fixed Fallback to SuperAdmin role
        if self.has_super_admin_role(&user_role, target_role) {
            return true;
        }

        false
    }

    /// Checks if the user has the required role, and if not, returns a Forbidden error
    pub fn require_role(&self, target_role: &str) -> ShieldResult<()> {
        if self.has_role(target_role) {
            debug!("[RBAC] ✓ Role check passed for target '{}'", target_role);
            Ok(())
        } else {
            warn!(
                "[SECURITY EXCEPTION] Inline unified RBAC guard tripped: \
                 Missing role '{}'",
                target_role
            );
            Err(ShieldError::Forbidden)
        }
    }

    /// Generates or retrieves an existing CSRF token for the active session context.
    /// If a session exists but lacks a token, it initializes one on-the-fly dynamically.
    pub fn get_csrf_token(&self) -> String {
        if let Some(ref session_arc) = self.session {
            match session_arc.lock() {
                Ok(mut session) => {
                    // If it exists, return it immediately
                    if let Some(token) = session.data.get("csrf_token") {
                        debug!(
                            "[CSRF] Retrieved existing token from session {}",
                            session.id
                        );
                        return token.clone();
                    }

                    // If the session exists but lacks a token, mint it right now!
                    let fresh_token = uuid::Uuid::new_v4().to_string();
                    session
                        .data
                        .insert("csrf_token".to_string(), fresh_token.clone());

                    debug!(
                        "[CSRF KERNEL] Lazy-initialized token on first context read: {}",
                        fresh_token
                    );
                    return fresh_token;
                }
                Err(e) => {
                    error!("[CSRF ERROR] Failed to lock session: {}", e);
                    return String::new();
                }
            }
        }

        // Fallback catch if no session is mounted at all
        error!("[CSRF ERROR] No session available for CSRF token generation");
        String::new()
    }

    /// Safely extracts and decodes a query parameter value by key.
    /// Converts hex escape sequences (like %20) back into clean UTF-8 text.
    pub fn get_query_param_decoded(&self, key: &str) -> Option<String> {
        let raw_val = self.query.get(key)?.first()?.as_str();

        let mut decoded = String::new();
        let mut chars = raw_val.chars();

        while let Some(ch) = chars.next() {
            if ch == '%' {
                // Read the next two characters representing hex digits
                let mut hex = String::new();
                if let Some(h1) = chars.next() {
                    hex.push(h1);
                }
                if let Some(h2) = chars.next() {
                    hex.push(h2);
                }

                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    decoded.push(byte as char);
                }
            } else if ch == '+' {
                decoded.push(' '); // Form encoding variant fallback
            } else {
                decoded.push(ch);
            }
        }

        Some(decoded)
    }
}
