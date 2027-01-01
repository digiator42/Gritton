use crate::core::{get_env, init_from_env, AutoWire};
use crate::middleware::{AfterRequestHook, Middleware};
use crate::routing::infra_context::InfraContext;
use crate::routing::IntoHandler;
use crate::routing::Node;
use crate::security::errors::{default_framework_error_handler, GlobalErrorHandler};
use crate::security::filter_chain::SecurityFilterChain;
use crate::security::xss::UntrustedString;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

pub enum RoutingResult<'a> {
    Found(
        &'a dyn IntoHandler,
        Option<&'static str>,
        HashMap<String, UntrustedString>,
    ),
    MethodNotAllowed,
    NotFound,
}

pub struct Router {
    pub root: Node,
    /// App-scoped infrastructure shared with every `AppContext`
    /// (one `Arc` clone per request). Dereferenced by this struct, so
    /// `router.db` / `router.container` keep working.
    pub infra: Arc<InfraContext>,
    pub middlewares: Vec<Box<dyn Middleware>>,
    pub security_chains: Vec<SecurityFilterChain>,
    pub after_hooks: Vec<Box<dyn AfterRequestHook>>,
    pub global_error_handler: GlobalErrorHandler,
    pub role_registry: HashMap<String, &'static str>,
    pub enable_lifecycle_logs: bool,
    pub secret_key: String,
    /// Peer IPs/networks allowed to supply `X-Forwarded-For` (and similar
    /// forwarded identity). Empty by default: forwarded headers are ignored
    /// and the verified socket peer is the client identity. Set via
    /// `GRIT_TRUSTED_PROXIES` (comma-separated IPs/CIDRs) or
    /// [`Router::trusted_proxies`] when TLS/identity terminates at a proxy.
    pub trusted_proxies: Vec<(std::net::IpAddr, u8)>,
}

/// Parses one trusted-proxy entry: a bare IP (`192.168.1.1`, `::1`) or a
/// CIDR (`10.0.0.0/8`). Returns `(network, prefix_len)`; invalid entries
/// (bad IP, bad/out-of-range prefix) yield `None` and are dropped.
pub fn parse_trusted_proxy(entry: &str) -> Option<(std::net::IpAddr, u8)> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    match entry.split_once('/') {
        Some((ip, prefix)) => {
            let ip: std::net::IpAddr = ip.trim().parse().ok()?;
            let prefix: u8 = prefix.trim().parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (prefix <= max).then_some((ip, prefix))
        }
        None => {
            let ip: std::net::IpAddr = entry.parse().ok()?;
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            Some((ip, prefix))
        }
    }
}

/// Parses a comma-separated trusted-proxy list (`GRIT_TRUSTED_PROXIES`),
/// dropping entries [`parse_trusted_proxy`] rejects.
pub fn parse_trusted_proxies(spec: &str) -> Vec<(std::net::IpAddr, u8)> {
    spec.split(',').filter_map(parse_trusted_proxy).collect()
}

impl std::ops::Deref for Router {
    type Target = InfraContext;

    fn deref(&self) -> &InfraContext {
        &self.infra
    }
}

impl Router {
    /// Strict Paradigm B entry point: attaches `Arc<C>` to every request without
    /// global state and mounts only auto-routes for `C` (plus framework routes).
    pub fn with_container<C: crate::core::ioc::WireContainerComponents>(container: Arc<C>) -> Self {
        let wire_components = Arc::new(crate::core::ioc::WireContainerComponents::components(
            &container,
        ));
        let mut router = Self::with_container_filter(Some(std::any::TypeId::of::<C>()));
        router.infra_mut().container = Some(container);
        router.infra_mut().wire_components = wire_components;
        router
    }

    fn with_container_filter(filter: Option<std::any::TypeId>) -> Self {
        let enable_lifecycle_logs = init_from_env();

        AutoWire::boot_di_container();

        let secret_key = get_env("JWT_SECRET", &Uuid::new_v4().to_string());

        let mut router = Router {
            root: Node::new(),
            infra: Arc::new(InfraContext::default()),
            middlewares: Vec::new(),
            security_chains: Vec::new(),
            after_hooks: Vec::new(),
            global_error_handler: GlobalErrorHandler {
                handler: Some(default_framework_error_handler),
            },
            role_registry: HashMap::new(),
            enable_lifecycle_logs,
            secret_key,
            trusted_proxies: parse_trusted_proxies(&get_env("GRIT_TRUSTED_PROXIES", "")),
        };

        #[cfg(feature = "events")]
        router.event_bus.auto_discover();

        // Register auto routes
        router.register_auto_routes(filter);

        // Build chains declared with #[security_chain]
        router.register_security_chains();

        // Register admin routes
        #[cfg(feature = "admin")]
        router.register_admin_routes();

        // Register swagger routes
        #[cfg(feature = "swagger")]
        router.register_swagger_routes();

        // Register the MCP transport surface
        #[cfg(feature = "mcp")]
        router.register_mcp_routes();

        router
    }

    pub fn new() -> Self {
        Self::with_container_filter(None)
    }

    /// Sets the peer IPs/networks whose `X-Forwarded-For` is trusted for
    /// client-identity resolution (rate limiting, blacklists, audit logs).
    /// Entries are IPs or CIDRs (`"10.0.0.0/8"`, `"192.168.1.1"`, `"::1"`);
    /// invalid entries are dropped. Replaces the `GRIT_TRUSTED_PROXIES`
    /// environment default. Empty (the default) trusts nobody: the socket
    /// peer is the identity, so a directly exposed app cannot be spoofed
    /// via a forged header.
    pub fn trusted_proxies(
        mut self,
        proxies: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        self.trusted_proxies = proxies
            .into_iter()
            .filter_map(|p| parse_trusted_proxy(p.as_ref()))
            .collect();
        self
    }

    /// Mutable access to the shared infrastructure, cloning the `Arc` first
    /// if it is currently shared (`Arc::make_mut`). Intended for builder
    /// methods during router construction, before any request clones it.
    pub fn infra_mut(&mut self) -> &mut InfraContext {
        Arc::make_mut(&mut self.infra)
    }

    pub fn debug_dump_tree(&self) {
        println!("\n========= [ROUTER TRIE DUMP] =========");
        self.root.dump_node(0);
        println!("=====================================\n");
    }
}
