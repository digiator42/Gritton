use crate::core::{get_env, init_from_env, AutoWire};
use crate::middleware::{AfterRequestHook, Middleware};
use crate::routing::infra::Infra;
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
    /// App-scoped infrastructure shared with every `RequestContext`
    /// (one `Arc` clone per request). Dereferenced by this struct, so
    /// `router.db` / `router.container` keep working.
    pub infra: Arc<Infra>,
    pub middlewares: Vec<Box<dyn Middleware>>,
    pub security_chains: Vec<SecurityFilterChain>,
    pub after_hooks: Vec<Box<dyn AfterRequestHook>>,
    pub global_error_handler: GlobalErrorHandler,
    pub role_registry: HashMap<String, &'static str>,
    pub enable_lifecycle_logs: bool,
    pub secret_key: String,
}

impl std::ops::Deref for Router {
    type Target = Infra;

    fn deref(&self) -> &Infra {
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
            infra: Arc::new(Infra::default()),
            middlewares: Vec::new(),
            security_chains: Vec::new(),
            after_hooks: Vec::new(),
            global_error_handler: GlobalErrorHandler {
                handler: Some(default_framework_error_handler),
            },
            role_registry: HashMap::new(),
            enable_lifecycle_logs,
            secret_key,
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

    /// Mutable access to the shared infrastructure, cloning the `Arc` first
    /// if it is currently shared (`Arc::make_mut`). Intended for builder
    /// methods during router construction, before any request clones it.
    pub fn infra_mut(&mut self) -> &mut Infra {
        Arc::make_mut(&mut self.infra)
    }

    pub fn debug_dump_tree(&self) {
        println!("\n========= [ROUTER TRIE DUMP] =========");
        self.root.dump_node(0);
        println!("=====================================\n");
    }
}
