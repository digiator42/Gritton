use crate::{
    core::{get_env, initialize_env, LogLevel},
    http::ignite,
    middleware::Middleware,
    routing::Router,
    security::filter_chain::SecurityFilterChain,
};
#[cfg(feature = "orm")]
use sea_orm::DatabaseConnection;
#[cfg(feature = "orm")]
use std::sync::Arc;

/// The main entry point for Gritton applications.
/// Provides a clean, fluent API for configuring and launching the framework.
#[derive(Default)]
pub struct Gritton {
    router: Option<Router>,
    host: String,
    port: String,
    log_level: Option<LogLevel>,
    #[cfg(feature = "orm")]
    db: Option<Arc<DatabaseConnection>>,
    middlewares: Vec<Box<dyn Middleware>>,
    security_chains: Vec<SecurityFilterChain>,
}

impl Gritton {
    /// Create a new Gritton instance with default settings
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the Gritton configuration (loads .env and applies defaults)
    pub fn build() -> Self {
        let mut shield = Self::new();

        // Load .env file if it exists
        initialize_env();

        // Read host and port from environment if available
        let host = get_env("HOST", "127.0.0.1");
        let port = get_env("PORT", "8080");

        shield.host = host;
        shield.port = port;

        // Read log level from environment if available
        if let Some(level) = LogLevel::from_str(&get_env("GRIT_LOG", "")) {
            shield.log_level = Some(level);
        }

        shield
    }

    /// Set the host address
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Set the port
    pub fn port(mut self, port: impl Into<String>) -> Self {
        self.port = port.into();
        self
    }

    /// Set the log level
    pub fn log_level(mut self, level: LogLevel) -> Self {
        self.log_level = Some(level);
        self
    }

    /// Mount a database connection
    #[cfg(feature = "orm")]
    pub fn mount_db(mut self, db: Arc<DatabaseConnection>) -> Self {
        self.db = Some(db);
        self
    }

    /// Add a middleware to the pipeline
    pub fn add_middleware(mut self, middleware: impl Middleware + 'static) -> Self {
        self.middlewares.push(Box::new(middleware));
        self
    }

    /// Add a Spring-style security filter chain.
    pub fn add_security_chain(mut self, chain: SecurityFilterChain) -> Self {
        self.security_chains.push(chain);
        self
    }

    /// Use a custom router instead of the default. Settings collected on
    /// this builder (`mount_db`, `add_middleware`, `log_level`,
    /// `add_security_chain`) are still applied on top of it at launch —
    /// see `merge_into`.
    pub fn router(mut self, router: Router) -> Self {
        self.router = Some(router);
        self
    }

    /// Configure with default settings and launch
    pub fn launch(self) {
        self.launch_with_defaults("127.0.0.1", "8080")
    }

    /// Configure with custom host and port and launch
    pub fn launch_with(self, host: &str, port: &str) {
        self.launch_with_defaults(host, port)
    }

    /// Applies everything collected on this builder onto `router` (custom
    /// or default): log level, database (overrides the router's if set),
    /// middlewares and security chains appended after the router's own.
    /// Previously these were silently dropped when a custom router was
    /// supplied via `.router(..)`.
    fn merge_into(mut self, mut router: Router) -> Router {
        if let Some(level) = self.log_level {
            router = router.mount_logger(level);
        }
        #[cfg(feature = "orm")]
        if let Some(db) = self.db.take() {
            router = router.mount_db(db);
        }
        for mw in self.middlewares.drain(..) {
            router = router.add_middleware(mw);
        }
        for chain in self.security_chains.drain(..) {
            router = router.add_security_chain(chain);
        }
        router
    }

    fn launch_with_defaults(self, host: &str, port: &str) {
        let final_host = if self.host.is_empty() {
            host.to_string()
        } else {
            self.host.clone()
        };
        let final_port = if self.port.is_empty() {
            port.to_string()
        } else {
            self.port.clone()
        };

        // Build router: custom-supplied or default, with builder settings
        // merged on top either way.
        let mut this = self;
        let base_router = this.router.take().unwrap_or_else(Router::new);
        let router = this.merge_into(base_router);
        let (final_host, final_port) = (final_host.as_str(), final_port.as_str());

        // Launch using the framework's runtime
        if let Ok(_handle) = tokio::runtime::Handle::try_current() {
            // Runtime already exists (e.g., from #[launch] macro)
            // Use the existing runtime
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    ignite(final_host, final_port, router).await;
                });
            });
        } else {
            // No runtime exists – create one
            let runtime = tokio::runtime::Runtime::new().expect("Failed to create Tokio runtime");
            runtime.block_on(async {
                ignite(final_host, final_port, router).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::IPBlacklistMiddleware;

    #[test]
    fn builder_settings_merge_onto_supplied_router() {
        // Regression: with a custom router, mount_db/add_middleware/
        // log_level used to be silently dropped at launch.
        let supplied = Router::new();
        let before = supplied.middlewares.len();

        let shield = Gritton::default()
            .log_level(LogLevel::Debug)
            .add_middleware(IPBlacklistMiddleware::new(vec![]));
        let merged = shield.merge_into(supplied);

        // IP blacklist middleware merged in; log_level took effect via
        // mount_logger (enables lifecycle logs, adds no middleware).
        assert_eq!(merged.middlewares.len(), before + 1);
        assert!(merged.enable_lifecycle_logs);
    }

    #[test]
    fn merge_onto_default_router_matches() {
        // Baseline-relative: feature-gated route registration (e.g. admin)
        // may add middlewares to a fresh Router, so compare against its count.
        let before = Router::new().middlewares.len();
        let shield = Gritton::default().add_middleware(IPBlacklistMiddleware::new(vec![]));
        let merged = shield.merge_into(Router::new());
        assert_eq!(merged.middlewares.len(), before + 1);
    }
}
