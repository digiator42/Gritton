// src/middleware/mod.rs
pub mod auth;
pub mod cors;
pub mod ip_blacklist;
pub mod rate_limit;
pub mod utils;

// Re-export utils items
pub use utils::{AfterRequestHook, Middleware, MiddlewareResult, MiddlewareState};

// Re-export middleware implementations
pub use auth::AuthMiddleware;
pub use cors::CorsMiddleware;
pub use ip_blacklist::IPBlacklistMiddleware;
pub use rate_limit::RateLimitMiddleware;
