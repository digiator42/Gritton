pub mod auth;
pub mod dashboard;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod metrics_render;
pub mod models;
pub mod repositories;
pub mod shell;

pub use crate::database::repository::registry::*;
pub use auth::handlers::*;
pub use dashboard::*;
pub use shell::admin_shell;
