pub mod connection;
pub mod cookie;
pub mod form;
pub mod request;
pub mod response;
pub mod server;
pub mod sse;
pub mod static_file;

// Re-exports
pub use cookie::{Cookie, SameSite};
pub use request::{HttpMethod, Request};
pub use response::{IntoResponseBody, Response, ResponseBody};
pub use form::FormData;
pub use connection::handle_connection;
pub use server::ignite;
pub use sse::{SseStream, DEFAULT_KEEP_ALIVE};
