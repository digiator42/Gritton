use crate::http::request::HttpMethod;
use crate::http::response::Response;
use crate::middleware::{Middleware, MiddlewareResult};
use crate::routing::RequestContext;
use crate::security::xss::UntrustedString;
use async_trait::async_trait;

pub struct CorsMiddleware {
    allowed_origins: Vec<String>,
}

impl CorsMiddleware {
    /// Accept an array or vector of strings during initialization
    pub fn new(origins: Vec<String>) -> Self {
        Self {
            allowed_origins: origins,
        }
    }
}

#[async_trait]
impl Middleware for CorsMiddleware {
    async fn on_request(&self, ctx: &mut RequestContext) -> MiddlewareResult {
        // Extract the origin the browser is currently calling from
        // headers may store multiple values; take the first origin if present
        let inbound_origin = ctx
            .req
            .headers
            .get("origin")
            .and_then(|vals| vals.first().map(|v| v.as_str().to_string()))
            .unwrap_or_default();

        // Determine the target match. If the domain is whitelisted, echo it!
        // Otherwise, fallback to your primary origin safely.
        let dynamic_origin = if self.allowed_origins.iter().any(|o| o == &inbound_origin) {
            inbound_origin
        } else {
            self.allowed_origins
                .first()
                .cloned()
                .unwrap_or_else(|| "http://localhost:3000".to_string())
        };

        // Handle preflight checks. Only a real OPTIONS is a preflight —
        // UNKNOWN (TRACE, CONNECT, anything unrecognized) must fall through
        // to routing and answer 405, not a 200 "Preflight Allowed".
        if ctx.req.method == HttpMethod::OPTIONS {
            let mut res = Response::ok("Preflight Allowed");

            res.headers.push((
                "Access-Control-Allow-Origin".to_string(),
                dynamic_origin.clone(),
            ));
            res.headers.push((
                "Access-Control-Allow-Methods".to_string(),
                "POST, GET, OPTIONS, PUT, PATCH, DELETE".to_string(),
            ));
            res.headers.push((
                "Access-Control-Allow-Headers".to_string(),
                "Content-Type, Authorization".to_string(),
            ));
            res.headers
                .push(("Access-Control-Max-Age".to_string(), "86400".to_string()));

            return MiddlewareResult::Error(res);
        }

        // Handle standard operations
        ctx.headers.insert(
            "Access-Control-Allow-Origin".to_string(),
            vec![UntrustedString::new(dynamic_origin.clone())],
        );
        ctx.headers.insert(
            "Access-Control-Allow-Methods".to_string(),
            vec![UntrustedString::new(
                "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string(),
            )],
        );
        ctx.headers.insert(
            "Access-Control-Allow-Headers".to_string(),
            vec![UntrustedString::new(
                "Content-Type, Authorization".to_string(),
            )],
        );

        MiddlewareResult::Next(None)
    }
}
