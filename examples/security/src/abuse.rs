use gritton::http::response::HttpStatus;
use gritton::prelude::*;
use serde_json::json;

pub struct AbuseController;

#[controller("/abuse")]
impl AbuseController {
    #[get("/ping")]
    pub async fn ping(ctx: RequestContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({
                "pong": true,
                "client_ip": ctx.resolve_client_ip(),
                "note": "rate limited by RateLimitMiddleware",
            }),
        )
    }

    #[get("/expensive")]
    pub async fn expensive(ctx: RequestContext) -> Response {
        let mut acc = 0u64;
        for n in 0..2_000_000u64 {
            acc = acc.wrapping_add(n);
        }
        Response::json(
            HttpStatus::Ok,
            &json!({ "computed": acc, "client_ip": ctx.resolve_client_ip() }),
        )
    }

    // X-Forwarded-For is honored only from trusted-proxy peers
    // (`GRIT_TRUSTED_PROXIES` / `Router::trusted_proxies`); with none
    // configured, `resolved_ip` stays the socket peer. Both middleware
    // layers share `resolve_client_ip()`.
    #[get("/whoami")]
    pub async fn whoami(ctx: RequestContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({
                "resolved_ip": ctx.resolve_client_ip(),
                "forwarded_for": ctx.header("x-forwarded-for").map(|v| v.as_str()),
            }),
        )
    }
}
