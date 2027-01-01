//! Handler showcase: every Gritton handler surface in one binary.
//!
//! Run it, then poke the routes listed at `GET /` (and see README.md for
//! copy-paste curl commands, including the MCP calls).
//!
//! Covered here:
//! - plain HTTP handlers: `()`, `(ctx)`, `(infra)`, `(ctx, infra)`,
//!   `(Arc<InfraContext>)`, `(db: Arc<ShowcaseDb>)` via DI, and `/static/**`
//! - `#[controller]` methods with the same parameter combinations
//! - `#[catch]` error handlers (404 / 405)
//! - `#[mcp_tool]` handlers: `(args)`, `(infra, args)`, `(ctx, infra, args)`,
//!   `(args, db: Arc<ShowcaseDb>)`, `(&ctx, args)` classic, and `()`
//! - `#[mcp_resource]` and `#[mcp_prompt]` handlers
//! - a `ws_handler!` WebSocket echo handler at `/ws/echo`

use gritton::catch;
use gritton::http::response::HttpStatus;
use gritton::inject;
use gritton::mcp::McpPromptMessage as PromptMessage;
use gritton::mcp_prompt;
use gritton::mcp_resource;
use gritton::mcp_tool;
use gritton::prelude::*;
use gritton::routing::AppContext;
use gritton::routing::websocket::{WsConnection, WsSink};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

// ===========================================================================
// A stand-in "database" component, registered into the global DI container
// in main() via `inject!`. Handlers that ask for `Arc<ShowcaseDb>` — HTTP
// or MCP — get this exact instance.
// ===========================================================================

pub struct ShowcaseDb {
    pub label: String,
}

impl ShowcaseDb {
    fn greeting(&self) -> String {
        format!("hello from {}", self.label)
    }
}

// ===========================================================================
// Plain HTTP handlers — pick the parameters you actually need.
// ===========================================================================

#[get("/")]
pub async fn home() -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "service": "handler showcase",
            "try": [
                "/no-args",
                "/ctx-only?name=ferris",
                "/infra-only",
                "/ctx-and-infra",
                "/arc-infra",
                "/di-db",
                "/static/hello.txt",
                "/static/nested/deep.txt",
                "/ctrl/ctx",
                "/ctrl/infra",
                "/ctrl/both",
                "/ctrl/di",
                "POST /mcp  (tools/call — see README.md)",
                "WS /ws/echo",
            ],
        }),
    )
}

/// No parameters at all.
#[get("/no-args")]
pub async fn no_args() -> &'static str {
    "no args, no problem"
}

/// Context only.
#[get("/ctx-only")]
pub async fn ctx_only(ctx: AppContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "path": ctx.req.path,
            "method": format!("{:?}", ctx.req.method),
            "name": ctx.query_param("name"),
            "catch_all": ctx.catch_all(),
        }),
    )
}

/// Infrastructure only — no request data needed.
#[get("/infra-only")]
pub async fn infra_only(infra: InfraContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "db_mounted": infra.db.is_some(),
            "wire_components": infra.wire_components.len(),
        }),
    )
}

/// Context and infrastructure together.
#[get("/ctx-and-infra")]
pub async fn ctx_and_infra(ctx: AppContext, infra: InfraContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "path": ctx.req.path,
            "same_db": ctx.db.is_some() == infra.db.is_some(),
        }),
    )
}

/// Shared `Arc<InfraContext>` instead of an owned clone.
#[get("/arc-infra")]
pub async fn arc_infra(infra: Arc<InfraContext>) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({ "db_mounted": infra.db.is_some() }),
    )
}

/// A DI component as the only parameter (resolved from the container the
/// `inject!` call in main() registered) — no ctx, no infra.
#[get("/di-db")]
pub async fn di_db(db: Arc<ShowcaseDb>) -> Response {
    Response::json(HttpStatus::Ok, &json!({ "greeting": db.greeting() }))
}

/// Catch-all static serving: the remainder arrives via `ctx.catch_all()`.
#[get("/static/**")]
pub async fn static_catch_all(ctx: AppContext) -> Response {
    match ctx.catch_all() {
        Some(rest) if !rest.is_empty() => {
            Response::static_file(&format!("static/{rest}"))
        }
        _ => Response::json(
            HttpStatus::Ok,
            &json!({
                "captured": ctx.catch_all(),
                "segments": ctx.catch_all_segments(),
                "note": "try /static/hello.txt or /static/nested/deep.txt",
            }),
        ),
    }
}

// ===========================================================================
// Controller handlers — same parameter combinations, as impl methods.
// ===========================================================================

pub struct ShowcaseController;

#[controller("/ctrl")]
impl ShowcaseController {
    #[get("/ctx")]
    pub async fn ctx_only(ctx: AppContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({ "handler": "controller ctx", "path": ctx.req.path }),
        )
    }

    #[get("/infra")]
    pub async fn infra_only(infra: InfraContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({
                "handler": "controller infra",
                "db_mounted": infra.db.is_some(),
            }),
        )
    }

    #[get("/both")]
    pub async fn both(ctx: AppContext, infra: InfraContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({
                "handler": "controller both",
                "same_db": ctx.db.is_some() == infra.db.is_some(),
            }),
        )
    }

    #[get("/di")]
    pub async fn di(db: Arc<ShowcaseDb>) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({ "handler": "controller di", "greeting": db.greeting() }),
        )
    }
}

// ===========================================================================
// Error handlers — `#[catch]` builds the whole response for a status.
// ===========================================================================

#[catch(status = 404)]
pub async fn not_found(ctx: AppContext) -> Response {
    Response::json(
        HttpStatus::NotFound,
        &json!({
            "error": "no route matched",
            "path": ctx.req.path,
            "method": format!("{:?}", ctx.req.method),
            "hint": "GET / lists the showcase routes",
        }),
    )
}

#[catch(status = 405)]
pub async fn method_not_allowed(ctx: AppContext) -> Response {
    Response::json(
        HttpStatus::MethodNotAllowed,
        &json!({
            "error": "wrong verb",
            "path": ctx.req.path,
            "method": format!("{:?}", ctx.req.method),
        }),
    )
}

// ===========================================================================
// MCP tools — each declares only the parameters it needs.
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct EchoArgs {
    pub message: String,
    #[serde(default)]
    pub times: u32,
}

/// (args) — pure computation, no context, no infrastructure.
#[mcp_tool(
    name = "echo_args_only",
    description = "Echo a message (args only)",
    schema = r#"{
        "type": "object",
        "properties": {
            "message": { "type": "string" },
            "times": { "type": "integer", "minimum": 1 }
        },
        "required": ["message"]
    }"#,
    service = "Showcase"
)]
pub async fn echo_args_only(args: EchoArgs) -> Result<Value, String> {
    Ok(json!({
        "echoed": args.message.repeat(args.times.max(1) as usize),
        "times": args.times,
    }))
}

/// (infra, args) — infrastructure without the request context.
#[mcp_tool(
    name = "infra_echo",
    description = "Echo with owned InfraContext",
    schema = r#"{
        "type": "object",
        "properties": { "message": { "type": "string" } },
        "required": ["message"]
    }"#,
    service = "Showcase"
)]
pub async fn infra_echo(infra: InfraContext, args: EchoArgs) -> Result<Value, String> {
    Ok(json!({
        "db_mounted": infra.db.is_some(),
        "echoed": args.message,
    }))
}

/// (Arc<InfraContext>, args) — the shared handle instead of an owned clone.
#[mcp_tool(
    name = "arc_infra_echo",
    description = "Echo with Arc<InfraContext>",
    schema = r#"{
        "type": "object",
        "properties": { "message": { "type": "string" } },
        "required": ["message"]
    }"#,
    service = "Showcase"
)]
pub async fn arc_infra_echo(infra: Arc<InfraContext>, args: EchoArgs) -> Result<Value, String> {
    Ok(json!({
        "db_mounted": infra.db.is_some(),
        "echoed": args.message,
    }))
}

/// (ctx, infra, args) — everything, raw Value payload.
#[mcp_tool(
    name = "ctx_infra_echo",
    description = "Echo with context, infra and raw args",
    schema = r#"{
        "type": "object",
        "properties": { "message": { "type": "string" } },
        "required": ["message"]
    }"#,
    service = "Showcase"
)]
pub async fn ctx_infra_echo(
    ctx: AppContext,
    infra: InfraContext,
    args: Value,
) -> Result<Value, String> {
    Ok(json!({
        "same_db": ctx.db.is_some() == infra.db.is_some(),
        "message": args.get("message"),
    }))
}

/// (args, db: Arc<Db>) — trailing DI, resolved from the global container.
#[mcp_tool(
    name = "db_echo",
    description = "Echo using the injected ShowcaseDb component",
    schema = r#"{
        "type": "object",
        "properties": { "message": { "type": "string" } },
        "required": ["message"]
    }"#,
    service = "Showcase"
)]
pub async fn db_echo(args: EchoArgs, db: Arc<ShowcaseDb>) -> Result<Value, String> {
    Ok(json!({
        "greeting": db.greeting(),
        "echoed": args.message,
    }))
}

/// Classic form, by reference: (&ctx, args).
#[mcp_tool(
    name = "status",
    description = "Classic (ctx, args) tool, context by reference",
    schema = r#"{ "type": "object", "properties": {} }"#,
    service = "Showcase"
)]
pub async fn status(ctx: &AppContext, _args: Value) -> Result<Value, String> {
    Ok(json!({
        "framework": "Gritton",
        "caller": ctx.claims.as_ref().map(|c| c.sub.clone()),
    }))
}

/// No parameters at all.
#[mcp_tool(
    name = "ping_no_args",
    description = "No-argument tool",
    schema = r#"{ "type": "object", "properties": {} }"#,
    service = "Showcase"
)]
pub async fn ping_no_args() -> Result<Value, String> {
    Ok(json!({ "pong": true }))
}

// ===========================================================================
// MCP resource + prompt handlers.
// ===========================================================================

#[mcp_resource(
    uri = "showcase://info",
    name = "Showcase info",
    description = "What this example demonstrates",
    mime_type = "application/json"
)]
pub async fn showcase_info() -> Result<String, String> {
    Ok(json!({
        "example": "handlers",
        "covers": ["http", "controller", "catch", "mcp tools", "mcp resource", "mcp prompt", "websocket"],
    })
    .to_string())
}

#[mcp_prompt(
    name = "greet",
    description = "Greet someone by name",
    arguments = "name!",
    descriptions = "name=Who to greet"
)]
pub async fn greet(args: Value) -> Result<Vec<PromptMessage>, String> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or("name is required")?;
    Ok(vec![PromptMessage::user(format!("Say hello to {name}"))])
}

// ===========================================================================
// WebSocket handler — fixed (msg, ctx, ws) hooks via ws_handler!.
// ===========================================================================

ws_handler!(
    EchoWs,
    message = String,
    on_message = |msg: String, _ctx: &AppContext, ws: WsSink| {
        Box::pin(async move {
            let _ = ws.send_text(format!("echo: {msg}"));
        })
    },
);

mod ws_echo {
    use super::*;
    register_ws!("/ws/echo", |stream, ctx| {
        let (conn, _sink) = WsConnection::new(EchoWs, ctx);
        conn.run(stream)
    });
}

// ===========================================================================
// Entry point
// ===========================================================================

#[launch]
async fn main() {
    // One registration, usable by HTTP DI params and MCP trailing DI alike,
    // or use declarative #[prebuilt]
    inject!(
        ShowcaseDb,
        ShowcaseDb {
            label: "showcase-db".to_string()
        }
    );

    let router = Router::new();
    Gritton::build().port("8085").router(router).launch();
}
