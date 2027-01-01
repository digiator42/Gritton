//! Phase-1 `InfraContext` split: handlers may take `InfraContext` (owned or `Arc`),
//! `AppContext`, or both; `ctx.<infra-field>` keeps working via Deref.

use gritton::deps::serde_json::json;
use gritton::deps::tokio::runtime::Runtime;
use gritton::http::request::HttpMethod;
use gritton::http::response::HttpStatus;
use gritton::prelude::*;
use gritton::routing::{IntoHandler, RoutingResult};
use std::collections::HashMap;
use std::sync::Arc;

#[get("/infra-only")]
async fn infra_only(infra: InfraContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "db": infra.db.is_some(),
            "components": infra.wire_components.len(),
        }),
    )
}

#[get("/ctx-and-infra")]
async fn ctx_and_infra(ctx: AppContext, infra: InfraContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({
            "same_db": ctx.db.is_some() == infra.db.is_some(),
            "catch_all": ctx.catch_all(),
        }),
    )
}

#[get("/arc-infra")]
async fn arc_infra(infra: Arc<InfraContext>) -> &'static str {
    if infra.db.is_some() {
        "db"
    } else {
        "no-db"
    }
}

/// Regression: a handler named exactly like its `infra` parameter must not
/// have its callee shadowed by the generated binding (found by the
/// downstream smoke test against the published macros crate).
#[get("/infra-shadow")]
async fn infra(infra: InfraContext) -> Response {
    Response::json(
        HttpStatus::Ok,
        &json!({ "db_mounted": infra.db.is_some() }),
    )
}

pub struct InfraController;

#[controller("/ctrl")]
impl InfraController {
    #[get("/only")]
    async fn only(infra: InfraContext) -> Response {
        Response::json(
            HttpStatus::Ok,
            &json!({ "components": infra.wire_components.len() }),
        )
    }
}

fn call_route(path: &str) -> String {
    let router = Router::new();
    let handler = match router.match_route(&HttpMethod::GET, path) {
        RoutingResult::Found(handler, _, _) => handler,
        _ => panic!("route {path} not found"),
    };
    let resp = Runtime::new()
        .unwrap()
        .block_on(handler.call(AppContext::new()));
    let (body, _) = resp.resolve();
    String::from_utf8_lossy(&body).into_owned()
}

#[test]
fn handler_can_take_infra_only() {
    let body = call_route("/infra-only");
    assert!(body.contains("\"db\":false"), "body: {body}");
    assert!(body.contains("\"components\":0"), "body: {body}");
}

#[test]
fn handler_can_take_ctx_and_infra_together() {
    let body = call_route("/ctx-and-infra");
    assert!(body.contains("\"same_db\":true"), "body: {body}");
    assert!(body.contains("\"catch_all\":null"), "body: {body}");
}

#[test]
fn handler_named_infra_dispatches() {
    let body = call_route("/infra-shadow");
    assert!(body.contains("\"db_mounted\":false"), "body: {body}");
}

#[test]
fn handler_can_take_arc_infra() {
    assert_eq!(call_route("/arc-infra"), "no-db");
}

#[test]
fn controller_method_can_take_infra() {
    let body = call_route("/ctrl/only");
    assert!(body.contains("\"components\":0"), "body: {body}");
}

#[test]
fn infra_fields_still_resolve_through_deref() {
    let mut ctx = AppContext::new();
    assert!(ctx.db.is_none());
    assert!(ctx.wire_resolve::<String>().is_none());

    ctx.infra_mut().role_inheritance = Arc::new(
        [("Admin".to_string(), vec!["User".to_string()])]
            .into_iter()
            .collect::<HashMap<_, _>>(),
    );
    // Read back through the deref, exactly like pre-split code.
    assert_eq!(
        ctx.role_inheritance.get("Admin").unwrap(),
        &vec!["User".to_string()]
    );
}

#[test]
fn infra_mut_clones_on_write_when_shared() {
    let a = AppContext::new();
    let mut b = a.clone();
    assert!(Arc::ptr_eq(&a.infra, &b.infra));

    b.infra_mut().role_inheritance = Arc::new(
        [("Admin".to_string(), vec!["User".to_string()])]
            .into_iter()
            .collect::<HashMap<_, _>>(),
    );
    assert!(!Arc::ptr_eq(&a.infra, &b.infra), "make_mut must unshare");
    assert!(a.role_inheritance.is_empty());
    assert!(b.role_inheritance.contains_key("Admin"));
}
