//! OpenAPI/Swagger surface (`swagger` feature, alias `openapi`): spec
//! generation and router registration. This module previously had no test
//! coverage at all — only compilation under the feature. These tests pin
//! that enabling the feature actually produces a spec and mounts its routes.

use gritton::http::request::{HttpMethod, Request};
use gritton::openapi::spec::generate_openapi_spec;
use gritton::routing::{RequestContext, Router, RoutingResult};
use std::collections::HashMap;

#[test]
fn generated_spec_is_a_valid_openapi_document() {
    let spec = generate_openapi_spec();

    assert_eq!(spec.openapi, "3.0.0");
    assert!(!spec.info.title.is_empty(), "spec must carry an info title");

    let json = serde_json::to_string(&spec).unwrap();
    assert!(
        json.contains("\"openapi\":\"3.0.0\""),
        "serialized spec must carry the version field: {json}"
    );
    assert!(json.contains("\"paths\""), "serialized spec must carry paths: {json}");
}

#[test]
fn swagger_routes_are_registered_on_a_fresh_router() {
    let router = Router::new();

    for path in ["/admin/docs", "/admin/docs/openapi.json"] {
        assert!(
            matches!(router.match_route(&HttpMethod::GET, path), RoutingResult::Found(..)),
            "{path} must be registered when the swagger feature is enabled"
        );
    }

    let RoutingResult::Found(handler, _, _) =
        router.match_route(&HttpMethod::GET, "/admin/docs/openapi.json")
    else {
        panic!("openapi.json route must resolve");
    };

    let mut ctx = RequestContext::new();
    ctx.req = Request::fill(
        HttpMethod::GET,
        "/admin/docs/openapi.json".to_string(),
        "http://127.0.0.1:8080".to_string(),
        HashMap::new(),
        vec![],
        HashMap::new(),
    );

    let response = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(handler.call(ctx));

    assert_eq!(response.status, 200);
    let body = response.body.as_str().expect("openapi.json handler must return JSON");
    assert!(body.contains("3.0.0"), "spec body must carry the version: {body}");
}
