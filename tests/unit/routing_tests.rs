use gritton::futures::future::FutureExt;
use gritton::http::request::{HttpMethod, Request};
use gritton::http::response::Response;
use gritton::routing::{RequestContext, Router, RoutingResult};
use gritton::security::xss::Sanitizer;
use std::collections::HashMap;

// Define a Mock Handler for a route
async fn handle_checkout(_ctx: RequestContext) -> Response {
    Response::ok(Sanitizer::trust("Checkout Complete"))
}

// ==============================================================================
// TEST 1: CORE ROUTE MATCHING AND CLOSURE DISPATCHING
// ==============================================================================
#[test]
fn test_router_registration_and_matching() {
    let router = Router::new().route((
        "/api/v1/checkout",
        HttpMethod::POST,
        move |ctx: RequestContext| async move { handle_checkout(ctx).await }.boxed(),
    ));

    // Simulate an incoming raw request context
    let request = Request::fill(
        HttpMethod::POST,
        "/api/v1/checkout".to_string(),
        "http://127.0.0.1:8080".to_string(),
        HashMap::new(),
        vec![],
        HashMap::new(),
    );

    let mut ctx = RequestContext::new();
    ctx.req = request;

    // Look up the handler in your trie
    let matched_route = router.match_route(&HttpMethod::POST, "/api/v1/checkout");

    // Assert using structural match instead of .is_some()
    assert!(
        matches!(matched_route, RoutingResult::Found(_, _, _)),
        "Router failed to match explicit static path"
    );
}

// ==============================================================================
// TEST 2: CORE TRIE ROUTING MATCH & DISPATCH EXTRACTION WITH DYNAMIC PARAMS
// ==============================================================================
#[test]
fn test_router_registration_matching_and_params() {
    // Instantiate a clean router state with a dynamic parameter segment (e.g., :id)
    let router = Router::new().route((
        "/api/v1/orders/:id/checkout",
        HttpMethod::POST,
        move |_ctx: RequestContext| {
            async move { Response::ok(Sanitizer::trust("Checkout Complete")) }.boxed()
        },
    ));

    // Build the incoming Request signatures
    let method = HttpMethod::POST;
    let path = "/api/v1/orders/ORD-99211/checkout".to_string();

    // Execute match_route using references exactly as your router expects
    let match_result = router.match_route(&method, &path);

    // Assert and unpack the structural variants
    match match_result {
        RoutingResult::Found(handler, required_role, dynamic_params) => {
            // Verify dynamic URL parameters were correctly parsed out of the path by your Trie
            assert!(
                dynamic_params.contains_key("id"),
                "Trie matching failed to parse the dynamic placeholder parameter ':id'"
            );
            assert_eq!(dynamic_params.get("id").unwrap().as_str(), "ORD-99211");

            // Verify role extraction if any
            assert!(required_role.is_none());

            // Build context and execute the handler reference to verify call stability
            let request = Request::fill(
                method,
                path,
                "http://127.0.0.1:8080".to_string(),
                HashMap::new(),
                vec![],
                HashMap::new(), // Request uses empty query params
            );

            let mut ctx = RequestContext::new();
            ctx.req = request;
            ctx.params = dynamic_params; // Set params on context instead

            // Execute the boxed future out of your trait object handler
            let handler_fut = handler.call(ctx);

            let response = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(handler_fut);

            assert_eq!(response.status, 200);
        }
        RoutingResult::MethodNotAllowed => {
            panic!("Router matching returned unexpected MethodNotAllowed variant")
        }
        RoutingResult::NotFound => {
            panic!("Router matching failed to locate the registered dynamic path")
        }
    }
}

// === moved from src/routing/matcher.rs (public PathPattern/MethodMatcher) ===
mod matcher {
    use gritton::http::request::HttpMethod;
    use gritton::routing::matcher::{MethodMatcher, PathPattern};


    #[test]
    fn exact_and_root_patterns() {
        assert!(PathPattern::new("/").matches("/"));
        assert!(!PathPattern::new("/").matches("/users"));
        assert!(PathPattern::new("/users").matches("/users/"));
        assert!(!PathPattern::new("/users").matches("/users/42"));
    }

    #[test]
    fn single_segment_wildcards() {
        assert!(PathPattern::new("/files/*").matches("/files/logo.png"));
        assert!(!PathPattern::new("/files/*").matches("/files/a/b"));
        assert!(PathPattern::new("/users/:id").matches("/users/42"));
        assert!(!PathPattern::new("/users/:id").matches("/users/42/posts"));
    }

    #[test]
    fn catch_all_patterns() {
        assert!(PathPattern::new("/api/**").matches("/api"));
        assert!(PathPattern::new("/api/**").matches("/api/users"));
        assert!(PathPattern::new("/api/**").matches("/api/users/42"));
        assert!(!PathPattern::new("/api/**").matches("/apix"));
        assert!(PathPattern::new("/api/:*").matches("/api/users"));
    }

    #[test]
    fn non_trailing_double_star_is_literal() {
        assert!(PathPattern::new("/a/**/b").matches("/a/**/b"));
        assert!(!PathPattern::new("/a/**/b").matches("/a/x/b"));
    }

    #[test]
    fn method_matcher_respects_constraints() {
        assert!(MethodMatcher::Any.matches(&HttpMethod::GET));
        assert!(MethodMatcher::Only(HttpMethod::POST).matches(&HttpMethod::POST));
        assert!(!MethodMatcher::Only(HttpMethod::POST).matches(&HttpMethod::GET));
        assert!(
            MethodMatcher::AnyOf(vec![HttpMethod::GET, HttpMethod::HEAD])
                .matches(&HttpMethod::HEAD)
        );
        assert!(!MethodMatcher::AnyOf(vec![]).matches(&HttpMethod::GET));
    }
}
