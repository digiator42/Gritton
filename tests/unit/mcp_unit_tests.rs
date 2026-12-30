//! Public-API tests relocated from the `#[cfg(test)]` modules in `src/mcp/`.
//!
//! These only touch `pub` items, so they live here as black-box integration
//! tests (the idiomatic split: white-box unit tests stay inline in `src/`,
//! public-behaviour tests go to `tests/`). Each submodule mirrors the source
//! file it came from. The private `McpEngine::adopt_bearer_identity` tests
//! remain inline in `src/mcp/engine.rs`.
//!
//! See also `tests/mcp_tests.rs` for end-to-end macro/dispatch coverage.

mod audit {
    use gritton::mcp::audit::{outcome, McpAuditLog};
    use serde_json::json;

    fn log_with(capacity: usize) -> McpAuditLog {
        McpAuditLog::new(capacity)
    }

    #[test]
    fn ring_buffer_evicts_the_oldest_entry() {
        let log = log_with(3);
        for index in 0..5 {
            log.record(
                "tools/call",
                &format!("tool_{}", index),
                "u1",
                None,
                "127.0.0.1",
                None,
                json!({}),
                outcome::OK,
                None,
                10,
            );
        }

        assert_eq!(log.len(), 3);
        let entries = log.recent(10);
        assert_eq!(entries[0].target, "tool_4");
        assert_eq!(entries[2].target, "tool_2");
    }

    #[test]
    fn stats_separate_failures_from_denials() {
        let log = log_with(16);
        log.record(
            "tools/call",
            "a",
            "u",
            None,
            "ip",
            None,
            json!({}),
            outcome::OK,
            None,
            100,
        );
        log.record(
            "tools/call",
            "b",
            "u",
            None,
            "ip",
            None,
            json!({}),
            outcome::FAILED,
            None,
            300,
        );
        log.record(
            "tools/call",
            "c",
            "u",
            None,
            "ip",
            None,
            json!({}),
            outcome::DENIED,
            None,
            100,
        );

        let stats = log.stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.denied, 1);
        assert_eq!(stats.average_duration_micros, 166);
    }

    #[test]
    fn oversized_payloads_are_truncated() {
        let log = log_with(4);
        log.record(
            "tools/call",
            "big",
            "u",
            None,
            "ip",
            None,
            json!({ "blob": "x".repeat(5000) }),
            outcome::OK,
            None,
            1,
        );

        let entry = &log.recent(1)[0];
        let blob = entry.parameters["blob"].as_str().unwrap();
        assert!(
            blob.len() < 600,
            "payload was not truncated: {}",
            blob.len()
        );
        assert!(blob.contains("truncated"));
    }

    #[test]
    fn ids_are_monotonic() {
        let log = log_with(8);
        let first = log.record(
            "m",
            "t",
            "u",
            None,
            "ip",
            None,
            json!({}),
            outcome::OK,
            None,
            1,
        );
        let second = log.record(
            "m",
            "t",
            "u",
            None,
            "ip",
            None,
            json!({}),
            outcome::OK,
            None,
            1,
        );
        assert!(second > first);
    }
}

mod auth {
    use gritton::mcp::auth::{authenticate, verify_authorization, IdentitySource};
    use gritton::routing::RequestContext;
    use gritton::security::jwt::{Claims, JwtHandler};

    const SECRET: &str = "gritton-mcp-unit-test-secret";

    #[test]
    fn a_non_bearer_authorization_scheme_is_rejected() {
        let (status, reason) = verify_authorization("Basic dXNlcjpwYXNz", SECRET).unwrap_err();
        assert_eq!(status, 401);
        assert!(reason.contains("Bearer"));
    }

    #[test]
    fn a_forged_bearer_token_is_rejected_not_downgraded() {
        let (status, reason) = verify_authorization("Bearer not.a.jwt", SECRET).unwrap_err();
        assert_eq!(status, 401);
        assert!(reason.contains("rejected"));
    }

    #[test]
    fn a_valid_bearer_token_resolves_subject_and_role() {
        let claims = Claims::new("agent-42".to_string(), "Admin".to_string(), 600);
        let token = JwtHandler::new(SECRET).sign(&claims).unwrap();

        let identity = verify_authorization(&format!("Bearer {}", token), SECRET).unwrap();
        assert_eq!(identity.subject, "agent-42");
        assert_eq!(identity.role.as_deref(), Some("Admin"));
        assert_eq!(identity.source, IdentitySource::BearerToken);
        assert!(identity.is_authenticated());
    }

    #[test]
    fn a_token_signed_with_another_secret_is_rejected() {
        let claims = Claims::new("mallory".to_string(), "SuperAdmin".to_string(), 600);
        let token = JwtHandler::new("a-different-secret").sign(&claims).unwrap();

        let (status, _) = verify_authorization(&format!("Bearer {}", token), SECRET).unwrap_err();
        assert_eq!(status, 401, "signature must be verified, not merely parsed");
    }

    #[test]
    fn an_empty_token_is_rejected() {
        assert_eq!(verify_authorization("Bearer ", SECRET).unwrap_err().0, 401);
    }

    #[test]
    fn bearer_auth_without_a_configured_secret_fails_loudly() {
        let (status, reason) = verify_authorization("Bearer a.b.c", "").unwrap_err();
        assert_eq!(status, 500);
        assert!(reason.contains("JWT_SECRET"));
    }

    #[test]
    fn anonymous_is_allowed_when_auth_is_optional() {
        let outcome = authenticate(&RequestContext::new());
        assert!(outcome.is_allowed());
        let identity = outcome.identity().unwrap();
        assert_eq!(identity.source, IdentitySource::Anonymous);
        assert!(!identity.is_authenticated());
    }

    #[test]
    fn a_bad_bearer_header_on_a_context_is_rejected() {
        let mut ctx = RequestContext::new();
        ctx.headers.insert(
            "authorization".to_string(),
            vec![gritton::security::xss::UntrustedString::new(
                "Basic abc".to_string(),
            )],
        );

        let outcome = authenticate(&ctx);
        assert!(!outcome.is_allowed());
        assert_eq!(outcome.audit_label(), "rejected");
        assert!(outcome.identity().is_none());
    }

    #[test]
    fn empty_authorization_header_falls_through_to_anonymous() {
        let mut ctx = RequestContext::new();
        ctx.headers.insert(
            "authorization".to_string(),
            vec![gritton::security::xss::UntrustedString::new(
                String::new(),
            )],
        );

        assert!(authenticate(&ctx).is_allowed());
    }
}

mod engine {
    use gritton::mcp::engine::{parse_message, McpEngine};
    use gritton::mcp::protocol::{error_codes, JsonRpcRequest, PROTOCOL_VERSION};
    use gritton::mcp::registry::registry;
    use gritton::mcp::schema::McpToolSchema;
    use gritton::mcp::tool::McpTool;
    use gritton::routing::RequestContext;
    use async_trait::async_trait;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    /// A tool with a real schema and a scripted body, so the guard ordering can
    /// be exercised end to end.
    struct Guarded {
        schema: McpToolSchema,
    }

    #[async_trait]
    impl McpTool for Guarded {
        fn schema(&self) -> McpToolSchema {
            self.schema.clone()
        }

        async fn execute(&self, args: Value, _ctx: &RequestContext) -> Result<Value, String> {
            Ok(json!({ "received": args }))
        }
    }

    fn guarded_schema(name: &str) -> McpToolSchema {
        McpToolSchema::new(
            name,
            "A tool behind a role fence",
            json!({
                "type": "object",
                "properties": {
                    "count": { "type": "integer", "minimum": 1 }
                },
                "required": ["count"]
            }),
        )
    }

    /// Register a throwaway tool under a name unique to the calling test.
    ///
    /// The process-wide registry is shared, and cargo runs tests in parallel,
    /// so reusing one tool name across tests would let them overwrite each
    /// other's slot — including its kill-switch state.
    fn unique_tool(test: &str) -> String {
        let name = format!("test_{}_{}", test, uuid::Uuid::new_v4().simple());
        registry().register_tool(Arc::new(Guarded {
            schema: guarded_schema(&name),
        }));
        name
    }

    fn ctx_as(role: &str) -> RequestContext {
        let mut ctx = RequestContext::new();
        let session = gritton::security::session::Session {
            id: uuid::Uuid::new_v4().to_string(),
            data: [
                ("role".to_string(), role.to_string()),
                ("user_id".to_string(), "agent-1".to_string()),
            ]
            .into_iter()
            .collect(),
            user_id: Some("agent-1".to_string()),
            last_accessed: std::time::Instant::now(),
        };
        ctx.session = Some(Arc::new(Mutex::new(session)));
        ctx
    }

    fn request(method: &str, params: Value) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: method.to_string(),
            params: Some(params),
        }
    }

    #[tokio::test]
    async fn initialize_reports_server_identity_and_capabilities() {
        let response = McpEngine::dispatch(
            RequestContext::new(),
            None,
            request("initialize", json!({ "protocolVersion": PROTOCOL_VERSION })),
        )
        .await;

        let result = response.response.unwrap().result.unwrap();
        assert_eq!(result["protocolVersion"], json!(PROTOCOL_VERSION));
        assert_eq!(result["serverInfo"]["name"], json!("gritton"));
        assert!(result["capabilities"]["tools"].is_object());
    }

    #[tokio::test]
    async fn initialize_refuses_an_unsupported_protocol_revision() {
        let response = McpEngine::dispatch(
            RequestContext::new(),
            None,
            request("initialize", json!({ "protocolVersion": "1999-01-01" })),
        )
        .await;

        let error = response.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::INVALID_REQUEST);
        assert!(error.message.contains("1999-01-01"));
    }

    #[tokio::test]
    async fn unknown_methods_are_rejected() {
        let response = McpEngine::dispatch(
            RequestContext::new(),
            None,
            request("tools/teleport", json!({})),
        )
        .await;

        assert!(response.response.unwrap().error.is_some());
    }

    #[tokio::test]
    async fn notifications_get_no_response() {
        let mut notif = request("notifications/initialized", json!({}));
        notif.id = None;

        let dispatch = McpEngine::dispatch(RequestContext::new(), None, notif).await;
        assert!(dispatch.response.is_none());
    }

    #[tokio::test]
    async fn the_kill_switch_blocks_execution_and_hides_from_discovery() {
        let name = unique_tool("killswitch");
        registry().set_enabled(&name, false).unwrap();

        let ctx = ctx_as("Admin");
        let dispatch = McpEngine::dispatch(
            ctx.clone(),
            None,
            request(
                "tools/call",
                json!({ "name": name, "arguments": { "count": 3 } }),
            ),
        )
        .await;

        let error = dispatch.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::TOOL_DISABLED);

        // And it must not appear in tools/list for anyone.
        let listing = McpEngine::dispatch(ctx, None, request("tools/list", json!({}))).await;
        let tools = listing.response.unwrap().result.unwrap();
        assert!(
            !tools["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == name),
            "a disabled tool leaked into discovery"
        );
    }

    #[tokio::test]
    async fn schema_violations_are_caught_before_the_handler_runs() {
        let name = unique_tool("schema");

        let dispatch = McpEngine::dispatch(
            ctx_as("Admin"),
            None,
            request(
                "tools/call",
                json!({ "name": name, "arguments": { "count": 0 } }),
            ),
        )
        .await;

        let error = dispatch.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::SCHEMA_VIOLATION);
        assert!(
            error.data.is_some(),
            "violations should be reported structurally"
        );
    }

    #[tokio::test]
    async fn unknown_tools_report_not_found() {
        let dispatch = McpEngine::dispatch(
            ctx_as("Admin"),
            None,
            request("tools/call", json!({ "name": "no_such_tool" })),
        )
        .await;

        let error = dispatch.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_successful_call_returns_content_and_structured_output() {
        let name = unique_tool("success");

        let dispatch = McpEngine::dispatch(
            ctx_as("Admin"),
            None,
            request(
                "tools/call",
                json!({ "name": name, "arguments": { "count": 2 } }),
            ),
        )
        .await;

        let result = dispatch.response.unwrap().result.unwrap();
        assert_eq!(result["isError"], json!(false));
        assert_eq!(result["structuredContent"]["received"]["count"], json!(2));
    }

    #[tokio::test]
    async fn rbac_denies_a_role_gated_tool() {
        let name = unique_tool("rbac");

        // Re-register with a role fence, under this test's own tool name.
        let mut schema = guarded_schema(&name);
        schema.required_role = Some("SuperAdmin");
        registry().register_tool(Arc::new(Guarded { schema }));

        let dispatch = McpEngine::dispatch(
            ctx_as("Admin"),
            None,
            request(
                "tools/call",
                json!({ "name": name, "arguments": { "count": 1 } }),
            ),
        )
        .await;

        let error = dispatch.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_rejected_bearer_token_never_becomes_anonymous() {
        let mut ctx = RequestContext::new();
        ctx.headers.insert(
            "authorization".to_string(),
            vec![gritton::security::xss::UntrustedString::new(
                "Basic nope".to_string(),
            )],
        );

        let dispatch = McpEngine::dispatch(ctx, None, request("ping", json!({}))).await;

        let error = dispatch.response.unwrap().error.unwrap();
        assert_eq!(error.code, error_codes::UNAUTHENTICATED);
        assert_eq!(dispatch.http_status, 401);
    }

    #[test]
    fn parse_rejects_empty_and_malformed_bodies() {
        assert_eq!(
            parse_message(b"").unwrap_err().code,
            error_codes::INVALID_REQUEST
        );
        assert_eq!(
            parse_message(b"{not json").unwrap_err().code,
            error_codes::PARSE_ERROR
        );
        assert!(parse_message(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).is_ok());
    }
}

mod prompt {
    use gritton::mcp::prompt::{McpPromptArgument, McpPromptMessage, McpPromptRegistration};
    use serde_json::json;

    #[test]
    fn prompt_messages_use_mcp_content_block_shape() {
        let message = McpPromptMessage::user("hello");
        assert_eq!(message.role, "user");
        assert_eq!(message.content["type"], json!("text"));
        assert_eq!(message.content["text"], json!("hello"));
    }

    #[test]
    fn descriptors_include_declared_arguments() {
        fn args() -> Vec<McpPromptArgument> {
            vec![McpPromptArgument::required("topic", "What to write about")]
        }

        let reg = McpPromptRegistration {
            name: "draft_post",
            description: "Draft a blog post",
            arguments: args,
            required_role: None,
            builder: |_args| Box::pin(async { Ok(vec![McpPromptMessage::user("x")]) }),
        };

        let descriptor = reg.to_descriptor();
        assert_eq!(descriptor["name"], json!("draft_post"));
        assert_eq!(descriptor["arguments"][0]["name"], json!("topic"));
        assert_eq!(descriptor["arguments"][0]["required"], json!(true));
    }
}

mod protocol {
    use gritton::mcp::protocol::{error_codes, tool_success, JsonRpcRequest, McpError};
    use serde_json::json;

    #[test]
    fn tool_success_wraps_scalars_as_text() {
        let out = tool_success(json!({ "id": 7 }));
        assert_eq!(out["isError"], json!(false));
        assert_eq!(out["content"][0]["type"], json!("text"));
        assert_eq!(out["structuredContent"], json!({ "id": 7 }));
    }

    #[test]
    fn tool_success_omits_structured_content_for_scalars() {
        let out = tool_success(json!("plain"));
        assert!(out.get("structuredContent").is_none());
        assert_eq!(out["content"][0]["text"], json!("plain"));
    }

    #[test]
    fn errors_map_to_distinct_codes() {
        assert_eq!(
            McpError::Disabled("x".into()).code(),
            error_codes::TOOL_DISABLED
        );
        assert_eq!(
            McpError::Forbidden("x".into()).code(),
            error_codes::FORBIDDEN
        );
        assert_ne!(
            McpError::Execution("x".into()).code(),
            McpError::Internal("x".into()).code()
        );
    }

    #[test]
    fn notifications_are_detected_by_absent_id() {
        let notif: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .unwrap();
        assert!(notif.is_notification());

        let request: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).unwrap();
        assert!(!request.is_notification());
    }

    #[test]
    fn wrong_jsonrpc_version_is_rejected() {
        let req: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#).unwrap();
        assert!(req.validate_envelope().is_err());
    }
}

mod registry {
    use gritton::mcp::protocol::McpError;
    use gritton::mcp::registry::McpRegistry;
    use gritton::mcp::schema::{empty_object_schema, McpToolSchema};
    use gritton::mcp::tool::McpTool;
    use gritton::routing::RequestContext;
    use async_trait::async_trait;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    struct Ping {
        role: Option<&'static str>,
    }

    #[async_trait]
    impl McpTool for Ping {
        fn schema(&self) -> McpToolSchema {
            let schema = McpToolSchema::new("ping_tool", "Ping", empty_object_schema());
            match self.role {
                Some(role) => schema.requiring_role(role),
                None => schema,
            }
        }

        async fn execute(&self, _args: Value, _ctx: &RequestContext) -> Result<Value, String> {
            Ok(serde_json::json!({ "pong": true }))
        }
    }

    fn ctx_with_role(role: &str) -> RequestContext {
        let mut ctx = RequestContext::new();
        ctx.infra_mut().role_inheritance = Arc::new(
            [(role.to_string(), vec!["Sub".to_string()])]
                .into_iter()
                .collect(),
        );
        // `get_user_role` reads the session first, so seed a session-backed role.
        let session = gritton::security::session::Session {
            id: uuid::Uuid::new_v4().to_string(),
            data: [("role".to_string(), role.to_string())]
                .into_iter()
                .collect(),
            user_id: Some("tester".to_string()),
            last_accessed: std::time::Instant::now(),
        };
        ctx.session = Some(Arc::new(Mutex::new(session)));
        ctx
    }

    #[test]
    fn runtime_tools_are_registered_and_discoverable() {
        let registry = McpRegistry::bootstrap();
        registry.register_tool(Arc::new(Ping { role: None }));

        assert!(registry.tool("ping_tool").is_some());
        assert!(registry.tool_names().contains(&"ping_tool".to_string()));
    }

    #[test]
    fn the_kill_switch_flips_without_touch_the_registration() {
        let registry = McpRegistry::bootstrap();
        registry.register_tool(Arc::new(Ping { role: None }));

        assert!(registry.is_enabled("ping_tool"));
        registry.set_enabled("ping_tool", false).unwrap();
        assert!(!registry.is_enabled("ping_tool"));

        registry.set_enabled("ping_tool", true).unwrap();
        assert!(registry.is_enabled("ping_tool"));
    }

    #[test]
    fn toggling_an_unknown_tool_is_an_error_not_a_panic() {
        let registry = McpRegistry::bootstrap();
        assert!(matches!(
            registry.set_enabled("nope", false),
            Err(McpError::NotFound(_))
        ));
    }

    #[test]
    fn role_gated_tools_are_hidden_from_unauthorized_discovery() {
        let registry = McpRegistry::bootstrap();
        registry.register_tool(Arc::new(Ping {
            role: Some("Admin"),
        }));

        let viewer = ctx_with_role("Viewer");
        let visible = registry.visible_tool_names(&viewer);

        assert!(
            !visible.contains(&"ping_tool".to_string()),
            "a role-gated tool must not be advertised to a caller who cannot use it"
        );
    }

    #[tokio::test]
    async fn counters_track_invocations_and_failures() {
        let registry = McpRegistry::bootstrap();
        registry.register_tool(Arc::new(Ping { role: None }));

        let slot = registry.tool("ping_tool").unwrap();
        let ctx = RequestContext::new();

        slot.invoke(ctx.clone(), serde_json::json!({}))
            .await
            .unwrap();
        slot.record_success();

        let row = registry.admin_rows();
        let ping = row.iter().find(|r| r.name == "ping_tool").unwrap();
        assert_eq!(ping.counters.invocations, 1);
        assert_eq!(ping.counters.failures, 0);
    }
}

mod resource {
    use gritton::mcp::resource::{McpResourceContents, McpResourceRegistration};
    use serde_json::json;

    #[test]
    fn descriptors_expose_the_wire_field_names() {
        let reg = McpResourceRegistration {
            uri: "gritton://system/diagnostics",
            name: "Diagnostics",
            description: "Live framework counters",
            mime_type: "application/json",
            required_role: Some("Admin"),
            reader: |_ctx| Box::pin(async { Ok(McpResourceContents::text("", "ok")) }),
        };

        let descriptor = reg.to_descriptor();
        assert_eq!(descriptor["uri"], json!("gritton://system/diagnostics"));
        assert_eq!(descriptor["mimeType"], json!("application/json"));
        assert_eq!(descriptor["_gritton"]["requiredRole"], json!("Admin"));
    }

    #[test]
    fn json_contents_are_pretty_printed_with_the_json_mime() {
        let contents = McpResourceContents::json("gritton://x", &json!({ "a": 1 }));
        assert_eq!(contents.mime_type, "application/json");
        assert!(contents.text.contains("\"a\": 1"));
    }
}

mod schema {
    use gritton::mcp::schema::{normalize_schema, validate, SchemaBuilder, SCHEMA_DIALECT};
    use serde_json::json;

    #[test]
    fn required_property_is_enforced() {
        let schema = json!({
            "type": "object",
            "properties": { "title": { "type": "string" } },
            "required": ["title"],
        });

        let ok = validate(&schema, &json!({ "title": "Sprint 1" }));
        assert!(ok.is_valid());

        let missing = validate(&schema, &json!({}));
        assert!(!missing.is_valid());
        assert!(missing.describe_violations().contains("title"));
    }

    #[test]
    fn wrong_type_is_reported() {
        let schema = json!({ "type": "object", "properties": { "days": { "type": "integer" } } });
        let result = validate(&schema, &json!({ "days": "soon" }));
        assert!(!result.is_valid());
        assert!(result.violations[0].expected.contains("integer"));
    }

    #[test]
    fn integral_floats_satisfy_integer() {
        let schema = json!({ "type": "object", "properties": { "n": { "type": "integer" } } });
        assert!(validate(&schema, &json!({ "n": 3.0 })).is_valid());
    }

    #[test]
    fn defaults_are_applied() {
        let schema = json!({
            "type": "object",
            "properties": {
                "page": { "type": "integer", "default": 1 },
                "limit": { "type": "integer", "default": 25 }
            }
        });

        let result = validate(&schema, &json!({ "page": null }));
        assert!(result.is_valid());
        assert_eq!(result.value["page"], json!(1));
        assert_eq!(result.value["limit"], json!(25));
    }

    #[test]
    fn additional_properties_false_rejects_extras() {
        let schema = json!({
            "type": "object",
            "properties": { "a": { "type": "string" } },
            "additionalProperties": false
        });

        let result = validate(&schema, &json!({ "a": "x", "b": "y" }));
        assert!(!result.is_valid());
    }

    #[test]
    fn bounds_and_enums_are_checked() {
        let schema = json!({
            "type": "object",
            "properties": {
                "priority": { "type": "string", "enum": ["low", "high"] },
                "count": { "type": "integer", "minimum": 1, "maximum": 10 }
            }
        });

        assert!(
            validate(&schema, &json!({ "priority": "urgent", "count": 50 }))
                .violations
                .len()
                == 2
        );
        assert!(validate(&schema, &json!({ "priority": "low", "count": 5 })).is_valid());
    }

    #[test]
    fn array_items_are_validated_elementwise() {
        let schema = json!({
            "type": "object",
            "properties": {
                "tags": { "type": "array", "items": { "type": "string" } }
            }
        });

        let result = validate(&schema, &json!({ "tags": ["ok", 4] }));
        assert!(!result.is_valid());
        assert_eq!(result.violations[0].path, "/properties/tags/1");
    }

    #[test]
    fn unknown_keywords_are_ignored_not_fatal() {
        let schema = json!({
            "type": "object",
            "$defs": { "unused": true },
            "x-vendor-extension": "whatever",
            "properties": { "a": { "type": "string" } }
        });

        assert!(validate(&schema, &json!({ "a": "fine" })).is_valid());
    }

    #[test]
    fn pattern_constraint_uses_the_regex_crate() {
        let schema = json!({
            "type": "object",
            "properties": { "slug": { "type": "string", "pattern": "^[a-z0-9-]+$" } }
        });

        assert!(validate(&schema, &json!({ "slug": "my-sprint" })).is_valid());
        assert!(!validate(&schema, &json!({ "slug": "My Sprint!" })).is_valid());
    }

    #[test]
    fn normalize_fills_dialect_and_object_type() {
        let normalized = normalize_schema(json!({ "properties": { "a": { "type": "string" } } }));
        assert_eq!(normalized["$schema"], json!(SCHEMA_DIALECT));
        assert_eq!(normalized["type"], json!("object"));
    }

    #[test]
    fn builder_marks_required_fields() {
        let schema = SchemaBuilder::new()
            .string("a", "first")
            .optional_integer("b", "second")
            .build();
        assert_eq!(schema["required"], json!(["a"]));
        assert_eq!(schema["properties"]["b"]["type"], json!("integer"));
    }
}

mod session {
    use gritton::mcp::session::McpSessionStore;
    use std::time::Duration;

    #[test]
    fn sessions_round_trip_through_the_store() {
        let store = McpSessionStore::default();
        let session = store.create();

        let found = store
            .get(&session.id)
            .expect("session should be retrievable");
        assert_eq!(found.id, session.id);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn unknown_session_ids_return_none() {
        let store = McpSessionStore::default();
        assert!(store.get("does-not-exist").is_none());
    }

    #[test]
    fn removal_is_honoured() {
        let store = McpSessionStore::default();
        let session = store.create();
        assert!(store.remove(&session.id).is_some());
        assert!(store.get(&session.id).is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn expired_sessions_are_reaped() {
        let store = McpSessionStore::new(Duration::from_millis(1), 16);
        let session = store.create();
        std::thread::sleep(Duration::from_millis(5));

        assert!(store.get(&session.id).is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn the_table_is_capped() {
        let store = McpSessionStore::new(Duration::from_secs(3600), 4);
        for _ in 0..10 {
            store.create();
        }
        assert!(store.len() <= 4, "session cap breached: {}", store.len());
    }

    #[test]
    fn endpoint_path_carries_the_session_id() {
        let store = McpSessionStore::default();
        let session = store.create();
        assert_eq!(
            session.endpoint_path("/mcp"),
            format!("/mcp/message?session_id={}", session.id)
        );
    }

    #[tokio::test]
    async fn pushes_reach_a_subscriber() {
        let store = McpSessionStore::default();
        let session = store.create();
        let mut receiver = session.stream().subscribe();

        session
            .push("message", &serde_json::json!({ "ok": true }))
            .unwrap();

        let frame = receiver.recv().await.unwrap();
        assert!(frame.contains("event: message"));
        assert!(frame.contains("\"ok\":true"));
    }
}

mod stdio {
    use gritton::mcp::stdio::handle_line;

    #[tokio::test]
    async fn a_ping_is_answered() {
        let response = handle_line(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#)
            .await
            .expect("ping should produce a response");

        assert_eq!(response.id, serde_json::json!(7));
        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn blank_lines_are_skipped() {
        assert!(handle_line("   ").await.is_none());
    }

    #[tokio::test]
    async fn notifications_produce_no_output() {
        let response =
            handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
        assert!(
            response.is_none(),
            "notifications must stay silent on stdio"
        );
    }

    #[tokio::test]
    async fn malformed_input_yields_a_parse_error_response() {
        let response = handle_line("{oops")
            .await
            .expect("parse errors are reportable");
        assert_eq!(
            response.error.unwrap().code,
            gritton::mcp::protocol::error_codes::PARSE_ERROR
        );
    }

    #[tokio::test]
    async fn initialize_reports_the_negotiated_revision() {
        let response = handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
        .await
        .unwrap();

        let result = response.result.unwrap();
        assert_eq!(result["protocolVersion"], serde_json::json!("2025-06-18"));
    }
}

mod tool {
    use gritton::mcp::schema::{empty_object_schema, validate, McpToolSchema};
    use gritton::mcp::tool::McpTool;
    use gritton::routing::RequestContext;
    use async_trait::async_trait;
    use serde_json::Value;

    struct Echo;

    #[async_trait]
    impl McpTool for Echo {
        fn schema(&self) -> McpToolSchema {
            McpToolSchema::new("echo", "Echoes its input", empty_object_schema())
        }

        async fn execute(&self, args: Value, _ctx: &RequestContext) -> Result<Value, String> {
            Ok(args)
        }
    }

    #[tokio::test]
    async fn trait_tools_get_schema_preflight_before_execute() {
        let tool = Echo;
        let schema = tool.schema();

        let checked = validate(&schema.input_schema, &serde_json::json!({ "a": 1 }));
        assert!(checked.is_valid());

        let out = tool.execute(checked.value, &RequestContext::new()).await;
        assert_eq!(out.unwrap(), serde_json::json!({ "a": 1 }));
    }
}
