use gritton::http::request::{HttpMethod, Request};
use gritton::http::response::{reason_phrase, Cookie, Response};
use gritton::routing::RequestContext;
use gritton::security::xss::{Sanitizer, UntrustedBytes, UntrustedJson, UntrustedString};
use std::collections::HashMap;

#[test]
fn test_request_builder_and_normalization() {
    let mut headers = HashMap::new();
    headers.insert(
        "host".to_string(),
        vec![UntrustedString::new("127.0.0.1".to_string())],
    );
    headers.insert(
        "content-type".to_string(),
        vec![UntrustedString::new(
            "application/x-www-form-urlencoded".to_string(),
        )],
    );

    let mut query = HashMap::new();
    query.insert(
        "debug".to_string(),
        vec![UntrustedString::new("true".to_string())],
    );

    let request = Request::fill(
        HttpMethod::POST,
        "/api/v1/secure-endpoint".to_string(),
        "http::/127.0.0.1:8080".to_string(),
        headers,
        b"username=admin&token=secret_token".to_vec(),
        query,
    );

    assert_eq!(request.method, HttpMethod::POST);
    assert_eq!(request.path, "/api/v1/secure-endpoint");
    assert_eq!(request.query.get("debug").unwrap().first().unwrap().as_str(), "true");
}

#[test]
fn test_response_status_and_header_emission() {
    let mut response = Response::ok(Sanitizer::trust("Execution safe"));
    response
        .headers
        .push(("X-Gritton-Defended".to_string(), "True".to_string()));
    response = response.with_cookie(Cookie::new("session_token", "abc123secret"));

    assert_eq!(response.status, 200);
    assert!(response
        .headers
        .iter()
        .any(|(key, value)| { key == "X-Gritton-Defended" && value == "True" }));
    assert_eq!(response.cookies.len(), 1);
}

// ==============================================================================
// MIDDLEWARE -> RESPONSE HEADER MERGE
// ==============================================================================

/// Builds the header map the server would have after a request arrives and
/// middleware annotates it, plus the set of names that came from the client.
fn middleware_header_scenario() -> (
    std::collections::HashMap<String, Vec<UntrustedString>>,
    std::collections::HashSet<String>,
) {
    let request_headers = vec![
        ("cookie", "GSESSION_ID=secret123".to_string()),
        ("authorization", "Bearer topsecrettoken".to_string()),
        ("host", "127.0.0.1:8081".to_string()),
        ("user-agent", "curl/8.0".to_string()),
    ];

    // Request parsing lowercases every incoming name.
    let request_header_names: std::collections::HashSet<String> = request_headers
        .iter()
        .map(|(k, _)| k.to_lowercase())
        .collect();

    let mut ctx_headers: HashMap<String, Vec<UntrustedString>> = request_headers
        .iter()
        .map(|(k, v)| (k.to_string(), vec![UntrustedString::new(v.clone())]))
        .collect();

    // Middleware annotates the context, which is the only channel it has.
    ctx_headers.insert(
        "x-request-id".to_string(),
        vec![UntrustedString::new("req-000042".to_string())],
    );

    (ctx_headers, request_header_names)
}

#[test]
fn test_client_headers_are_not_reflected_into_response() {
    let (ctx_headers, request_header_names) = middleware_header_scenario();
    let mut response = Response::ok(Sanitizer::trust("ok"));

    response.merge_middleware_headers(&ctx_headers, &request_header_names);

    for leaked in ["cookie", "authorization", "host", "user-agent"] {
        assert!(
            !response
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(leaked)),
            "request header `{leaked}` must never be echoed into the response"
        );
    }
}

/// The reason the channel exists at all: middleware sets a response header.
#[test]
fn test_middleware_added_headers_still_reach_response() {
    let (ctx_headers, request_header_names) = middleware_header_scenario();
    let mut response = Response::ok(Sanitizer::trust("ok"));

    response.merge_middleware_headers(&ctx_headers, &request_header_names);

    let found: Vec<&(String, String)> = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-request-id"))
        .collect();

    assert_eq!(
        found.len(),
        1,
        "middleware header should be carried forward exactly once"
    );
    assert_eq!(found[0].1, "req-000042");
}

/// Regression: the dedup check used `==`, so a handler's `X-Request-Id` and a
/// middleware's `x-request-id` were both sent, giving clients a doubled value.
#[test]
fn test_header_dedup_is_case_insensitive() {
    let (ctx_headers, request_header_names) = middleware_header_scenario();
    let mut response = Response::ok(Sanitizer::trust("ok"))
        .with_header("X-Request-Id", "req-000042");

    response.merge_middleware_headers(&ctx_headers, &request_header_names);

    let matching: Vec<&String> = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-request-id"))
        .map(|(_, v)| v)
        .collect();

    assert_eq!(
        matching,
        vec!["req-000042"],
        "a header the handler already set must not be duplicated by casing alone"
    );
}

/// Multi-value middleware headers should all survive, not just the first.
#[test]
fn test_middleware_multi_value_headers_are_preserved() {
    let mut ctx_headers: HashMap<String, Vec<UntrustedString>> = HashMap::new();
    ctx_headers.insert(
        "x-trace".to_string(),
        vec![
            UntrustedString::new("first".to_string()),
            UntrustedString::new("second".to_string()),
        ],
    );
    let request_header_names = std::collections::HashSet::new();

    let mut response = Response::ok(Sanitizer::trust("ok"));
    response.merge_middleware_headers(&ctx_headers, &request_header_names);

    let values: Vec<&String> = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-trace"))
        .map(|(_, v)| v)
        .collect();

    assert_eq!(values, vec!["first", "second"]);
}

#[test]
fn test_method_not_allowed_status_is_available_to_catch_handlers() {
    use gritton::http::response::HttpStatus;

    // A `#[catch(status = 405)]` handler has to build its response through
    // `Response::json`, which takes an `HttpStatus` rather than a bare number.
    let body = serde_json::json!({ "error": "wrong verb" });
    let response = Response::json(HttpStatus::MethodNotAllowed, &body)
        .with_header("Allow", "PUT, PATCH, DELETE");

    assert_eq!(response.status, 405);
    assert_eq!(HttpStatus::MethodNotAllowed.code(), 405);
    assert_eq!(reason_phrase(405), "Method Not Allowed");
    assert!(response
        .headers
        .iter()
        .any(|(k, v)| k == "Allow" && v == "PUT, PATCH, DELETE"));
    assert!(matches!(response.body, gritton::http::response::ResponseBody::Json(_)));
}

// ==============================================================================
// HEADER NAME CASING
// ==============================================================================

/// `Request::parse` lowercases every incoming name; `Request::fill` keeps the
/// caller's casing. A `headers.get("Content-Type")` therefore matches live
/// traffic never and `fill`-built contexts only by accident.
#[test]
fn test_header_lookup_is_case_insensitive() {
    fn request_with(keys: &[&str]) -> Request {
        let mut headers = HashMap::new();
        for k in keys {
            headers.insert(
                k.to_string(),
                vec![UntrustedString::new("application/json".to_string())],
            );
        }
        Request::fill(
            HttpMethod::POST,
            "/xss/profile".to_string(),
            "http://127.0.0.1:8080".to_string(),
            headers,
            b"{}".to_vec(),
            HashMap::new(),
        )
    }

    // Lowercased, as `parse` produces it.
    let live = request_with(&["content-type"]);
    assert!(live.header("content-type").is_some());
    assert!(live.header("Content-Type").is_some());

    // Capitalised, as a hand-built `fill` in a test might use.
    let capitalised = request_with(&["Content-Type"]);
    assert!(
        capitalised.header("content-type").is_some(),
        "a capitalised Content-Type must still be found by the lowercase name"
    );

    // Mixed case, and absent.
    let mixed = request_with(&["CONTENT-type"]);
    assert!(mixed.header("content-type").is_some());
    assert!(request_with(&["accept"]).header("content-type").is_none());
}

/// Guards the specific regression: connection.rs read `headers.get("Content-Type")`,
/// which never matches a parsed request, so `ctx.content_type` was always `None`
/// and every `ctx.json::<T>()` call failed with "Content-Type must be
/// application/json" no matter what the client sent.
#[test]
fn test_parsed_request_content_type_is_reachable() {
    let mut headers = HashMap::new();
    // Exactly what `Request::parse` stores for a `Content-Type:` request line.
    headers.insert(
        "content-type".to_string(),
        vec![UntrustedString::new("application/json".to_string())],
    );

    let req = Request::fill(
        HttpMethod::POST,
        "/xss/profile".to_string(),
        "http://127.0.0.1:8080".to_string(),
        headers,
        br#"{"email":"a@b.c"}"#.to_vec(),
        HashMap::new(),
    );

assert_eq!(
        req.header("content-type")
            .and_then(|v| v.first())
            .map(|v| v.as_str()),
        Some("application/json"),
        "connection.rs builds ctx.content_type through this lookup"
    );
}

fn head_of(response: &Response) -> String {
    let (bytes, mime) = response.resolve();
    let raw = String::from_utf8(response.to_bytes(&bytes, &mime)).unwrap();
    raw.lines().take_while(|l| !l.is_empty()).collect::<Vec<_>>().join("\n")
}

/// `resolve()` only knows the body variant, so an `Html` body always implies
/// `text/html`. The admin CSV export sets `Content-Type: text/csv` on such a
/// response, and `to_bytes` used to skip every `content-type` header while
/// emitting the variant's mime -- so the download was served as HTML.
#[test]
fn test_explicit_content_type_header_is_not_discarded() {
    let mut response = Response::new(200, Sanitizer::trust("Id,Sku\n1,BOLT-001\n"));
    response
        .headers
        .push(("Content-Type".to_string(), "text/csv; charset=utf-8".to_string()));

    let head = head_of(&response);

    assert_eq!(
        head.matches("Content-Type:").count(),
        1,
        "one Content-Type only, or the browser picks one at random:\n{head}"
    );
    assert!(
        head.contains("Content-Type: text/csv; charset=utf-8"),
        "the handler's declared type must win over the body variant:\n{head}"
    );
    assert!(
        !head.contains("text/html"),
        "text/html is the variant default and must not reappear:\n{head}"
    );
}

/// Same rule, matched without regard to case -- `parse` lowercases incoming
/// header names, so a handler reading a value back out of `ctx.req` and pushing
/// it back onto the response produces a lowercase key.
#[test]
fn test_lowercase_content_type_header_is_honoured() {
    let mut response = Response::new(200, Sanitizer::trust("{}"));
    response
        .headers
        .push(("content-type".to_string(), "application/json".to_string()));

    assert!(head_of(&response).contains("Content-Type: application/json"));
}

/// The fallback must still work: no explicit header means the variant's mime.
#[test]
fn test_resolved_content_type_is_used_when_no_header_is_set() {
    let response = Response::new(200, Sanitizer::trust("<h1>hi</h1>"));
    assert!(head_of(&response).contains("Content-Type: text/html"));
}

/// P0.1/P0.2 (ZAP 10038/10049/10063): the emit funnel adds the default
/// security bundle to every response path — including `json()`, whose
/// constructor historically carried only `nosniff` — and JSON answers are
/// `no-store` by default.
#[test]
fn test_json_response_gets_default_security_headers() {
    let response = Response::json_ok(&serde_json::json!({"status": "ok"}));
    let head = head_of(&response);

    for expected in [
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY",
        "Referrer-Policy: strict-origin-when-cross-origin",
        "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
        "Cross-Origin-Opener-Policy: same-origin",
        "Cache-Control: no-store",
    ] {
        assert!(head.contains(expected), "missing `{expected}`:\n{head}");
    }
    // The constructor already sets nosniff; the funnel must not duplicate it.
    assert_eq!(head.matches("X-Content-Type-Options:").count(), 1);
    // CSP is an HTML concern; JSON must not grow one by accident.
    assert!(!head.contains("Content-Security-Policy:"));
}

#[test]
fn test_html_response_gets_default_csp() {
    let response = Response::new(200, Sanitizer::trust("<h1>hi</h1>"));
    let head = head_of(&response);
    assert!(head.contains("Content-Security-Policy: default-src 'self';"), "{head}");
    assert!(head.contains("frame-ancestors 'none'"), "{head}");
    assert!(head.contains("object-src 'none'"), "{head}");
    // Dynamic HTML is non-storable by default (ZAP 10049); static-file and
    // raw-byte asset bodies are the exempt cacheable kinds.
    assert!(head.contains("Cache-Control: no-store"), "{head}");
}

/// A handler that sets its own value wins over the default, exactly once.
#[test]
fn test_handler_security_headers_win_over_defaults() {
    let response = Response::json_ok(&serde_json::json!({"a": 1}))
        .with_header("Cache-Control", "public, max-age=60");
    let head = head_of(&response);
    assert_eq!(head.matches("Cache-Control:").count(), 1, "{head}");
    assert!(head.contains("Cache-Control: public, max-age=60"), "{head}");

    let response = Response::new(200, Sanitizer::trust("<h1>hi</h1>"))
        .with_header("Content-Security-Policy", "default-src 'none'");
    let head = head_of(&response);
    assert_eq!(head.matches("Content-Security-Policy:").count(), 1, "{head}");
    assert!(head.contains("Content-Security-Policy: default-src 'none'"), "{head}");
}

/// HSTS is emitted only for production deployments; development stays silent
/// so local HTTP never gets pinned.
#[test]
fn test_hsts_only_in_production() {
    std::env::set_var("APP_ENV", "production");
    let head = head_of(&Response::json_ok(&serde_json::json!({"a": 1})));
    std::env::remove_var("APP_ENV");
    assert!(
        head.contains("Strict-Transport-Security: max-age=31536000"),
        "{head}"
    );

    let head = head_of(&Response::json_ok(&serde_json::json!({"a": 1})));
    assert!(!head.contains("Strict-Transport-Security:"), "{head}");
}

fn parse_raw(data: &[u8]) -> Result<Request, String> {
    use gritton::deps::tokio::io::AsyncWriteExt;
    use gritton::deps::tokio::net::{TcpListener, TcpStream};
    use gritton::deps::tokio::runtime::Runtime;

    let owned = data.to_vec();
    Runtime::new().unwrap().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&owned).await.unwrap();
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        let result = Request::parse(&mut server, &mut buf).await;
        client.await.unwrap();
        result
    })
}

#[test]
fn test_rejects_content_length_and_transfer_encoding_conflict() {
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello";
    assert!(parse_raw(raw).is_err());
}

#[test]
fn test_rejects_chunked_transfer_encoding() {
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert!(parse_raw(raw).is_err());
}

#[test]
fn test_rejects_conflicting_content_lengths() {
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello";
    assert!(parse_raw(raw).is_err());
}

#[test]
fn test_rejects_invalid_content_length() {
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n";
    assert!(parse_raw(raw).is_err());
}

#[test]
fn test_accepts_valid_content_length() {
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
    let req = parse_raw(raw).unwrap();
    assert_eq!(req.body.as_bytes(), b"hello");
}

#[test]
fn test_parsed_header_values_arrive_as_untrusted_string() {
    // Headers are network input like query/form values: the parser must hand
    // them out tainted, and `RequestContext::header` must preserve that type.
    let req = Request::parse_bytes(
        b"GET / HTTP/1.1\r\nHost: example\r\nX-Api-Key: secret\r\nX-Api-Key: second\r\n\r\n",
    )
    .unwrap();

    let values: &Vec<UntrustedString> = req.header("x-api-key").unwrap();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0].as_str(), "secret");

    let mut ctx = gritton::routing::RequestContext::new();
    ctx.headers = req.headers.clone();
    let first: &UntrustedString = ctx.header("X-API-KEY").unwrap();
    assert_eq!(first.as_str(), "secret");
    assert_eq!(ctx.header_all("x-api-key").unwrap().len(), 2);
}

#[test]
fn test_body_and_json_body_arrive_tainted() {
    // The parsed body is bytes on the wire: `Request.body` and
    // `RequestContext.raw_body` carry it as UntrustedBytes, and `json_body`
    // wraps the parsed value instead of handing out a bare `Value`.
    let req = Request::parse_bytes(
        b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"hello\":\"world\"}",
    )
    .unwrap();
    assert_eq!(req.body.as_bytes(), b"{\"hello\":\"world\"}");

    let mut ctx = gritton::routing::RequestContext::new();
    ctx.raw_body = req.body.clone();

    let parsed = gritton::deps::tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(ctx.json_body())
        .expect("valid JSON body parses");
    // Derefs to Value, so existing `.get(..)` call sites keep working…
    assert_eq!(parsed.get("hello").and_then(|v| v.as_str()), Some("world"));
    // …and the permissive escape hatches are there for knowing callers.
    assert_eq!(parsed.as_value().get("hello").unwrap(), "world");
    assert_eq!(parsed.clone().into_value().get("hello").unwrap(), "world");
    assert_eq!(
        parsed.parse::<serde_json::Value>().unwrap()["hello"],
        "world"
    );

    // UntrustedBytes accessors mirror UntrustedString's.
    let bytes = UntrustedBytes::new(br#"{"n":1}"#.to_vec());
    assert_eq!(bytes.as_str(), Some(r#"{"n":1}"#));
    assert_eq!(bytes.parse::<serde_json::Value>().unwrap()["n"], 1);
    assert_eq!(bytes.clone().into_bytes(), br#"{"n":1}"#.to_vec());
    assert_eq!(Vec::<u8>::from(bytes), br#"{"n":1}"#.to_vec());

    let json: UntrustedJson = serde_json::json!({"a": 1}).into();
    assert_eq!(json["a"], 1);
}

/// RFC 9110 §9.1 core methods plus PATCH (RFC 5789) all parse to their own
/// variant; anything else is UNKNOWN. HEAD is not missing — it never was.
#[test]
fn test_all_standard_methods_parse() {
    for (wire, expected) in [
        ("GET", HttpMethod::GET),
        ("HEAD", HttpMethod::HEAD),
        ("POST", HttpMethod::POST),
        ("PUT", HttpMethod::PUT),
        ("DELETE", HttpMethod::DELETE),
        ("CONNECT", HttpMethod::CONNECT),
        ("OPTIONS", HttpMethod::OPTIONS),
        ("TRACE", HttpMethod::TRACE),
        ("PATCH", HttpMethod::PATCH),
        ("FOO", HttpMethod::UNKNOWN),
        ("get", HttpMethod::UNKNOWN), // methods are case-sensitive tokens
    ] {
        let raw = format!("{wire} / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
        let req = Request::parse_bytes(raw.as_bytes()).unwrap();
        assert_eq!(req.method, expected, "wire method {wire}");
        assert_eq!(expected.as_str(), if expected == HttpMethod::UNKNOWN { "UNKNOWN" } else { wire });
    }
}

/// HEAD (RFC 9110 §9.3.2): same head as GET — including the would-be
/// Content-Length — with no body bytes after it.
#[test]
fn test_to_bytes_head_omits_body_keeps_length() {
    let response = Response::new(200, Sanitizer::trust("<h1>hello</h1>"));
    let (bytes, mime) = response.resolve();
    let full = response.to_bytes(&bytes, &mime);
    let head = response.to_bytes_head(bytes.len(), &mime);

    assert_eq!(head.len(), full.len() - bytes.len());
    assert_eq!(&full[..head.len()], head.as_slice());
    let head_str = String::from_utf8(head).unwrap();
    assert!(head_str.contains("Content-Length: 14"), "{head_str}");
    assert!(head_str.ends_with("\r\n\r\n"), "{head_str}");
    assert!(!head_str.contains("<h1>"), "{head_str}");
}

#[gritton::head("/ping-head-check")]
pub async fn ping_head_check(_ctx: RequestContext) -> Response {
    Response::ok("ok")
}

#[test]
fn test_head_macro_registers_head_route() {
    let router = gritton::routing::Router::new();
    assert!(matches!(
        router.match_route(&HttpMethod::HEAD, "/ping-head-check"),
        gritton::routing::RoutingResult::Found(_, _, _)
    ));
    assert!(matches!(
        router.match_route(&HttpMethod::GET, "/ping-head-check"),
        gritton::routing::RoutingResult::MethodNotAllowed
    ));
}

/// P1.5: `X-Forwarded-For` is honored only from trusted-proxy peers, and
/// only when the first hop parses as an IP — otherwise the verified socket
/// peer is the identity (rate-limit/blacklist/audit keying).
#[test]
fn test_resolve_client_ip_honors_xff_only_from_trusted_proxies() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn ctx_with(peer: &str, trusted: Vec<(IpAddr, u8)>, xff: &str) -> RequestContext {
        let mut ctx = RequestContext::new();
        ctx.peer_addr = SocketAddr::new(peer.parse().unwrap(), 12345);
        ctx.trusted_proxies = trusted;
        ctx.req.headers.insert(
            "x-forwarded-for".to_string(),
            vec![UntrustedString::new(xff.to_string())],
        );
        ctx
    }
    let net10 = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);

    // Untrusted peer: forged header ignored entirely.
    let ctx = ctx_with("198.51.100.9", vec![], "203.0.113.66");
    assert!(!ctx.is_trusted_proxy());
    assert_eq!(ctx.resolve_client_ip(), "198.51.100.9");

    // Trusted peer (inside 10.0.0.0/8): first valid hop wins.
    let ctx = ctx_with("10.1.2.3", vec![net10], "203.0.113.66, 70.41.3.18");
    assert!(ctx.is_trusted_proxy());
    assert_eq!(ctx.resolve_client_ip(), "203.0.113.66");

    // Trusted peer, garbage first hop: fall back to the verified peer —
    // a non-IP token must never become an identity string.
    let ctx = ctx_with("10.1.2.3", vec![net10], "not-an-ip, 203.0.113.66");
    assert_eq!(ctx.resolve_client_ip(), "10.1.2.3");

    // CIDR boundary: just outside the /8 is not trusted.
    let ctx = ctx_with("11.0.0.1", vec![net10], "203.0.113.66");
    assert!(!ctx.is_trusted_proxy());
    assert_eq!(ctx.resolve_client_ip(), "11.0.0.1");
}

#[test]
fn test_trusted_proxies_builder_parsing() {
    let router = gritton::routing::Router::new().trusted_proxies([
        "10.0.0.0/8",
        "192.168.1.1",
        "::1",
        "not-an-ip",
        "10.0.0.0/99", // prefix out of range for IPv4: dropped
        "",
    ]);
    assert_eq!(router.trusted_proxies.len(), 3);
}

/// Percent decoding is crate-backed (`urlencoding`) with the historical
/// semantics preserved: form decoding turns `+` into a space, path
/// decoding keeps it literal; malformed escapes pass through; invalid
/// UTF-8 results fall back to the untouched input.
#[test]
fn test_percent_decode_form_and_path_semantics() {
    use gritton::http::request::{percent_decode, percent_decode_path};

    // Form/query semantics.
    assert_eq!(percent_decode("a+b"), "a b");
    assert_eq!(percent_decode("%41%42"), "AB");
    assert_eq!(percent_decode("a%20b"), "a b");
    assert_eq!(percent_decode("100%25"), "100%");
    assert_eq!(percent_decode("%zz%41"), "%zzA");
    assert_eq!(percent_decode("%FF"), "%FF");
    assert_eq!(percent_decode("plain"), "plain");

    // Path semantics: '+' is a literal plus.
    assert_eq!(percent_decode_path("a+b"), "a+b");
    assert_eq!(percent_decode_path("%41+%42"), "A+B");
    assert_eq!(percent_decode_path("%C3%A9"), "é");
    assert_eq!(percent_decode_path("%FF"), "%FF");
    assert_eq!(percent_decode_path("plain"), "plain");
}

/// `get_query_param_decoded` decodes through the crate: multi-byte UTF-8
/// survives intact (the old byte-as-char loop produced mojibake).
#[test]
fn test_get_query_param_decoded_utf8() {
    let mut ctx = gritton::routing::RequestContext::new();
    ctx.query.insert(
        "q".to_string(),
        vec![UntrustedString::new("%C3%A9+%2B".to_string())],
    );
    assert_eq!(ctx.get_query_param_decoded("q").as_deref(), Some("é++"));
    assert_eq!(ctx.get_query_param_decoded("missing"), None);
}

#[test]
fn test_rejects_huge_content_length() {
    // Regression: h_end + 4 + content_length overflowed usize in parse().
    let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 18446744073709551615\r\n\r\nhello";
    assert!(parse_raw(raw).is_err());
}
