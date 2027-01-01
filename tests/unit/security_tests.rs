use gritton::security::{jwt::JwtHandler, xss::{Sanitizer, UntrustedString}};
use regex::Regex;
use std::{
    io::{Read, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};
use gritton::security::jwt::{Claims};
use std::time::{SystemTime, UNIX_EPOCH};

/// Try to reach the test server; `None` means "skip this test".
fn connect_or_skip() -> Option<TcpStream> {
    match TcpStream::connect("127.0.0.1:8000") {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("skipping: no server on 127.0.0.1:8080 ({e})");
            None
        }
    }
}

//___________________ CORE SECURITY TESTS ___________________\\

/// P1.6: session auth defaults CSRF on; JWT auth has no ambient credential
/// to ride, so its guard stays off (the guard step is skipped entirely
/// when a JWT handler is configured).
#[test]
fn test_auth_middleware_csrf_defaults() {
    use gritton::middleware::AuthMiddleware;

    let session = AuthMiddleware::new_session(vec!["/login".to_string()], Some("/login"));
    assert!(session.enable_csrf, "session mode must default CSRF on");
    assert!(session.csrf_exempt_paths.is_empty());

    // Per-route exemption builder: exempt paths are recorded for the guard
    // (and do not make the route public/auth-free).
    let session = AuthMiddleware::new_session(vec!["/login".to_string()], Some("/login"))
        .csrf_exempt("/webhooks/**")
        .csrf_exempt("/auth/login");
    assert_eq!(session.csrf_exempt_paths.len(), 2);
    assert_eq!(session.csrf_exempt_paths[0], "/webhooks/**");

    let jwt = AuthMiddleware::new_jwt(
        JwtHandler::new("test-secret"),
        vec!["/login".to_string()],
        Some("/login"),
    );
    assert!(!jwt.enable_csrf, "JWT mode has no ambient credential to protect");
}

/// Sanitizer now delegates to the `html-escape` crate: `encode` keeps the
/// historical byte-identical output (encode_safe set), and the
/// context-specific encoders escape only what their context requires.
#[test]
fn test_sanitizer_delegates_to_html_escape_crate() {
    let raw = "<a href=\"x\">'&/</a>";

    assert_eq!(
        Sanitizer::encode(raw).into_string(),
        "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;&#x2F;&lt;&#x2F;a&gt;"
    );
    assert_eq!(
        Sanitizer::encode_text(raw).into_string(),
        "&lt;a href=\"x\"&gt;'&amp;/&lt;/a&gt;"
    );
    assert_eq!(
        Sanitizer::encode_double_quoted_attribute(raw).into_string(),
        "&lt;a href=&quot;x&quot;&gt;'&amp;/&lt;/a&gt;"
    );
    assert_eq!(
        Sanitizer::encode_single_quoted_attribute(raw).into_string(),
        "&lt;a href=\"x\"&gt;&#x27;&amp;/&lt;/a&gt;"
    );
    assert_eq!(
        Sanitizer::html_decode("&lt;b&gt;&amp;&#x27;"),
        "<b>&'"
    );
    // Roundtrip through the historical encoder.
    let encoded = Sanitizer::encode("<b>&'");
    assert_eq!(Sanitizer::html_decode(&encoded.into_string()), "<b>&'");
}

/// `#[derive(GritSanitizer)]` clean rules backed by the crates:
/// html_decode / url_encode / html_escape (incl. Option fields).
#[test]
fn test_grit_sanitizer_crate_backed_rules() {
    use gritton::security::sanitizer::GritSanitizable;

    #[derive(gritton::GritSanitizer)]
    struct CleanDto {
        #[clean(html_decode)]
        comment: String,
        #[clean(url_encode)]
        slug: String,
        #[clean(html_escape)]
        note: Option<String>,
        #[clean(url_encode)]
        opt: Option<String>,
    }

    let mut dto = CleanDto {
        comment: "&lt;b&gt;hi&lt;/b&gt;".to_string(),
        slug: "a b&c".to_string(),
        note: Some("<x>".to_string()),
        opt: None,
    };
    dto.sanitize();

    assert_eq!(dto.comment, "<b>hi</b>");
    assert_eq!(dto.slug, "a%20b%26c");
    assert_eq!(dto.note.as_deref(), Some("&lt;x&gt;"));
    assert_eq!(dto.opt, None);
}

/// P1.7: login rotates the session id (fixation defense) and regenerates
/// the CSRF token; logout evicts the session and drops the identity.
#[test]
fn test_login_rotates_session_id_and_logout_evicts() {
    use gritton::middleware::auth::get_session_store;
    use gritton::routing::RequestContext;

    let store = get_session_store().clone();
    let (arc, _) = store.get_or_create(None);
    let old_id = arc.lock().unwrap().id.clone();

    let mut ctx = RequestContext::new();
    ctx.session = Some(arc.clone());
    ctx.session_store = Some(store.clone());

    ctx.login_user_id("user-42");

    let new_id = arc.lock().unwrap().id.clone();
    assert_ne!(new_id, old_id, "login must rotate the session id");
    assert!(store.get(&old_id).is_none(), "old sid must not resolve");
    assert!(store.get(&new_id).is_some());
    assert_eq!(arc.lock().unwrap().user_id.as_deref(), Some("user-42"));
    assert!(
        arc.lock().unwrap().data.contains_key("csrf_token"),
        "login must leave a fresh CSRF token"
    );
    {
        let jar = ctx.cookies.lock().unwrap();
        let cookie = jar
            .outgoing
            .get("GSESSION_ID")
            .expect("rotated sid must be staged as a signed cookie");
        assert!(cookie.value.starts_with(&new_id), "cookie: {}", cookie.value);
    }

    ctx.logout();
    assert!(store.get(&new_id).is_none(), "logout must evict");
    assert!(arc.lock().unwrap().user_id.is_none());
}

/// P1.9: production 5xx error pages are generic; details shown in dev only.
#[test]
fn test_production_5xx_error_page_hides_technical_details() {
    use gritton::routing::RequestContext;
    use gritton::security::errors::{default_framework_error_handler, ShieldError};

    let secret = "SQLError: relation secret_table missing at /srv/appdb";
    let render = |secret: &str| {
        let fut = default_framework_error_handler(
            RequestContext::new(),
            ShieldError::database_failure(secret.to_string()),
        );
        let res = gritton::deps::tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(fut);
        let (bytes, _) = res.resolve();
        String::from_utf8(bytes).unwrap()
    };

    std::env::set_var("APP_ENV", "production");
    let prod_body = render(secret);
    std::env::remove_var("APP_ENV");
    assert!(!prod_body.contains("secret_table"), "production leaked details");
    assert!(prod_body.contains("unexpected error occurred"), "{prod_body}");

    let dev_body = render(secret);
    assert!(dev_body.contains("secret_table"), "dev should keep details");
}

#[test]
fn test_scape_unsafe_payload() {
    let unsafe_payload = UntrustedString::new("<script>alert(1)</script>".to_string());

    let safe_payload = Sanitizer::encode(unsafe_payload.as_str());

    let re = Regex::new(r"[<>]").unwrap();
    assert!(!re.is_match(&safe_payload.to_string()));
}

#[test]
fn test_html_attributes_are_escaped() {
    let payload = UntrustedString::new("<img src=x onerror=alert(1)>".to_string());

    let safe = Sanitizer::encode(payload.as_str());

    assert!(!safe.to_string().contains("<img"));
}

#[test]
fn test_large_body_rejected() {
    let Some(mut stream) = connect_or_skip() else { return };


    let body = ">".repeat(1024 * 1024 + 1);

    let request = format!(
        "POST / HTTP/1.1\r\n\
        Host: localhost\r\n\
        Content-Length: {}\r\n\
        \r\n\
        ",
        body.len()
    );

    stream.write_all(request.as_bytes()).unwrap();

    let mut buffer = Vec::new();
    stream.read_to_end(&mut buffer).unwrap();

    let response = String::from_utf8_lossy(&buffer);

    assert!(response.contains("400 Bad Request"));
}

#[test]
fn test_large_body_terminate_connection() {
    let Some(mut stream) = connect_or_skip() else { return };

    let body = ">".repeat(1024 * 1024 + 1);

    let request = format!(
        "POST / HTTP/1.1\r\n\
        Host: localhost\r\n\
        Content-Length: {}\r\n\
        \r\n\
        {}
        ",
        100, body
    );

    stream.write_all(request.as_bytes()).unwrap();

    let mut buffer: Vec<u8> = Vec::new();
    match stream.read_to_end(&mut buffer) {
        Ok(_) => {
            let response = String::from_utf8_lossy(&buffer);
            assert!(response.contains("400 Bad Request"));
        }

        Err(e) => {
            println!("Connection terminated successfully: {}", e);
        }
    }
}

// ___________________ Slowloris Attack Simulation___________________\\

#[test]
fn test_header_slowloris() {
    let Some(mut stream) = connect_or_skip() else { return };

    let partial = "GET / HTTP/1.1\r\nHost: localhost\r\n";

    for byte in partial.bytes() {
        stream.write_all(&[byte]).unwrap();
        thread::sleep(Duration::from_secs(1));
    }

    thread::sleep(Duration::from_secs(20));
}

#[test]
fn test_body_slowloris() {
    let Some(mut stream) = connect_or_skip() else { return };

    let start_time = Instant::now();

    let body = ">".repeat(10 + 1);

    let partial_request = format!(
        "POST / HTTP/1.1\r\n\
        Host: localhost\r\n\
        Content-Length: {}\r\n\
        \r\n\
        ",
        body.len()
    );

    stream.write_all(&partial_request.as_bytes()).unwrap();

    let mut i = 0;
    for byte in body.bytes() {
        stream.write_all(&[byte]).unwrap();
        thread::sleep(Duration::from_secs(1));
        i += 1;
        println!("{:?} {}", start_time.elapsed(), i);
    }

    let mut buffer: Vec<u8> = Vec::new();
    match stream.read_to_end(&mut buffer) {
        Ok(_) => {
            let response = String::from_utf8_lossy(&buffer);
            assert!(response.contains("400 Bad Request"));
        }

        Err(e) => {
            println!("Connection terminated successfully: {}", e);
        }
    }
}

#[test]
fn test_xss_defensive_string_wrapping() {
    // Simulate an adversarial payload vector coming from user input
    let raw_attack = "<script>alert('compromised')</script>".to_string();
    let untrusted = UntrustedString::new(raw_attack);

    let clean_output = Sanitizer::url_encode(&untrusted.as_str());

    // Ensure HTML special entities are cleanly encoded to render the script harmless
    let output_str = clean_output;

    assert!(
        !output_str.contains("<script>"),
        "Security Leak: Framework failed to encode opening HTML script element!"
    );
}

#[test]
fn test_xss_trusted_string_bypass() {
    // Ensure that explicit developer exemptions via Sanitizer::trust bypass encoding
    let explicit_html = "<div>Safe Layout</div>";
    let trusted = Sanitizer::trust(explicit_html);

    assert_eq!(trusted.to_string(), "<div>Safe Layout</div>");
}

#[test]
fn test_jwt_signature_and_claims_lifecycle() {
    let secret_key = "super_secret_crypto_key_for_gritton_testing_32_bytes";
    
    // Get current Unix timestamp
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Build authentic claims matching your Claims struct template
    let expected_claims = Claims {
        sub: "user_admin_01".to_string(),
        role: "ADMIN".to_string(),
        exp: now as usize + 3600, // Expires in 1 hour
    };

    let jwt_handler = JwtHandler::new(secret_key);

    // Mint the token using the framework's encoding routine
    let token = jwt_handler.sign(&expected_claims)
        .expect("Failed to encode cryptographically secure JWT token");

    // Decode token successfully using the valid key
    let decoded_result = jwt_handler.verify(&token);
    assert!(decoded_result.is_ok(), "Failed to decode perfectly authentic JWT token");

    let claims = decoded_result.unwrap();
    assert_eq!(claims.sub, "user_admin_01");
    assert_eq!(claims.role, "ADMIN");
}

#[test]
fn test_jwt_tamper_rejection() {
    let secret_key = "super_secret_crypto_key_for_gritton_testing_32_bytes";
    let wrong_key = "wrong_attacker_secret_key_for_gritton_testing_32_bytes";
    
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let original_claims = Claims {
        sub: "user_victim".to_string(),
        role: "USER".to_string(),
        exp: now as usize + 3600,
    };

    let jwt_handler = JwtHandler::new(secret_key);
    
    // Mint a real token
    let token = jwt_handler.sign(&original_claims).unwrap();
    
    let jwt_handler = JwtHandler::new(wrong_key);

    // Attempting to decode with an invalid key must fail the cryptographic validation check
    let decoded_bad_key = jwt_handler.verify(&token);
    assert!(
        decoded_bad_key.is_err(),
        "Security Leak: Decryption routine accepted a token verified with a non-matching secret key!"
    );
}