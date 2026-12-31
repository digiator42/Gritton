use std::collections::HashMap;

use crate::{
    http::sse::SseStream,
    http::static_file,
    security::xss::{SafeHtml, Sanitizer, UntrustedString},
};
use serde::Serialize;

pub use super::cookie::{Cookie, SameSite};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HttpStatus {
    // --- 2xx Success ---
    Ok = 200,
    Created = 201,
    Accepted = 202,
    NoContent = 204,

    // --- 3xx Redirection ---
    MovedPermanently = 301,
    Found = 302,
    SeeOther = 303,
    NotModified = 304,

    // --- 4xx Client Errors ---
    BadRequest = 400,
    Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    MethodNotAllowed = 405,
    Conflict = 409,
    UnprocessableEntity = 422,
    TooManyRequests = 429,

    // --- 5xx Server Errors ---
    InternalServerError = 500,
    NotImplemented = 501,
    BadGateway = 502,
    ServiceUnavailable = 503,
}

impl HttpStatus {
    pub fn code(self) -> u16 {
        self as u16
    }
}

/// Map a status code to its canonical reason phrase.
///
/// The status line used to be emitted with a hardcoded `OK`, which meant every
/// response on the wire — including 404s and 500s — was labelled `200 OK` in
/// its reason phrase. Clients that key off the phrase (and every log reader)
/// were being actively misled.
pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        418 => "I'm a Teapot",
        422 => "Unprocessable Entity",
        425 => "Too Early",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Unknown",
    }
}

#[derive(Clone)]
pub enum ResponseBody {
    Html(SafeHtml),
    StaticFile(String),
    Json(String),
    /// Raw bytes with an explicit content type.
    ///
    /// Needed for anything that is neither text nor JSON — a `.wasm` module, a
    /// font, an image. `Json` and `Html` cannot carry these: both are `String`,
    /// so a binary payload would have to be transcoded to survive the trip, and
    /// the browser would reject the result for having the wrong content type.
    Bytes(Vec<u8>),
    /// A long-lived Server-Sent Events body, pumped incrementally onto the
    /// socket instead of being buffered behind a `Content-Length`.
    Stream(SseStream),
}

// impl as_str to ResponseBody
impl ResponseBody {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ResponseBody::Html(safe_html) => std::str::from_utf8(safe_html.as_bytes()).ok(),
            ResponseBody::StaticFile(_) => None,
            ResponseBody::Json(json_str) => Some(json_str.as_str()),
            // Not text by definition; callers that need text check the variant.
            ResponseBody::Bytes(_) => None,
            ResponseBody::Stream(_) => None,
        }
    }

    /// True when this body must be pumped onto the socket rather than written
    /// in a single `write_all`.
    pub fn is_streaming(&self) -> bool {
        matches!(self, ResponseBody::Stream(_))
    }
}

/// Framework extension trait to safely convert multiple variants into structural response bodies
pub trait IntoResponseBody {
    fn convert(self) -> (ResponseBody, String); // Returns (Body variant, Default Content-Type)
}

// Support Safe HTML (Maud markup/sanitizer objects)
impl IntoResponseBody for SafeHtml {
    fn convert(self) -> (ResponseBody, String) {
        (
            ResponseBody::Html(self),
            "text/html; charset=utf-8".to_string(),
        )
    }
}

// 2. Support Raw Strings or Formatted Message text
impl IntoResponseBody for String {
    fn convert(self) -> (ResponseBody, String) {
        // We assume raw strings are meant to be sent as safe plaintext/html bodies
        (
            ResponseBody::Html(Sanitizer::trust(&self)),
            "text/html; charset=utf-8".to_string(),
        )
    }
}

impl IntoResponseBody for &'static str {
    fn convert(self) -> (ResponseBody, String) {
        (
            ResponseBody::Html(Sanitizer::trust(self)),
            "text/html; charset=utf-8".to_string(),
        )
    }
}

// Create a wrapper struct specifically for explicit JSON data structures
#[derive(Serialize)]
pub struct JsonPayload<T>(pub T);

#[derive(Serialize)]
pub struct HtmlPayload<T>(pub T);

impl<T: serde::Serialize> IntoResponseBody for JsonPayload<T> {
    fn convert(self) -> (ResponseBody, String) {
        let json_string = serde_json::to_string(&self.0)
            .unwrap_or_else(|_| r#"{"error": "Internal Server Serialization Error"}"#.to_string());
        (
            ResponseBody::Json(json_string),
            "application/json; charset=utf-8".to_string(),
        )
    }
}

// Support owned HashMaps, e.g., HashMap<K, V>
impl<K, V> IntoResponseBody for HashMap<K, V>
where
    K: serde::Serialize + std::hash::Hash + Eq,
    V: serde::Serialize,
{
    fn convert(self) -> (ResponseBody, String) {
        let json_string = serde_json::to_string(&self)
            .unwrap_or_else(|_| r#"{"error": "Internal Server Serialization Error"}"#.to_string());
        (
            ResponseBody::Json(json_string),
            "application/json; charset=utf-8".to_string(),
        )
    }
}

// Support borrowed HashMaps, e.g., &HashMap<K, V>
impl<K, V> IntoResponseBody for &HashMap<K, V>
where
    K: serde::Serialize + std::hash::Hash + Eq,
    V: serde::Serialize,
{
    fn convert(self) -> (ResponseBody, String) {
        let json_string = serde_json::to_string(self)
            .unwrap_or_else(|_| r#"{"error": "Internal Server Serialization Error"}"#.to_string());
        (
            ResponseBody::Json(json_string),
            "application/json; charset=utf-8".to_string(),
        )
    }
}

// Support for Maud Templates Integration
impl IntoResponseBody for maud::PreEscaped<String> {
    fn convert(self) -> (ResponseBody, String) {
        // Maud guarantees its compiled payload buffer is already clean of XSS vulnerabilities.
        // We unpack the inner string out of the tuple struct wrapper safely.
        let compiled_html = self.0;

        (
            ResponseBody::Html(Sanitizer::trust(&compiled_html)),
            "text/html; charset=utf-8".to_string(),
        )
    }
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<Cookie>,
    pub body: ResponseBody,
}

/// A header name/value containing CR or LF would split the response head and
/// inject attacker-controlled headers. Such components are dropped at emit
/// time (the fields are `pub`, so constructor checks alone cannot cover
/// direct construction).
fn is_safe_header_component(s: &str) -> bool {
    !s.contains('\r') && !s.contains('\n')
}

/// Cookie components additionally may not contain `;`, which would let a
/// value smuggle in extra `Set-Cookie` attributes (e.g. `Domain=`).
fn is_safe_cookie_component(s: &str) -> bool {
    is_safe_header_component(s) && !s.contains(';')
}

/// Default Content-Security-Policy for HTML responses.
///
/// The framework's own pages (admin shell, Swagger UI, error page) load
/// scripts/styles from the CDNs listed here and use inline style/script, so
/// a `'self'`-only policy would break them out of the box. Everything else
/// is locked down: no objects, no plugins, no framing, same-origin forms,
/// bases and connections. A handler that sets its own `Content-Security-Policy`
/// header replaces this entirely (see `write_default_security_headers`).
const DEFAULT_CSP: &str = "default-src 'self'; \
    script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; \
    style-src 'self' 'unsafe-inline' https://unpkg.com; \
    img-src 'self' data:; font-src 'self' data:; \
    connect-src 'self'; object-src 'none'; \
    base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

impl Response {
    pub fn new(status: u16, body: SafeHtml) -> Self {
        Response {
            status,
            // No `Content-Type` here. The body variant already implies one and
            // `resolve()` supplies it, so a default in `headers` would be a
            // second source of truth -- and the earlier one, which silently won
            // over any type a handler set explicitly (`to_bytes` takes the first
            // matching header). Handlers that need a specific type push it.
            headers: vec![
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Html(body),
        }
    }

    /// Luxury modifier to attach a dynamic cookie wrapper directly to the response state
    pub fn with_cookie(mut self, cookie: Cookie) -> Self {
        self.cookies.push(cookie);
        self
    }

    pub fn static_file(path: &str) -> Self {
        Response {
            status: 200,
            headers: vec![
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::StaticFile(path.to_string()),
        }
    }

    /// Serve raw bytes with an explicit content type.
    ///
    /// The content type is mandatory rather than sniffed: a browser's decision
    /// to compile a module with `WebAssembly.instantiateStreaming` depends on
    /// `application/wasm` being exactly right, and a wrong type fails as a
    /// confusing stream error rather than an obvious one. Being explicit here is
    /// what keeps that decision in the handler's hands.
    ///
    /// ```ignore
    /// // Serve a wasm module the browser will actually compile.
    /// Response::asset(std::fs::read(path)?, "application/wasm")
    /// ```
    pub fn asset(body: impl Into<Vec<u8>>, content_type: &str) -> Self {
        Response {
            status: 200,
            headers: vec![
                ("Content-Type".to_string(), content_type.to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Bytes(body.into()),
        }
    }

    /// Writes the framework-default security headers that the handler did
    /// not already set (case-insensitive; a handler-set value always wins
    /// and is never duplicated).
    ///
    /// Applied here, at emit time, rather than in each constructor, because
    /// `headers` is `pub` and responses are also built by struct literal,
    /// middleware merges and error paths — the constructors alone missed
    /// `json()`/`asset()`/`sse()` for `X-Frame-Options`.
    ///
    /// `Cross-Origin-Embedder-Policy` is deliberately not defaulted:
    /// `require-corp` would block the CDN subresources the bundled admin
    /// and Swagger pages load. Set it explicitly where the app is ready.
    fn write_default_security_headers(&self, raw: &mut Vec<u8>, effective_content_type: &str) {
        use std::io::Write;

        let mut defaults: Vec<(&str, String)> = vec![
            ("X-Content-Type-Options", "nosniff".to_string()),
            ("X-Frame-Options", "DENY".to_string()),
            (
                "Referrer-Policy",
                "strict-origin-when-cross-origin".to_string(),
            ),
            (
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=(), payment=()".to_string(),
            ),
            ("Cross-Origin-Opener-Policy", "same-origin".to_string()),
        ];

        if effective_content_type.starts_with("text/html") {
            defaults.push(("Content-Security-Policy", DEFAULT_CSP.to_string()));
        }

        if crate::core::env::get_env("APP_ENV", "development") == "production" {
            defaults.push((
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains".to_string(),
            ));
        }

        // Dynamic responses must not be stored by browsers or shared
        // caches: JSON APIs, anything setting a cookie (session/auth
        // flows), redirects to login, 401s and HTML pages (ZAP 10049 fires
        // on all of those when storable). The two cacheable-by-design body
        // kinds are exempt: framework-served static files and raw-byte
        // assets (wasm/fonts/images via `Response::asset`). A handler-set
        // Cache-Control (e.g. `public, max-age=60`) always wins.
        let cacheable_asset = matches!(
            self.body,
            ResponseBody::StaticFile(_) | ResponseBody::Bytes(_)
        );
        if !cacheable_asset {
            // The full non-storable set, not just `no-store`: legacy
            // HTTP/1.0 intermediaries key off Pragma/Expires, and ZAP's
            // 10049 reads a bare `no-store` as incomplete.
            defaults.push((
                "Cache-Control",
                "no-store, no-cache, must-revalidate, private".to_string(),
            ));
            defaults.push(("Pragma", "no-cache".to_string()));
            defaults.push(("Expires", "Thu, 01 Jan 1970 00:00:00 GMT".to_string()));
        }

        for (key, value) in defaults {
            if self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(key))
            {
                continue;
            }
            let _ = write!(raw, "{}: {}\r\n", key, value);
        }
    }

    /// Serializes the response into raw bytes for the TCP stream safely
    pub fn to_bytes(&self, body_bytes: &[u8], content_type: &str) -> Vec<u8> {
        use std::io::Write;

        // An explicit `Content-Type` header wins over the one implied by the
        // body variant. `content_type` comes from `resolve()`, which only knows
        // the variant -- an `Html` body is `text/html` regardless of intent, so
        // a handler serving CSV or plain text from one has to be able to say so.
        // Without this the header is skipped below and the declared type is
        // silently lost.
        let content_type = self
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.as_str())
            .unwrap_or(content_type);

        // Write straight into the final buffer instead of building an intermediate
        // `String` through a chain of `format!`/`push_str` calls — each `format!`
        // was its own heap allocation, on top of `response` itself reallocating as
        // it grew past its starting capacity.
        let mut raw = Vec::with_capacity(256 + body_bytes.len());

        let _ = write!(
            raw,
            "HTTP/1.1 {} {}\r\n",
            self.status,
            reason_phrase(self.status)
        );
        let _ = write!(raw, "Content-Type: {}\r\n", content_type);
        let _ = write!(raw, "Content-Length: {}\r\n", body_bytes.len());

        self.write_default_security_headers(&mut raw, content_type);

        // Add standard headers, skipping keys we've already written explicitly (case-insensitive)
        for (key, value) in &self.headers {
            // Skip duplicates to prevent splitting the browser frame pipeline
            if key.eq_ignore_ascii_case("content-type")
                || key.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            if !is_safe_header_component(key) || !is_safe_header_component(value) {
                continue;
            }

            let _ = write!(raw, "{}: {}\r\n", key, value);
        }

        for cookie in &self.cookies {
            let same_site_str = match cookie.same_site {
                SameSite::Strict => "Strict",
                SameSite::Lax => "Lax",
                SameSite::None => "None",
            };

            if !is_safe_cookie_component(&cookie.name) || !is_safe_cookie_component(&cookie.value) {
                continue;
            }

            let _ = write!(
                raw,
                "Set-Cookie: {}={}; Max-Age={}; SameSite={}; Path=/",
                cookie.name, cookie.value, cookie.max_age, same_site_str
            );

            if cookie.http_only {
                let _ = raw.write_all(b"; HttpOnly");
            }
            if cookie.secure {
                let _ = raw.write_all(b"; Secure");
            }

            let _ = raw.write_all(b"\r\n");
        }

        // Terminate header parsing sequence cleanly
        let _ = raw.write_all(b"\r\n");
        raw.extend_from_slice(body_bytes);

        raw
    }

    /// Serializes only the response head, with `Content-Length` set to
    /// `body_len` but no body bytes. For `HEAD` requests (RFC 9110 §9.3.2):
    /// identical headers to the corresponding `GET`, empty body — sending
    /// the body would desync the next response on a keep-alive connection.
    pub fn to_bytes_head(&self, body_len: usize, content_type: &str) -> Vec<u8> {
        // The head is a prefix of the full serialization (body bytes are
        // appended last), so serialize with a placeholder body of the
        // right length and truncate it away.
        let mut raw = self.to_bytes(&vec![0u8; body_len], content_type);
        raw.truncate(raw.len() - body_len);
        raw
    }

    /// Serializes only the response head for a streaming body.
    ///
    /// Deliberately omits `Content-Length`: an SSE stream has no knowable
    /// length, so the body is delimited by connection close, which is what the
    /// event-stream framing rules require.
    pub fn to_stream_head_bytes(&self, content_type: &str) -> Vec<u8> {
        use std::io::Write;

        let mut raw = Vec::with_capacity(256);
        let _ = write!(
            raw,
            "HTTP/1.1 {} {}\r\n",
            self.status,
            reason_phrase(self.status)
        );
        let _ = write!(raw, "Content-Type: {}\r\n", content_type);

        self.write_default_security_headers(&mut raw, content_type);

        for (key, value) in &self.headers {
            if key.eq_ignore_ascii_case("content-type")
                || key.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            if !is_safe_header_component(key) || !is_safe_header_component(value) {
                continue;
            }
            let _ = write!(raw, "{}: {}\r\n", key, value);
        }

        for cookie in &self.cookies {
            let same_site_str = match cookie.same_site {
                SameSite::Strict => "Strict",
                SameSite::Lax => "Lax",
                SameSite::None => "None",
            };
            if !is_safe_cookie_component(&cookie.name) || !is_safe_cookie_component(&cookie.value) {
                continue;
            }

            let _ = write!(
                raw,
                "Set-Cookie: {}={}; Max-Age={}; SameSite={}; Path=/",
                cookie.name, cookie.value, cookie.max_age, same_site_str
            );
            if cookie.http_only {
                let _ = raw.write_all(b"; HttpOnly");
            }
            if cookie.secure {
                let _ = raw.write_all(b"; Secure");
            }
            let _ = raw.write_all(b"\r\n");
        }

        let _ = raw.write_all(b"\r\n");
        raw
    }

    /// Build a `text/event-stream` response backed by a live [`SseStream`].
    ///
    /// The header set is the one mandated for event streams: no caching, no
    /// proxy buffering, and a connection that stays open. `X-Accel-Buffering`
    /// is what stops nginx from coalescing frames and destroying the streaming
    /// semantics.
    pub fn sse(stream: SseStream) -> Self {
        Response {
            status: HttpStatus::Ok.code(),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/event-stream; charset=utf-8".to_string(),
                ),
                (
                    "Cache-Control".to_string(),
                    "no-cache, no-store, no-transform".to_string(),
                ),
                ("Connection".to_string(), "keep-alive".to_string()),
                ("X-Accel-Buffering".to_string(), "no".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Stream(stream),
        }
    }

    /// A premium API helper that serializes data structure payloads automatically
    pub fn json<T: serde::Serialize>(status: HttpStatus, data: &T) -> Self {
        let json_string = serde_json::to_string(data)
            .unwrap_or_else(|_| r#"{"error": "Internal Server Serialization Error"}"#.to_string());

        Response {
            status: status.code(),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/json; charset=utf-8".to_string(),
                ),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Json(json_string),
        }
    }

    /// Kernel Resolver modification to emit bytes
    pub fn resolve(&self) -> (Vec<u8>, String) {
        match &self.body {
            ResponseBody::Html(html) => (html.as_bytes().to_vec(), "text/html".to_string()),
            ResponseBody::Json(json_str) => {
                (json_str.as_bytes().to_vec(), "application/json".to_string())
            }
            // The caller supplied the type; it is authoritative here, so this
            // branch contributes no `Content-Type` of its own.
            ResponseBody::Bytes(bytes) => (bytes.clone(), String::new()),
            // Never reached: `handle_connection` intercepts streaming bodies and
            // pumps them onto the socket instead of calling `resolve`.
            ResponseBody::Stream(_) => (Vec::new(), "text/event-stream".to_string()),
            ResponseBody::StaticFile(path) => {
                static_file::serve_static(path).unwrap_or_else(|_| {
                    (
                        Sanitizer::trust("<h1>404 File Not Found</h1>")
                            .as_bytes()
                            .to_vec(),
                        "text/html".to_string(),
                    )
                })
            }
        }
    }

    /// True when this response carries a live stream rather than a buffered body.
    pub fn is_streaming(&self) -> bool {
        self.body.is_streaming()
    }

    /// Creates an HTTP redirect response (typically 302 Found or 303 See Other)
    /// forcing the browser to seamlessly navigate to a target destination URL.
    pub fn redirect(status: u16, location: &str) -> Self {
        Response {
            status,
            headers: vec![
                ("Location".to_string(), location.to_string()),
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Html(Sanitizer::trust(
                format!(
                    "Redirecting to <a href=\"{}\">{}</a>...",
                    Sanitizer::encode(location),
                    Sanitizer::encode(location)
                )
                .as_str(),
            )),
        }
    }

    /// Return a proper HTTP 302 response with the right headers and a simple HTML body
    /// forcing the browser to seamlessly navigate to a target destination URL.
    pub fn navigate_to(location: &str) -> Response {
        Response {
            status: 302, // standard redirect status
            headers: vec![
                ("Location".to_string(), location.to_string()),
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
            ],
            cookies: Vec::new(),
            body: ResponseBody::Html(Sanitizer::trust(
                format!(
                    "Redirecting to <a href=\"{}\">{}</a>...",
                    Sanitizer::encode(location),
                    Sanitizer::encode(location)
                )
                .as_str(),
            )),
        }
    }

    /// Attach a custom header dynamically to the response (Builder pattern)
    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    /// Attach multiple custom headers at once
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Merge in the headers a middleware added while handling the request.
    ///
    /// Middleware has no handle on the `Response` — the server builds it after the
    /// handler returns — so the supported channel for a middleware to influence
    /// the response is `ctx.headers`. This method turns that channel into actual
    /// response headers, with two rules that the naive implementation got wrong:
    ///
    /// * **Client-sent headers are never reflected.** `request_header_names` is the
    ///   set of names that arrived with the request. Copying the whole header map
    ///   back would echo `Cookie` and `Authorization` into the response, putting a
    ///   live session id or bearer token into any proxy or CDN cache that stores
    ///   it. Only names *absent* from that set can have been added by middleware.
    /// * **Existing headers win, case-insensitively.** HTTP header names are
    ///   case-insensitive, so a handler that already set `X-Request-Id` must
    ///   suppress a middleware's `x-request-id` rather than emit the pair.
    ///
    /// The collision check is per *name*, evaluated once before the values are
    /// copied — checking inside the value loop would drop every value after the
    /// first, since the first push would make the name look present.
    ///
    /// Comparison is done case-insensitively on both sides because request header
    /// names are lowercased during parsing while middleware and handler code is
    /// free to use any casing.
    pub fn merge_middleware_headers(
        &mut self,
        middleware_headers: &std::collections::HashMap<String, Vec<UntrustedString>>,
        request_header_names: &std::collections::HashSet<String>,
    ) {
        for (key, values) in middleware_headers.iter() {
            if request_header_names.contains(&key.to_lowercase()) {
                continue;
            }

            if self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(key))
            {
                continue;
            }

            for value in values {
                // Only names absent from the request reach here, so this is a
                // framework/middleware-set value, not client input being echoed.
                self.headers.push((key.clone(), value.as_str().to_string()));
            }
        }
    }

    /// Build a JSON response with a specific status code and data (returns the response)
    pub fn json_with<T: serde::Serialize>(status: HttpStatus, data: &T) -> Self {
        Self::json(status, data)
    }

    // ─── 2xx JSON SUCCESS RESPONSES ───

    /// 200 OK — JSON success
    pub fn json_ok<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Ok, data)
    }

    /// 201 Created — JSON success
    pub fn json_created<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Created, data)
    }

    /// 202 Accepted — JSON success
    pub fn json_accepted<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Accepted, data)
    }

    /// 204 No Content — Empty JSON response (no body)
    pub fn json_no_content() -> Self {
        Self::json(HttpStatus::NoContent, &serde_json::json!({}))
    }

    // ─── 4xx JSON ERROR RESPONSES ───

    /// 400 Bad Request — JSON error
    pub fn json_bad_request<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::BadRequest, data)
    }

    /// 401 Unauthorized — JSON error
    pub fn json_unauthorized<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Unauthorized, data)
    }

    /// 403 Forbidden — JSON error
    pub fn json_forbidden<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Forbidden, data)
    }

    /// 404 Not Found — JSON error
    pub fn json_not_found<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::NotFound, data)
    }

    /// 409 Conflict — JSON error
    pub fn json_conflict<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::Conflict, data)
    }

    /// 422 Unprocessable Entity — JSON validation error
    pub fn json_unprocessable<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::UnprocessableEntity, data)
    }

    /// 429 Too Many Requests — JSON error
    pub fn json_too_many_requests<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::TooManyRequests, data)
    }

    // ─── 5xx JSON ERROR RESPONSES ───

    /// 500 Internal Server Error — JSON error
    pub fn json_internal_error<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::InternalServerError, data)
    }

    /// 501 Not Implemented — JSON error
    pub fn json_not_implemented<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::NotImplemented, data)
    }

    /// 503 Service Unavailable — JSON error
    pub fn json_service_unavailable<T: serde::Serialize>(data: &T) -> Self {
        Self::json(HttpStatus::ServiceUnavailable, data)
    }

    // ─── CONVENIENCE: Quick JSON Errors (Common Patterns) ───

    /// 400 Bad Request — Quick error message
    pub fn json_error(message: impl Into<String>) -> Self {
        Self::json_bad_request(&serde_json::json!({
            "error": message.into()
        }))
    }

    /// 404 Not Found — Quick not found response
    pub fn json_not_found_msg(message: impl Into<String>) -> Self {
        Self::json_not_found(&serde_json::json!({
            "error": message.into()
        }))
    }

    /// 401 Unauthorized — Quick unauthorized response
    pub fn json_unauthorized_msg(message: impl Into<String>) -> Self {
        Self::json_unauthorized(&serde_json::json!({
            "error": message.into()
        }))
    }

    /// 403 Forbidden — Quick forbidden response
    pub fn json_forbidden_msg(message: impl Into<String>) -> Self {
        Self::json_forbidden(&serde_json::json!({
            "error": message.into()
        }))
    }

    /// 422 Validation Error — Quick validation error
    pub fn json_validation_error(errors: HashMap<String, Vec<String>>) -> Self {
        Self::json_unprocessable(&serde_json::json!({
            "errors": errors
        }))
    }

    /// 500 Internal Error — Quick internal error
    pub fn json_internal_error_msg(message: impl Into<String>) -> Self {
        Self::json_internal_error(&serde_json::json!({
            "error": message.into()
        }))
    }

    // ─── Core polymorphic base constructor ───
    pub fn build<B: IntoResponseBody>(status: HttpStatus, payload: B) -> Self {
        let (body, content_type) = payload.convert();

        Response {
            status: status.code(),
            headers: vec![
                ("Content-Type".to_string(), content_type),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
            ],
            cookies: Vec::new(),
            body,
        }
    }

    // --- 2xx SUCCESS RESPONSES (HTML/General) ---
    pub fn ok<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::Ok, payload)
    }

    pub fn created<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::Created, payload)
    }

    // --- 4xx CLIENT ERRORS (HTML/General) ---
    pub fn bad_request<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::BadRequest, payload)
    }

    pub fn unauthorized<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::Unauthorized, payload)
    }

    pub fn forbidden<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::Forbidden, payload)
    }

    pub fn not_found<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::NotFound, payload)
    }

    pub fn conflict<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::Conflict, payload)
    }

    pub fn too_many_requests<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::TooManyRequests, payload)
    }

    // --- 5xx SERVER ERRORS (HTML/General) ---
    pub fn internal_error<B: IntoResponseBody>(payload: B) -> Self {
        Self::build(HttpStatus::InternalServerError, payload)
    }
}
