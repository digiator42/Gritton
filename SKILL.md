---
name: gritton
description: >-
  Use when writing or reviewing any Gritton handler, controller, DTO, template, auth, session, JWT, SQL or input-parsing code. Enforces security-first handling of UntrustedString (never raw as_str() on user input unless encoded first), Sanitizer/GritSanitizer encoding, built-in AuthMiddleware and SecurityFilterChain, and parameterized SQL. Keywords - gritton security, UntrustedString, UntrustedBytes, UntrustedJson, raw_body, Sanitizer, GritSanitizer, XSS, AuthMiddleware, security_chain, SecurityFilterChain, JWT, RBAC, declare_security_caps.
---

# Gritton Security-First Rules (mandatory for agents)

Prime directive: **every byte that arrives from the network is untrusted
until the framework has encoded or validated it.** Gritton's types exist to
make the unsafe path awkward and the safe path obvious — use them as
designed, never work around them. When in doubt, encode first, then use.

## 1. `UntrustedString` — never raw `as_str()` by default

Kernel-parsed input (form fields, query/path params, headers) is
`UntrustedString`. Its raw accessors — `as_str()`, `to_string()`, and
`Display` (`format!("{}", v)`) — all return the **unsanitized** payload.
Treat every one of them as an escape hatch, not an accessor.

The byte/JSON surfaces follow the same rule: `ctx.raw_body`,
`Request.body`, and `WsIncoming::Message(bytes)` are `UntrustedBytes`
(raw escapes: `as_bytes()`, `into_bytes()`; typed parse: `parse::<T>()`),
and `ctx.json_body()` returns `UntrustedJson` (raw escapes: `as_value()`,
`into_value()`; typed parse: `parse::<T>()`; derefs to `Value`). Same
allowed-cases table below — parse/encode/bind first. WebSocket handlers
receive the framework-parsed typed message (`H::Message`), never raw frame
bytes; MCP tool arguments are schema-validated by the engine before the
handler runs. `ctx.resolve_client_ip()` honors `X-Forwarded-For` only from
peers in `trusted_proxies` (`Router::trusted_proxies` /
`GRIT_TRUSTED_PROXIES`); never read the raw header for identity.

**Forbidden by default:** calling `.as_str()` / `.to_string()` /
`format!("{}", v)` on untrusted input and using the result in output,
logic branching on raw content, redirects, headers, logs, or SQL text.

**Allowed only in these cases:**

| Use | Why it's safe |
|---|---|
| As the argument to `Sanitizer::encode(...)` / `Sanitizer::url_encode(...)` | Encoding happens immediately |
| As a **parameter binding** (sea-orm `Statement::from_sql_and_values`, query-builder binds) | Never interpolated into SQL text |
| Via `.parse::<T>()` | Typed conversion with a parse `Result` you must handle |
| Equality / length / emptiness checks that emit no output | No exfiltration channel |
| After `#[clean(html_escape)]` sanitization (field is already encoded) | Still prefer keeping it a `SafeHtml` for HTML |

Everything else must go through encoding first:

```rust
// HTML context: encode first, then render the SafeHtml — never the raw string.
let safe = Sanitizer::encode(name.as_str());
Response::ok(safe)
```

```rust
// FORBIDDEN: raw input into HTML / headers / redirects / logs
format!("<p>{}</p>", user_input.as_str())          // XSS
Response::redirect(302, &user_input.as_str())      // open redirect / header injection
format!("SELECT * FROM t WHERE x = '{}'", v.as_str()) // SQL injection

// CORRECT: encode for the target context first
let safe_html = Sanitizer::encode(user_input.as_str());       // HTML
let url_part  = Sanitizer::url_encode(user_input.as_str());   // URL query
let parsed_id: i64 = user_input.parse()?;                     // typed value
```

## 2. DTOs: `#[derive(GritSanitizer)]` on every input struct

Declare cleaning per field. **Trap:** the blanket `GritSanitizable for
String` is a no-op — a field without `#[clean(...)]` rules is *not*
sanitized, even though the struct compiles.

```rust
#[derive(Deserialize, GritSanitizer)]
pub struct CheckoutRequest {
    #[clean(trim, lowercase)]
    pub email: String,

    #[clean(html_escape, trim)]
    pub note: String,

    #[clean(nested)]            // recurse into nested DTO sanitizers
    pub address: Address,

    pub amount: u64,
}
```

Rules: `trim`, `html_escape`, `html_decode`, `lowercase`, `uppercase`,
`url_decode`, `url_encode`, `nested` (recurses into
`Option<T>`/`Vec<T>`/nested structs). All escaping finally delegates to
the `html-escape` crate (`Sanitizer::encode*`); prefer its context-specific
encoders (`encode_text`, `encode_double_quoted_attribute`, …) over the
all-purpose `encode` where the context is known.

Parse bodies only through the sanitizing path:

```rust
let payload: CheckoutRequest = match ctx.json().await {
    Ok(p) => p,
    Err(_) => return Response::json_bad_request(&ErrorResponse { error: "invalid payload".into() }),
};
```

`ctx.json::<T>()` deserializes **and** calls `sanitize()` in place.
`ctx.json_body()` returns an `UntrustedJson` (derefs to a raw `Value`) with
**no sanitization** — never use it as the input path for user data. With the
`validator` feature, `ctx.validated_json::<T>()` adds structural validation
on top (derive it via the re-exported `gritton::Validate` — no direct
`validator` dependency needed).

## 3. Output encoding & `Sanitizer::trust`

- `Sanitizer::encode(&str) -> SafeHtml` for any user data reaching HTML.
- `Sanitizer::url_encode` / `url_decode` for URL contexts.
- `Sanitizer::trust(...)` **only** for compile-time literal/framework
  strings with zero user data interpolated. Passing variables, format
  results, or DB content into `trust` is a security bug, full stop.
- JSON responses (`Response::json_ok`, `json_created`, …) still require
  sanitized DTOs on the way in — output encoding is not input validation.

## 4. AuthN/AuthZ: built-ins only, default-deny

Never hand-roll authentication or authorization in handlers (no manual
password/header/token string comparisons, no decode-without-verify JWT
parsing). Use exactly one of the framework mechanisms:

**Declarative chains (preferred for route-level policy):**

```rust
#[security_chain(name = "api", order = 10)]
fn api_chain() -> SecurityFilterChain {
    SecurityFilterChain::builder()
        .matching("/api/**")
        .authorize_public("/api/public/**")
        .authorize_role("Admin", "/api/admin/**")
        .any_request(AccessRule::authenticated())
        .build()
}
```

Rules: `AccessRule::permit_all()` / `authenticated()` / `has_role(role)` /
`deny_all()`. Public surface is an explicit allowlist
(`authorize_public`); everything else defaults to authenticated or denied.
Never end a chain with a blanket `permit_all()` catch-all.

**Middleware auth (session or JWT):**

```rust
let auth = AuthMiddleware::new_session(
    vec!["/auth/login".into(), "/static/**".into()],
    Some("/login"),
);
// CSRF protection is ON by default for session auth: state-changing
// requests need the session token (`x-csrf-token` header or `csrf_token`
// form field — see `ctx.get_csrf_token()`). Opt out via
// `enable_csrf = false` only for non-browser/API clients.
router.add_middleware(auth);
```

`AuthMiddleware::new_session(public_paths, redirect)` for cookie sessions
(CSRF on by default; login routes go in `public_paths`, which skips CSRF
entirely — or exempt a single authenticated route with
`.csrf_exempt("/path/**")`, which skips only the CSRF check),
`new_jwt(handler, public_paths, redirect)` for stateless tokens (no CSRF
guard — bearer tokens are not ambient). Public paths are Ant-style
patterns — keep them narrow and explicit.

**JWT:** `Claims::new(subject, role, duration_secs)`,
`JwtHandler::new(secret).sign(&claims)`, and only ever
`handler.verify(token)` to read claims. Secret comes from the environment,
never a literal in code.

**Passwords:** hash with
`gritton::security::password::{hash_password, verify_password}` and store
only the encoded `pbkdf2-sha256$…` hash — never plaintext or hand-rolled
comparisons.

**RBAC capabilities — single source of truth:**

```rust
declare_security_caps! {
    ManageBilling => [Admin],
    IssueCreate   => [Admin, Manager],
    ViewBoard     => [Manager, Viewer],
}
```

Reference capabilities by type; never scatter `role == "Admin"` string
checks through handlers.

## 5. SQL: parameterized, always

Bind values; never build SQL text with `format!`/concatenation of input:

```rust
let stmt = Statement::from_sql_and_values(
    DatabaseBackend::Postgres,
    "SELECT long_url FROM urls WHERE short_code = $1",
    vec![short_code.into()],   // bound parameter, never interpolated
);
```

Prefer sea-orm's query builder / ActiveModel writes over raw statements.

## 6. Cookies & sessions

Use `ctx.get_signed_cookie(name)` / `ctx.set_cookie(Cookie)` built-ins.
Never parse the raw `Cookie` header or roll your own session tokens.

## Pre-submit checklist

Before finishing any handler/DTO/auth change, verify by grepping your diff:

- [ ] No `.as_str()` / `.to_string()` / `{}` formatting of untrusted input
      outside the allowed cases in §1
- [ ] No `.as_bytes()` / `.into_bytes()` / `.as_value()` / `.into_value()`
      on tainted input outside §1's allowed cases; WS handlers take the
      typed message, never raw frame bytes into output/logs
- [ ] Every `String` field of every input DTO has `#[clean(...)]`
- [ ] No `ctx.json_body()` on the input path; `ctx.json::<T>()` used
- [ ] `Sanitizer::trust` receives only string literals
- [ ] No hand-rolled auth checks; policy lives in a `SecurityFilterChain`,
      `#[security_chain]`, or `AuthMiddleware` (CSRF on for sessions)
- [ ] JWTs only via `JwtHandler::verify`; secrets only from env
- [ ] No `format!` SQL; all values bound as parameters
- [ ] Public-route allowlists are narrow, explicit, and Ant-patterned

If a change seems to require breaking one of these rules, stop and flag it
to the user instead of working around the framework types.

## References (online docs)

When unsure about an API, check the live documentation first:
<https://digiator42.github.io/Gritton/> (API reference / rustdoc:
<https://docs.rs/gritton>). In a local clone, the same pages live under
`docs/docs_content/`.

- Getting Started: <https://digiator42.github.io/Gritton/01_getting-started/index.html>
- Configuration & Cargo features: <https://digiator42.github.io/Gritton/01_getting-started/configuration.html>
- Security overview: <https://digiator42.github.io/Gritton/03_security/index.html>
- Data Sanitization: <https://digiator42.github.io/Gritton/03_security/data_sanitization.html>
- Security Filter Chains: <https://digiator42.github.io/Gritton/03_security/filter_chain.html>
- RBAC: <https://digiator42.github.io/Gritton/03_security/rbac.html>
- CAPS RBAC: <https://digiator42.github.io/Gritton/03_security/caps.html>
- Response: <https://digiator42.github.io/Gritton/02_response/index.html>
- Routing: <https://digiator42.github.io/Gritton/04_routing/index.html>
- Middleware: <https://digiator42.github.io/Gritton/04_routing/middleware.html>
- Macros Library: <https://digiator42.github.io/Gritton/05_macros_library/index.html>
- Transactional / intercept macros: <https://digiator42.github.io/Gritton/05_macros_library/transaction.html>
- Database: <https://digiator42.github.io/Gritton/10_database/index.html>