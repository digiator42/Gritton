# Security

XSS output encoding, session auth with CSRF, rate limiting, and IP blacklisting in one service.

```bash
export JWT_SECRET=dev-secret
cargo run --manifest-path examples/security/Cargo.toml   # http://127.0.0.1:8080
```

Credentials: `alice` / `correct horse`, `bob` / `hunter2`.

```bash
curl "http://127.0.0.1:8080/xss/safe?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
curl -X POST http://127.0.0.1:8080/xss/profile -H 'content-type: application/json' \
  -d '{"email":"  USER@ExAmPlE.com ","display_name":"<b>Alice</b>","tagline":"hello%20world","address":{"country":" pt "},"age":31}'
curl -c jar.txt -X POST http://127.0.0.1:8080/auth/session -d 'username=alice&password=correct+horse'
TOKEN=$(curl -s -b jar.txt -c jar.txt http://127.0.0.1:8080/auth/csrf-token | jq -r .csrf_token)
curl -b jar.txt -X POST http://127.0.0.1:8080/auth/preferences -H "X-CSRF-Token: $TOKEN" -d 'theme=dark'
curl -i -H "X-Forwarded-For: 203.0.113.66" http://127.0.0.1:8080/abuse/ping
```

- Middleware runs in registration order: blacklist → rate limit → CORS → session/CSRF.
- CSRF is on by default in session mode (`enable_csrf`); public paths skip both auth and the CSRF guard.
- Encode the value at output (`Sanitizer::encode`), not the whole document; `GritSanitizer` normalises whole payloads.
- Limiter: 100 requests/minute per `resolve_client_ip()`. `X-Forwarded-For` is honored only when the peer is in `GRIT_TRUSTED_PROXIES` (or `Router::trusted_proxies`) — set it to your proxy's addresses when terminating TLS in front of the app.
- No database: `default-features = false`.
