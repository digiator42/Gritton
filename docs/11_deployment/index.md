# Deployment Guide

This section covers deploying Gritton applications to production environments.

> **Note:** The Gritton framework is not yet ready for production. If you want to deploy it anyway, follow the steps below.

## Before You Deploy

✓ Set `APP_ENV=production`  
✓ Generate strong `JWT_SECRET` (32+ random bytes)  
✓ Configure production database  
✓ Enable HTTPS/TLS  
✓ Set up monitoring  
✓ Configure logging  

## Quick Checklist

- [ ] Code compiles with `--release`
- [ ] Environment variables set
- [ ] Database migrations run
- [ ] Static assets collected
- [ ] Health check endpoint working
- [ ] Rate limits configured
- [ ] IP blacklist populated
- [ ] Logging configured for production

## Recommended Stack
[Client] → [CloudFlare/CDN] → [nginx] → [Gritton] → [PostgreSQL]
↓
[Redis (sessions)]

## In-process TLS + HTTP/2 (optional)

With the `tls` feature (which implies `hyper`), Gritton terminates TLS
itself instead of relying on a reverse proxy:

```toml
gritton = { version = "0.2", features = ["hyper", "tls"] }
```

```bash
export GRIT_TLS_CERT=/etc/tls/fullchain.pem
export GRIT_TLS_KEY=/etc/tls/privkey.pem   # keep this file owner-only readable
```

ALPN negotiates `h2` or `http/1.1` per connection on the same socket;
missing or malformed certificate material is a startup failure (never a
silent cleartext fallback). WebSocket upgrades work over HTTP/1.1 only —
HTTP/2 connections answer `426` to upgrade attempts. If a proxy still
terminates TLS in front, keep the two topologies distinct: list that
proxy in `GRIT_TRUSTED_PROXIES` so `X-Forwarded-For` is honored for
client identity (rate limiting, blacklists, audit logs).

## Health Check Endpoint

Implement a health check:

```rust
#[get("/health")]
async fn health(ctx: AppContext) -> Response {
    Response::new(200, Sanitizer::trust("OK"))
}
```

## Monitoring Metrics

Track using telemetry:

```rust
// Export metrics via Prometheus endpoint
#[get("/metrics")]
async fn metrics(ctx: AppContext) -> Response {
    let metrics = format!(
        "active_connections {}\ntotal_blocked_ips {}\nrate_limited_reqs {}",
        ctx.telemetry.active_connections.load(Ordering::SeqCst),
        ctx.telemetry.total_blocked_ips.load(Ordering::SeqCst),
        ctx.telemetry.total_rate_limited_reqs.load(Ordering::SeqCst),
    );
    Response::new(200, Sanitizer::trust(&metrics))
}
```