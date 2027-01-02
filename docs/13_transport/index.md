# Transport Engines: Custom HTTP/1.1 vs hyper

Gritton ships two HTTP transports. The **custom engine** is the default —
a hand-written HTTP/1.1 parser and keep-alive loop in `src/http/`. The
**hyper transport** (features `hyper`, and `tls` for in-process TLS) serves
HTTP/1.1 and HTTP/2 through [hyper](https://hyper.rs) instead. Everything
above the transport — routing, middleware, security chains, the response
security-header funnel, auth, CSRF, RBAC — is shared code and behaves
identically on both. This page is the decision guide.

## Enabling hyper / TLS

```toml
# HTTP/1.1 + HTTP/2 (h2c prior-knowledge on cleartext)
gritton = { version = "0.2", features = ["hyper"] }

# In-process TLS termination (implies hyper; ALPN h2 + http/1.1)
gritton = { version = "0.2", features = ["tls"] }
```

With `tls`, set `GRIT_TLS_CERT` and `GRIT_TLS_KEY` to PEM paths — missing
or malformed material fails startup loudly, never a cleartext fallback.
See [Deployment](../11_deployment/index.md) for the full picture.

## At a glance

| | Custom engine (default) | hyper (`hyper` feature) |
|---|---|---|
| Protocols | HTTP/1.1 only | HTTP/1.1 **and HTTP/2** (same port; ALPN under TLS) |
| Chunked request bodies | **Rejected** (any `Transfer-Encoding` → 400) | Accepted, collected under the 1 MiB cap |
| Oversized body | Rejected pre-dispatch with 400 | Collected until cap, then **413** |
| Pipelining | Over-read bytes can be lost between loop iterations | Correctly queued |
| Slowloris (slow headers) | **10 s absolute header deadline** | No header deadline by default — a slow-drip holds the connection |
| Malformed requests | App-level 400 page + warn log | Protocol-level reject (often a dropped connection), less observable |
| Header casing on the wire | Title-Case as configured | Normalized lowercase by the `http` crate |
| WebSocket | HTTP/1.1 upgrade | HTTP/1.1 upgrade works; HTTP/2 answers **426** (no extended CONNECT) |
| SSE | Pumped raw to the socket | Bridged onto a hyper streaming body (same framing/keep-alive) |
| Parser pedigree | Ours; fuzz-targeted (`parse_bytes`) | httparse/hyper — upstream-fuzzed, CVE-patched |

Scanner posture is identical: a ZAP baseline against the security example
produces the same result on both engines (0 FAIL), because the security
headers, cookies and cache directives come from shared code above the seam.

## Security details

**Request smuggling.** Both engines reject CL+TE conflicts and differing
duplicate `Content-Length` values. The custom engine additionally rejects
*any* `Transfer-Encoding` — a smaller attack surface, at the cost of
breaking legitimate chunked clients and proxies that re-chunk. hyper
accepts chunked encoding per spec; if your deployment sits behind a proxy
that forwards chunked bodies, hyper is the compatible choice, custom will
400 them.

**Limits.** Header lines ≤ 100 and 1 MiB total size are enforced by both
engines (custom: parser; hyper: `max_buf_size` plus the shim's body-collect
cap). The custom engine's absolute 10-second header deadline has no
hyper equivalent configured today — if slowloris resistance matters more
than chunked compatibility, that argues for the custom engine (or for
adding a connection-level timeout in front of hyper).

**Header encoding.** The custom parser requires the whole head to be valid
UTF-8. hyper accepts obs-text bytes in header values; the shim maps
non-UTF-8 values to empty strings. Exotic headers can therefore parse
differently between engines.

## Which should you choose?

Choose the **custom engine** (default) when:

- You want the smallest, most deterministic surface: no chunked, strict
  UTF-8 heads, hard header deadlines, app-level 400s, and every byte of
  parsing is code you can audit in this repository.
- You terminate TLS at a proxy (nginx/Cloudflare) anyway and only need
  HTTP/1.1 behind it. Remember `GRIT_TRUSTED_PROXIES` either way.

Choose **hyper** when:

- You need **HTTP/2** — cleartext h2c for service-to-service traffic, or
  real browser HTTP/2 via the `tls` feature's ALPN negotiation.
- Clients or proxies send chunked bodies, use pipelining, or otherwise
  exercise HTTP/1.1 corners the custom parser rejects.
- You'd rather track upstream parser/CVE fixes than maintain framing code.

Either way: WebSocket endpoints only upgrade over HTTP/1.1, SSE works on
both, and your application code — handlers, middleware, DTOs, templates —
does not change at all when flipping the feature.
