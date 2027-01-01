# Handler showcase

One binary demonstrating every Gritton handler surface and the
parameter combinations each one accepts. Run it from this directory
(the `/static/**` handler serves `./static` relative to the working
directory):

```bash
cargo run
# → http://127.0.0.1:8085/
```

## HTTP handlers (`src/main.rs`)

| Route | Signature | Try |
|---|---|---|
| `GET /no-args` | `()` | `curl localhost:8085/no-args` |
| `GET /ctx-only` | `(ctx: AppContext)` | `curl "localhost:8085/ctx-only?name=ferris"` |
| `GET /infra-only` | `(infra: InfraContext)` | `curl localhost:8085/infra-only` |
| `GET /ctx-and-infra` | `(ctx, infra: InfraContext)` | `curl localhost:8085/ctx-and-infra` |
| `GET /arc-infra` | `(infra: Arc<InfraContext>)` | `curl localhost:8085/arc-infra` |
| `GET /di-db` | `(db: Arc<ShowcaseDb>)` via `inject!` | `curl localhost:8085/di-db` |
| `GET /static/**` | `(ctx)` + `ctx.catch_all()` | `curl localhost:8085/static/nested/deep.txt` |

`db_mounted` is `false` in this example (no database is mounted);
`di-db` answers from the component registered with `inject!` in `main`.

## Controller handlers (`#[controller("/ctrl")]`)

| Route | Signature |
|---|---|
| `GET /ctrl/ctx` | `(ctx: AppContext)` |
| `GET /ctrl/infra` | `(infra: InfraContext)` |
| `GET /ctrl/both` | `(ctx: AppContext, infra: InfraContext)` |
| `GET /ctrl/di` | `(db: Arc<ShowcaseDb>)` |

## Error handlers (`#[catch]`)

- Unknown route → `404` JSON from the catch handler:
  `curl localhost:8085/does-not-exist`
- Wrong verb → `405`: `curl -X POST localhost:8085/no-args`

## MCP tools (`POST /mcp`, JSON-RPC 2.0)

| Tool | Signature |
|---|---|
| `echo_args_only` | `(args: EchoArgs)` |
| `infra_echo` | `(infra: InfraContext, args: EchoArgs)` |
| `arc_infra_echo` | `(infra: Arc<InfraContext>, args: EchoArgs)` |
| `ctx_infra_echo` | `(ctx: AppContext, infra: InfraContext, args: Value)` |
| `db_echo` | `(args: EchoArgs, db: Arc<ShowcaseDb>)` — trailing DI |
| `status` | `(&ctx: &AppContext, args: Value)` — classic form |
| `ping_no_args` | `()` |

```bash
curl -s -X POST localhost:8085/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"db_echo","arguments":{"message":"hi"}}}'
# → structuredContent: {"greeting":"hello from showcase-db","echoed":"hi"}
```

Also registered: resource `showcase://info` (no-arg handler) and prompt
`greet` (args-only handler) — call `resources/read` with
`{"uri":"showcase://info"}` or `prompts/get` with
`{"name":"greet","arguments":{"name":"ferris"}}`.

## WebSocket

`GET /ws/echo` (Upgrade) — echoes every text message back prefixed with
`echo:`. With [websocat](https://github.com/vi/websocat):

```bash
websocat ws://127.0.0.1:8085/ws/echo
# type a line → echo: <line>
```
