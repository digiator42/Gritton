# Configuration

Gritton uses simple environment variables for configuration with `.env` file support, for most of cases configuration is done programmatically.

## Cargo Features (opt-in)

The default build is the slim HTTP core — no ORM, no MCP, no background
workers. Enable only what your application uses; each feature compiles in
just its own module, macros and runtime spawns:

```toml
gritton = { version = "0.2", features = ["mcp", "events", "jobs", "orm", "sqlite"] }
```

| Feature | Enables |
|---|---|
| `mcp` | MCP server: `#[mcp_tool]` / `#[mcp_resource]` / `#[mcp_prompt]` over SSE, streamable HTTP and stdio |
| `events` | Event bus, `#[event_handler]` handlers, transactional event staging |
| `jobs` | Background job queue: worker engine + cron scheduler, `#[job_handler]` (pulls the `cron` crate) |
| `aop` | Declarative AOP: `#[intercept]` / `#[transactional]` (implies `orm`) |
| `orm` | SeaORM data layer, query DSL, `#[derive(GritModel)]` / `GritRelation` |
| `sqlite` / `postgres` / `mysql` | Database backend for `orm` (implies `orm`) |
| `swagger` (alias `openapi`) | OpenAPI spec generation + Swagger UI at `/admin/docs` |
| `admin` | Full admin panel (implies `swagger`, `events`, `orm`) |
| `validator` | Request-validation helpers backed by the `validator` crate |
| `hyper` | hyper transport (HTTP/1.1 + HTTP/2) instead of the built-in engine; WebSocket upgrades are HTTP/1.1-only |
| `tls` | In-process TLS termination via rustls on the hyper transport (implies `hyper`; needs `GRIT_TLS_CERT`/`GRIT_TLS_KEY`) |

## Gritton Builder Pattern

The recommended way to configure and launch your Gritton application is using the `Gritton` builder pattern:

```rust
use gritton::prelude::*;

#[launch]
async fn main() {
    Gritton::build()
        .router(router) // if you need custom router
        .launch();
}
```

### Gritton Configuration Options

```rust
use gritton::prelude::*;

#[launch]
async fn main() {
    Gritton::build()
        .host("0.0.0.0")              // Set custom host (default: 127.0.0.1)
        .port("3000")                 // Set custom port (default: 8080)
        .log_level(LogLevel::Debug)   // Set log level
        .mount_db(db_connection)      // Mount database connection
        .add_middleware(MyMiddleware) // Add custom middleware
        .router(router)               // Set custom router
        .launch();                    // Launch the application
}
```

### Environment Variables Integration

`Gritton::build()` automatically loads configuration from environment variables:

```env
HOST=0.0.0.0
PORT=3000
GRIT_LOG=debug
```

### Custom Launch Methods

```rust
// Launch with defaults (127.0.0.1:8080)
Gritton::build().router(router).launch();

// Launch with custom host and port
Gritton::build().router(router).launch_with("0.0.0.0", "3000");
```

## Hot Reload (Development)

```rust
// Restarts your app on every file change.
cargo watch -x run
// Watch only src folder
cargo watch -w src -x run
// Clears the terminal screen before each restart to keep the logs readable.
cargo watch -c -x run
```

Automatically rebuilds and reloads on source changes.

## Environment Variables

| Variable       | Default                      | Description                       |
| -------------- | ---------------------------- | --------------------------------- |
| `APP_ENV`      | `development`                | `development` or `production`     |
| `JWT_SECRET`   | `fallback_secure_key_string` | Secret for JWT and signed cookies |
| `DATABASE_URL` | None                         | Database connection string        |

## .env File

Create `.env` in your project root:

```env
APP_ENV=development
JWT_SECRET=your-super-secret-key-minimum-32-chars
DATABASE_URL=postgres://user:pass@localhost/mydb
```

## Reading Configuration

```rust
use gritton::core::env::get_env;

let db_url = get_env("DATABASE_URL", "sqlite::memory:");
let is_production = get_env("APP_ENV", "development") == "production";
```

## Production Settings

For production, always set:

```env
APP_ENV=production
JWT_SECRET=<random-32+-byte-string>
```

Production mode automatically:

- Disables debug output in error pages
- Enforces secure cookies
- Uses strict SameSite policies
- Caches templates in memory

## Custom Configuration

Extend with your own env vars:

```env
REDIS_URL=redis://localhost:6379
S3_BUCKET=myapp-uploads
MAILER_DSN=smtp://user:pass@mailhog:1025
```

Access them with `get_env()` or `std::env::var()` directly.

## Configure Logger

```rust
// Adds logger info for each request, status, cookies, ...
let mut router = Router::new().mount_logger(LogLevel::Debug);

// Each level gives you the lower levels logs, Debug shows Info, Warn, Error logs
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

//     localhost,  port,  router
ignite("127.0.0.1", "8080", router).await;
```

Or simply add .env var

```env
GRIT_LOG=debug
```
