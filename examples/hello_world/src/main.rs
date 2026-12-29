//! Minimal Gritton application: a single static route, slim-core build
//! (no `orm`, `mcp`, `events`, `jobs`, `aop` or `admin` features).
//!
//! Purpose-built as the raw-throughput baseline for `wrk` runs: any
//! overhead measured against this binary is framework core cost, not
//! feature cost. See `README.md` next to this file for the commands.

use gritton::prelude::*;

#[get("/")]
async fn hello() -> &'static str {
    "Hello, Gritton!"
}

#[launch]
async fn main() {
    // HOST/PORT come from the environment (defaults 127.0.0.1:8080);
    // e.g. HOST=0.0.0.0 PORT=8080 ./hello_world
    Gritton::build().launch();
}
