# hello_world — slim-core baseline for wrk

The smallest possible Gritton application: one `GET /` route returning a
static string, built against the **default (slim) feature set** — no ORM,
MCP, events, jobs, AOP or admin code compiled in. Use it to measure raw
framework throughput before adding features.

## Build (release is what you benchmark)

```sh
# from the repository root (examples/ is a cargo workspace, so the binary
# lands in the shared examples/target directory)
cargo build --release --manifest-path examples/hello_world/Cargo.toml
# binary: examples/target/release/hello_world
```

## Run

```sh
HOST=0.0.0.0 PORT=8080 ./examples/target/release/hello_world
# or simply ./examples/target/release/hello_world   (binds 127.0.0.1:8080)
```

Sanity check: `curl http://127.0.0.1:8080/` → `Hello, Gritton!`

## Benchmark with wrk

```sh
# warm-up
wrk -t4 -c400 -d10s http://127.0.0.1:8080/

# measured run: 4 threads, 400 connections, 30 seconds
wrk -t4 -c400 -d30s http://127.0.0.1:8080/
```

Record Requests/sec, Transfer/sec and latency percentiles from the
summary. Keep connection count, duration and machine constant across
runs when comparing builds.

## Contrast: feature-full build

To measure the compile-time/runtime cost of everything switched on,
rebuild the same binary with the full surface enabled:

```sh
cargo build --release --manifest-path examples/hello_world/Cargo.toml \
  --features gritton/mcp,gritton/events,gritton/jobs,gritton/aop,gritton/sqlite,gritton/admin
```

Same route, same handler — any throughput delta versus the slim build
is feature code on the hot path; binary-size delta (`ls -lh`) is the
compile-time cost. Note the admin build also registers its routes, so
compare with identical wrk parameters.
