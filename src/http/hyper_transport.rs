//! hyper transport (feature `hyper`): serves HTTP/1.1 **and** HTTP/2
//! (h2c prior-knowledge, or ALPN-negotiated under the `tls` feature) via
//! hyper-util's auto protocol detection, translating at the
//! `Request`/`Response` seam so routing, middleware, security chains and
//! the response security-header funnel behave exactly as on the custom
//! engine.
//!
//! Differences from the custom engine, by design:
//! * bodies are stream-collected under the same 1 MiB cap, aborting with
//!   413 past it (the custom parser rejects oversized requests at 400
//!   before dispatch; here the cap is enforced while collecting);
//! * WebSocket upgrades work on HTTP/1.1 only — HTTP/2 would need
//!   extended CONNECT (RFC 8441), which tungstenite does not speak, so
//!   an upgrade attempt over h2 answers 426;
//! * framing, flow control, HPACK and connection management are hyper's.

use crate::http::connection::{dispatch_request, DispatchOutcome};
use crate::http::request::{split_path_and_query, HttpMethod, Request, MAX_REQUEST_SIZE};
use crate::http::response::Response;
use crate::http::sse::SseStream;
use crate::routing::websocket::WsStream;
use crate::routing::Router;
use crate::security::xss::{Sanitizer, UntrustedBytes, UntrustedString};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use bytes::Bytes;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Serves one accepted connection over hyper (auto h1/h2 detection).
/// Mirrors `handle_connection`'s telemetry contract: opens the gauge,
/// closes it when the connection ends — or from the WebSocket task when
/// an upgrade has been handed off (the connection future ends while the
/// WS handler keeps running, exactly like the custom engine).
pub async fn serve_connection_hyper<I>(
    stream: I,
    peer_addr: SocketAddr,
    router: Arc<Router>,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    router.telemetry.open_connection();
    let ws_handed_off = Arc::new(AtomicBool::new(false));

    let service = service_fn({
        let router = router.clone();
        let handed = ws_handed_off.clone();
        move |req: http::Request<Incoming>| {
            let router = router.clone();
            let handed = handed.clone();
            async move { handle_hyper_request(req, router, peer_addr, handed).await }
        }
    });

    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder.http1().max_buf_size(MAX_REQUEST_SIZE);
    let mut conn = Box::pin(builder.serve_connection_with_upgrades(TokioIo::new(stream), service));

    tokio::select! {
        _ = shutdown_rx.recv() => {}
        result = &mut conn => {
            let _ = result;
        }
    }

    if !ws_handed_off.load(Ordering::Relaxed) {
        router.telemetry.close_connection();
    }
}

async fn handle_hyper_request(
    req: http::Request<Incoming>,
    router: Arc<Router>,
    peer_addr: SocketAddr,
    ws_handed_off: Arc<AtomicBool>,
) -> Result<http::Response<BoxBody>, Infallible> {
    let version = req.version();
    let on_upgrade = req.extensions().get::<hyper::upgrade::OnUpgrade>().cloned();
    let (parts, body) = req.into_parts();

    // --- hyper request -> gritton Request -------------------------------
    let method = HttpMethod::from_wire(parts.method.as_str());
    let is_head = method == HttpMethod::HEAD;
    let target = match parts.uri.path_and_query() {
        Some(pq) => pq.as_str().to_string(),
        None => match method {
            HttpMethod::CONNECT => parts
                .uri
                .authority()
                .map(|a| a.as_str().to_string())
                .unwrap_or_default(),
            _ => parts.uri.path().to_string(),
        },
    };
    let (path, query) = split_path_and_query(&target);

    let mut headers: std::collections::HashMap<String, Vec<UntrustedString>> =
        std::collections::HashMap::new();
    for (name, value) in parts.headers.iter() {
        headers
            .entry(name.as_str().to_lowercase())
            .or_default()
            .push(UntrustedString::new(
                value.to_str().unwrap_or_default().to_string(),
            ));
    }

    // Body: stream-collect under the same hard cap as the custom parser.
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut body = body;
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    body_bytes.extend_from_slice(&data);
                    if body_bytes.len() > MAX_REQUEST_SIZE {
                        return Ok(convert_response(
                            Response::new(
                                413,
                                Sanitizer::trust("<h1>413 Payload Too Large</h1>"),
                            ),
                            false,
                        ));
                    }
                }
                // Trailers are not part of the gritton request model.
            }
            Some(Err(_)) => {
                return Ok(convert_response(
                    Response::new(400, Sanitizer::trust("<h1>Bad Request</h1>")),
                    is_head,
                ));
            }
            None => break,
        }
    }

    let request = Request {
        method,
        path: path.clone(),
        uri: path,
        headers,
        body: UntrustedBytes::new(body_bytes),
        query,
    };

    // --- dispatch (shared with the custom engine) ------------------------
    let start_time = std::time::Instant::now();
    let dispatch = dispatch_request(&router, request, peer_addr, start_time);
    #[cfg(feature = "jobs")]
    let dispatch = crate::core::context::CURRENT_JOB_QUEUE.scope(router.job_queue.clone(), dispatch);
    #[cfg(feature = "events")]
    let dispatch =
        crate::core::context::CURRENT_EVENT_BUS.scope(router.event_bus.clone(), dispatch);
    let outcome = dispatch.await;

    match outcome {
        DispatchOutcome::Buffered { response, .. } => {
            Ok(convert_response(response, is_head))
        }
        DispatchOutcome::Upgrade {
            ctx,
            handler,
            accept_key,
            subprotocol,
        } => {
            // WebSocket upgrades travel on HTTP/1.1 only (see module docs).
            let Some(on_upgrade) = on_upgrade.filter(|_| version == http::Version::HTTP_11)
            else {
                return Ok(convert_response(
                    Response::new(426, Sanitizer::trust("<h1>Upgrade Required</h1>")),
                    is_head,
                ));
            };

            ws_handed_off.store(true, Ordering::Relaxed);
            let telemetry = router.telemetry.clone();
            tokio::spawn(async move {
                if let Ok(upgraded) = on_upgrade.await {
                    let ws_stream = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        WsStream::new_hyper(upgraded),
                        tokio_tungstenite::tungstenite::protocol::Role::Server,
                        None,
                    )
                    .await;
                    handler(ws_stream, ctx).await;
                }
                telemetry.close_connection();
            });

            let mut builder = http::Response::builder()
                .status(http::StatusCode::SWITCHING_PROTOCOLS)
                .header(http::header::UPGRADE, "websocket")
                .header(http::header::CONNECTION, "Upgrade")
                .header("Sec-WebSocket-Accept", accept_key);
            if let Some(protocol) = subprotocol {
                builder = builder.header("Sec-WebSocket-Protocol", protocol);
            }
            Ok(builder
                .body(Full::new(Bytes::new()).boxed())
                .unwrap_or_else(|_| fallback_response()))
        }
    }
}

fn fallback_response() -> http::Response<BoxBody> {
    http::Response::builder()
        .status(http::StatusCode::INTERNAL_SERVER_ERROR)
        .body(Full::new(Bytes::from_static(b"Internal Server Error")).boxed())
        .expect("static 500 response always builds")
}

/// Converts a finalized gritton `Response` into a hyper response, reusing
/// `head_parts` so the wire head (incl. security defaults and cookies) is
/// identical to the custom engine's. `Content-Length` is left to hyper
/// (derived from the `Full` body) except for HEAD, where the would-be
/// length must be preserved explicitly.
fn convert_response(response: Response, is_head: bool) -> http::Response<BoxBody> {
    let status =
        http::StatusCode::from_u16(response.status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);

    if response.is_streaming() && !is_head {
        let parts = response.head_parts("text/event-stream; charset=utf-8", None);
        let crate::http::ResponseBody::Stream(sse_stream) = response.body else {
            unreachable!("is_streaming checked just above");
        };
        return build_response(status, parts, sse_body(sse_stream), false);
    }

    let (bytes, mime) = response.resolve();
    let parts = response.head_parts(&mime, Some(bytes.len()));
    let body: BoxBody = if is_head {
        Full::new(Bytes::new()).boxed()
    } else {
        Full::new(Bytes::copy_from_slice(&bytes)).boxed()
    };
    build_response(status, parts, body, is_head)
}

fn build_response(
    status: http::StatusCode,
    parts: Vec<(String, String)>,
    body: BoxBody,
    keep_content_length: bool,
) -> http::Response<BoxBody> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in parts {
        if name.eq_ignore_ascii_case("content-length") && !keep_content_length {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(&value),
        ) {
            builder = builder.header(name, value);
        }
        // Invalid header components are dropped, mirroring the custom
        // engine's emit-time CRLF drop.
    }
    builder.body(body).unwrap_or_else(|_| fallback_response())
}

/// Bridges an `SseStream` onto a hyper streaming body: handshake frames
/// first, then live broadcast frames, with `: keep-alive` comments on the
/// stream's own interval. Bounded channel — a slow consumer applies
/// backpressure to the bridge instead of buffering without limit.
fn sse_body(stream: SseStream) -> BoxBody {
    use futures::SinkExt;

    let (initial, mut rx) = stream.subscribe_with_initial();
    let keep_alive = stream.keep_alive();
    // Drop our sender clone: producers elsewhere own the channel now, so
    // `Closed` from the receiver means the session genuinely ended
    // (same lifetime contract as `sse::pump`).
    drop(stream);

    let (mut tx, rx_stream) = futures::channel::mpsc::channel::<
        Result<http_body::Frame<Bytes>, Infallible>,
    >(64);

    tokio::spawn(async move {
        for frame in &initial {
            if tx
                .send(Ok(http_body::Frame::data(Bytes::copy_from_slice(
                    frame.as_bytes(),
                ))))
                .await
                .is_err()
            {
                return;
            }
        }

        let mut ticker = tokio::time::interval(keep_alive);
        ticker.tick().await; // first tick is immediate; skip it like `pump`

        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Ok(frame) => {
                        if tx.send(Ok(http_body::Frame::data(Bytes::copy_from_slice(frame.as_bytes())))).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                _ = ticker.tick() => {
                    if tx.send(Ok(http_body::Frame::data(Bytes::from_static(b": keep-alive\n\n")))).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    StreamBody::new(rx_stream).boxed()
}
