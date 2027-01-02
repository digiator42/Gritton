use colored::*;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, Duration};

#[cfg(feature = "jobs")]
use crate::core::job_queue::{CronScheduler, JobWorkerEngine};
use crate::{core::get_env, routing::Router};
use crate::{error, info};
#[cfg(not(feature = "hyper"))]
use crate::http::handle_connection;

pub async fn ignite(host: &str, port: &str, router: Router) {
    let listener = TcpListener::bind(format!("{}:{}", host, port))
        .await
        .unwrap();

    info!(
        "{} {}:{}",
        "[GRITTON] Server Online at".green().bold(),
        host,
        port
    );

    let router = Arc::new(router);

    // TLS termination (feature `tls`, implies `hyper`): certificate and key
    // come from GRIT_TLS_CERT / GRIT_TLS_KEY. Missing or malformed material
    // is a startup failure — never a silent cleartext fallback.
    #[cfg(feature = "tls")]
    let tls_acceptor = {
        use std::io::BufReader;

        let cert_path = get_env("GRIT_TLS_CERT", "");
        let key_path = get_env("GRIT_TLS_KEY", "");
        assert!(
            !cert_path.is_empty() && !key_path.is_empty(),
            "[GRITTON] feature `tls` requires GRIT_TLS_CERT and GRIT_TLS_KEY env vars"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&key_path) {
                if meta.permissions().mode() & 0o077 != 0 {
                    crate::warn!(
                        "[GRITTON] TLS key file {} is group/world-accessible; restrict its permissions",
                        key_path
                    );
                }
            }
        }

        let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(
            std::fs::File::open(&cert_path)
                .unwrap_or_else(|e| panic!("[GRITTON] cannot open GRIT_TLS_CERT {cert_path}: {e}")),
        ))
        .collect::<Result<Vec<_>, _>>()
        .expect("[GRITTON] GRIT_TLS_CERT is not valid PEM");
        assert!(
            !certs.is_empty(),
            "[GRITTON] GRIT_TLS_CERT contains no certificates"
        );
        let key = rustls_pemfile::private_key(&mut BufReader::new(
            std::fs::File::open(&key_path)
                .unwrap_or_else(|e| panic!("[GRITTON] cannot open GRIT_TLS_KEY {key_path}: {e}")),
        ))
        .expect("[GRITTON] GRIT_TLS_KEY contains no private key")
        .expect("[GRITTON] GRIT_TLS_KEY is not valid PEM");

        let mut config = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("[GRITTON] ring provider cannot use safe default protocol versions")
        .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("[GRITTON] invalid TLS cert/key pair (mismatched or malformed)");
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    };

    // Start Job Worker Engine + Cron Scheduler (jobs feature only;
    // internal jobs now handle their own scopes!)
    #[cfg(feature = "jobs")]
    {
        let worker_router = router.clone();
        tokio::spawn(async move {
            let worker_engine = JobWorkerEngine::new(worker_router.job_queue.clone(), 10);
            #[cfg(feature = "events")]
            let worker_engine = worker_engine.with_event_bus(worker_router.event_bus.clone());
            worker_engine.start().await;
        });

        let cron_router = router.clone();
        tokio::spawn(async move {
            let cron_scheduler = CronScheduler::new(cron_router.job_queue.clone());
            cron_scheduler.start().await;
        });
    }

    // graceful shutdown broadcaster
    let (shutdown_tx, _) = broadcast::channel::<()>(1);

    // active connection tracker and concurrency cap
    let active_connections = Arc::new(AtomicUsize::new(0));
    let max_connections: usize = get_env("GRIT_MAX_CONNECTIONS", "1000")
        .parse()
        .unwrap_or(1000);
    let connection_semaphore = Arc::new(Semaphore::new(max_connections));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!(
                    "{}",
                    "[GRITTON] Shutdown signal received"
                        .yellow()
                        .bold()
                );

                // notify all tasks
                let _ = shutdown_tx.send(());

                break;
            }

            accept_result = listener.accept() => {
                match accept_result {
                    // Bind the second element to `peer_addr` instead of throwing it away with `_`
                    Ok((stream, peer_addr)) => {
                        let permit: OwnedSemaphorePermit =
                            match connection_semaphore.clone().acquire_owned().await {
                                Ok(permit) => permit,
                                Err(_) => break,
                            };

                        active_connections
                            .fetch_add(1, Ordering::SeqCst);

                        let router =
                            Arc::clone(&router);

                        let active_connections =
                            Arc::clone(&active_connections);

                        #[cfg(not(feature = "hyper"))]
                        let mut shutdown_rx = shutdown_tx.subscribe();
                        #[cfg(feature = "hyper")]
                        let shutdown_rx = shutdown_tx.subscribe();

                        #[cfg(feature = "tls")]
                        let tls_acceptor = tls_acceptor.clone();

                        // `peer_addr` is moved cleanly into the async task block here
                        tokio::spawn(async move {

                            #[cfg(not(feature = "hyper"))]
                            tokio::select! {
                                _ = shutdown_rx.recv() => {
                                    // server shutting down
                                }

                                // Pass `peer_addr` directly into your handler function
                                _ = handle_connection(
                                    stream,
                                    peer_addr,
                                    router
                                ) => {
                                    // request completed
                                }
                            }

                            #[cfg(all(feature = "hyper", feature = "tls"))]
                            match tls_acceptor.accept(stream).await {
                                Ok(tls_stream) => {
                                    crate::http::hyper_transport::serve_connection_hyper(
                                        tls_stream,
                                        peer_addr,
                                        router,
                                        shutdown_rx,
                                    )
                                    .await
                                }
                                Err(e) => {
                                    error!(
                                        "[GRITTON] TLS handshake failed from {}: {}",
                                        peer_addr, e
                                    );
                                }
                            }

                            #[cfg(all(feature = "hyper", not(feature = "tls")))]
                            crate::http::hyper_transport::serve_connection_hyper(
                                stream,
                                peer_addr,
                                router,
                                shutdown_rx,
                            )
                            .await;

                            drop(permit);
                            active_connections.fetch_sub(
                                1,
                                Ordering::SeqCst
                            );
                        });
                    }

                    Err(e) => {
                        error!(
                            "Accept error: {}",
                            e
                        );
                    }
                }
            }
        }
    }

    // Drain active requests
    info!("{}", "[GRITTON] Draining active connections...".yellow());

    while active_connections.load(Ordering::SeqCst) > 0 {
        sleep(Duration::from_millis(100)).await;
    }

    info!("{}", "[GRITTON] Shutdown complete".green().bold());
}
