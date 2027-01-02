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

/// Builds the rustls acceptor from PEM cert/key files. Panics with an
/// actionable message on any missing/malformed material — TLS startup
/// failures must be loud, never a silent cleartext fallback.
#[cfg(feature = "tls")]
fn build_tls_acceptor(cert_path: &str, key_path: &str) -> tokio_rustls::TlsAcceptor {
    use std::io::BufReader;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(key_path) {
            if meta.permissions().mode() & 0o077 != 0 {
                crate::warn!(
                    "[GRITTON] TLS key file {} is group/world-accessible; restrict its permissions",
                    key_path
                );
            }
        }
    }

    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(
        std::fs::File::open(cert_path)
            .unwrap_or_else(|e| panic!("[GRITTON] cannot open GRIT_TLS_CERT {cert_path}: {e}")),
    ))
    .collect::<Result<Vec<_>, _>>()
    .expect("[GRITTON] GRIT_TLS_CERT is not valid PEM");
    assert!(
        !certs.is_empty(),
        "[GRITTON] GRIT_TLS_CERT contains no certificates"
    );
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        std::fs::File::open(key_path)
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
}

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
        let cert_path = get_env("GRIT_TLS_CERT", "");
        let key_path = get_env("GRIT_TLS_KEY", "");
        assert!(
            !cert_path.is_empty() && !key_path.is_empty(),
            "[GRITTON] feature `tls` requires GRIT_TLS_CERT and GRIT_TLS_KEY env vars"
        );
        build_tls_acceptor(&cert_path, &key_path)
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

#[cfg(all(test, feature = "tls"))]
mod tls_tests {
    use super::*;
    use crate::http::response::Response;
    use crate::routing::AppContext;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Self-signed test-only cert for CN=localhost (openssl, 10y validity).
    // Embedded so the test needs no fixtures on disk; never used in prod.
    const TEST_CERT_PEM: &str = include_str!("../../tests/fixtures/tls/cert.pem");
    const TEST_KEY_PEM: &str = include_str!("../../tests/fixtures/tls/key.pem");

    /// Accepts any server certificate — test-client only, so the self-signed
    /// test cert needs no trust-anchor plumbing.
    #[derive(Debug)]
    struct AcceptAnyCert;
    impl tokio_rustls::rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
            _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: tokio_rustls::rustls::pki_types::UnixTime,
        ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error> {
            Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
        {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
        {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
            vec![
                tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA256,
                tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA256,
                tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                tokio_rustls::rustls::SignatureScheme::ED25519,
            ]
        }
    }

    async fn health(_ctx: AppContext) -> Response {
        Response::ok("tls-ok")
    }

    #[tokio::test]
    async fn tls_handshake_serves_http() {
        use tokio_rustls::rustls::pki_types::ServerName;

        let dir = std::env::temp_dir().join(format!("gritton-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();
        std::env::set_var("GRIT_TLS_CERT", &cert_path);
        std::env::set_var("GRIT_TLS_KEY", &key_path);

        // Pick a free port, then hand it to ignite (bind race is test-acceptable).
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let router = Router::new().route(("/health", crate::http::request::HttpMethod::GET, health));
        let port_str = port.to_string();
        let server = tokio::spawn(async move { ignite("127.0.0.1", &port_str, router).await });

        let mut client_config = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .expect("ring provider versions")
        .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
        .with_no_client_auth();
        client_config
            .dangerous()
            .set_certificate_verifier(Arc::new(AcceptAnyCert));
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let mut last_err = String::new();
        let mut response = String::new();
        for _ in 0..50 {
            let tcp = match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = e.to_string();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let server_name = ServerName::try_from("localhost").unwrap();
            match connector.connect(server_name, tcp).await {
                Ok(mut tls) => {
                    tls.write_all(
                        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    tls.read_to_string(&mut response).await.unwrap();
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }

        server.abort();
        std::env::remove_var("GRIT_TLS_CERT");
        std::env::remove_var("GRIT_TLS_KEY");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(response.contains("200"), "no 200 over TLS ({last_err}): {response}");
        assert!(response.contains("tls-ok"), "body missing: {response}");
    }
}
