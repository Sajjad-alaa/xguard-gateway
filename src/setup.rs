use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use tokio::{
    fs::OpenOptions,
    io::AsyncWriteExt,
    sync::{mpsc, oneshot},
};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Request, Response, Status, transport::Server};
use tower::ServiceBuilder;
use tracing::instrument;
use webpki::{KeyUsage, anchor_from_trusted_cert};
use xguard_version::{Version, server::XGuardVersionLayer};

use crate::{
    CORE_CLIENT_CERT_NAME, GRPC_CA_CERT_NAME, GRPC_CERT_NAME, GRPC_KEY_NAME, VERSION,
    config::{AdoptionToken, Config},
    error::GatewayError,
    gateway::TlsConfig,
    proto::{
        common::{CertBundle, CertificateInfo, DerPayload, LogEntry},
        gateway::gateway_setup_server,
    },
};

const AUTH_HEADER: &str = "authorization";
/// Metadata key carrying this gateway's `XGUARD_GATEWAY_ADOPTION_TOKEN`. It is separate from
/// the bearer token, which Core generates fresh for every setup session.
pub(crate) const ADOPTION_TOKEN_HEADER: &str = "x-xguard-adoption-token";
type LogsReceiver = Arc<tokio::sync::Mutex<mpsc::Receiver<LogEntry>>>;

/// Compares two secrets without leaking where they differ through timing.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Checks that the certificate Core signed carries the public key of the key pair this gateway
/// generated for its CSR, so a bundle for some other key can't be installed.
fn verify_component_cert_matches_key_pair(
    component_der: &[u8],
    key_pair: &xguard_certs::RcGenKeyPair,
) -> Result<(), String> {
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&private_key)
        .map_err(|err| format!("Failed to load generated CSR signing key: {err}"))?;
    CertifiedKey::new(
        vec![CertificateDer::from(component_der.to_vec())],
        signing_key,
    )
    .keys_match()
    .map_err(|_| "Component certificate public key does not match CSR key pair".to_owned())
}

/// Verify that both `component_der` and `core_client_der` are signed by `ca_der`.
///
/// Uses ECDSA P-256 via `ring` (chosen for FreeBSD/OPNsense compatibility;
/// `aws-lc-rs` does not support FreeBSD). The proxy counterpart uses `aws-lc-rs`.
/// Both verify the same algorithm set: `ECDSA_P256_SHA256` and `ECDSA_P256_SHA384`.
/// Returns an error message string on any failure so the caller can forward it as a gRPC status.
fn validate_cert_bundle(
    ca_der: &[u8],
    component_der: &[u8],
    core_client_der: &[u8],
) -> Result<(), String> {
    let sig_algs: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] = &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P256_SHA384,
    ];

    let ca_cert_der = CertificateDer::from(ca_der);
    let trust_anchor = anchor_from_trusted_cert(&ca_cert_der)
        .map_err(|e| format!("Failed to parse CA certificate as trust anchor: {e}"))?;
    let trust_anchors = [trust_anchor];

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let time = UnixTime::since_unix_epoch(now);

    // Verify component (server) certificate.
    let component_cert_der = CertificateDer::from(component_der);
    let component_ee = webpki::EndEntityCert::try_from(&component_cert_der)
        .map_err(|e| format!("Failed to parse component certificate: {e}"))?;
    component_ee
        .verify_for_usage(
            sig_algs,
            &trust_anchors,
            &[],
            time,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| format!("Component certificate failed chain validation: {e}"))?;

    // Verify Core client certificate.
    let core_client_cert_der = CertificateDer::from(core_client_der);
    let core_client_ee = webpki::EndEntityCert::try_from(&core_client_cert_der)
        .map_err(|e| format!("Failed to parse Core client certificate: {e}"))?;
    core_client_ee
        .verify_for_usage(
            sig_algs,
            &trust_anchors,
            &[],
            time,
            KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| format!("Core client certificate failed chain validation: {e}"))?;

    Ok(())
}

/// Persist all four TLS certificate files that the gateway needs to start with mTLS on
/// subsequent runs.  This is called from within the `SendCert` gRPC handler **before**
/// returning `Ok` to Core, so any I/O failure causes Core to treat the adoption as failed
/// rather than silently leaving the gateway without certificates.
async fn save_tls_certs(cert_dir: &Path, config: &TlsConfig) -> Result<(), GatewayError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600); // rw-------

    options
        .open(cert_dir.join(GRPC_CERT_NAME))
        .await?
        .write_all(config.grpc_cert_pem.as_bytes())
        .await?;
    options
        .open(cert_dir.join(GRPC_KEY_NAME))
        .await?
        .write_all(config.grpc_key_pem.as_bytes())
        .await?;
    options
        .open(cert_dir.join(GRPC_CA_CERT_NAME))
        .await?
        .write_all(config.grpc_ca_cert_pem.as_bytes())
        .await?;
    let core_client_cert_pem = xguard_certs::der_to_pem(
        &config.core_client_cert_der,
        xguard_certs::PemLabel::Certificate,
    )
    .map_err(|err| {
        GatewayError::SetupError(format!(
            "Failed to PEM-encode Core client certificate: {err}"
        ))
    })?;
    options
        .open(cert_dir.join(CORE_CLIENT_CERT_NAME))
        .await?
        .write_all(core_client_cert_pem.as_bytes())
        .await?;

    log::info!(
        "Generated gRPC TLS certificates have been saved to {}",
        cert_dir.display()
    );
    Ok(())
}

pub async fn run_setup(
    config: &Config,
    logs_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<LogEntry>>>,
) -> Result<TlsConfig, GatewayError> {
    let setup_server = GatewaySetupServer::new(logs_rx, config.cert_dir.clone())
        .with_adoption_token(config.adoption_token.clone());
    let tls_config = setup_server.await_setup(config).await?;
    Ok(tls_config)
}

pub struct GatewaySetupServer {
    key_pair: Arc<Mutex<Option<xguard_certs::RcGenKeyPair>>>,
    logs_rx: LogsReceiver,
    current_session_token: Arc<Mutex<Option<String>>>,
    expected_adoption_token: Option<AdoptionToken>,
    setup_tx: Arc<tokio::sync::Mutex<Option<oneshot::Sender<TlsConfig>>>>,
    setup_rx: Arc<tokio::sync::Mutex<oneshot::Receiver<TlsConfig>>>,
    adoption_expired: Arc<AtomicBool>,
    cert_dir: Arc<PathBuf>,
}

impl Clone for GatewaySetupServer {
    fn clone(&self) -> Self {
        Self {
            key_pair: Arc::clone(&self.key_pair),
            logs_rx: Arc::clone(&self.logs_rx),
            current_session_token: Arc::clone(&self.current_session_token),
            expected_adoption_token: self.expected_adoption_token.clone(),
            setup_tx: Arc::clone(&self.setup_tx),
            setup_rx: Arc::clone(&self.setup_rx),
            adoption_expired: Arc::clone(&self.adoption_expired),
            cert_dir: Arc::clone(&self.cert_dir),
        }
    }
}

impl GatewaySetupServer {
    #[must_use]
    pub fn new(logs_rx: LogsReceiver, cert_dir: PathBuf) -> Self {
        let (setup_tx, setup_rx) = oneshot::channel();
        Self {
            key_pair: Arc::new(Mutex::new(None)),
            logs_rx,
            current_session_token: Arc::new(Mutex::new(None)),
            expected_adoption_token: None,
            setup_tx: Arc::new(tokio::sync::Mutex::new(Some(setup_tx))),
            setup_rx: Arc::new(tokio::sync::Mutex::new(setup_rx)),
            adoption_expired: Arc::new(AtomicBool::new(false)),
            cert_dir: Arc::new(cert_dir),
        }
    }

    /// Requires Core to present `token` before it may adopt this gateway.
    #[must_use]
    pub fn with_adoption_token(mut self, token: Option<AdoptionToken>) -> Self {
        self.expected_adoption_token = token;
        self
    }

    pub async fn await_setup(&self, config: &Config) -> Result<TlsConfig, GatewayError> {
        let mut server_builder = Server::builder();
        let mut server_config = None;
        let setup_rx = Arc::clone(&self.setup_rx);

        let addr = config.grpc_socket();
        let adoption_timeout = config.adoption_timeout();
        info!(
            "Starting Gateway setup server on {addr} and awaiting configuration from Core for {} min",
            adoption_timeout.as_secs() / 60
        );
        if self.expected_adoption_token.is_none() && !addr.ip().is_loopback() {
            warn!(
                "Gateway adoption is listening on {addr} without XGUARD_GATEWAY_ADOPTION_TOKEN: \
                any host that reaches this port before Core can adopt the gateway and receive \
                its VPN configuration. Set XGUARD_GATEWAY_ADOPTION_TOKEN and enter the same value \
                in Core."
            );
        }

        let adoption_expired = Arc::clone(&self.adoption_expired);
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep(adoption_timeout) => {
                    adoption_expired.store(true, Ordering::Relaxed);
                    error!(
                        "Gateway adoption expired and is now blocked. Restart the Gateway to enable adoption."
                    );
                }
                _ = cancel_rx => {}
            }
        });

        server_builder
            .add_service(
                ServiceBuilder::new()
                    .layer(XGuardVersionLayer::new(Version::parse(VERSION)?))
                    .service(gateway_setup_server::GatewaySetupServer::new(self.clone())),
            )
            .serve_with_shutdown(addr, async {
                let mut rx_guard = setup_rx.lock().await;
                match (&mut *rx_guard).await {
                    Ok(cfg) => {
                        info!("Received Gateway setup configuration from Core");
                        server_config = Some(cfg);
                    }
                    Err(err) => {
                        error!("Setup communication channel closed unexpectedly: {err}");
                    }
                }
            })
            .await?;

        // Skip blocking Gateway adoption if adoption was already done
        if server_config.is_some() {
            let _ = cancel_tx.send(());
        }

        server_config.ok_or_else(|| {
            GatewayError::SetupError("Failed to receive setup configuration from Core".into())
        })
    }

    fn is_setup_in_progress(&self) -> bool {
        let in_progress = self
            .current_session_token
            .lock()
            .expect("Failed to acquire lock on current session token during gateway setup")
            .is_some();
        debug!("Setup in progress check: {in_progress}");
        in_progress
    }

    fn clear_setup_session(&self) {
        debug!("Terminating setup session");
        self.current_session_token
            .lock()
            .expect("Failed to acquire lock on current session token during gateway setup")
            .take();
        debug!("Setup session terminated");
    }

    fn initialize_setup_session(&self, token: String) {
        debug!("Establishing new setup session with Core");
        self.current_session_token
            .lock()
            .expect("Failed to acquire lock on current session token during gateway setup")
            .replace(token);
        debug!("Setup session established");
    }

    fn verify_session_token(&self, token: &str) -> bool {
        debug!("Validating setup session authorization");
        let is_valid = (*self
            .current_session_token
            .lock()
            .expect("Failed to acquire lock on current session token during gateway setup"))
        .as_ref()
        .is_some_and(|t| t == token);
        debug!("Authorization validation result: {is_valid}");
        is_valid
    }
}

#[tonic::async_trait]
impl gateway_setup_server::GatewaySetup for GatewaySetupServer {
    type StartStream = UnboundedReceiverStream<Result<LogEntry, Status>>;

    #[instrument(skip(self, request))]
    async fn start(&self, request: Request<()>) -> Result<Response<Self::StartStream>, Status> {
        debug!("Core initiated setup process, preparing to stream logs");
        if self.adoption_expired.load(Ordering::Relaxed) {
            let error_message = "Gateway adoption expired and is now blocked. Restart the Gateway to enable adoption.";
            error!("{error_message}");
            return Err(Status::failed_precondition(error_message));
        }
        if self.is_setup_in_progress() {
            error!("Setup already in progress, rejecting new setup request");
            return Err(Status::resource_exhausted("Setup already in progress"));
        }

        debug!("Authenticating setup session with Core");
        let token = request
            .metadata()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("Missing or invalid authorization token"))?;

        if let Some(expected) = &self.expected_adoption_token {
            let presented = request
                .metadata()
                .get(ADOPTION_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if !constant_time_eq(presented, expected.expose()) {
                error!("Rejected setup Start request with a missing or invalid adoption token");
                return Err(Status::unauthenticated("Missing or invalid adoption token"));
            }
        }

        debug!("Setup session authenticated successfully");
        self.initialize_setup_session(token.to_string());

        debug!("Preparing to forward Gateway logs to Core in real-time");
        let logs_rx = self.logs_rx.clone();

        let (tx, rx) = mpsc::unbounded_channel();
        let self_clone = self.clone();

        debug!("Starting log streaming to Core");
        tokio::spawn(async move {
            loop {
                let maybe_log_entry = logs_rx.lock().await.try_recv();
                match maybe_log_entry {
                    Ok(log_entry) => {
                        if tx.send(Ok(log_entry)).is_err() {
                            debug!(
                                "Failed to send log entry to gRPC stream: receiver disconnected"
                            );
                            break;
                        }
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                        if tx.is_closed() {
                            debug!("gRPC stream receiver disconnected");
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        debug!("Logs receiver disconnected");
                        break;
                    }
                }
            }
            self_clone.clear_setup_session();
        });

        debug!("Log stream established, Core will now receive real-time Gateway logs");
        Ok(Response::new(UnboundedReceiverStream::new(rx)))
    }

    #[instrument(skip(self, request))]
    async fn get_csr(
        &self,
        request: Request<CertificateInfo>,
    ) -> Result<Response<DerPayload>, Status> {
        debug!("Core requested Certificate Signing Request (CSR) generation");
        let token = request
            .metadata()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("Missing or invalid authorization token"))?;

        debug!("Validating Core's authorization for this setup step");
        if !self.verify_session_token(token) {
            error!("Invalid session token in get_csr request");
            return Err(Status::unauthenticated("Invalid session token"));
        }

        let setup_info = request.into_inner();
        debug!(
            "Will generate certificate for hostname: {}",
            setup_info.cert_hostname
        );

        debug!("Generating key pair");
        let key_pair = match xguard_certs::generate_key_pair() {
            Ok(kp) => kp,
            Err(err) => {
                error!("Failed to generate key pair: {err}");
                self.clear_setup_session();
                return Err(Status::internal("Failed to generate key pair"));
            }
        };
        debug!("Key pair created");

        let subject_alt_names = [setup_info.cert_hostname];
        debug!("Preparing Certificate Signing Request for hostname: {subject_alt_names:?}");

        let csr = match xguard_certs::Csr::new(
            &key_pair,
            &subject_alt_names,
            vec![
                // TODO: Change it?
                (xguard_certs::DnType::CommonName, "XGuard Gateway"),
                (xguard_certs::DnType::OrganizationName, "XGuard"),
            ],
        ) {
            Ok(csr) => csr,
            Err(err) => {
                error!("Failed to generate CSR: {err}");
                self.clear_setup_session();
                return Err(Status::internal(format!("Failed to generate CSR: {err}")));
            }
        };
        debug!("Certificate Signing Request prepared");

        self.key_pair
            .lock()
            .expect(
                "Failed to acquire lock on key pair during gateway setup when trying to store \
                generated key pair",
            )
            .replace(key_pair);

        debug!("Encoding Certificate Signing Request for transmission");
        let csr_der = csr.to_der();
        let csr_request = DerPayload {
            der_data: csr_der.to_vec(),
        };
        debug!(
            "Sending Certificate Signing Request to Core for signing ({} bytes)",
            csr_request.der_data.len()
        );

        Ok(Response::new(csr_request))
    }

    #[instrument(skip(self, request))]
    async fn send_cert(&self, request: Request<CertBundle>) -> Result<Response<()>, Status> {
        debug!("Core sending back signed certificate bundle for installation");
        let token = request
            .metadata()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("Missing or invalid authorization token"))?;

        debug!("Validating Core's authorization to complete setup");
        if !self.verify_session_token(token) {
            error!("Invalid session token in send_cert request");
            return Err(Status::unauthenticated("Invalid session token"));
        }

        let bundle = request.into_inner();

        let key_pair = {
            let key_pair = self
                .key_pair
                .lock()
                .expect(
                    "Failed to acquire lock on key pair during gateway setup when trying to \
                    receive certificate",
                )
                .take();
            if let Some(kp) = key_pair {
                kp
            } else {
                let msg = "Key pair not found during Gateway setup. Key pair generation step might \
                    have failed.";
                error!("{msg}");
                self.clear_setup_session();
                return Err(Status::internal(msg));
            }
        };

        if let Err(reason) =
            verify_component_cert_matches_key_pair(&bundle.component_cert_der, &key_pair)
        {
            error!("Certificate bundle public key check failed: {reason}");
            self.clear_setup_session();
            return Err(Status::invalid_argument(reason));
        }

        debug!("Validating certificate bundle received from Core");
        if let Err(reason) = validate_cert_bundle(
            &bundle.ca_cert_der,
            &bundle.component_cert_der,
            &bundle.core_client_cert_der,
        ) {
            error!("Certificate bundle validation failed: {reason}");
            self.clear_setup_session();
            return Err(Status::invalid_argument(reason));
        }
        debug!("Certificate bundle validated successfully against CA");

        debug!(
            "Received component certificate from Core ({} bytes)",
            bundle.component_cert_der.len()
        );
        debug!("Parsing component certificate DER data");
        let grpc_cert_pem = match xguard_certs::der_to_pem(
            &bundle.component_cert_der,
            xguard_certs::PemLabel::Certificate,
        ) {
            Ok(pem) => pem,
            Err(err) => {
                let msg = format!("Failed to convert component certificate DER to PEM: {err}");
                error!("{msg}");
                self.clear_setup_session();
                return Err(Status::internal(msg));
            }
        };

        debug!(
            "Received CA certificate from Core ({} bytes)",
            bundle.ca_cert_der.len()
        );
        debug!("Parsing CA certificate DER data");
        let grpc_ca_cert_pem = match xguard_certs::der_to_pem(
            &bundle.ca_cert_der,
            xguard_certs::PemLabel::Certificate,
        ) {
            Ok(pem) => pem,
            Err(err) => {
                let msg = format!("Failed to convert CA certificate DER to PEM: {err}");
                error!("{msg}");
                self.clear_setup_session();
                return Err(Status::internal(msg));
            }
        };

        debug!(
            "Received Core client certificate ({} bytes); will pin serial for mTLS",
            bundle.core_client_cert_der.len()
        );

        let configuration = TlsConfig {
            grpc_key_pem: key_pair.serialize_pem(),
            grpc_cert_pem,
            grpc_ca_cert_pem,
            core_client_cert_der: bundle.core_client_cert_der,
        };

        let Some(sender) = self.setup_tx.lock().await.take() else {
            error!("Setup channel sender not found");
            return Err(Status::internal("Setup channel sender not found"));
        };

        if let Err(err) = save_tls_certs(&self.cert_dir, &configuration).await {
            let msg = format!("Failed to save certificates to disk: {err}");
            error!("{msg}");
            self.clear_setup_session();
            return Err(Status::internal(msg));
        }

        sender.send(configuration).map_err(|_| {
            let msg = "Failed to send setup configuration through channel";
            error!("{msg}");
            Status::internal(msg)
        })?;

        debug!("Setup process completed successfully, cleaning up temporary session");
        self.clear_setup_session();

        debug!("Confirming successful setup to Core");
        Ok(Response::new(()))
    }
}

#[cfg(test)]
mod tests {
    use xguard_certs::{CertificateAuthority, Csr, generate_key_pair};

    use super::*;
    use crate::proto::gateway::gateway_setup_server::GatewaySetup;

    fn test_server(adoption_token: Option<&str>, cert_dir: PathBuf) -> GatewaySetupServer {
        let (_tx, rx) = mpsc::channel(4);
        GatewaySetupServer::new(Arc::new(tokio::sync::Mutex::new(rx)), cert_dir)
            .with_adoption_token(adoption_token.map(|t| t.parse().unwrap()))
    }

    fn start_request(adoption_token: Option<&str>) -> Request<()> {
        let mut req = Request::new(());
        // Core's bearer token is a fresh per-session token, never the adoption token.
        req.metadata_mut()
            .insert(AUTH_HEADER, "Bearer per-session-token".parse().unwrap());
        if let Some(token) = adoption_token {
            req.metadata_mut()
                .insert(ADOPTION_TOKEN_HEADER, token.parse().unwrap());
        }
        req
    }

    #[tokio::test]
    async fn start_requires_the_configured_adoption_token() {
        let server = test_server(Some("gateway-secret"), std::env::temp_dir());
        for wrong in [
            None,
            Some("wrong-secret"),
            Some("gateway-secre"),
            Some("gateway-secret2"),
        ] {
            let Err(err) = server.start(start_request(wrong)).await else {
                panic!("adoption token {wrong:?} must be rejected");
            };
            assert_eq!(err.code(), tonic::Code::Unauthenticated);
            assert!(!server.is_setup_in_progress());
        }
        assert!(
            server
                .start(start_request(Some("gateway-secret")))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn start_without_a_configured_token_accepts_any_core() {
        let server = test_server(None, std::env::temp_dir());
        assert!(server.start(start_request(None)).await.is_ok());
    }

    #[test]
    fn adoption_tokens_are_validated_and_never_printed() {
        assert!("".parse::<AdoptionToken>().is_err());
        assert!("has space".parse::<AdoptionToken>().is_err());
        assert!("bad\ntoken".parse::<AdoptionToken>().is_err());
        let token: AdoptionToken = " s3cret ".parse().unwrap();
        assert_eq!(token.expose(), "s3cret");
        assert_eq!(format!("{token:?}"), "<redacted>");
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    fn bundle_request(
        ca: &CertificateAuthority,
        component_cert_der: Vec<u8>,
    ) -> Request<CertBundle> {
        let core_client = ca.issue_core_client_cert("core-client").unwrap();
        let mut req = Request::new(CertBundle {
            ca_cert_der: ca.cert_der().to_vec(),
            component_cert_der,
            core_client_cert_der: core_client.cert_der,
        });
        req.metadata_mut()
            .insert(AUTH_HEADER, "Bearer session-token".parse().unwrap());
        req
    }

    #[tokio::test]
    async fn send_cert_rejects_a_certificate_for_another_key() {
        let ca = CertificateAuthority::new("Test CA", "ca@test.local", 365).unwrap();
        let own_key = generate_key_pair().unwrap();
        let other_key = generate_key_pair().unwrap();
        let other_csr = Csr::new(&other_key, &["127.0.0.1".to_owned()], Vec::new()).unwrap();
        let other_cert = ca.sign_server_cert(&other_csr).unwrap();

        let dir = std::env::temp_dir().join(format!("xguard-gw-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = test_server(None, dir.clone());
        server.initialize_setup_session("session-token".to_owned());
        *server.key_pair.lock().unwrap() = Some(own_key);

        let status = server
            .send_cert(bundle_request(&ca, other_cert.der().to_vec()))
            .await
            .expect_err("a certificate with another public key must be rejected");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("does not match CSR key pair"));
        assert!(!dir.join(GRPC_CERT_NAME).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn send_cert_accepts_a_certificate_for_its_own_key() {
        let ca = CertificateAuthority::new("Test CA", "ca@test.local", 365).unwrap();
        let own_key = generate_key_pair().unwrap();
        let csr = Csr::new(&own_key, &["127.0.0.1".to_owned()], Vec::new()).unwrap();
        let cert = ca.sign_server_cert(&csr).unwrap();

        let dir = std::env::temp_dir().join(format!("xguard-gw-setup-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = test_server(None, dir.clone());
        server.initialize_setup_session("session-token".to_owned());
        *server.key_pair.lock().unwrap() = Some(own_key);

        server
            .send_cert(bundle_request(&ca, cert.der().to_vec()))
            .await
            .unwrap();
        assert!(dir.join(GRPC_CERT_NAME).exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
