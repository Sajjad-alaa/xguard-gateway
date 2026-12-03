use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use tokio::{
    fs::OpenOptions,
    io::AsyncWriteExt,
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_stream::wrappers::ReceiverStream;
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
    logging::LOCAL_LOG_TARGET,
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

/// Where a generated adoption token is kept (mode 0600) until adoption succeeds.
pub const ADOPTION_TOKEN_NAME: &str = "adoption_token";
/// Random bytes in a generated adoption token (hex encoded, so twice as many characters).
const GENERATED_ADOPTION_TOKEN_BYTES: usize = 20;
/// A setup session that makes no progress for this long is dropped, so a stalled or abandoned
/// `Start` stream cannot keep the gateway from being adopted.
#[cfg(not(test))]
const SETUP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(test)]
const SETUP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_millis(300);
/// Log lines buffered for Core's `Start` stream; a Core that does not read loses lines.
const SETUP_LOG_BUFFER: usize = 256;

/// Where this gateway's adoption token came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AdoptionTokenSource {
    /// `XGUARD_GATEWAY_ADOPTION_TOKEN`, `--adoption-token` or the configuration file.
    Configured,
    /// The token file in the certificate directory; removed once adoption succeeds.
    Stored(PathBuf),
}

/// The secret Core must present to adopt this gateway.
#[derive(Clone)]
pub(crate) struct ResolvedAdoptionToken {
    value: AdoptionToken,
    source: AdoptionTokenSource,
}

impl ResolvedAdoptionToken {
    #[cfg(test)]
    pub(crate) fn configured(value: &str) -> Self {
        Self {
            value: value.parse().expect("valid test token"),
            source: AdoptionTokenSource::Configured,
        }
    }

    /// Deletes a stored token after adoption, so the next adoption needs a new one.
    async fn consume(&self) {
        if let AdoptionTokenSource::Stored(path) = &self.source {
            match tokio::fs::remove_file(path).await {
                Ok(()) => debug!("Removed used adoption token file {}", path.display()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => warn!(
                    "Failed to remove used adoption token file {}: {err}",
                    path.display()
                ),
            }
        }
    }
}

fn generate_adoption_token() -> Result<String, GatewayError> {
    let mut bytes = [0_u8; GENERATED_ADOPTION_TOKEN_BYTES];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| GatewayError::SetupError("system random number generator failed".into()))?;
    Ok(bytes.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    }))
}

/// Whether the adoption token was passed as a command-line argument, which every local user
/// can read from `/proc/<pid>/cmdline`.
pub(crate) fn token_on_command_line<S: AsRef<str>>(args: &[S]) -> bool {
    args.iter().skip(1).any(|arg| {
        let arg = arg.as_ref();
        arg == "--adoption-token" || arg.starts_with("--adoption-token=")
    })
}

/// Finds the adoption token: the configured one if set, else the one stored in the certificate
/// directory, else a new random one, stored there (mode 0600) and printed once to the local log
/// only (never forwarded to Core with the setup logs). Adoption always requires a token.
pub(crate) async fn resolve_adoption_token(
    configured: Option<&AdoptionToken>,
    cert_dir: &Path,
    args: &[String],
) -> Result<ResolvedAdoptionToken, GatewayError> {
    if let Some(value) = configured {
        if token_on_command_line(args) {
            warn!(
                "The adoption token was passed with --adoption-token, which every local user can \
                 read from /proc/{}/cmdline; set XGUARD_GATEWAY_ADOPTION_TOKEN or the \
                 configuration file instead",
                std::process::id()
            );
        }
        info!("Gateway adoption requires the configured adoption token");
        return Ok(ResolvedAdoptionToken {
            value: value.clone(),
            source: AdoptionTokenSource::Configured,
        });
    }

    let path = cert_dir.join(ADOPTION_TOKEN_NAME);
    match tokio::fs::read_to_string(&path).await {
        Ok(stored) if !stored.trim().is_empty() => {
            let value = stored.parse::<AdoptionToken>().map_err(|err| {
                GatewayError::SetupError(format!(
                    "Invalid adoption token in {}: {err}",
                    path.display()
                ))
            })?;
            info!(
                "Gateway adoption requires the adoption token stored in {} (printed in the local \
                 log when it was created)",
                path.display()
            );
            return Ok(ResolvedAdoptionToken {
                value,
                source: AdoptionTokenSource::Stored(path),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GatewayError::SetupError(format!(
                "Cannot read adoption token file {}: {err}",
                path.display()
            )));
        }
    }

    let value = generate_adoption_token()?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path).await.map_err(|err| {
        GatewayError::SetupError(format!(
            "Cannot create adoption token file {}: {err}",
            path.display()
        ))
    })?;
    file.write_all(value.as_bytes()).await?;
    file.flush().await?;
    info!(
        target: LOCAL_LOG_TARGET,
        "Gateway adoption token: {value} - enter it in Core when adopting this gateway (also \
         stored in {})",
        path.display()
    );
    Ok(ResolvedAdoptionToken {
        value: value.parse().map_err(GatewayError::SetupError)?,
        source: AdoptionTokenSource::Stored(path),
    })
}

/// The one setup session Core may have open.
struct SetupSession {
    id: u64,
    bearer: String,
    last_activity: Instant,
    /// Ends this session's log stream when a newer session replaces it.
    stop: Option<oneshot::Sender<()>>,
}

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
    let args: Vec<String> = std::env::args().collect();
    let adoption_token =
        resolve_adoption_token(config.adoption_token.as_ref(), &config.cert_dir, &args).await?;
    let setup_server = GatewaySetupServer::new(logs_rx, config.cert_dir.clone(), adoption_token);
    let tls_config = setup_server.await_setup(config).await?;
    Ok(tls_config)
}

pub struct GatewaySetupServer {
    key_pair: Arc<Mutex<Option<xguard_certs::RcGenKeyPair>>>,
    logs_rx: LogsReceiver,
    session: Arc<Mutex<Option<SetupSession>>>,
    next_session_id: Arc<AtomicU64>,
    expected_adoption_token: ResolvedAdoptionToken,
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
            session: Arc::clone(&self.session),
            next_session_id: Arc::clone(&self.next_session_id),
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
    pub(crate) fn new(
        logs_rx: LogsReceiver,
        cert_dir: PathBuf,
        adoption_token: ResolvedAdoptionToken,
    ) -> Self {
        let (setup_tx, setup_rx) = oneshot::channel();
        Self {
            key_pair: Arc::new(Mutex::new(None)),
            logs_rx,
            session: Arc::new(Mutex::new(None)),
            next_session_id: Arc::new(AtomicU64::new(1)),
            expected_adoption_token: adoption_token,
            setup_tx: Arc::new(tokio::sync::Mutex::new(Some(setup_tx))),
            setup_rx: Arc::new(tokio::sync::Mutex::new(setup_rx)),
            adoption_expired: Arc::new(AtomicBool::new(false)),
            cert_dir: Arc::new(cert_dir),
        }
    }

    pub async fn await_setup(&self, config: &Config) -> Result<TlsConfig, GatewayError> {
        let mut server_builder = Server::builder();
        let mut server_config = None;
        let setup_rx = Arc::clone(&self.setup_rx);

        let addr = config.setup_socket();
        let adoption_timeout = config.adoption_timeout();
        info!(
            "Starting Gateway setup server on {addr} and awaiting configuration from Core for {} min",
            adoption_timeout.as_secs() / 60
        );
        if !addr.ip().is_loopback() {
            warn!(
                "Gateway adoption listens on {addr} over plain gRPC; the adoption token keeps \
                 other hosts from adopting the gateway, but use a trusted network or set \
                 XGUARD_GATEWAY_SETUP_BIND_ADDRESS to the interface Core connects to"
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

    fn lock_session(&self) -> std::sync::MutexGuard<'_, Option<SetupSession>> {
        self.session
            .lock()
            .expect("Failed to acquire lock on the gateway setup session")
    }

    #[cfg(test)]
    fn is_setup_in_progress(&self) -> bool {
        self.lock_session().is_some()
    }

    /// Ends the current session, whichever it is.
    fn clear_setup_session(&self) {
        debug!("Terminating setup session");
        self.lock_session().take();
    }

    /// Ends session `id` if it is still the current one.
    fn clear_setup_session_id(&self, id: u64) {
        let mut session = self.lock_session();
        if session.as_ref().is_some_and(|current| current.id == id) {
            session.take();
            debug!("Setup session {id} terminated");
        }
    }

    /// Opens a new session for `bearer`, replacing (and ending) an earlier one. Only called
    /// after the adoption token was checked, so a stalled session can be replaced by Core but
    /// not by a stranger.
    fn initialize_setup_session(&self, bearer: String) -> (u64, oneshot::Receiver<()>) {
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (stop_tx, stop_rx) = oneshot::channel();
        let previous = self.lock_session().replace(SetupSession {
            id,
            bearer,
            last_activity: Instant::now(),
            stop: Some(stop_tx),
        });
        if let Some(mut previous) = previous {
            warn!("A new authenticated setup request replaces the setup session in progress");
            if let Some(stop) = previous.stop.take() {
                let _ = stop.send(());
            }
        }
        debug!("Setup session {id} established");
        (id, stop_rx)
    }

    /// When session `id` goes idle, or `None` once it is no longer current.
    fn session_idle_deadline(&self, id: u64) -> Option<Instant> {
        self.lock_session()
            .as_ref()
            .filter(|current| current.id == id)
            .map(|current| current.last_activity + SETUP_SESSION_IDLE_TIMEOUT)
    }

    /// Checks `token` against the current session in constant time and counts the call as
    /// activity.
    fn verify_session_token(&self, token: &str) -> bool {
        let mut session = self.lock_session();
        let Some(current) = session.as_mut() else {
            return false;
        };
        let is_valid = constant_time_eq(&current.bearer, token);
        if is_valid {
            current.last_activity = Instant::now();
        }
        debug!("Authorization validation result: {is_valid}");
        is_valid
    }

    /// Forwards gateway logs to Core until Core goes away, the session is replaced, or it
    /// idles out. Waits on the channel (`recv().await`) instead of polling it.
    async fn forward_logs(
        self,
        id: u64,
        tx: mpsc::Sender<Result<LogEntry, Status>>,
        mut stop_rx: oneshot::Receiver<()>,
    ) {
        loop {
            let Some(deadline) = self.session_idle_deadline(id) else {
                if stop_rx.try_recv().is_ok() {
                    let _ = tx.try_send(Err(Status::aborted("Replaced by a newer setup session")));
                }
                debug!("Setup session {id} ended; closing its log stream");
                break;
            };
            tokio::select! {
                _ = &mut stop_rx => {
                    debug!("Setup session {id} was replaced; closing its log stream");
                    let _ = tx.try_send(Err(Status::aborted("Replaced by a newer setup session")));
                    break;
                }
                () = tx.closed() => {
                    debug!("Core closed the log stream of setup session {id}");
                    break;
                }
                () = tokio::time::sleep_until(deadline) => {
                    if self.session_idle_deadline(id).is_some_and(|d| d <= Instant::now()) {
                        warn!(
                            "Setup session made no progress for {SETUP_SESSION_IDLE_TIMEOUT:?}; \
                             dropping it"
                        );
                        let _ = tx.try_send(Err(Status::deadline_exceeded("Setup session timed out")));
                        break;
                    }
                }
                entry = async { self.logs_rx.lock().await.recv().await } => {
                    let Some(entry) = entry else {
                        debug!("Logs receiver disconnected");
                        break;
                    };
                    // Best effort: a Core that does not read loses lines instead of stalling.
                    if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(Ok(entry)) {
                        debug!("gRPC log stream receiver disconnected");
                        break;
                    }
                }
            }
        }
        self.clear_setup_session_id(id);
    }
}

#[tonic::async_trait]
impl gateway_setup_server::GatewaySetup for GatewaySetupServer {
    type StartStream = ReceiverStream<Result<LogEntry, Status>>;

    #[instrument(skip(self, request))]
    async fn start(&self, request: Request<()>) -> Result<Response<Self::StartStream>, Status> {
        debug!("Core initiated setup process, preparing to stream logs");
        if self.adoption_expired.load(Ordering::Relaxed) {
            let error_message = "Gateway adoption expired and is now blocked. Restart the Gateway to enable adoption.";
            error!("{error_message}");
            return Err(Status::failed_precondition(error_message));
        }

        // The adoption token first: without it nobody may start or replace a session.
        let presented = request
            .metadata()
            .get(ADOPTION_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !constant_time_eq(presented, self.expected_adoption_token.value.expose()) {
            error!("Rejected setup Start request with a missing or invalid adoption token");
            return Err(Status::unauthenticated("Missing or invalid adoption token"));
        }

        let token = request
            .metadata()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .filter(|token| !token.is_empty())
            .ok_or_else(|| Status::unauthenticated("Missing or invalid authorization token"))?;

        debug!("Setup session authenticated successfully");
        let (id, stop_rx) = self.initialize_setup_session(token.to_string());

        let (tx, rx) = mpsc::channel(SETUP_LOG_BUFFER);
        tokio::spawn(self.clone().forward_logs(id, tx, stop_rx));

        debug!("Log stream established, Core will now receive real-time Gateway logs");
        Ok(Response::new(ReceiverStream::new(rx)))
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
        self.expected_adoption_token.consume().await;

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
        test_server_with_logs(adoption_token, cert_dir).0
    }

    fn test_server_with_logs(
        adoption_token: Option<&str>,
        cert_dir: PathBuf,
    ) -> (GatewaySetupServer, mpsc::Sender<LogEntry>) {
        let (tx, rx) = mpsc::channel(4);
        let server = GatewaySetupServer::new(
            Arc::new(tokio::sync::Mutex::new(rx)),
            cert_dir,
            ResolvedAdoptionToken::configured(adoption_token.unwrap_or("gateway-secret")),
        );
        (server, tx)
    }

    fn start_with(bearer: &str, adoption_token: &str) -> Request<()> {
        let mut req = Request::new(());
        req.metadata_mut()
            .insert(AUTH_HEADER, format!("Bearer {bearer}").parse().unwrap());
        req.metadata_mut()
            .insert(ADOPTION_TOKEN_HEADER, adoption_token.parse().unwrap());
        req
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

    /// Attack: with no token configured, any host reaching the setup port first could adopt
    /// the gateway. Now a random token is generated, stored 0600 and required.
    #[tokio::test]
    async fn a_token_is_generated_stored_privately_and_required() {
        let dir = tempfile::tempdir().unwrap();
        let args = vec!["xguard-gateway".to_owned()];
        let generated = resolve_adoption_token(None, dir.path(), &args)
            .await
            .unwrap();
        let stored_path = dir.path().join(ADOPTION_TOKEN_NAME);
        let stored = std::fs::read_to_string(&stored_path).unwrap();
        assert_eq!(stored, generated.value.expose());
        assert_eq!(stored.len(), GENERATED_ADOPTION_TOKEN_BYTES * 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&stored_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The next start reuses it; a configured token wins.
        let again = resolve_adoption_token(None, dir.path(), &args)
            .await
            .unwrap();
        assert_eq!(again.value.expose(), stored);
        let configured: AdoptionToken = "from-env".parse().unwrap();
        let chosen = resolve_adoption_token(Some(&configured), dir.path(), &args)
            .await
            .unwrap();
        assert_eq!(chosen.value.expose(), "from-env");

        // Without the token nobody may start, with it Core may.
        let (tx, rx) = mpsc::channel(4);
        let server = GatewaySetupServer::new(
            Arc::new(tokio::sync::Mutex::new(rx)),
            dir.path().to_path_buf(),
            generated.clone(),
        );
        drop(tx);
        assert_eq!(
            server
                .start(start_request(None))
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert!(server.start(start_request(Some(&stored))).await.is_ok());
        // Used up once adoption succeeds.
        generated.consume().await;
        assert!(!stored_path.exists());
    }

    #[test]
    fn a_token_on_the_command_line_is_noticed() {
        assert!(token_on_command_line(&["gw", "--adoption-token", "x"]));
        assert!(token_on_command_line(&["gw", "--adoption-token=x"]));
        assert!(!token_on_command_line(&["gw", "--ifname", "wg0"]));
        assert!(!token_on_command_line(&["--adoption-token"]));
    }

    /// Attack: a stalled `Start` stream (opened and abandoned) kept the gateway from ever being
    /// adopted. Core can replace it with a new authenticated `Start`, and it idles out.
    #[tokio::test]
    async fn a_stalled_session_is_replaced_or_times_out() {
        use tokio_stream::StreamExt;
        let (server, _logs) = test_server_with_logs(None, std::env::temp_dir());
        let mut stalled = server
            .start(start_with("first", "gateway-secret"))
            .await
            .unwrap()
            .into_inner();
        // A stranger without the adoption token cannot replace it.
        assert_eq!(
            server
                .start(start_with("stranger", "wrong"))
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::Unauthenticated
        );
        let mut second = server
            .start(start_with("second", "gateway-secret"))
            .await
            .unwrap()
            .into_inner();
        let ended = tokio::time::timeout(Duration::from_secs(2), stalled.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ended.unwrap_err().code(), tonic::Code::Aborted);
        assert!(server.verify_session_token("second"));
        assert!(!server.verify_session_token("first"));
        assert!(!server.verify_session_token("secon"));
        // No progress for the idle timeout: the session is dropped.
        let ended = tokio::time::timeout(Duration::from_secs(3), second.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ended.unwrap_err().code(), tonic::Code::DeadlineExceeded);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_setup_in_progress());
    }

    #[tokio::test]
    async fn logs_are_forwarded_as_they_arrive() {
        use tokio_stream::StreamExt;
        let (server, logs) = test_server_with_logs(None, std::env::temp_dir());
        let mut stream = server
            .start(start_with("bearer", "gateway-secret"))
            .await
            .unwrap()
            .into_inner();
        logs.send(LogEntry {
            message: "hello core".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let entry = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(entry.message, "hello core");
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
        let _session = server.initialize_setup_session("session-token".to_owned());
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
        let _session = server.initialize_setup_session("session-token".to_owned());
        *server.key_pair.lock().unwrap() = Some(own_key);

        server
            .send_cert(bundle_request(&ca, cert.der().to_vec()))
            .await
            .unwrap();
        assert!(dir.join(GRPC_CERT_NAME).exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
