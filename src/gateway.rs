#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::interval,
};
use tonic::Status;
use tracing::instrument;
use xguard_wireguard_rs::{WireguardInterfaceApi, net::IpAddrMask};

use crate::{
    config::Config,
    error::GatewayError,
    firewall::{Firewall, conntrack::Source},
    gateway_server::GatewayServer,
    proto::{
        common::LogEntry,
        gateway::{
            Configuration, CoreRequest, FirewallStatus, Peer, Update, UpdateType, core_request,
            update,
        },
    },
    setup::run_setup,
};

fn cleanup_on_quit(config: &Config, gateway: &Arc<Mutex<Gateway>>) {
    if config.clean_on_quit {
        gateway.lock().unwrap().purge();
    }
}

/// Runs initial setup and keeps the gRPC server available until shutdown.
pub async fn run_gateway_loop(
    config: Config,
    gateway: Arc<Mutex<Gateway>>,
    logs_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<LogEntry>>>,
    tls_config: Option<TlsConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tls_config = match tls_config {
        Some(tls_config) => {
            log::info!(
                "Using existing gRPC TLS certificates from {}",
                config.cert_dir.display()
            );
            tls_config
        }
        None => {
            log::info!(
                "gRPC TLS certificates not found in {}. They will be generated during setup.",
                config.cert_dir.display()
            );
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    cleanup_on_quit(&config, &gateway);
                    return;
                }
                result = run_setup(&config, Arc::clone(&logs_rx)) => match result {
                    Ok(tls_config) => tls_config,
                    Err(err) => {
                        error!("Failed to run setup: {err}");
                        return;
                    }
                }
            }
        }
    };

    loop {
        let (reset_tx, mut reset_rx) = oneshot::channel();
        let mut gateway_server =
            GatewayServer::new(Arc::clone(&gateway), config.cert_dir.clone(), reset_tx);
        gateway_server.set_tls_config(tls_config.clone());
        let mut server_tasks = JoinSet::new();
        server_tasks.spawn(gateway_server.start(config.clone()));

        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                server_tasks.abort_all();
                while server_tasks.join_next().await.is_some() {}
                cleanup_on_quit(&config, &gateway);
                return;
            }
            // The purge RPC requested setup mode.
            reset = &mut reset_rx => {
                if reset.is_err() {
                    match server_tasks.join_next().await {
                        Some(Ok(Ok(()))) | None => (),
                        Some(Ok(Err(err))) => {
                            error!("gRPC server task failed: {err}");
                            return;
                        }
                        Some(Err(err)) => {
                            error!("gRPC server task failed: {err}");
                            return;
                        }
                    }
                    break;
                }

                server_tasks.abort_all();
                while server_tasks.join_next().await.is_some() {}

                log::info!("Restarting setup server after purge request");
                tls_config = tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        cleanup_on_quit(&config, &gateway);
                        return;
                    }
                    result = run_setup(&config, Arc::clone(&logs_rx)) => match result {
                        Ok(tls_config) => tls_config,
                        Err(err) => {
                            error!("Failed to run setup {err}");
                            return;
                        }
                    }
                };
            }
            result = server_tasks.join_next() => {
                match result {
                    Some(Ok(Ok(()))) | None => (),
                    Some(Ok(Err(err))) => {
                        error!("gRPC server task failed: {err}");
                        return;
                    }
                    Some(Err(err)) => {
                        error!("gRPC server task failed: {err}");
                        return;
                    }
                }
                break;
            }
        }
    }
}

// Helper struct which stores just the interface config without peers.
#[derive(Clone, PartialEq)]
struct InterfaceConfiguration {
    name: String,
    private_key: String,
    addresses: Vec<IpAddrMask>,
    port: u16,
    mtu: u32,
    fwmark: u32,
}

impl From<Configuration> for InterfaceConfiguration {
    fn from(config: Configuration) -> Self {
        // Try to convert an array of `String`s to `IpAddrMask`, leaving out the failed ones.
        let addresses = config
            .addresses
            .into_iter()
            .filter_map(|s| IpAddrMask::from_str(&s).ok())
            .collect();
        Self {
            name: config.name,
            private_key: config.private_key,
            addresses,
            port: config.port as u16,
            mtu: config.mtu,
            fwmark: config.fwmark,
        }
    }
}

type PubKey = String;

#[derive(Clone, Debug)]
pub struct TlsConfig {
    pub grpc_cert_pem: String,
    pub grpc_key_pem: String,
    /// PEM-encoded CA certificate used to verify Core's mTLS client certificate chain.
    pub grpc_ca_cert_pem: String,
    /// DER-encoded Core client certificate; used to extract and pin the expected serial.
    pub core_client_cert_der: Vec<u8>,
}

pub struct Gateway {
    config: Config,
    interface_configuration: Option<InterfaceConfiguration>,
    peers: HashMap<PubKey, Peer>,
    pub(crate) wgapi: Arc<Mutex<dyn WireguardInterfaceApi + Send + Sync + 'static>>,
    pub connected: Arc<AtomicBool>,
    // Transmission channel. Important: allows only one connected client.
    pub(crate) client_tx: Option<mpsc::UnboundedSender<Result<CoreRequest, Status>>>,
    pub(crate) tls_config: Option<TlsConfig>,
    pub(crate) firewall: Firewall,
    /// Peers are kept off the interface because a default-deny policy could not be applied
    /// (`firewall_fail_closed`).
    pub(crate) peers_withheld: bool,
    /// The firewall status Core last received, so unchanged retries are not re-sent.
    last_firewall_status: Option<FirewallStatus>,
}

impl Gateway {
    pub fn new(
        config: Config,
        wgapi: impl WireguardInterfaceApi + Send + Sync + 'static,
    ) -> Result<Self, GatewayError> {
        let mut firewall = Firewall::new(config.masquerade, config.fw_priority);
        if config.disable_firewall_management {
            warn!(
                "Firewall management is disabled (XGUARD_DISABLE_FW_MGMT): this gateway does not \
                enforce the location's firewall policy, masquerade or SNAT"
            );
            firewall = firewall.unmanaged();
        }
        Ok(Self {
            config,
            firewall,
            interface_configuration: None,
            peers: HashMap::new(),
            wgapi: Arc::new(Mutex::new(wgapi)),
            connected: Arc::new(AtomicBool::new(false)),
            client_tx: None,
            tls_config: None,
            peers_withheld: false,
            last_firewall_status: None,
        })
    }

    /// Purge the `Gateway` and prepare to enter setup mode.
    pub(crate) fn purge(&mut self) {
        // Drop the interface.
        if let Err(err) = self
            .wgapi
            .lock()
            .expect("Failed to lock Gateway::wgapi")
            .remove_interface()
        {
            error!("Gateway purge failed to drop the interface: {err}");
        }
        // Reset connection state.
        self.interface_configuration = None;
        self.peers.clear();
        self.peers_withheld = false;
        self.last_firewall_status = None;
        self.client_tx = None;
        self.connected.store(false, Ordering::Relaxed);
    }

    /// Grace period to wait after a Core disconnect before purging the interface.
    /// Zero means purge immediately (no grace).
    pub(crate) fn disconnect_grace_period(&self) -> Duration {
        Duration::from_secs(self.config.core_disconnect_grace_period)
    }

    // Replace current peer map with a new list of peers.
    fn replace_peers(&mut self, new_peers: Vec<Peer>) {
        debug!("Replacing stored peers with {} new peers", new_peers.len());
        let peers = new_peers
            .into_iter()
            .map(|peer| (peer.pubkey.clone(), peer))
            .collect();
        self.peers = peers;
    }

    // Check if new received configuration is different than current one.
    fn is_interface_config_changed(
        &self,
        new_interface_configuration: &InterfaceConfiguration,
        new_peers: &[Peer],
    ) -> bool {
        if let Some(current_configuration) = &self.interface_configuration {
            return current_configuration != new_interface_configuration
                || self.is_peer_list_changed(new_peers);
        }
        true
    }

    // Check if new peers are the same as the stored ones.
    fn is_peer_list_changed(&self, new_peers: &[Peer]) -> bool {
        // check if number of peers is different
        if self.peers.len() != new_peers.len() {
            return true;
        }

        // check if all pubkeys are the same
        if !new_peers
            .iter()
            .map(|peer| &peer.pubkey)
            .all(|k| self.peers.contains_key(k))
        {
            return true;
        }

        // Check if all IP addresses, preshared keys, and keepalive intervals are the same.
        // Comparing preshared_key is security-critical: an expired/rotated MFA session PSK must
        // always trigger WireGuard reconfiguration upon reconnect.
        !new_peers.iter().all(|peer| {
            self.peers.get(&peer.pubkey).is_some_and(|p| {
                peer.allowed_ips == p.allowed_ips
                    && peer.preshared_key == p.preshared_key
                    && peer.keepalive_interval == p.keepalive_interval
            })
        })
    }

    /// Source networks of the configured peers, for the firewall's conntrack flush.
    fn peer_sources(&self) -> Vec<Source> {
        self.peers
            .values()
            .flat_map(|peer| &peer.allowed_ips)
            .filter_map(|entry| IpAddrMask::from_str(entry).ok())
            .filter_map(|mask| Source::new(mask.address, mask.cidr))
            .collect()
    }

    /// Whether peers must be kept off the interface: Core asked for a policy that drops
    /// unmatched traffic and it could not be applied.
    fn must_withhold_peers(&self) -> bool {
        self.config.firewall_fail_closed && self.firewall.deny_policy_not_enforced()
    }

    /// Adds or removes the stored peers to match [`Self::must_withhold_peers`].
    fn reconcile_withheld_peers(&mut self) {
        let withhold = self.must_withhold_peers();
        if withhold == self.peers_withheld {
            return;
        }
        let wgapi = self.wgapi.lock().expect("Failed to lock Gateway::wgapi");
        if withhold {
            error!(
                "The firewall policy for this location drops unmatched traffic but could not be \
                applied; removing all {} peers until it is in force (XGUARD_FIREWALL_FAIL_CLOSED)",
                self.peers.len()
            );
            for peer in self.peers.values() {
                match xguard_wireguard_rs::key::Key::try_from(peer.pubkey.as_str()) {
                    Ok(key) => {
                        if let Err(err) = wgapi.remove_peer(&key) {
                            error!("Failed to remove peer {}: {err}", peer.pubkey);
                        }
                    }
                    Err(err) => error!("Invalid public key {}: {err}", peer.pubkey),
                }
            }
        } else {
            info!(
                "The firewall is in force again; restoring {} peers",
                self.peers.len()
            );
            for peer in self.peers.values() {
                match xguard_wireguard_rs::peer::Peer::try_from(peer.clone()) {
                    Ok(peer) => {
                        if let Err(err) = wgapi.configure_peer(&peer) {
                            error!("Failed to restore peer {}: {err}", peer.public_key);
                        }
                    }
                    Err(err) => error!("Skipping invalid peer {}: {err}", peer.pubkey),
                }
            }
        }
        drop(wgapi);
        self.peers_withheld = withhold;
    }

    /// Sends the firewall status to Core. Unless `always`, only when it changed.
    fn report_firewall(&mut self, always: bool) {
        let status = self.firewall.status(self.peers_withheld);
        if !always && self.last_firewall_status.as_ref() == Some(&status) {
            return;
        }
        if self.client_tx.is_none() {
            return;
        }
        self.send_to_client(&CoreRequest {
            id: 0,
            payload: Some(core_request::Payload::FirewallStatus(status.clone())),
        });
        self.last_firewall_status = Some(status);
    }

    /// After any attempt to apply the firewall: enforce the fail-closed rule and tell Core.
    fn after_firewall_change(&mut self, always_report: bool) {
        self.reconcile_withheld_peers();
        self.report_firewall(always_report);
    }

    /// Retries a firewall that failed to apply, and re-applies one that was removed or changed
    /// behind the gateway's back. Called periodically.
    pub(crate) fn retry_firewall(&mut self) {
        if self.firewall.retry() || self.firewall.verify() {
            self.after_firewall_change(false);
        }
    }

    /// Performs complete interface reconfiguration based on `configuration` object.
    /// Called when gateway (re)connects to gRPC endpoint and retrieves complete
    /// network and peers data.
    pub(crate) fn configure(
        &mut self,
        mut new_configuration: Configuration,
    ) -> Result<(), GatewayError> {
        debug!(
            "Received configuration, reconfiguring WireGuard interface {} for location {} \
            (addresses: {:?})",
            self.config.ifname, new_configuration.name, new_configuration.addresses
        );

        trace!("Received configuration: {new_configuration:?}");

        // A peer whose keys don't parse is left out rather than configured with some other key.
        new_configuration.peers.retain(|peer| {
            match xguard_wireguard_rs::peer::Peer::try_from(peer.clone()) {
                Ok(_) => true,
                Err(err) => {
                    error!("Ignoring peer {} from Core: {err}", peer.pubkey);
                    false
                }
            }
        });

        // configure() is the sole owner of interface existence; recreate it if
        // it was removed (e.g. by purge during a disconnect).
        {
            let mut wgapi = self.wgapi.lock().expect("Failed to lock Gateway::wgapi");
            if wgapi.read_interface_data().is_err() {
                info!(
                    "WireGuard interface {} is not present, creating it",
                    self.config.ifname
                );
                wgapi.create_interface()?;
            }
        }

        // The firewall goes in before the peers, so they never get an unfiltered window. Its
        // rules match the WireGuard interface, which is this gateway's `ifname`; the location
        // name Core sends is only a label.
        let firewall_policy = new_configuration.firewall.take();
        {
            let mut sources: Vec<Source> = new_configuration
                .peers
                .iter()
                .flat_map(|peer| &peer.allowed_ips)
                .filter_map(|entry| IpAddrMask::from_str(entry).ok())
                .filter_map(|mask| Source::new(mask.address, mask.cidr))
                .collect();
            // Peers being replaced may still have connections open.
            sources.extend(self.peer_sources());
            self.firewall.set_sources(sources);
        }
        // A firewall that fails to apply keeps the previous ruleset; the failure is reported to
        // Core, and with a default-drop policy the peers are withheld (see below).
        if let Err(err) = self
            .firewall
            .configure(&self.config.ifname, firewall_policy)
        {
            error!("Failed to apply the firewall: {err}");
        }
        let withhold = self.must_withhold_peers();

        // check if new configuration is different than current one
        let new_interface_configuration = new_configuration.clone().into();

        if self.is_interface_config_changed(&new_interface_configuration, &new_configuration.peers)
            || withhold != self.peers_withheld
        {
            debug!(
                "Received configuration is different than the current one. Reconfiguring interface."
            );
            let mut config =
                xguard_wireguard_rs::InterfaceConfiguration::from(new_configuration.clone());
            config.name.clone_from(&self.config.ifname);
            if withhold {
                error!(
                    "The firewall policy for this location drops unmatched traffic but could not \
                    be applied; configuring the interface without its {} peers \
                    (XGUARD_FIREWALL_FAIL_CLOSED)",
                    config.peers.len()
                );
                config.peers.clear();
            }

            self.wgapi.lock().unwrap().configure_interface(&config)?;
            info!(
                "Reconfigured WireGuard interface {} (addresses: {:?})",
                self.config.ifname, new_configuration.addresses
            );
            trace!("Reconfigured WireGuard interface. Configuration: {new_configuration:?}");
            // store new configuration and peers
            self.interface_configuration = Some(new_interface_configuration);
            self.replace_peers(new_configuration.peers);
            self.peers_withheld = withhold;
        } else {
            debug!(
                "Received configuration is identical to the current one. Skipping interface \
                reconfiguration."
            );
        }
        self.firewall.set_sources(self.peer_sources());
        self.after_firewall_change(true);

        Ok(())
    }

    /// Send message to the connected client.
    fn send_to_client(&self, message: &CoreRequest) {
        if let Some(tx) = &self.client_tx
            && tx.send(Ok(message.clone())).is_err()
        {
            warn!("Failed to send message to Core.");
        }
    }

    #[instrument(skip_all)]
    pub(crate) fn handle_updates(&mut self, update: Update) {
        debug!("Received update: {update:?}");
        match update.update {
            Some(update::Update::Network(configuration)) => {
                if let Err(err) = self.configure(configuration) {
                    error!("Failed to update network configuration: {err}");
                }
            }
            Some(update::Update::Peer(peer_config)) => {
                debug!("Applying peer configuration: {peer_config:?}");
                if UpdateType::try_from(update.update_type) == Ok(UpdateType::Delete) {
                    debug!("Deleting peer {peer_config:?}");
                    self.peers.remove(&peer_config.pubkey);
                    self.firewall.set_sources(self.peer_sources());
                    match peer_config.pubkey.as_str().try_into() {
                        Ok(key) => {
                            if let Err(err) = self.wgapi.lock().unwrap().remove_peer(&key) {
                                error!("Failed to delete peer: {err}");
                            }
                        }
                        Err(err) => {
                            error!(
                                "Failed to parse public key of peer {} to delete: {err}",
                                peer_config.pubkey
                            );
                        }
                    }
                }
                // UpdateType::Create, UpdateType::Modify
                else {
                    debug!(
                        "Updating peer {peer_config:?}, update type: {}",
                        update.update_type
                    );
                    let peer = match xguard_wireguard_rs::peer::Peer::try_from(peer_config.clone())
                    {
                        Ok(peer) => peer,
                        Err(err) => {
                            error!("Ignoring update of peer {}: {err}", peer_config.pubkey);
                            return;
                        }
                    };
                    self.peers
                        .insert(peer_config.pubkey.clone(), peer_config.clone());
                    self.firewall.set_sources(self.peer_sources());
                    if self.peers_withheld {
                        debug!(
                            "Peer {} stored but not configured: peers are withheld until the \
                            firewall is in force",
                            peer_config.pubkey
                        );
                    } else if let Err(err) = self.wgapi.lock().unwrap().configure_peer(&peer) {
                        error!("Failed to update peer: {err}");
                    }
                }
            }
            Some(update::Update::Firewall(policy)) => {
                self.firewall.set_sources(self.peer_sources());
                if let Err(err) = self.firewall.set_policy(Some(policy)) {
                    error!("Failed to apply the firewall policy, keeping the previous one: {err}");
                }
                self.after_firewall_change(true);
            }
            Some(update::Update::DisableFirewall(())) => {
                if let Err(err) = self.firewall.set_policy(None) {
                    error!("Failed to turn the firewall off: {err}");
                }
                self.after_firewall_change(true);
            }
            _ => warn!("Unsupported kind of update: {update:?}"),
        }
    }
}

/// Gather WireGuard statistics and send them to Core through gRPC.
pub async fn run_stats(gateway: Arc<Mutex<Gateway>>, period: Duration) {
    // Helper map to track if peer data is actually changing to avoid sending duplicate stats.
    let mut peer_map = HashMap::new();
    let mut interval = interval(period);
    let mut id = 1;
    loop {
        // Wait until next iteration.
        interval.tick().await;

        // A firewall that failed to apply (nft busy, module missing) is retried here, so a
        // location doesn't stay unfiltered until Core happens to send another policy.
        gateway
            .lock()
            .expect("Stats thread failed to lock gateway")
            .retry_firewall();

        // FIXME: the whole thread should only run when core is connected
        // Skip stats if not connected.
        if !gateway
            .lock()
            .expect("Stats thread failed to lock gateway")
            .connected
            .load(Ordering::Relaxed)
        {
            debug!("Gateway disconnected, skipping stats collection");
            continue;
        }

        debug!("Obtaining peer statistics from WireGuard");
        let result = gateway
            .lock()
            .expect("gateway mutex poison")
            .wgapi
            .lock()
            .expect("wgapi mutex poison")
            .read_interface_data();
        match result {
            Ok(host) => {
                let peers = host.peers;
                debug!(
                    "Found {} peers configured on WireGuard interface",
                    peers.len()
                );
                // Filter out never connected peers.
                for peer in peers.into_values().filter(|p| {
                    p.last_handshake
                        .is_some_and(|last_hs| last_hs != SystemTime::UNIX_EPOCH)
                }) {
                    let has_changed = match peer_map.get(&peer.public_key) {
                        Some(last_peer) => *last_peer != peer,
                        None => true,
                    };
                    if has_changed {
                        peer_map.insert(peer.public_key.clone(), peer.clone());
                        let payload = core_request::Payload::PeerStats((&peer).into());
                        let message = CoreRequest {
                            id,
                            payload: Some(payload),
                        };
                        id += 1;
                        gateway
                            .lock()
                            .expect("gateway mutex poison")
                            .send_to_client(&message);
                        debug!("Sent statistics for peer {}", peer.public_key);
                    } else {
                        debug!(
                            "Statistics for peer {} have not changed. Skipping.",
                            peer.public_key
                        );
                    }
                }
            }
            Err(err) => error!("Failed to retrieve WireGuard interface statistics: {err}"),
        }
    }
}
