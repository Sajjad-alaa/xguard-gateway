#[cfg(not(any(target_os = "macos", target_os = "netbsd")))]
use xguard_wireguard_rs::Kernel;
#[cfg(any(target_os = "macos", target_os = "netbsd"))]
use xguard_wireguard_rs::Userspace;
use xguard_wireguard_rs::WGApi;

use super::*;

#[cfg(any(target_os = "macos", target_os = "netbsd"))]
type WG = WGApi<Userspace>;
#[cfg(not(any(target_os = "macos", target_os = "netbsd")))]
type WG = WGApi<Kernel>;

#[tokio::test]
async fn test_configuration_comparison() {
    let old_config = InterfaceConfiguration {
        name: "gateway".to_string(),
        private_key: "FGqcPuaSlGWC2j50TBA4jHgiefPgQQcgTNLwzKUzBS8=".to_string(),
        addresses: vec!["10.6.1.1/24".parse().unwrap()],
        port: 50051,
        mtu: 1420,
        fwmark: 0,
    };

    let old_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];
    let old_peers_map = old_peers
        .clone()
        .into_iter()
        .map(|peer| (peer.pubkey.clone(), peer))
        .collect();

    let wgapi = WG::new("wg0").unwrap();
    let config = Config::default();
    let gateway = Gateway {
        config,
        interface_configuration: Some(old_config.clone()),
        peers: old_peers_map,
        wgapi: Arc::new(Mutex::new(wgapi)),
        connected: Arc::new(AtomicBool::new(false)),
        client_tx: None,
        tls_config: None,
        firewall: crate::firewall::Firewall::new(false, None),
        peers_withheld: false,
        last_firewall_status: None,
    };

    // new config is the same
    let new_config = old_config.clone();
    let new_peers = old_peers.clone();
    assert!(!gateway.is_interface_config_changed(&new_config, &new_peers));

    // only interface config is different
    let new_config = InterfaceConfiguration {
        name: "gateway".to_string(),
        private_key: "FGqcPuaSlGWC2j50TBA4jHgiefPgQQcgTNLwzKUzBS8=".to_string(),
        addresses: vec!["10.6.1.2/24".parse().unwrap()],
        port: 50051,
        mtu: 1420,
        fwmark: 0,
    };
    let new_peers = old_peers.clone();
    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer was removed
    let new_config = old_config.clone();
    let mut new_peers = old_peers.clone();
    new_peers.pop();

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer was added
    let new_config = old_config.clone();
    let mut new_peers = old_peers.clone();
    new_peers.push(Peer {
        pubkey: "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=".to_string(),
        allowed_ips: vec!["10.6.1.4/24".to_string()],
        preshared_key: None,
        keepalive_interval: None,
    });

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer pubkey changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer IP changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.4/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer preshared key changed (same pubkeys and allowed_ips)
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: Some("VGhpc2lzdGhlcGFzc3dvcmQzMWNoYXJhY3RlcnNsbwo=".into()),
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer keepalive interval changed (same pubkeys, allowed_ips, and preshared_keys)
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: Some(15),
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));
}

// --- the firewall, through the whole configuration path ---

mod firewall_path {
    use std::{
        net::IpAddr,
        sync::{Arc, Mutex},
    };

    use serde_json::Value;
    use tokio::sync::mpsc;
    use xguard_wireguard_rs::{
        InterfaceConfiguration as WgInterfaceConfiguration, WireguardInterfaceApi, dns::DnsConfig,
        error::WireguardInterfaceError, host::Host, key::Key, net::IpAddrMask,
        peer::Peer as WgPeer,
    };

    use crate::{
        config::Config,
        firewall::{
            Firewall,
            conntrack::{Recorder, Source},
        },
        gateway::Gateway,
        proto::gateway::{
            AddressSet, Configuration, CoreRequest, FirewallAction, FirewallPolicy, FirewallRule,
            FirewallStatus, IpRange, Peer, Update, UpdateType, core_request, update,
        },
    };

    /// What the gateway did to the WireGuard interface.
    #[derive(Default)]
    struct Calls {
        /// Number of peers in each `configure_interface` call.
        interface_peers: Vec<usize>,
        configured_peers: Vec<String>,
        removed_peers: Vec<String>,
    }

    #[derive(Clone, Default)]
    struct RecordingWgApi(Arc<Mutex<Calls>>);

    impl WireguardInterfaceApi for RecordingWgApi {
        fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        fn assign_address(&self, _: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        fn configure_peer_routing(&self, _: &[WgPeer]) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        fn configure_interface(
            &self,
            config: &WgInterfaceConfiguration,
        ) -> Result<(), WireguardInterfaceError> {
            self.0
                .lock()
                .unwrap()
                .interface_peers
                .push(config.peers.len());
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        #[cfg(target_os = "windows")]
        fn remove_interface(&mut self) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        fn configure_peer(&self, peer: &WgPeer) -> Result<(), WireguardInterfaceError> {
            self.0
                .lock()
                .unwrap()
                .configured_peers
                .push(peer.public_key.to_string());
            Ok(())
        }
        fn remove_peer(&self, key: &Key) -> Result<(), WireguardInterfaceError> {
            self.0.lock().unwrap().removed_peers.push(key.to_string());
            Ok(())
        }
        fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
            Ok(Host::default())
        }
        fn configure_dns(&self, _: &[IpAddr], _: &[&str]) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
        fn set_dns(&self, _: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
            Ok(())
        }
    }

    const KEY_A: &str = "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=";
    const KEY_B: &str = "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=";

    fn peer(pubkey: &str, ip: &str) -> Peer {
        Peer {
            pubkey: pubkey.into(),
            allowed_ips: vec![ip.into()],
            preshared_key: None,
            keepalive_interval: None,
        }
    }

    /// Default drop; only 10.6.0.2 may reach 192.168.1.0/24.
    fn deny_policy(revision: &str, allowed_source: [u8; 4]) -> FirewallPolicy {
        FirewallPolicy {
            revision: revision.into(),
            default_action: FirewallAction::Drop.into(),
            address_sets: vec![
                AddressSet {
                    id: 1,
                    ranges: vec![IpRange {
                        start: allowed_source.to_vec(),
                        end: allowed_source.to_vec(),
                    }],
                },
                AddressSet {
                    id: 2,
                    ranges: vec![IpRange {
                        start: vec![192, 168, 1, 0],
                        end: vec![192, 168, 1, 255],
                    }],
                },
            ],
            rules: vec![FirewallRule {
                id: 7,
                action: FirewallAction::Accept.into(),
                source_set: Some(1),
                destination_set: Some(2),
                ..FirewallRule::default()
            }],
            snat_bindings: Vec::new(),
        }
    }

    fn configuration(location: &str, policy: Option<FirewallPolicy>) -> Configuration {
        Configuration {
            name: location.into(),
            private_key: "FGqcPuaSlGWC2j50TBA4jHgiefPgQQcgTNLwzKUzBS8=".into(),
            port: 51820,
            peers: vec![peer(KEY_A, "10.6.0.2/32"), peer(KEY_B, "10.6.0.3/32")],
            addresses: vec!["10.6.0.1/24".into()],
            mtu: 1420,
            fwmark: 0,
            firewall: policy,
        }
    }

    struct Harness {
        gateway: Gateway,
        wg: RecordingWgApi,
        flushed: Recorder,
        core_rx: mpsc::UnboundedReceiver<Result<CoreRequest, tonic::Status>>,
    }

    fn harness(config: Config) -> Harness {
        let wg = RecordingWgApi::default();
        let mut gateway = Gateway::new(config.clone(), wg.clone()).unwrap();
        let flushed = Recorder::default();
        let firewall =
            Firewall::new(config.masquerade, config.fw_priority).with_conntrack(flushed.clone());
        gateway.firewall = if config.disable_firewall_management {
            firewall.unmanaged()
        } else {
            firewall
        };
        let (tx, core_rx) = mpsc::unbounded_channel();
        gateway.client_tx = Some(tx);
        Harness {
            gateway,
            wg,
            flushed,
            core_rx,
        }
    }

    fn config(ifname: &str) -> Config {
        let mut config = Config::default();
        config.ifname = ifname.into();
        config
    }

    fn with(mut config: Config, change: impl FnOnce(&mut Config)) -> Config {
        change(&mut config);
        config
    }

    impl Harness {
        fn statuses(&mut self) -> Vec<FirewallStatus> {
            let mut out = Vec::new();
            while let Ok(message) = self.core_rx.try_recv() {
                if let Some(core_request::Payload::FirewallStatus(status)) =
                    message.unwrap().payload
                {
                    out.push(status);
                }
            }
            out
        }

        fn transaction(&self) -> String {
            self.gateway
                .firewall
                .last_transaction
                .as_ref()
                .expect("a transaction was applied")
                .to_string()
        }
    }

    /// `iifname` values in a rendered transaction.
    fn interface_matches(transaction: &Value) -> Vec<String> {
        let mut out = Vec::new();
        fn walk(value: &Value, out: &mut Vec<String>) {
            match value {
                Value::Object(map) => {
                    if let Some(m) = map.get("match")
                        && m["left"]["meta"]["key"] == "iifname"
                        && let Some(name) = m["right"].as_str()
                    {
                        out.push(name.to_owned());
                    }
                    map.values().for_each(|v| walk(v, out));
                }
                Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
                _ => {}
            }
        }
        walk(transaction, &mut out);
        out
    }

    #[test]
    fn rules_match_the_wireguard_interface_not_the_location_name() {
        let mut h = harness(with(config("wg-test"), |c| {
            c.masquerade = true;
        }));
        // A location name that is nothing like the interface and far longer than IFNAMSIZ.
        let location = format!("Head office \"{}\"", "x".repeat(300));
        h.gateway
            .configure(configuration(
                &location,
                Some(deny_policy("r1", [10, 6, 0, 2])),
            ))
            .unwrap();

        let transaction = h.gateway.firewall.last_transaction.clone().unwrap();
        let matches = interface_matches(&transaction);
        // input, forward and masquerade all match the interface.
        assert_eq!(matches, ["wg-test", "wg-test", "wg-test"]);
        assert!(!h.transaction().contains("Head office"));

        let status = h.statuses().pop().expect("status sent to Core");
        assert_eq!(status.applied_revision.as_deref(), Some("r1"));
        assert_eq!(status.error, None);
        assert!(!status.peers_withheld);

        // The kernel accepts it, with the interface name in the rules.
        if let Some(listing) = crate::firewall::tests::load_in_netns(&transaction) {
            assert!(
                listing.contains("iifname \"wg-test\" jump vpn"),
                "{listing}"
            );
            assert!(
                listing.contains("iifname \"wg-test\" oifname != \"wg-test\" masquerade"),
                "{listing}"
            );
        }
    }

    #[test]
    fn firewall_failure_is_reported_and_withholds_peers_until_it_applies() {
        let mut h = harness(config("wg0"));
        h.gateway.firewall.set_nft("false");
        h.gateway
            .configure(configuration(
                "office",
                Some(deny_policy("r1", [10, 6, 0, 2])),
            ))
            .unwrap();

        let status = h.statuses().pop().unwrap();
        assert_eq!(status.applied_revision, None);
        assert_eq!(status.requested_revision.as_deref(), Some("r1"));
        assert!(status.error.is_some());
        assert!(status.peers_withheld);
        // The interface came up without peers.
        assert_eq!(h.wg.0.lock().unwrap().interface_peers, [0]);

        // A peer added meanwhile is stored but not configured.
        h.gateway.handle_updates(Update {
            update_type: UpdateType::Create.into(),
            update: Some(update::Update::Peer(peer(
                "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=",
                "10.6.0.4/32",
            ))),
        });
        assert!(h.wg.0.lock().unwrap().configured_peers.is_empty());

        // A failed retry is not re-reported.
        h.gateway.retry_firewall();
        assert!(h.statuses().is_empty());

        // nft works again: the retry applies it and the peers come back.
        h.gateway.firewall.set_nft("true");
        h.gateway.retry_firewall();
        let status = h.statuses().pop().unwrap();
        assert_eq!(status.applied_revision.as_deref(), Some("r1"));
        assert_eq!(status.error, None);
        assert!(!status.peers_withheld);
        assert_eq!(h.wg.0.lock().unwrap().configured_peers.len(), 3);
    }

    #[test]
    fn fail_open_when_turned_off_or_policy_allows_by_default() {
        let mut h = harness(with(config("wg0"), |c| {
            c.firewall_fail_closed = false;
        }));
        h.gateway.firewall.set_nft("false");
        h.gateway
            .configure(configuration(
                "office",
                Some(deny_policy("r1", [10, 6, 0, 2])),
            ))
            .unwrap();
        let status = h.statuses().pop().unwrap();
        assert!(status.error.is_some() && !status.peers_withheld);
        assert_eq!(h.wg.0.lock().unwrap().interface_peers, [2]);

        // Default accept: a failure doesn't make the location less open than intended.
        let mut h = harness(config("wg0"));
        h.gateway.firewall.set_nft("false");
        let mut policy = deny_policy("r1", [10, 6, 0, 2]);
        policy.default_action = FirewallAction::Accept.into();
        h.gateway
            .configure(configuration("office", Some(policy)))
            .unwrap();
        let status = h.statuses().pop().unwrap();
        assert!(status.error.is_some() && !status.peers_withheld);
    }

    #[test]
    fn an_invalid_deny_policy_withholds_peers_too() {
        let mut h = harness(config("wg0"));
        let mut policy = deny_policy("bad", [10, 6, 0, 2]);
        policy.rules[0].source_set = Some(99);
        h.gateway
            .configure(configuration("office", Some(policy)))
            .unwrap();
        let status = h.statuses().pop().unwrap();
        assert!(status.error.unwrap().contains("invalid firewall policy"));
        assert!(status.peers_withheld);
        // Not retried: the policy will never become valid on its own.
        h.gateway.retry_firewall();
        assert!(h.statuses().is_empty());
    }

    #[test]
    fn disabled_firewall_management_installs_nothing_and_says_so() {
        let mut h = harness(with(config("wg0"), |c| {
            c.disable_firewall_management = true;
            c.masquerade = true;
        }));
        h.gateway
            .configure(configuration(
                "office",
                Some(deny_policy("r1", [10, 6, 0, 2])),
            ))
            .unwrap();
        assert!(h.gateway.firewall.last_transaction.is_none());
        let status = h.statuses().pop().unwrap();
        assert!(status.management_disabled);
        assert_eq!(status.applied_revision, None);
        assert!(!status.peers_withheld);
        assert_eq!(h.wg.0.lock().unwrap().interface_peers, [2]);
    }

    #[test]
    fn revoked_access_flushes_the_tracked_connections_of_that_peer() {
        let mut h = harness(config("wg0"));
        h.gateway
            .configure(configuration(
                "office",
                Some(deny_policy("r1", [10, 6, 0, 2])),
            ))
            .unwrap();
        let source = |ip: [u8; 4]| Source::new(IpAddr::from(ip), 32).unwrap();
        // Filtering was turned on: every peer's old connections are re-evaluated.
        assert_eq!(
            h.flushed.0.lock().unwrap().pop().unwrap(),
            [source([10, 6, 0, 2]), source([10, 6, 0, 3])]
        );

        // 10.6.0.2 loses its rule, 10.6.0.3 gains it.
        h.gateway.handle_updates(Update {
            update_type: UpdateType::Modify.into(),
            update: Some(update::Update::Firewall(deny_policy("r2", [10, 6, 0, 3]))),
        });
        assert_eq!(
            h.flushed.0.lock().unwrap().pop().unwrap(),
            [source([10, 6, 0, 2]), source([10, 6, 0, 3])]
        );

        // Same rules under a new revision: nothing to flush.
        h.gateway.handle_updates(Update {
            update_type: UpdateType::Modify.into(),
            update: Some(update::Update::Firewall(deny_policy("r3", [10, 6, 0, 3]))),
        });
        assert!(h.flushed.0.lock().unwrap().is_empty());

        // Turning the firewall off allows everything; nothing to cut.
        h.gateway.handle_updates(Update {
            update_type: UpdateType::Modify.into(),
            update: Some(update::Update::DisableFirewall(())),
        });
        assert!(h.flushed.0.lock().unwrap().is_empty());
    }

    #[test]
    fn peers_with_unparsable_keys_are_refused() {
        let mut h = harness(with(config("wg0"), |c| {
            c.disable_firewall_management = true;
        }));
        let mut configuration = configuration("office", None);
        configuration.peers.push(peer("not a key", "10.6.0.9/32"));
        configuration.peers.push(peer(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "10.6.0.10/32",
        ));
        let mut bad_psk = peer(
            "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=",
            "10.6.0.11/32",
        );
        bad_psk.preshared_key = Some("short".into());
        configuration.peers.push(bad_psk);
        h.gateway.configure(configuration).unwrap();
        // Only the two valid peers reached the interface.
        assert_eq!(h.wg.0.lock().unwrap().interface_peers, [2]);
        assert_eq!(h.gateway.peers.len(), 2);

        h.gateway.handle_updates(Update {
            update_type: UpdateType::Create.into(),
            update: Some(update::Update::Peer(peer("garbage", "10.6.0.12/32"))),
        });
        assert!(h.wg.0.lock().unwrap().configured_peers.is_empty());
        assert_eq!(h.gateway.peers.len(), 2);
    }
}
