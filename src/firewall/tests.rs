use std::{
    io::Write,
    net::{Ipv4Addr, Ipv6Addr},
    process::{Command, Stdio},
};

use serde_json::Value;

use super::{
    nft::{self, Ruleset},
    policy::{AddressSet, Policy, PolicyError},
};
use crate::proto::gateway::{
    AddressSet as ProtoSet, FirewallAction, FirewallPolicy, FirewallRule, IpRange, PortRange,
    SnatBinding,
};

fn v4(a: [u8; 4], b: [u8; 4]) -> IpRange {
    IpRange {
        start: a.to_vec(),
        end: b.to_vec(),
    }
}

fn one4(a: [u8; 4]) -> IpRange {
    v4(a, a)
}

fn set(id: u32, ranges: Vec<IpRange>) -> ProtoSet {
    ProtoSet { id, ranges }
}

fn allow(id: u64, source: Option<u32>, destination: Option<u32>) -> FirewallRule {
    FirewallRule {
        id,
        action: FirewallAction::Accept.into(),
        source_set: source,
        destination_set: destination,
        ..FirewallRule::default()
    }
}

fn policy(rules: Vec<FirewallRule>, sets: Vec<ProtoSet>) -> FirewallPolicy {
    FirewallPolicy {
        revision: "r1".into(),
        default_action: FirewallAction::Drop.into(),
        address_sets: sets,
        rules,
        snat_bindings: Vec::new(),
    }
}

// --- validation ---

#[test]
fn merges_overlapping_and_adjacent_ranges() {
    let parsed = Policy::try_from(policy(
        vec![allow(1, Some(1), None)],
        vec![set(
            1,
            vec![
                one4([10, 0, 0, 9]),
                v4([10, 0, 0, 1], [10, 0, 0, 5]),
                v4([10, 0, 0, 4], [10, 0, 0, 7]),
                one4([10, 0, 0, 8]), // adjacent to 1-7 and to 9
                one4([10, 0, 1, 0]),
            ],
        )],
    ))
    .unwrap();
    assert_eq!(
        parsed.sets[&1],
        AddressSet {
            v4: vec![
                Ipv4Addr::new(10, 0, 0, 1)..=Ipv4Addr::new(10, 0, 0, 9),
                Ipv4Addr::new(10, 0, 1, 0)..=Ipv4Addr::new(10, 0, 1, 0),
            ],
            v6: Vec::new(),
        }
    );
}

#[test]
fn merge_handles_top_of_address_space() {
    let parsed = Policy::try_from(policy(
        vec![allow(1, Some(1), None)],
        vec![set(
            1,
            vec![
                v4([255, 255, 255, 0], [255, 255, 255, 255]),
                one4([255, 255, 255, 255]),
            ],
        )],
    ))
    .unwrap();
    assert_eq!(parsed.sets[&1].v4.len(), 1);
}

#[test]
fn rejects_malformed_input() {
    let cases: Vec<(FirewallPolicy, PolicyError)> = vec![
        (
            policy(vec![], vec![set(1, vec![v4([10, 0, 0, 5], [10, 0, 0, 1])])]),
            PolicyError::BadRange {
                set: 1,
                reason: "range start is after its end",
            },
        ),
        (
            policy(
                vec![],
                vec![set(
                    1,
                    vec![IpRange {
                        start: vec![10, 0, 0],
                        end: vec![10, 0, 0, 1],
                    }],
                )],
            ),
            PolicyError::BadRange {
                set: 1,
                reason: "addresses must both be 4 or both be 16 bytes",
            },
        ),
        (
            policy(vec![], vec![set(1, vec![]), set(1, vec![])]),
            PolicyError::DuplicateSet(1),
        ),
        (
            policy(vec![allow(7, Some(3), None)], vec![]),
            PolicyError::UnknownSet("rule 7".into(), 3),
        ),
        (
            policy(
                vec![FirewallRule {
                    id: 2,
                    ..FirewallRule::default()
                }],
                vec![],
            ),
            PolicyError::MissingAction(2),
        ),
        (
            policy(
                vec![FirewallRule {
                    protocols: vec![300],
                    ..allow(3, None, None)
                }],
                vec![],
            ),
            PolicyError::BadProtocol(3, 300),
        ),
        (
            policy(
                vec![FirewallRule {
                    destination_ports: vec![PortRange { start: 0, end: 80 }],
                    ..allow(4, None, None)
                }],
                vec![],
            ),
            PolicyError::BadPorts(4, 0, 80),
        ),
        (
            policy(
                vec![FirewallRule {
                    destination_ports: vec![PortRange { start: 90, end: 80 }],
                    ..allow(5, None, None)
                }],
                vec![],
            ),
            PolicyError::BadPorts(5, 90, 80),
        ),
        (
            policy(
                vec![FirewallRule {
                    protocols: vec![1], // ICMP has no ports
                    destination_ports: vec![PortRange { start: 1, end: 1 }],
                    ..allow(6, None, None)
                }],
                vec![],
            ),
            PolicyError::PortsWithoutTransport(6, 1),
        ),
        (
            FirewallPolicy {
                default_action: FirewallAction::Unspecified.into(),
                ..policy(vec![allow(1, None, None)], vec![])
            },
            PolicyError::RulesWithoutFilter,
        ),
        (
            FirewallPolicy {
                snat_bindings: vec![SnatBinding {
                    source_set: 1,
                    to_address: vec![1, 2, 3],
                }],
                ..policy(vec![], vec![set(1, vec![])])
            },
            PolicyError::BadSnatAddress(1),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(Policy::try_from(input).unwrap_err(), expected);
    }
}

#[test]
fn caps_policy_size() {
    let rules = (0..=super::policy::MAX_RULES as u64)
        .map(|id| allow(id, None, None))
        .collect();
    assert!(matches!(
        Policy::try_from(policy(rules, vec![])),
        Err(PolicyError::TooLarge { what: "rules", .. })
    ));
}

#[test]
fn ports_default_to_tcp_and_udp() {
    let parsed = Policy::try_from(policy(
        vec![FirewallRule {
            destination_ports: vec![
                PortRange {
                    start: 443,
                    end: 443,
                },
                PortRange { start: 80, end: 81 },
                PortRange { start: 82, end: 90 },
            ],
            ..allow(1, None, None)
        }],
        vec![],
    ))
    .unwrap();
    assert_eq!(parsed.rules[0].protocols, [6, 17]);
    assert_eq!(parsed.rules[0].ports, [80..=90, 443..=443]);
}

// --- rendering ---

fn ruleset(policy: Option<&Policy>, masquerade: bool) -> Value {
    nft::render(&Ruleset {
        interface: "wg0",
        filter_priority: 0,
        policy,
        masquerade,
    })
}

fn commands(rendered: &Value) -> &Vec<Value> {
    rendered["nftables"].as_array().unwrap()
}

#[test]
fn empty_ruleset_only_removes_the_table() {
    let rendered = ruleset(None, false);
    let kinds: Vec<_> = commands(&rendered)
        .iter()
        .map(|c| c.as_object().unwrap().keys().next().unwrap().clone())
        .collect();
    assert_eq!(kinds, ["metainfo", "add", "delete"]);
}

#[test]
fn rules_split_by_family_and_skip_impossible_ones() {
    let parsed = Policy::try_from(policy(
        vec![
            allow(1, Some(1), Some(2)), // v4 sources, mixed destinations: v4 only
            allow(2, Some(1), Some(3)), // v4 sources, v6-only destinations: never matches
            allow(3, None, None),       // no addresses: one family-agnostic rule
        ],
        vec![
            set(1, vec![one4([10, 0, 0, 2])]),
            set(
                2,
                vec![
                    one4([192, 168, 1, 1]),
                    IpRange {
                        start: Ipv6Addr::LOCALHOST.octets().to_vec(),
                        end: Ipv6Addr::LOCALHOST.octets().to_vec(),
                    },
                ],
            ),
            set(
                3,
                vec![IpRange {
                    start: Ipv6Addr::LOCALHOST.octets().to_vec(),
                    end: Ipv6Addr::LOCALHOST.octets().to_vec(),
                }],
            ),
        ],
    ))
    .unwrap();
    let rendered = ruleset(Some(&parsed), false);
    let comments: Vec<_> = commands(&rendered)
        .iter()
        .filter_map(|c| c["add"]["rule"]["comment"].as_str())
        .collect();
    assert_eq!(
        comments,
        ["xguard rule 1", "xguard rule 3", "xguard default"]
    );
}

// --- kernel checks: load the ruleset into a throwaway network namespace ---

/// Applies `transaction` in a new network namespace and returns `nft list ruleset` from it.
/// Returns `None` when namespaces or nft are unavailable (not root, no nftables).
pub(crate) fn load_in_netns(transaction: &Value) -> Option<String> {
    let mut child = Command::new("unshare")
        .args(["--net", "sh", "-c", "nft -j -f - && nft list ruleset"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(transaction.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("Operation not permitted") || stderr.contains("not found") {
        eprintln!("skipping kernel check: {stderr}");
        return None;
    }
    assert!(
        output.status.success(),
        "nft rejected the ruleset: {stderr}"
    );
    Some(String::from_utf8(output.stdout).unwrap())
}

#[test]
fn kernel_accepts_full_ruleset() {
    let parsed = Policy::try_from(FirewallPolicy {
        snat_bindings: vec![SnatBinding {
            source_set: 1,
            to_address: vec![203, 0, 113, 7],
        }],
        ..policy(
            vec![
                FirewallRule {
                    action: FirewallAction::Reject.into(),
                    protocols: vec![6],
                    destination_ports: vec![PortRange { start: 22, end: 22 }],
                    ..allow(1, Some(1), Some(2))
                },
                FirewallRule {
                    destination_ports: vec![
                        PortRange { start: 80, end: 80 },
                        PortRange {
                            start: 8000,
                            end: 8080,
                        },
                    ],
                    ..allow(2, Some(1), Some(2))
                },
                FirewallRule {
                    protocols: vec![1, 58],
                    ..allow(3, None, Some(2))
                },
                FirewallRule {
                    action: FirewallAction::Drop.into(),
                    ..allow(4, None, None)
                },
            ],
            vec![
                set(
                    1,
                    vec![v4([10, 6, 0, 2], [10, 6, 0, 40]), one4([10, 6, 0, 99])],
                ),
                set(
                    2,
                    vec![
                        v4([192, 168, 0, 0], [192, 168, 255, 255]),
                        IpRange {
                            start: "fd00::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                            end: "fd00::ff".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                        },
                    ],
                ),
            ],
        )
    })
    .unwrap();
    let Some(listing) = load_in_netns(&ruleset(Some(&parsed), true)) else {
        return;
    };
    for expected in [
        "table inet xguard",
        "set s1_v4",
        "10.6.0.2-10.6.0.40",
        "set s2_v6",
        "chain vpn",
        "ct state established,related accept",
        "ct state invalid drop",
        "ip saddr @s1_v4 ip daddr @s2_v4 tcp dport 22 counter packets 0 bytes 0 reject",
        "elements = { 192.168.0.0/16 }",
        "elements = { fd00::1-fd00::ff }",
        "meta l4proto { tcp, udp } th dport { 80, 8000-8080 } counter packets 0 bytes 0 accept",
        "ip6 daddr @s2_v6 meta l4proto { icmp, ipv6-icmp }",
        "counter packets 0 bytes 0 drop comment \"xguard rule 4\"",
        "meta l4proto { icmp, ipv6-icmp }",
        "comment \"xguard default\"",
        "iifname \"wg0\" jump vpn",
        "snat ip to 203.0.113.7",
        "iifname \"wg0\" oifname != \"wg0\" masquerade",
    ] {
        assert!(
            listing.contains(expected),
            "missing `{expected}` in:\n{listing}"
        );
    }
}

#[test]
fn kernel_accepts_masquerade_only_and_removal() {
    if let Some(listing) = load_in_netns(&ruleset(None, true)) {
        assert!(listing.contains("masquerade"), "{listing}");
        assert!(!listing.contains("chain vpn"), "{listing}");
    }
    if let Some(listing) = load_in_netns(&ruleset(None, false)) {
        assert!(!listing.contains("xguard"), "{listing}");
    }
}

// --- one table per interface (several gateways on one host) ---

#[test]
fn every_interface_gets_its_own_table() {
    assert_eq!(nft::table_name("wg0"), "xguard_wg0");
    assert_eq!(nft::table_name("xg_office"), "xguard_xg_office");
    // Names that need sanitizing never collide with each other or with a clean name.
    let dashed = nft::table_name("wg-0");
    let dotted = nft::table_name("wg.0");
    assert!(dashed.starts_with("xguard_wg_0_"));
    assert_ne!(dashed, nft::table_name("wg_0"));
    assert_ne!(dashed, dotted);
    assert_ne!(nft::table_name("wg0"), nft::LEGACY_TABLE);

    // Every object of a transaction is scoped to the interface's table, removal included.
    let rendered = ruleset(None, true);
    for command in commands(&rendered).iter().skip(1) {
        let (_, object) = command.as_object().unwrap().iter().next().unwrap();
        let (kind, inner) = object.as_object().unwrap().iter().next().unwrap();
        let table = if kind == "table" {
            &inner["name"]
        } else {
            &inner["table"]
        };
        assert_eq!(table, "xguard_wg0", "{command}");
    }
    let removal = nft::render(&Ruleset {
        interface: "wg1",
        filter_priority: 0,
        policy: None,
        masquerade: false,
    });
    assert_eq!(
        commands(&removal)[2]["delete"]["table"]["name"],
        "xguard_wg1"
    );
}

fn masquerade_for(interface: &str) -> Value {
    nft::render(&Ruleset {
        interface,
        filter_priority: 0,
        policy: None,
        masquerade: true,
    })
}

fn deny_all() -> Policy {
    Policy::try_from(FirewallPolicy {
        default_action: FirewallAction::Drop.into(),
        ..policy(
            vec![allow(1, Some(1), None)],
            vec![set(1, vec![one4([10, 0, 0, 2])])],
        )
    })
    .unwrap()
}

/// Runs `script` (with `$1`, `$2`, ... the transaction files) in a new network namespace.
fn in_netns(transactions: &[Value], script: &str) -> Option<String> {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec![
        "--net".to_string(),
        "sh".into(),
        "-c".into(),
        script.into(),
        "sh".into(),
    ];
    for (i, transaction) in transactions.iter().enumerate() {
        let path = dir.path().join(format!("t{i}.json"));
        std::fs::write(&path, transaction.to_string()).unwrap();
        args.push(path.display().to_string());
    }
    let output = Command::new("unshare").args(&args).output().ok()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("Operation not permitted") || stderr.contains("not found") {
        eprintln!("skipping kernel check: {stderr}");
        return None;
    }
    assert!(output.status.success(), "nft failed: {stderr}");
    Some(String::from_utf8(output.stdout).unwrap())
}

/// Attack/regression: two gateways (two locations) on one host. The second one's apply and
/// removal must leave the first one's firewall in force.
#[test]
fn kernel_keeps_another_gateways_table() {
    let first = nft::render(&Ruleset {
        interface: "wg0",
        filter_priority: 0,
        policy: Some(&deny_all()),
        masquerade: false,
    });
    let second = masquerade_for("wg1");
    let second_removed = nft::render(&Ruleset {
        interface: "wg1",
        filter_priority: 0,
        policy: None,
        masquerade: false,
    });
    let Some(listing) = in_netns(
        &[first, second, second_removed],
        "nft -j -f $1 && nft -j -f $2 && nft list tables && nft -j -f $3 && nft list ruleset",
    ) else {
        return;
    };
    assert!(listing.contains("table inet xguard_wg1"), "{listing}");
    let after = listing.split("table inet xguard_wg1").last().unwrap();
    assert!(after.contains("table inet xguard_wg0"), "{listing}");
    assert!(after.contains("iifname \"wg0\" jump vpn"), "{listing}");
    assert!(!after.contains("xguard_wg1"), "{listing}");
}

/// The periodic verification compares the rendered shape with what the kernel lists; both
/// must agree for an intact table, or the gateway would re-apply on every tick.
#[test]
fn kernel_listing_has_the_rendered_shape() {
    let parsed = deny_all();
    let rendered = nft::render(&Ruleset {
        interface: "wg0",
        filter_priority: 0,
        policy: Some(&parsed),
        masquerade: true,
    });
    let Some(listing) = in_netns(
        std::slice::from_ref(&rendered),
        "nft -j -f $1 && nft -j list table inet xguard_wg0",
    ) else {
        return;
    };
    let listing: Value = serde_json::from_str(&listing).unwrap();
    let expected = nft::shape(&rendered, "xguard_wg0");
    assert!(expected.chains.contains_key("vpn"));
    assert_eq!(expected.interfaces.iter().collect::<Vec<_>>(), ["wg0"]);
    assert_eq!(nft::shape(&listing, "xguard_wg0"), expected);
}

fn listing_of(rendered: &Value, table: &str) -> Value {
    // What `nft -j list table` prints: bare objects scoped to `table`.
    let mut items: Vec<Value> = commands(rendered)
        .iter()
        .filter_map(|c| c.get("add").cloned())
        .collect();
    for item in &mut items {
        let object = item.as_object_mut().unwrap();
        for (kind, inner) in object.iter_mut() {
            if kind == "table" {
                inner["name"] = serde_json::json!(table);
            } else {
                inner["table"] = serde_json::json!(table);
            }
        }
    }
    serde_json::json!({ "nftables": items })
}

#[test]
fn legacy_shared_table_is_removed_only_when_it_is_ours() {
    let ours = listing_of(&masquerade_for("wg0"), nft::LEGACY_TABLE);
    assert!(nft::legacy_table_belongs_to(&ours, "wg0"));
    assert!(!nft::legacy_table_belongs_to(&ours, "wg1"));
    // A shared table filtering two gateways' interfaces belongs to neither alone.
    let mut shared = ours.clone();
    let other = listing_of(&masquerade_for("wg1"), nft::LEGACY_TABLE);
    shared["nftables"]
        .as_array_mut()
        .unwrap()
        .extend(other["nftables"].as_array().unwrap().iter().cloned());
    assert!(!nft::legacy_table_belongs_to(&shared, "wg0"));
    assert!(!nft::legacy_table_belongs_to(&shared, "wg1"));
    // An empty or foreign listing is never removed.
    assert!(!nft::legacy_table_belongs_to(
        &serde_json::json!({"nftables": []}),
        "wg0"
    ));
}

/// A fake `nft`: `list` prints `listing` (or fails when it is absent); everything else is
/// accepted and appended to `log`.
fn fake_nft(dir: &std::path::Path, listing: Option<&Value>) -> String {
    let script = dir.join("nft");
    let listing_file = dir.join("listing.json");
    if let Some(listing) = listing {
        std::fs::write(&listing_file, listing.to_string()).unwrap();
    }
    let list_branch = if listing.is_some() {
        format!("cat {}", listing_file.display())
    } else {
        "echo 'Error: No such file or directory' >&2; exit 1".into()
    };
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$2\" = list ]; then {list_branch}; exit 0; fi\ncat >> {}\necho >> {}\n",
            dir.join("log").display(),
            dir.join("log").display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script.display().to_string()
}

/// Attack/regression: another process (or an older gateway sharing the host) removes or
/// rewrites this gateway's table; the gateway notices and applies it again.
#[test]
fn verification_reapplies_a_removed_or_changed_table() {
    let dir = tempfile::tempdir().unwrap();
    let mut firewall = super::Firewall::new(true, None).with_nft(fake_nft(dir.path(), None));
    firewall.configure("wg0", None).unwrap();
    assert!(!firewall.failed());
    // The table is gone: re-applied.
    assert!(firewall.verify());
    let applied = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(applied.contains("xguard_wg0"), "{applied}");

    // Intact: nothing to do.
    let intact = listing_of(&masquerade_for("wg0"), "xguard_wg0");
    let mut firewall =
        super::Firewall::new(true, None).with_nft(fake_nft(dir.path(), Some(&intact)));
    firewall.configure("wg0", None).unwrap();
    assert!(!firewall.verify());

    // Rewritten to filter another interface: re-applied.
    let rewritten = listing_of(&masquerade_for("wg9"), "xguard_wg0");
    let mut firewall =
        super::Firewall::new(true, None).with_nft(fake_nft(dir.path(), Some(&rewritten)));
    firewall.configure("wg0", None).unwrap();
    assert!(firewall.verify());
}

/// Attack: a deny policy arrives with an interface name the firewall refuses. The policy
/// must still count as requested-but-not-enforced, so the gateway withholds peers.
#[test]
fn refused_interface_name_fails_closed() {
    let mut firewall = super::Firewall::new(false, None);
    let deny = FirewallPolicy {
        default_action: FirewallAction::Drop.into(),
        ..policy(
            vec![allow(1, Some(1), None)],
            vec![set(1, vec![one4([10, 0, 0, 2])])],
        )
    };
    assert!(firewall.configure("bad/name", Some(deny)).is_err());
    assert!(firewall.deny_policy_not_enforced());
    assert_eq!(
        firewall.status(false).requested_revision.as_deref(),
        Some(policy(vec![], vec![]).revision.as_str())
    );
}

// --- conntrack: which sources must be re-evaluated after a change ---

mod conntrack_changes {
    use std::net::IpAddr;

    use super::*;
    use crate::firewall::conntrack::{Source, changed_sources};

    fn src(ip: [u8; 4], prefix: u8) -> Source {
        Source::new(IpAddr::from(ip), prefix).unwrap()
    }

    fn sources() -> Vec<Source> {
        vec![
            src([10, 6, 0, 2], 32),
            src([10, 6, 0, 3], 32),
            src([10, 7, 0, 0], 24),
            Source::new("fd00::2".parse().unwrap(), 128).unwrap(),
        ]
    }

    /// Allow sources in set 1 to reach set 2; default drop.
    fn parsed(revision: &str, sources: Vec<IpRange>, destinations: Vec<IpRange>) -> Policy {
        let mut p = policy(
            vec![allow(1, Some(1), Some(2))],
            vec![set(1, sources), set(2, destinations)],
        );
        p.revision = revision.into();
        Policy::try_from(p).unwrap()
    }

    fn dst() -> Vec<IpRange> {
        vec![v4([192, 168, 0, 0], [192, 168, 0, 255])]
    }

    #[test]
    fn turning_filtering_on_flushes_every_source() {
        let after = parsed("r1", vec![one4([10, 6, 0, 2])], dst());
        assert_eq!(
            changed_sources(None, Some(&after), &sources()),
            sources_sorted()
        );
    }

    fn sources_sorted() -> Vec<Source> {
        let mut s = sources();
        s.sort_unstable();
        s
    }

    #[test]
    fn same_rules_under_a_new_revision_flush_nothing() {
        let before = parsed("r1", vec![one4([10, 6, 0, 2])], dst());
        let after = parsed("r2", vec![one4([10, 6, 0, 2])], dst());
        assert!(changed_sources(Some(&before), Some(&after), &sources()).is_empty());
    }

    #[test]
    fn removing_an_address_from_a_rule_flushes_only_that_address() {
        let before = parsed("r1", vec![one4([10, 6, 0, 2]), one4([10, 6, 0, 3])], dst());
        let after = parsed("r2", vec![one4([10, 6, 0, 3])], dst());
        assert_eq!(
            changed_sources(Some(&before), Some(&after), &sources()),
            [src([10, 6, 0, 2], 32)]
        );
    }

    #[test]
    fn a_network_source_is_flushed_when_part_of_it_changes() {
        let before = parsed("r1", vec![v4([10, 7, 0, 0], [10, 7, 0, 127])], dst());
        let after = parsed("r2", vec![v4([10, 7, 0, 0], [10, 7, 0, 63])], dst());
        assert_eq!(
            changed_sources(Some(&before), Some(&after), &sources()),
            [src([10, 7, 0, 0], 24)]
        );
        // Changes outside the network don't touch it.
        let after = parsed(
            "r3",
            vec![v4([10, 7, 0, 0], [10, 7, 0, 127]), one4([10, 9, 0, 1])],
            dst(),
        );
        assert!(changed_sources(Some(&before), Some(&after), &sources()).is_empty());
    }

    #[test]
    fn a_changed_destination_flushes_the_sources_the_rule_covers() {
        let before = parsed("r1", vec![one4([10, 6, 0, 2])], dst());
        let after = parsed(
            "r2",
            vec![one4([10, 6, 0, 2])],
            vec![v4([192, 168, 0, 0], [192, 168, 0, 127])],
        );
        assert_eq!(
            changed_sources(Some(&before), Some(&after), &sources()),
            [src([10, 6, 0, 2], 32)]
        );
    }

    #[test]
    fn a_changed_default_action_flushes_everyone() {
        let before = parsed("r1", vec![one4([10, 6, 0, 2])], dst());
        let mut after = before.clone();
        after.default_action = Some(super::super::policy::Action::Reject);
        assert_eq!(
            changed_sources(Some(&before), Some(&after), &sources()),
            sources_sorted()
        );
    }

    #[test]
    fn turning_filtering_off_flushes_nothing() {
        let before = parsed("r1", vec![one4([10, 6, 0, 2])], dst());
        assert!(changed_sources(Some(&before), None, &sources()).is_empty());
        let mut snat_only = before.clone();
        snat_only.default_action = None;
        snat_only.rules.clear();
        assert!(changed_sources(Some(&before), Some(&snat_only), &sources()).is_empty());
    }

    #[test]
    fn a_changed_snat_binding_flushes_its_sources() {
        let with_snat = |to: [u8; 4]| {
            Policy::try_from(FirewallPolicy {
                default_action: FirewallAction::Unspecified.into(),
                snat_bindings: vec![SnatBinding {
                    source_set: 1,
                    to_address: to.to_vec(),
                }],
                ..policy(vec![], vec![set(1, vec![one4([10, 6, 0, 3])])])
            })
            .unwrap()
        };
        let before = with_snat([203, 0, 113, 1]);
        let after = with_snat([203, 0, 113, 2]);
        assert_eq!(
            changed_sources(Some(&before), Some(&after), &sources()),
            [src([10, 6, 0, 3], 32)]
        );
    }

    #[test]
    fn sources_are_normalised_networks() {
        let s = Source::new(IpAddr::from([10, 7, 0, 99]), 24).unwrap();
        assert_eq!(s, src([10, 7, 0, 0], 24));
        assert!(s.contains(IpAddr::from([10, 7, 0, 255])));
        assert!(!s.contains(IpAddr::from([10, 7, 1, 0])));
        assert!(Source::new(IpAddr::from([10, 0, 0, 1]), 33).is_none());
        let all = Source::new(IpAddr::from([1, 2, 3, 4]), 0).unwrap();
        assert!(all.contains(IpAddr::from([255, 255, 255, 255])));
        assert!(!all.contains("::1".parse().unwrap()));
    }
}

// --- conntrack: the netlink flush, against the kernel in a throwaway network namespace ---

#[cfg(target_os = "linux")]
#[test]
fn netlink_flush_removes_only_matching_entries() {
    use std::net::{IpAddr, UdpSocket};

    use crate::firewall::conntrack::{Source, netlink};

    let handle = std::thread::spawn(|| {
        // Namespaces are per thread: everything below, and the programs it runs, live in a
        // private network namespace that disappears with the thread.
        // SAFETY: unshare(2) only changes this thread's namespace membership.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            eprintln!(
                "skipping conntrack check: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        let run = |program: &str, args: &[&str], stdin: Option<&str>| {
            let mut child = match Command::new(program)
                .args(args)
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(child) => child,
                Err(err) => {
                    eprintln!("skipping conntrack check: {program}: {err}");
                    return false;
                }
            };
            if let Some(input) = stdin {
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(input.as_bytes())
                    .unwrap();
            }
            let output = child.wait_with_output().unwrap();
            if !output.status.success() {
                eprintln!(
                    "skipping conntrack check: {program} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            output.status.success()
        };
        // Loopback up, and a rule that makes the kernel track connections here.
        if !run("ip", &["link", "set", "lo", "up"], None)
            || !run(
                "nft",
                &["-f", "-"],
                Some(
                    "table inet t {\n chain o {\n type filter hook output priority 0;\n ct state new counter accept\n }\n}\n",
                ),
            )
        {
            return;
        }
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = receiver.local_addr().unwrap();
        for source in ["127.0.0.2", "127.0.0.3", "127.0.0.3"] {
            let socket = UdpSocket::bind((source, 0)).unwrap();
            socket.send_to(b"hello", target).unwrap();
        }
        let before = netlink::sources_in_table().unwrap();
        let v4 = |ip: &str| ip.parse::<IpAddr>().unwrap();
        assert!(before.contains(&v4("127.0.0.2")), "{before:?}");
        assert_eq!(
            before.iter().filter(|ip| **ip == v4("127.0.0.3")).count(),
            2,
            "{before:?}"
        );

        let removed = netlink::flush(&[Source::new(v4("127.0.0.3"), 32).unwrap()]).unwrap();
        assert_eq!(removed, 2);
        let after = netlink::sources_in_table().unwrap();
        assert!(after.contains(&v4("127.0.0.2")), "{after:?}");
        assert!(!after.contains(&v4("127.0.0.3")), "{after:?}");

        // A network prefix catches everything inside it.
        let removed = netlink::flush(&[Source::new(v4("127.0.0.0"), 8).unwrap()]).unwrap();
        assert!(removed >= 1);
        assert!(netlink::sources_in_table().unwrap().is_empty());
    });
    handle.join().unwrap();
}
