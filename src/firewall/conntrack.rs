//! Dropping connection-tracking state that a new policy no longer allows.
//!
//! The policy chain accepts `ct state established,related` before any rule, so without this a
//! connection opened while access was granted would survive the access being revoked. After
//! every apply the firewall works out which peer source networks may now be treated
//! differently ([`changed_sources`]) and removes their conntrack entries ([`Flusher`]). The next
//! packet of such a connection is then evaluated by the rules again: still-allowed traffic
//! carries on (conntrack picks mid-stream TCP up again), revoked traffic is dropped.
//!
//! On Linux the entries are removed over `NETLINK_NETFILTER` (ctnetlink): one dump, then one
//! delete per matching entry, each naming its full original tuple. No external program runs.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
};

use super::policy::{Action, AddressSet, Policy};

/// A peer's source network (one of its WireGuard allowed IPs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Source {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Source {
    /// A network, with host bits cleared. `None` for an impossible prefix length.
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(a) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
            _ => return None,
        };
        Some(Self { addr, prefix })
    }

    fn v4_range(self) -> Option<RangeInclusive<Ipv4Addr>> {
        let IpAddr::V4(start) = self.addr else {
            return None;
        };
        let host = u32::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
        Some(start..=Ipv4Addr::from(u32::from(start) | host))
    }

    fn v6_range(self) -> Option<RangeInclusive<Ipv6Addr>> {
        let IpAddr::V6(start) = self.addr else {
            return None;
        };
        let host = u128::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
        Some(start..=Ipv6Addr::from(u128::from(start) | host))
    }

    /// Whether `ip` lies inside this network.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.v4_range().is_some_and(|r| r.contains(&ip)),
            IpAddr::V6(ip) => self.v6_range().is_some_and(|r| r.contains(&ip)),
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The part of `ranges` inside `[start, end]`.
fn clip<T: Ord + Copy>(ranges: &[RangeInclusive<T>], within: &RangeInclusive<T>) -> Vec<(T, T)> {
    ranges
        .iter()
        .filter_map(|r| {
            let start = (*r.start()).max(*within.start());
            let end = (*r.end()).min(*within.end());
            (start <= end).then_some((start, end))
        })
        .collect()
}

/// Addresses of a set that fall inside one source network, family-specific.
#[derive(Debug, PartialEq, Eq)]
enum Clipped {
    V4(Vec<(Ipv4Addr, Ipv4Addr)>),
    V6(Vec<(Ipv6Addr, Ipv6Addr)>),
}

impl Clipped {
    fn of(set: &AddressSet, source: Source) -> Self {
        match (source.v4_range(), source.v6_range()) {
            (Some(range), _) => Self::V4(clip(&set.v4, &range)),
            (_, Some(range)) => Self::V6(clip(&set.v6, &range)),
            (None, None) => unreachable!("a source is either IPv4 or IPv6"),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::V4(r) => r.is_empty(),
            Self::V6(r) => r.is_empty(),
        }
    }
}

/// One rule as seen by traffic from one source network.
#[derive(Debug, PartialEq, Eq)]
struct RuleView<'a> {
    id: u64,
    action: Action,
    /// The rule's sources inside the network; `None` for any source.
    source: Option<Clipped>,
    destination: Option<&'a AddressSet>,
    protocols: &'a [u8],
    ports: &'a [RangeInclusive<u16>],
}

/// Everything in a policy that decides what traffic from one source network may do and how it
/// is translated. Two equal views treat that network identically.
#[derive(Debug, PartialEq, Eq)]
struct SourceView<'a> {
    /// `None` when packets are not filtered.
    filter: Option<(Action, Vec<RuleView<'a>>)>,
    snat: Vec<(IpAddr, Clipped)>,
}

fn view(policy: Option<&Policy>, source: Source) -> SourceView<'_> {
    let Some(policy) = policy else {
        return SourceView {
            filter: None,
            snat: Vec::new(),
        };
    };
    let filter = policy.default_action.map(|default| {
        let rules = policy
            .rules
            .iter()
            .filter_map(|rule| {
                let source_part = match rule.source {
                    None => None,
                    Some(id) => {
                        let clipped = Clipped::of(&policy.sets[&id], source);
                        // The rule can't match anything from this network.
                        if clipped.is_empty() {
                            return None;
                        }
                        Some(clipped)
                    }
                };
                Some(RuleView {
                    id: rule.id,
                    action: rule.action,
                    source: source_part,
                    destination: rule.destination.map(|id| &policy.sets[&id]),
                    protocols: &rule.protocols,
                    ports: &rule.ports,
                })
            })
            .collect();
        (default, rules)
    });
    let snat = policy
        .snat
        .iter()
        .filter_map(|binding| {
            let clipped = Clipped::of(&policy.sets[&binding.source], source);
            (!clipped.is_empty()).then_some((binding.to, clipped))
        })
        .collect();
    SourceView { filter, snat }
}

/// Source networks whose established connections must be re-evaluated after switching from
/// `before` to `after`: those the new policy treats differently in any way (a rule that covers
/// them was added, removed or changed, their set membership changed, the default action or a
/// SNAT binding changed). Turning filtering on counts as a change for every source; turning it
/// off does not need a flush, since everything is then allowed.
#[must_use]
pub fn changed_sources(
    before: Option<&Policy>,
    after: Option<&Policy>,
    sources: &[Source],
) -> Vec<Source> {
    let mut out: Vec<Source> = sources
        .iter()
        .copied()
        .filter(|&source| {
            let old = view(before, source);
            let new = view(after, source);
            if old == new {
                return false;
            }
            // Filtering turned off and no translation changed: nothing is newly denied.
            !(new.filter.is_none() && old.snat == new.snat)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Removes conntrack entries originating from a set of source networks.
pub trait Flusher: Send {
    /// Returns how many entries were removed.
    fn flush(&mut self, sources: &[Source]) -> std::io::Result<usize>;
}

/// The host's conntrack table over netlink (Linux), or nothing elsewhere.
pub struct Netlink;

impl Flusher for Netlink {
    fn flush(&mut self, sources: &[Source]) -> std::io::Result<usize> {
        if sources.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            netlink::flush(sources)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(0)
        }
    }
}

/// Records what it was asked to flush; used by tests.
#[derive(Clone, Default)]
pub struct Recorder(pub std::sync::Arc<std::sync::Mutex<Vec<Vec<Source>>>>);

impl Flusher for Recorder {
    fn flush(&mut self, sources: &[Source]) -> std::io::Result<usize> {
        self.0.lock().expect("recorder lock").push(sources.to_vec());
        Ok(0)
    }
}

/// Groups sources by family for quick lookups while scanning a dump.
pub(crate) fn by_family(sources: &[Source]) -> BTreeMap<bool, Vec<Source>> {
    let mut map: BTreeMap<bool, Vec<Source>> = BTreeMap::new();
    for source in sources {
        map.entry(source.addr.is_ipv4()).or_default().push(*source);
    }
    map
}

#[cfg(target_os = "linux")]
pub(crate) mod netlink {
    //! Minimal ctnetlink client: dump the table, delete entries by their original tuple.

    use std::{
        io::{Error, ErrorKind, Result},
        mem::size_of,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    use super::{Source, by_family};

    const NFNL_SUBSYS_CTNETLINK: u16 = 1;
    const IPCTNL_MSG_CT_NEW: u16 = 0;
    const IPCTNL_MSG_CT_GET: u16 = 1;
    const IPCTNL_MSG_CT_DELETE: u16 = 2;
    const NFNETLINK_V0: u8 = 0;

    const CTA_TUPLE_ORIG: u16 = 1;
    const CTA_ID: u16 = 12;
    const CTA_ZONE: u16 = 18;
    const CTA_TUPLE_IP: u16 = 1;
    const CTA_IP_V4_SRC: u16 = 1;
    const CTA_IP_V6_SRC: u16 = 3;

    const NLA_TYPE_MASK: u16 = 0x3fff;
    const NLMSG_HDR: usize = size_of::<libc::nlmsghdr>();
    const NFGEN_HDR: usize = 4;
    /// Stop collecting after this many matches; the rest are caught by the next apply.
    const MAX_MATCHES: usize = 1_000_000;
    const RECV_BUFFER: usize = 1 << 16;

    const fn align(len: usize) -> usize {
        (len + 3) & !3
    }

    struct Socket {
        fd: OwnedFd,
        seq: u32,
    }

    impl Socket {
        fn open() -> Result<Self> {
            // SAFETY: plain socket(2) call; the result is checked before use.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_NETFILTER,
                )
            };
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            // SAFETY: `fd` is a fresh descriptor owned by nobody else.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: an all-zero sockaddr_nl is valid; the kernel assigns the port id.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // SAFETY: `addr` lives for the call and its size is passed along.
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(Error::last_os_error());
            }
            let timeout = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            // SAFETY: `timeout` lives for the call and its size is passed along.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const timeout).cast(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(Error::last_os_error());
            }
            Ok(Self { fd, seq: 1 })
        }

        fn send(&mut self, kind: u16, flags: u16, family: u8, attrs: &[u8]) -> Result<u32> {
            self.seq = self.seq.wrapping_add(1);
            let len = NLMSG_HDR + NFGEN_HDR + attrs.len();
            let mut msg = Vec::with_capacity(len);
            msg.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
            msg.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | kind).to_ne_bytes());
            msg.extend_from_slice(&flags.to_ne_bytes());
            msg.extend_from_slice(&self.seq.to_ne_bytes());
            msg.extend_from_slice(&0u32.to_ne_bytes());
            msg.extend_from_slice(&[family, NFNETLINK_V0, 0, 0]);
            msg.extend_from_slice(attrs);
            // SAFETY: zeroed sockaddr_nl addresses the kernel (port id 0).
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // SAFETY: `msg` and `addr` outlive the call; their sizes are passed along.
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&raw const addr).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(Error::last_os_error());
            }
            Ok(self.seq)
        }

        fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
            // SAFETY: `buffer` is valid for writes of its length.
            let read = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            usize::try_from(read).map_err(|_| Error::last_os_error())
        }
    }

    /// One netlink message: type, sequence number, payload after the nlmsghdr.
    struct Message<'a> {
        kind: u16,
        seq: u32,
        payload: &'a [u8],
    }

    fn messages(mut data: &[u8]) -> impl Iterator<Item = Message<'_>> {
        std::iter::from_fn(move || {
            if data.len() < NLMSG_HDR {
                return None;
            }
            let len = u32::from_ne_bytes(data[0..4].try_into().ok()?) as usize;
            if len < NLMSG_HDR || len > data.len() {
                return None;
            }
            let message = Message {
                kind: u16::from_ne_bytes(data[4..6].try_into().ok()?),
                seq: u32::from_ne_bytes(data[8..12].try_into().ok()?),
                payload: &data[NLMSG_HDR..len],
            };
            data = &data[align(len).min(data.len())..];
            Some(message)
        })
    }

    /// Attributes: (type without flags, payload, the whole attribute including its header).
    fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8], &[u8])> {
        std::iter::from_fn(move || {
            if data.len() < 4 {
                return None;
            }
            let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
            if len < 4 || len > data.len() {
                return None;
            }
            let kind = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
            let item = (kind, &data[4..len], &data[..len]);
            data = &data[align(len).min(data.len())..];
            Some(item)
        })
    }

    fn find(data: &[u8], wanted: u16) -> Option<(&[u8], &[u8])> {
        attributes(data)
            .find_map(|(kind, payload, whole)| (kind == wanted).then_some((payload, whole)))
    }

    /// The netlink error code carried by an `NLMSG_ERROR` message (0 is an acknowledgement).
    fn error_code(payload: &[u8]) -> i32 {
        payload
            .get(0..4)
            .and_then(|b| b.try_into().ok())
            .map_or(-libc::EIO, i32::from_ne_bytes)
    }

    /// An entry to delete: its family and the attributes that identify it.
    struct Entry {
        family: u8,
        attrs: Vec<u8>,
    }

    fn source_address(tuple_orig: &[u8]) -> Option<IpAddr> {
        let (ip, _) = find(tuple_orig, CTA_TUPLE_IP)?;
        if let Some((v4, _)) = find(ip, CTA_IP_V4_SRC) {
            return <[u8; 4]>::try_from(v4)
                .ok()
                .map(|b| IpAddr::V4(Ipv4Addr::from(b)));
        }
        let (v6, _) = find(ip, CTA_IP_V6_SRC)?;
        <[u8; 16]>::try_from(v6)
            .ok()
            .map(|b| IpAddr::V6(Ipv6Addr::from(b)))
    }

    /// Dumps the table and returns the entries whose original source is in `sources`.
    fn matching(socket: &mut Socket, sources: &[Source]) -> Result<Vec<Entry>> {
        let families = by_family(sources);
        let seq = socket.send(
            IPCTNL_MSG_CT_GET,
            (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
            libc::AF_UNSPEC as u8,
            &[],
        )?;
        let mut buffer = vec![0u8; RECV_BUFFER];
        let mut out = Vec::new();
        loop {
            let read = socket.recv(&mut buffer)?;
            if read == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "netlink socket closed",
                ));
            }
            for message in messages(&buffer[..read]) {
                if message.seq != seq {
                    continue;
                }
                match message.kind {
                    k if k == libc::NLMSG_DONE as u16 => return Ok(out),
                    k if k == libc::NLMSG_ERROR as u16 => {
                        let code = error_code(message.payload);
                        return Err(Error::from_raw_os_error(-code));
                    }
                    k if k == (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW => {
                        let Some(&family) = message.payload.first() else {
                            continue;
                        };
                        let Some(attrs) = message.payload.get(NFGEN_HDR..) else {
                            continue;
                        };
                        let Some((tuple, tuple_whole)) = find(attrs, CTA_TUPLE_ORIG) else {
                            continue;
                        };
                        let Some(source) = source_address(tuple) else {
                            continue;
                        };
                        let hit = families
                            .get(&source.is_ipv4())
                            .is_some_and(|list| list.iter().any(|s| s.contains(source)));
                        if !hit || out.len() >= MAX_MATCHES {
                            continue;
                        }
                        // The original tuple identifies the entry; the zone and ID make sure
                        // the same one is removed, not a newer connection reusing the tuple.
                        let mut entry = tuple_whole.to_vec();
                        for extra in [CTA_ZONE, CTA_ID] {
                            if let Some((_, whole)) = find(attrs, extra) {
                                entry.resize(align(entry.len()), 0);
                                entry.extend_from_slice(whole);
                            }
                        }
                        out.push(Entry {
                            family,
                            attrs: entry,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    fn delete(socket: &mut Socket, entry: &Entry, buffer: &mut [u8]) -> Result<bool> {
        let seq = socket.send(
            IPCTNL_MSG_CT_DELETE,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            entry.family,
            &entry.attrs,
        )?;
        loop {
            let read = socket.recv(buffer)?;
            for message in messages(&buffer[..read]) {
                if message.seq == seq && message.kind == libc::NLMSG_ERROR as u16 {
                    return match error_code(message.payload) {
                        0 => Ok(true),
                        // Already gone (timed out or closed meanwhile).
                        code if code == -libc::ENOENT => Ok(false),
                        code => Err(Error::from_raw_os_error(-code)),
                    };
                }
            }
        }
    }

    /// Removes every conntrack entry whose original source address is in `sources`.
    pub(crate) fn flush(sources: &[Source]) -> Result<usize> {
        let mut socket = Socket::open()?;
        let entries = matching(&mut socket, sources)?;
        let mut buffer = vec![0u8; 4096];
        let mut removed = 0;
        for entry in &entries {
            if delete(&mut socket, entry, &mut buffer)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Original source addresses of every entry in the table; used by tests.
    #[cfg(test)]
    pub(crate) fn sources_in_table() -> Result<Vec<IpAddr>> {
        let all = [
            Source::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
            Source::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).unwrap(),
        ];
        let mut socket = Socket::open()?;
        Ok(matching(&mut socket, &all)?
            .iter()
            .filter_map(|e| {
                let (tuple, _) = find(&e.attrs, CTA_TUPLE_ORIG)?;
                source_address(tuple)
            })
            .collect())
    }
}
