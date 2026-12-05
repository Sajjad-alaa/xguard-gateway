//! XGuard firewall: enforces the policy Core compiles for this location, plus the gateway's own
//! masquerade setting. See `docs/firewall.md` in the XGuard workspace for the design.

pub mod conntrack;
pub mod nft;
pub mod policy;
#[cfg(test)]
pub(crate) mod tests;

use self::{
    conntrack::{Flusher, Source},
    nft::{ApplyError, Ruleset},
    policy::{Policy, PolicyError},
};
use crate::proto::gateway::{FirewallAction, FirewallPolicy, FirewallStatus};

/// Longest interface name the kernel accepts (`IFNAMSIZ` minus the terminating NUL).
pub const MAX_INTERFACE_NAME: usize = 15;

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error("invalid firewall policy: {0}")]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error("the firewall is only supported on Linux (nftables)")]
    Unsupported,
    #[error("invalid WireGuard interface name {0:?}")]
    Interface(String),
}

/// What is currently installed, so identical updates are skipped.
#[derive(Clone, PartialEq, Eq)]
struct Installed {
    interface: String,
    revision: Option<String>,
    masquerade: bool,
}

/// Checks a name before it goes into a ruleset: the kernel limit, and nothing that is not part
/// of a real interface name.
pub fn check_interface(name: &str) -> Result<(), FirewallError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_INTERFACE_NAME
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'"' && b != b'\\');
    if valid {
        Ok(())
    } else {
        Err(FirewallError::Interface(name.into()))
    }
}

pub struct Firewall {
    nft: String,
    masquerade: bool,
    filter_priority: i32,
    /// `false` when firewall management is turned off (`XGUARD_DISABLE_FW_MGMT`): nothing is
    /// installed or removed, and the status says so.
    managed: bool,
    interface: Option<String>,
    policy: Option<Policy>,
    installed: Option<Installed>,
    /// The policy in force after the last successful apply, to work out which connections a
    /// new one must re-evaluate.
    enforced: Option<Policy>,
    /// Revision of the policy Core last sent, even if it was refused.
    requested_revision: Option<String>,
    /// The policy Core last sent drops or rejects unmatched traffic.
    requested_default_deny: bool,
    /// Why the last attempt failed.
    last_error: Option<String>,
    /// The last attempt failed in a way that may go away (nft rejected or could not run), as
    /// opposed to a policy that will never be valid.
    retry_pending: bool,
    synced: bool,
    /// The shared table of older gateways was checked (and removed if it was ours).
    legacy_checked: bool,
    /// Peer source networks, for flushing their conntrack entries after a change.
    sources: Vec<Source>,
    conntrack: Box<dyn Flusher>,
    #[cfg(test)]
    pub(crate) last_transaction: Option<serde_json::Value>,
}

impl Firewall {
    #[must_use]
    pub fn new(masquerade: bool, filter_priority: Option<i32>) -> Self {
        Self {
            // Unit tests must never change the host's ruleset; they check rendering separately.
            nft: if cfg!(test) { "true" } else { "nft" }.into(),
            masquerade,
            filter_priority: filter_priority.unwrap_or(0),
            managed: true,
            interface: None,
            policy: None,
            installed: None,
            enforced: None,
            requested_revision: None,
            requested_default_deny: false,
            last_error: None,
            retry_pending: false,
            synced: false,
            legacy_checked: false,
            sources: Vec::new(),
            conntrack: if cfg!(test) {
                Box::new(conntrack::Recorder::default())
            } else {
                Box::new(conntrack::Netlink)
            },
            #[cfg(test)]
            last_transaction: None,
        }
    }

    /// Uses `program` instead of `nft` from `PATH`.
    #[must_use]
    pub fn with_nft(mut self, program: impl Into<String>) -> Self {
        self.nft = program.into();
        self
    }

    /// Switches the `nft` program; tests use `true` and `false` to simulate success and failure.
    #[cfg(test)]
    pub(crate) fn set_nft(&mut self, program: &str) {
        self.nft = program.into();
    }

    /// Turns firewall management off: policies are recorded and reported, never installed.
    #[must_use]
    pub fn unmanaged(mut self) -> Self {
        self.managed = false;
        self
    }

    /// Uses `flusher` to drop conntrack entries after a policy change.
    #[must_use]
    pub fn with_conntrack(mut self, flusher: impl Flusher + 'static) -> Self {
        self.conntrack = Box::new(flusher);
        self
    }

    /// Sets the peer source networks whose connections are re-evaluated after a change.
    pub fn set_sources(&mut self, sources: Vec<Source>) {
        self.sources = sources;
    }

    /// Sets the WireGuard interface and the policy together, applying at most once. Used for a
    /// full configuration from Core, where an absent policy means the firewall is off.
    ///
    /// An invalid policy is refused and the current one stays in force.
    pub fn configure(
        &mut self,
        interface: &str,
        policy: Option<FirewallPolicy>,
    ) -> Result<(), FirewallError> {
        // Record what Core asked for first: if the interface name is refused, a deny policy
        // must still count as not enforced, so the gateway fails closed.
        self.note_requested(policy.as_ref());
        let result = check_interface(interface).and_then(|()| {
            self.interface = Some(interface.to_string());
            self.set_policy_inner(policy)
        });
        self.record(result)
    }

    /// Replaces the policy; `None` turns packet filtering off (masquerade stays).
    ///
    /// An invalid policy is refused and the current one stays in force.
    pub fn set_policy(&mut self, policy: Option<FirewallPolicy>) -> Result<(), FirewallError> {
        let result = self.set_policy_inner(policy);
        self.record(result)
    }

    /// Applies the current policy again if the last attempt failed. Returns `true` when it was
    /// retried.
    pub fn retry(&mut self) -> bool {
        if !self.retry_pending || self.interface.is_none() || !self.managed {
            return false;
        }
        self.synced = false;
        let result = self.sync();
        if let Err(err) = self.record(result) {
            debug!("Firewall retry failed: {err}");
        }
        true
    }

    fn note_requested(&mut self, policy: Option<&FirewallPolicy>) {
        self.requested_revision = policy.map(|p| p.revision.clone());
        self.requested_default_deny = policy.is_some_and(|p| {
            matches!(
                FirewallAction::try_from(p.default_action),
                Ok(FirewallAction::Drop | FirewallAction::Reject)
            )
        });
    }

    fn set_policy_inner(&mut self, policy: Option<FirewallPolicy>) -> Result<(), FirewallError> {
        self.note_requested(policy.as_ref());
        self.policy = policy.map(Policy::try_from).transpose()?;
        self.sync()
    }

    /// Checks that the installed table still has the shape that was applied (nothing removed
    /// or replaced it, for example another process or an older gateway sharing the host) and
    /// applies it again if not. Called periodically. Returns `true` when it re-applied.
    pub fn verify(&mut self) -> bool {
        if !self.managed || self.retry_pending || !cfg!(target_os = "linux") {
            return false;
        }
        let Some(installed) = self.installed.clone() else {
            return false;
        };
        let table = nft::table_name(&installed.interface);
        let expected = nft::shape(&nft::render(&self.ruleset(&installed.interface)), &table);
        let actual = match nft::list_table(&self.nft, &table) {
            Ok(Some(listing)) => nft::shape(&listing, &table),
            Ok(None) => nft::Shape::default(),
            Err(err) => {
                debug!("Could not list the firewall table {table}: {err}");
                return false;
            }
        };
        if actual == expected {
            return false;
        }
        warn!(
            "The firewall table {table} does not match what was applied (missing or changed); \
             applying it again"
        );
        self.synced = false;
        let result = self.sync();
        if let Err(err) = self.record(result) {
            error!("Failed to re-apply the firewall table {table}: {err}");
        }
        true
    }

    /// Removes the table older gateways shared (`inet xguard`) when it filters only this
    /// gateway's interface; a table that also serves another interface belongs to another
    /// gateway process on this host and is left alone.
    fn migrate_legacy_table(&mut self, interface: &str) {
        if self.legacy_checked {
            return;
        }
        self.legacy_checked = true;
        match nft::list_table(&self.nft, nft::LEGACY_TABLE) {
            Ok(Some(listing)) if nft::legacy_table_belongs_to(&listing, interface) => {
                match self.apply(&nft::remove_table(nft::LEGACY_TABLE)) {
                    Ok(()) => info!(
                        "Removed the shared firewall table of an older gateway for {interface}"
                    ),
                    Err(err) => warn!("Failed to remove the old shared firewall table: {err}"),
                }
            }
            Ok(Some(_)) => warn!(
                "The old shared firewall table inet {} also filters other interfaces; leaving \
                 it to the gateway that owns it",
                nft::LEGACY_TABLE
            ),
            Ok(None) => {}
            Err(err) => debug!("Could not look for the old shared firewall table: {err}"),
        }
    }

    fn record(&mut self, result: Result<(), FirewallError>) -> Result<(), FirewallError> {
        self.last_error = result.as_ref().err().map(ToString::to_string);
        self.retry_pending = matches!(result, Err(FirewallError::Apply(_)));
        result
    }

    /// Removes everything XGuard installed, for example when the interface is torn down.
    pub fn clear(&mut self) -> Result<(), FirewallError> {
        self.interface = None;
        self.policy = None;
        self.requested_revision = None;
        self.requested_default_deny = false;
        let result = self.sync();
        self.record(result)
    }

    /// Core asked for a policy that drops or rejects unmatched traffic, but it is not in force:
    /// the location would run with less filtering than intended.
    #[must_use]
    pub fn deny_policy_not_enforced(&self) -> bool {
        self.managed
            && self.requested_default_deny
            && self.last_error.is_some()
            && self.installed_revision() != self.requested_revision.as_deref()
    }

    /// Whether the last attempt to apply the firewall failed.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.last_error.is_some()
    }

    fn installed_revision(&self) -> Option<&str> {
        self.installed.as_ref()?.revision.as_deref()
    }

    /// What is in force, for Core.
    #[must_use]
    pub fn status(&self, peers_withheld: bool) -> FirewallStatus {
        FirewallStatus {
            applied_revision: if self.managed {
                self.installed_revision().map(str::to_owned)
            } else {
                None
            },
            requested_revision: self.requested_revision.clone(),
            error: self.last_error.clone(),
            management_disabled: !self.managed,
            peers_withheld,
        }
    }

    fn wanted(&self) -> Option<Installed> {
        let interface = self.interface.clone()?;
        let ruleset = self.ruleset(&interface);
        (!ruleset.is_empty()).then(|| Installed {
            interface,
            revision: self.policy.as_ref().map(|p| p.revision.clone()),
            masquerade: self.masquerade,
        })
    }

    fn ruleset<'a>(&'a self, interface: &'a str) -> Ruleset<'a> {
        Ruleset {
            interface,
            filter_priority: self.filter_priority,
            policy: self.policy.as_ref(),
            masquerade: self.masquerade,
        }
    }

    fn apply(&mut self, transaction: &serde_json::Value) -> Result<(), ApplyError> {
        #[cfg(test)]
        {
            self.last_transaction = Some(transaction.clone());
        }
        nft::apply(&self.nft, transaction)
    }

    fn sync(&mut self) -> Result<(), FirewallError> {
        if !self.managed {
            debug!("Firewall management is disabled; not applying the firewall");
            return Ok(());
        }
        let wanted = self.wanted();
        let first = !self.synced;
        self.synced = true;

        if wanted.is_none() && self.installed.is_none() {
            // Nothing to install. This interface's table left by an earlier run is cleared once,
            // best effort, so gateways that never use the firewall don't need nft at all. Tables
            // of other interfaces (other gateways on this host) are never touched.
            if first
                && cfg!(target_os = "linux")
                && let Some(interface) = self.interface.clone()
                && let Err(err) = self.apply(&nft::render(&Self::empty_ruleset(&interface)))
            {
                debug!("Could not clear a leftover firewall table: {err}");
            }
            self.enforced = None;
            return Ok(());
        }
        // An empty revision means Core did not hash the policy, so it is always applied.
        let unchanged_revision = wanted
            .as_ref()
            .is_some_and(|w| w.revision.as_deref() != Some(""));
        if !first && wanted == self.installed && unchanged_revision {
            debug!("Firewall is already up to date");
            return Ok(());
        }
        if !cfg!(target_os = "linux") {
            return Err(FirewallError::Unsupported);
        }

        let transaction = match (&wanted, &self.installed) {
            (Some(w), _) => nft::render(&self.ruleset(&w.interface)),
            (None, Some(installed)) => nft::render(&Self::empty_ruleset(&installed.interface)),
            (None, None) => unreachable!("handled above"),
        };
        // The interface changed: remove the old interface's table too.
        let previous = self
            .installed
            .as_ref()
            .filter(|installed| {
                wanted
                    .as_ref()
                    .is_some_and(|w| w.interface != installed.interface)
            })
            .map(|installed| installed.interface.clone());
        self.apply(&transaction)?;
        if let Some(previous) = previous
            && let Err(err) = self.apply(&nft::render(&Self::empty_ruleset(&previous)))
        {
            warn!(
                "Failed to remove the firewall table of the previous interface {previous}: {err}"
            );
        }
        if let Some(w) = &wanted {
            let interface = w.interface.clone();
            self.migrate_legacy_table(&interface);
        }
        match &wanted {
            Some(w) => info!(
                "Applied firewall for {} (revision {}, {} rules, masquerade {})",
                w.interface,
                w.revision.as_deref().unwrap_or("none"),
                self.policy.as_ref().map_or(0, |p| p.rules.len()),
                w.masquerade
            ),
            None => info!("Removed the XGuard firewall table"),
        }
        self.installed = wanted;
        let enforced = if self.installed.is_some() {
            self.policy.clone()
        } else {
            None
        };
        self.flush_changed(enforced.as_ref());
        self.enforced = enforced;
        Ok(())
    }

    /// Drops conntrack state of the sources the new policy treats differently. Best effort: the
    /// ruleset is already in force, so a failure here only delays the cut-off of old flows.
    fn flush_changed(&mut self, after: Option<&Policy>) {
        let changed = conntrack::changed_sources(self.enforced.as_ref(), after, &self.sources);
        if changed.is_empty() {
            return;
        }
        match self.conntrack.flush(&changed) {
            Ok(removed) => info!(
                "Removed {removed} tracked connections of {} peer networks the new firewall policy \
                treats differently",
                changed.len()
            ),
            Err(err) => warn!(
                "Failed to remove tracked connections of {} peer networks after a firewall \
                change; established connections keep their old verdict until they close: {err}",
                changed.len()
            ),
        }
    }

    fn empty_ruleset(interface: &str) -> Ruleset<'_> {
        Ruleset {
            interface,
            filter_priority: 0,
            policy: None,
            masquerade: false,
        }
    }
}
