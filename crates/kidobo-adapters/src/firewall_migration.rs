//! Discovery and retry-safe cleanup for switching firewall backends.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use kidobo_app::flush::{CleanupMode, CleanupSet};
use kidobo_app::paths::PathResolutionInput;
use kidobo_app::sync::{EnforcementPlan, ManagedSetSpec};
use kidobo_core::AddressFamily;
use kidobo_core::config::{DEFAULT_IPSET_TYPE, FirewallBackend, IPSET_NAME_MAX_LEN};
use serde::{Deserialize, Serialize};

use crate::command_runner::{CommandResult, CommandRunnerError};
use crate::ipset::{IpsetCommandRunner, destroy_managed_ipset};
use crate::iptables::{
    FirewallCommandRunner, FirewallFamily, KIDOBO_CHAIN_NAME, KIDOBO_STAGING_CHAIN_NAME,
    check_managed_references, cleanup_firewall_wiring, is_supported_managed_reference,
    managed_block_rule, matches_reply_exemption, rule_body,
};
use crate::{limited_io, lock, nftables, path};

const RECEIPT_LIMIT: usize = 64 * 1024;
const RECEIPT_VERSION: u8 = 2;
const TRACKED_SETS_VERSION: u8 = 3;
// Only iptables variants are involved. Versions 1–3 require native cleanup
// for every pending transition, so old readers must reject this state.
const IPTABLES_TRANSITION_VERSION: u8 = 4;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) enum LegacyBackend {
    Xtables,
    Nft,
}

impl LegacyBackend {
    pub(crate) fn program(self, family: FirewallFamily) -> &'static str {
        match (self, family) {
            (Self::Xtables, FirewallFamily::Ipv4) => "iptables-legacy",
            (Self::Xtables, FirewallFamily::Ipv6) => "ip6tables-legacy",
            (Self::Nft, FirewallFamily::Ipv4) => "iptables-nft",
            (Self::Nft, FirewallFamily::Ipv6) => "ip6tables-nft",
        }
    }

    pub(crate) fn from_version(binary: &str, version: &str) -> Result<Self, String> {
        match version.split_whitespace().last() {
            Some("(nf_tables)") => Ok(Self::Nft),
            Some("(legacy)") => Ok(Self::Xtables),
            _ => Err(format!("cannot identify the selected {binary} variant")),
        }
    }

    pub(crate) fn alternate(
        self,
        input: &PathResolutionInput,
        ipv6: bool,
    ) -> Result<Option<Self>, String> {
        match self {
            Self::Nft => Ok(legacy_filter_present(input, ipv6)?.then_some(Self::Xtables)),
            Self::Xtables => Ok(Some(Self::Nft)),
        }
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyWiring {
    backend: LegacyBackend,
    ipv6: bool,
    sets: BTreeSet<String>,
    // A switch may rewire an already-recorded variant. Its planned destination
    // becomes a cleanup candidate only once a live rule actually references it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replacement: Option<String>,
}

impl LegacyWiring {
    fn family(&self) -> FirewallFamily {
        family(self.ipv6)
    }

    fn cleanup_binary(
        &self,
        runner: &dyn FirewallCommandRunner,
        native: bool,
    ) -> Result<&'static str, String> {
        let family = self.family();
        if !native && selected_variant(runner, family)? == self.backend {
            return Ok(family.binary());
        }
        Ok(self.backend.program(family))
    }

    fn verify_references(&self, current: &BTreeSet<String>) -> Result<(), String> {
        if !current.is_subset(&self.sets) {
            let binary = self.backend.program(self.family());
            return Err(format!(
                "Kidobo legacy set references changed in {binary}; review the old rules before retrying"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CreatedSet {
    name: String,
    set_type: String,
    ipv6: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8,
    native: bool,
    pending: bool,
    legacy: Vec<LegacyWiring>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    created_sets: Vec<CreatedSet>,
}

impl Default for Receipt {
    fn default() -> Self {
        Self {
            version: RECEIPT_VERSION,
            native: false,
            pending: false,
            legacy: Vec::new(),
            created_sets: Vec::new(),
        }
    }
}

impl Receipt {
    fn has_family(&self, ipv6: bool) -> bool {
        self.legacy.iter().any(|w| w.ipv6 == ipv6)
            || self.created_sets.iter().any(|set| set.ipv6 == ipv6)
    }

    fn merge(&mut self, discovered: Vec<LegacyWiring>) -> Result<(), String> {
        // Keep the identities of busy sets even after their chains have been removed.
        for found in discovered {
            if let Some(saved) = self
                .legacy
                .iter_mut()
                .find(|saved| saved.backend == found.backend && saved.ipv6 == found.ipv6)
            {
                if let Some(replacement) = &saved.replacement
                    && found.sets.contains(replacement)
                {
                    saved.sets.insert(replacement.clone());
                }
                saved.verify_references(&found.sets)?;
            } else {
                self.legacy.push(found);
            }
        }
        Ok(())
    }

    fn tracks_sets(&self) -> bool {
        !self.created_sets.is_empty() || self.legacy.iter().any(|w| w.replacement.is_some())
    }

    fn mark_pending(&mut self, native: bool) {
        self.pending = true;
        self.native = native;
        self.version = if !native {
            IPTABLES_TRANSITION_VERSION
        } else if self.tracks_sets() {
            TRACKED_SETS_VERSION
        } else {
            RECEIPT_VERSION
        };
    }
}

fn receipt_path(input: &PathResolutionInput) -> Result<PathBuf, String> {
    Ok(if path::test_sandbox_enabled(input) {
        input.temp_dir.join("kidobo-firewall-backend.json")
    } else {
        let key = lock::firewall_namespace_key().map_err(|err| err.to_string())?;
        Path::new("/run/kidobo").join(format!("firewall-{key}.json"))
    })
}

fn read_receipt(path: &Path) -> Result<Receipt, String> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Receipt::default()),
        Err(err) => return Err(format!("read firewall backend state: {err}")),
    };
    let metadata = file.metadata().map_err(|err| err.to_string())?;
    let parent = path
        .parent()
        .ok_or("firewall backend state has no parent directory")?;
    let owner = fs::symlink_metadata(parent).map_err(|err| err.to_string())?;
    if !metadata.is_file()
        || !owner.is_dir()
        || metadata.uid() != owner.uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err("firewall backend state must be an owner-only regular file".to_owned());
    }
    let bytes = limited_io::read_to_end_with_limit(&mut file, RECEIPT_LIMIT, |limit| {
        format!("firewall backend state exceeds {limit} bytes")
    })
    .map_err(|err| err.to_string())?;
    let mut receipt: Receipt = serde_json::from_slice(&bytes)
        .map_err(|err| format!("invalid firewall backend state: {err}"))?;
    // Version 1 could mark a reversed handoff complete with legacy rules still active.
    // Readers report it as pending until a locked operation completes discovery.
    if receipt.version == 1 {
        receipt.pending |= receipt.native;
        receipt.version = RECEIPT_VERSION;
    }
    let mut bindings = BTreeSet::new();
    let mut created = BTreeSet::new();
    let valid_version = match receipt.version {
        RECEIPT_VERSION => !receipt.tracks_sets() && (!receipt.pending || receipt.native),
        TRACKED_SETS_VERSION => receipt.native && receipt.pending && receipt.tracks_sets(),
        IPTABLES_TRANSITION_VERSION => {
            !receipt.native
                && receipt.pending
                && (!receipt.legacy.is_empty() || !receipt.created_sets.is_empty())
        }
        _ => false,
    };
    if !valid_version
        || receipt.created_sets.iter().any(|set| {
            !valid_set_name(&set.name)
                || set.set_type.is_empty()
                || !set.set_type.bytes().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, b':' | b',' | b'_' | b'-' | b'.')
                })
                || !created.insert(&set.name)
        })
        || (!receipt.pending && !receipt.legacy.is_empty())
        || receipt.legacy.len() > 4
        || receipt
            .legacy
            .iter()
            .any(|wiring| !bindings.insert((wiring.backend, wiring.ipv6)))
        || receipt
            .legacy
            .iter()
            .flat_map(|wiring| wiring.sets.iter().chain(&wiring.replacement))
            .any(|name| !valid_set_name(name))
    {
        return Err("invalid firewall backend state".to_owned());
    }
    Ok(receipt)
}

fn store_receipt(path: &Path, receipt: &Receipt) -> Result<(), String> {
    if receipt == &Receipt::default() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("remove firewall backend state: {err}")),
        };
    }
    let data = serde_json::to_string(receipt).map_err(|err| err.to_string())?;
    limited_io::write_private_string_atomic_with_limit(path, &data, RECEIPT_LIMIT)
        .map_err(|err| format!("save firewall backend state: {}", err.into_io_error()))
}

/// Reports an unfinished backend handoff without updating its runtime receipt.
///
/// # Errors
///
/// Returns a diagnostic if the receipt cannot be read or validated.
pub fn pending(input: &PathResolutionInput, desired: FirewallBackend) -> Result<bool, String> {
    let receipt = read_receipt(&receipt_path(input)?)?;
    Ok(receipt.pending || (receipt.native && desired == FirewallBackend::Iptables))
}

/// Clears the backend receipt after full cleanup under the firewall lock.
///
/// # Errors
///
/// Returns a diagnostic if the receipt cannot be removed.
pub fn clear_after_flush(input: &PathResolutionInput) -> Result<(), String> {
    store_receipt(&receipt_path(input)?, &Receipt::default())
}

fn valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= IPSET_NAME_MAX_LEN
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-' | b'.'))
}

fn family(ipv6: bool) -> FirewallFamily {
    if ipv6 {
        FirewallFamily::Ipv6
    } else {
        FirewallFamily::Ipv4
    }
}

fn address_family(ipv6: bool) -> AddressFamily {
    if ipv6 {
        AddressFamily::Ipv6
    } else {
        AddressFamily::Ipv4
    }
}

pub(crate) fn legacy_filter_present(
    input: &PathResolutionInput,
    ipv6: bool,
) -> Result<bool, String> {
    let name = if ipv6 {
        "ip6_tables_names"
    } else {
        "ip_tables_names"
    };
    let path = if path::test_sandbox_enabled(input) {
        input.temp_dir.join(name)
    } else {
        Path::new("/proc/self/net").join(name)
    };
    match limited_io::read_to_string_with_limit(&path, 4096) {
        Ok(contents) => Ok(contents.lines().any(|line| line == "filter")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "inspect legacy firewall tables at {}: {err}",
            path.display()
        )),
    }
}

struct LegacyRunner<'a, R> {
    runner: &'a R,
    binary: &'static str,
}

impl<R: FirewallCommandRunner> FirewallCommandRunner for LegacyRunner<'_, R> {
    fn run(&self, _binary: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
        self.runner.run(self.binary, args)
    }
}

fn checked(
    result: Result<CommandResult, CommandRunnerError>,
    operation: &str,
) -> Result<CommandResult, String> {
    let result = result.map_err(|err| format!("{operation}: {err}"))?;
    if !result.status.success() {
        return Err(format!(
            "{operation} failed ({:?}): {}",
            result.status,
            result.stderr.trim()
        ));
    }
    Ok(result)
}

fn discover_legacy<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
) -> Result<Vec<LegacyWiring>, String> {
    let mut discovered = Vec::new();
    for ipv6 in [false, true] {
        let compat = nftables::legacy_compat_present(
            |args| IpsetCommandRunner::run_os(runner, "nft", args),
            address_family(ipv6),
        )
        .map_err(|err| err.to_string())?;
        let legacy = legacy_filter_present(input, ipv6)?;
        for (present, backend) in [
            (legacy, LegacyBackend::Xtables),
            (compat, LegacyBackend::Nft),
        ] {
            if !present {
                continue;
            }
            let binary = backend.program(family(ipv6));
            discovered.extend(read_wiring(runner, ipv6, backend, binary)?);
        }
    }
    Ok(discovered)
}

fn read_wiring(
    runner: &dyn FirewallCommandRunner,
    ipv6: bool,
    backend: LegacyBackend,
    binary: &str,
) -> Result<Option<LegacyWiring>, String> {
    let listing = checked(runner.run(binary, &["-w", "5", "-S"]), binary)?;
    Ok(
        legacy_sets(family(ipv6), binary, &listing.stdout)?.map(|sets| LegacyWiring {
            backend,
            ipv6,
            sets,
            replacement: None,
        }),
    )
}

// The selected alias is sufficient for its own variant. Inspect the other
// variant independently, even on an upgrade with no prior receipt.
fn discover_iptables_family(
    runner: &dyn FirewallCommandRunner,
    input: &PathResolutionInput,
    ipv6: bool,
    active_set: Option<&str>,
) -> Result<Vec<LegacyWiring>, String> {
    let family = family(ipv6);
    let selected = selected_variant(runner, family)?;
    let mut wiring = Vec::new();
    if let Some(other) = selected.alternate(input, ipv6)? {
        wiring.extend(read_wiring(runner, ipv6, other, other.program(family))?);
    }
    if let Some(current) = read_wiring(runner, ipv6, selected, family.binary())?
        && active_set.is_none_or(|name| current.sets.iter().any(|set| set != name))
    {
        wiring.push(current);
    }
    Ok(wiring)
}

pub(crate) fn legacy_sets(
    family: FirewallFamily,
    binary: &str,
    listing: &str,
) -> Result<Option<BTreeSet<String>>, String> {
    if !listing.lines().any(|line| line.starts_with("-P INPUT ")) {
        return Err(format!(
            "{binary} returned a filter listing without an INPUT policy"
        ));
    }
    check_managed_references(family, listing).map_err(|err| err.to_string())?;
    let mut owned = false;
    let mut sets = BTreeSet::new();
    for line in listing.lines() {
        if matches!(
            line.strip_prefix("-N "),
            Some(KIDOBO_CHAIN_NAME | KIDOBO_STAGING_CHAIN_NAME)
        ) {
            owned = true;
        }
        if let Some(rule) = rule_body(line, KIDOBO_CHAIN_NAME) {
            let legacy_return = matches!(
                rule,
                "-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
                    | "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
            );
            if matches_reply_exemption(rule) || legacy_return {
                continue;
            }
            match managed_block_rule(family, rule) {
                Some((set, _)) if valid_set_name(set) => {
                    sets.insert(set.to_owned());
                }
                _ => return Err(format!("unrecognized legacy Kidobo rule: {line}")),
            }
        }
        if rule_body(line, KIDOBO_STAGING_CHAIN_NAME).is_some_and(|rule| rule != "-j kidobo-input")
        {
            return Err(format!("unrecognized legacy Kidobo staging rule: {line}"));
        }
    }
    if !owned && (!sets.is_empty() || listing.lines().any(is_supported_managed_reference)) {
        return Err(format!(
            "{binary} returned Kidobo rules without a chain declaration"
        ));
    }
    Ok(owned.then_some(sets))
}

fn observe<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
    sync: Option<&EnforcementPlan>,
) -> Result<Receipt, String> {
    let mut receipt = read_receipt(&receipt_path(input)?)?;
    if desired == FirewallBackend::Nftables || receipt.native {
        receipt.merge(discover_legacy(runner, input)?)?;
    } else {
        for ipv6 in [false, true] {
            if ipv6 && sync.is_some_and(|plan| !plan.enable_ipv6) {
                // Routine disabled-family cleanup is best effort after activation.
                continue;
            }
            let active = sync.filter(|_| !receipt.has_family(ipv6)).map(|plan| {
                if ipv6 {
                    plan.ipv6.set_name.as_str()
                } else {
                    plan.ipv4.set_name.as_str()
                }
            });
            receipt.merge(discover_iptables_family(runner, input, ipv6, active)?)?;
        }
    }
    Ok(receipt)
}

fn verify_cleanup_tools<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    receipt: &Receipt,
    desired: FirewallBackend,
    defer_ipv6: bool,
) -> Result<(), String> {
    if desired == FirewallBackend::Iptables && receipt.native {
        checked(
            FirewallCommandRunner::run(runner, "nft", &["--version"]),
            "cleanup requires nft",
        )?;
    }
    for wiring in &receipt.legacy {
        if wiring.ipv6 && defer_ipv6 {
            continue;
        }
        let binary = wiring.cleanup_binary(
            runner,
            receipt.native || desired == FirewallBackend::Nftables,
        )?;
        checked(FirewallCommandRunner::run(runner, binary, &["-V"]), binary)?;
    }
    if !receipt.created_sets.is_empty()
        || receipt.legacy.iter().any(|wiring| !wiring.sets.is_empty())
    {
        checked(
            IpsetCommandRunner::run(runner, "ipset", &["version"]),
            "cleanup requires ipset",
        )?;
    }
    Ok(())
}

pub(crate) fn prepare_flush<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
    mode: CleanupMode,
) -> Result<(), String> {
    let mut receipt = observe(runner, input, desired, None)?;
    verify_cleanup_tools(runner, &receipt, desired, false)?;
    if mode == CleanupMode::Execute && !receipt.legacy.is_empty() {
        receipt.mark_pending(receipt.native || desired == FirewallBackend::Nftables);
        store_receipt(&receipt_path(input)?, &receipt)?;
    }
    Ok(())
}

pub(crate) fn prepare<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    plan: &EnforcementPlan,
) -> Result<bool, String> {
    let desired = plan.backend;
    let mut receipt = observe(runner, input, desired, Some(plan))?;
    let defer_ipv6 = desired == FirewallBackend::Iptables && !receipt.native && !plan.enable_ipv6;
    verify_cleanup_tools(runner, &receipt, desired, defer_ipv6)?;
    let switching = match desired {
        FirewallBackend::Iptables => {
            receipt.native
                || receipt.has_family(false)
                || (plan.enable_ipv6 && receipt.has_family(true))
        }
        FirewallBackend::Nftables => receipt.pending || !receipt.legacy.is_empty(),
    };
    if switching && desired == FirewallBackend::Iptables {
        for (ipv6, spec) in [(false, &plan.ipv4), (true, &plan.ipv6)] {
            if (ipv6 && !plan.enable_ipv6) || !receipt.legacy.iter().any(|w| w.ipv6 == ipv6) {
                continue;
            }
            let selected = selected_variant(runner, family(ipv6))?;
            if let Some(wiring) = receipt
                .legacy
                .iter_mut()
                .find(|w| w.ipv6 == ipv6 && w.backend == selected)
                && !wiring.sets.contains(&spec.set_name)
            {
                wiring.replacement = Some(spec.set_name.clone());
            }
        }
    }
    let native = receipt.native || desired == FirewallBackend::Nftables;
    if receipt.native != native || switching {
        if switching {
            receipt.mark_pending(native);
        } else {
            receipt.native = native;
        }
        store_receipt(&receipt_path(input)?, &receipt)?;
    }
    Ok(switching)
}

/// Record a destination only after the kernel accepted an exclusive creation.
pub(crate) fn record_created_set(
    runner: &dyn IpsetCommandRunner,
    input: &PathResolutionInput,
    spec: &ManagedSetSpec,
) -> Result<(), String> {
    let save = || {
        let path = receipt_path(input)?;
        let mut receipt = read_receipt(&path)?;
        if !receipt.pending {
            return Err("missing pending firewall backend state".to_owned());
        }
        let ipv6 = spec.family == AddressFamily::Ipv6;
        if let Some(existing) = receipt
            .created_sets
            .iter()
            .find(|set| set.name == spec.set_name)
        {
            if existing.ipv6 != ipv6 || existing.set_type != spec.set_type {
                return Err(format!(
                    "ipset type or family changed for {}",
                    spec.set_name
                ));
            }
            return Ok(());
        }
        receipt.created_sets.push(CreatedSet {
            name: spec.set_name.clone(),
            set_type: spec.set_type.clone(),
            ipv6,
        });
        receipt.mark_pending(receipt.native);
        store_receipt(&path, &receipt)
    };
    save().map_err(|error| {
        match destroy_managed_ipset(runner, &spec.set_name, &spec.set_type, spec.family) {
            Ok(()) => error,
            Err(cleanup) => format!(
                "{error}; could not remove newly created ipset {}: {cleanup}",
                spec.set_name
            ),
        }
    })
}

fn selected_variant(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
) -> Result<LegacyBackend, String> {
    let binary = family.binary();
    let version = checked(runner.run(binary, &["-V"]), binary)?;
    LegacyBackend::from_version(binary, &version.stdout)
}

fn remove_recorded_wiring<R: FirewallCommandRunner>(
    runner: &R,
    receipt: &Receipt,
    ipv6: bool,
    keep: Option<LegacyBackend>,
    configured: Option<&ManagedSetSpec>,
) -> Result<Vec<CleanupSet>, String> {
    let mut sets = receipt
        .created_sets
        .iter()
        .filter(|set| set.ipv6 == ipv6)
        .map(|set| (set.name.clone(), set.set_type.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut failures = Vec::new();
    for wiring in receipt.legacy.iter().filter(|wiring| wiring.ipv6 == ipv6) {
        for name in &wiring.sets {
            // Exclusive creation records take precedence. For a still-configured
            // set retain the same type check as ordinary iptables cleanup.
            sets.entry(name.clone()).or_insert_with(|| {
                configured
                    .filter(|spec| spec.set_name == *name)
                    .map_or_else(
                        || DEFAULT_IPSET_TYPE.to_owned(),
                        |spec| spec.set_type.clone(),
                    )
            });
        }
        if Some(wiring.backend) != keep {
            let binary = if keep.is_some() {
                // The alias is the verified destination and must never be torn down.
                wiring.backend.program(wiring.family())
            } else {
                wiring.cleanup_binary(runner, receipt.native)?
            };
            if let Err(error) = remove_legacy_wiring(&LegacyRunner { runner, binary }, wiring) {
                failures.push(error);
            }
        }
    }
    if failures.is_empty() {
        Ok(sets
            .into_iter()
            .map(|(set_name, set_type)| CleanupSet {
                set_name,
                set_type,
                family: address_family(ipv6),
            })
            .collect())
    } else {
        Err(failures.join("; "))
    }
}

fn remove_legacy_wiring<R: FirewallCommandRunner>(
    runner: &LegacyRunner<'_, R>,
    wiring: &LegacyWiring,
) -> Result<(), String> {
    let family = wiring.family();
    let binary = runner.binary;
    if let Some(current) = read_wiring(runner, wiring.ipv6, wiring.backend, binary)? {
        wiring.verify_references(&current.sets)?;
        cleanup_firewall_wiring(runner, family).map_err(|err| err.to_string())?;
        if read_wiring(runner, wiring.ipv6, wiring.backend, binary)?.is_some() {
            return Err(format!("Kidobo wiring remains in {binary} after cleanup"));
        }
    }
    Ok(())
}

/// Completes only the handoff prepared before activation, after both families verify.
pub(crate) fn finish_switch<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    plan: &EnforcementPlan,
) -> Result<(), String> {
    let path = receipt_path(input)?;
    let mut receipt = read_receipt(&path)?;
    if !receipt.pending {
        return Err("missing pending firewall backend state".to_owned());
    }
    let iptables = plan.backend == FirewallBackend::Iptables;
    let selected = |ipv6: bool| {
        if iptables
            && (!ipv6 || plan.enable_ipv6)
            && receipt.legacy.iter().any(|wiring| wiring.ipv6 == ipv6)
        {
            selected_variant(runner, family(ipv6)).map(Some)
        } else {
            Ok(None)
        }
    };
    // Identify both destinations before tearing down either family's previous wiring.
    let variants = [(false, selected(false)?), (true, selected(true)?)];
    let defer_ipv6 = iptables && !receipt.native && !plan.enable_ipv6;
    let mut failures = Vec::new();
    for (ipv6, keep) in variants {
        if ipv6 && defer_ipv6 {
            continue;
        }
        let family = address_family(ipv6);
        if iptables
            && receipt.native
            && let Err(error) = nftables::remove(
                |args| IpsetCommandRunner::run_os(runner, "nft", args),
                family,
            )
        {
            failures.push(error.to_string());
        }
        match remove_recorded_wiring(runner, &receipt, ipv6, keep, None) {
            Ok(sets) => {
                for set in sets {
                    if iptables
                        && (set.set_name == plan.ipv4.set_name
                            || (plan.enable_ipv6 && set.set_name == plan.ipv6.set_name))
                    {
                        continue;
                    }
                    if let Err(error) =
                        destroy_managed_ipset(runner, &set.set_name, &set.set_type, set.family)
                    {
                        failures.push(error);
                    }
                }
            }
            Err(error) => failures.push(error),
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("; "));
    }
    if defer_ipv6 && receipt.has_family(true) {
        receipt.legacy.retain(|w| w.ipv6);
        receipt.created_sets.retain(|set| set.ipv6);
        return store_receipt(&path, &receipt);
    }
    store_receipt(
        &path,
        &Receipt {
            native: !iptables,
            ..Receipt::default()
        },
    )
}

/// Runs after enabled-family activation. A failed cleanup must retain old names
/// for retry, but must not prevent a later IPv4-only sync from refreshing IPv4.
pub(crate) fn cleanup_disabled_variants<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    plan: &EnforcementPlan,
) -> Result<bool, String> {
    let path = receipt_path(input)?;
    let mut receipt = read_receipt(&path)?;
    if receipt.native || receipt.has_family(false) {
        return Err("enabled firewall migration is still pending".to_owned());
    }
    receipt.merge(discover_iptables_family(runner, input, true, None)?)?;
    if !receipt.has_family(true) {
        return Ok(false);
    }
    receipt.mark_pending(false);
    store_receipt(&path, &receipt)?;
    for set in remove_recorded_wiring(runner, &receipt, true, None, Some(&plan.ipv6))? {
        if set.set_name == plan.ipv4.set_name {
            return Err("disabled IPv6 set name matches the IPv4 set".to_owned());
        }
        destroy_managed_ipset(runner, &set.set_name, &set.set_type, set.family)?;
    }
    clear_after_flush(input)?;
    Ok(true)
}

/// Remove all verified wiring for a full flush, retaining set identities on failure.
pub(crate) fn flush_family<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: Option<&PathResolutionInput>,
    desired: FirewallBackend,
    ipv6: bool,
    configured_set: Option<&ManagedSetSpec>,
) -> Result<Vec<CleanupSet>, String> {
    let receipt = match input {
        Some(input) => read_receipt(&receipt_path(input)?)?,
        None => Receipt::default(),
    };
    if desired == FirewallBackend::Iptables && !receipt.native {
        if receipt.has_family(ipv6) {
            return remove_recorded_wiring(runner, &receipt, ipv6, None, configured_set);
        }
        cleanup_firewall_wiring(runner, family(ipv6))
            .map_err(|error| format!("firewall cleanup failed for {:?}: {error}", family(ipv6)))?;
        return Ok(configured_set.into_iter().map(CleanupSet::from).collect());
    }

    // Discovery covered both explicit variants. An unreferenced destination name
    // in a new configuration is not evidence that this switch created a set.
    let native = nftables::remove(
        |args| IpsetCommandRunner::run_os(runner, "nft", args),
        address_family(ipv6),
    )
    .map_err(|error| {
        format!(
            "native firewall cleanup failed for {:?}: {error}",
            address_family(ipv6)
        )
    });
    let recorded = remove_recorded_wiring(runner, &receipt, ipv6, None, None);
    match (native, recorded) {
        (Ok(()), result) => result,
        (Err(error), Ok(_)) => Err(error),
        (Err(error), Err(other)) => Err(format!("{error}; {other}")),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::ffi::OsStr;

    use super::*;
    use crate::command_runner::ProcessStatus;

    fn plan(backend: FirewallBackend) -> EnforcementPlan {
        let mut config = kidobo_core::config::Config::from_toml_str("[ipset]\nset_name='kidobo'")
            .expect("config");
        config.firewall.backend = backend;
        EnforcementPlan::from_config(&config)
    }

    const LEGACY: &str = "-P INPUT ACCEPT\n-N kidobo-input\n-A INPUT -j kidobo-input\n\
        -A kidobo-input -m set --match-set original-name src -j DROP\n";

    fn output(stdout: &str) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    fn absent(stderr: &str) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: stderr.to_owned(),
        }
    }

    fn fixture_input(temp: &tempfile::TempDir) -> PathResolutionInput {
        PathResolutionInput {
            explicit_config_path: None,
            temp_dir: temp.path().to_owned(),
            env: [(crate::path::ENV_KIDOBO_TEST_SANDBOX.into(), "1".into())].into(),
        }
    }

    #[derive(Default)]
    struct Kernel {
        legacy_chain: Cell<bool>,
        legacy_jump: Cell<bool>,
        fail_destroy_once: Cell<bool>,
        nft_fail_ipv4: Cell<bool>,
        nft_family_reads: RefCell<Vec<String>>,
    }

    impl FirewallCommandRunner for Kernel {
        fn run(
            &self,
            binary: &str,
            arguments: &[&str],
        ) -> Result<CommandResult, CommandRunnerError> {
            match (binary, arguments) {
                ("iptables-nft" | "nft", ["-V" | "--version"]) => Ok(output("tool version")),
                ("iptables-nft", ["-w", "5", "-S"]) => Ok(output(if self.legacy_chain.get() {
                    LEGACY
                } else {
                    "-P INPUT ACCEPT\n"
                })),
                ("iptables-nft", ["-w", "5", "-S", "INPUT"]) => {
                    Ok(output(if self.legacy_jump.get() {
                        "-P INPUT ACCEPT\n-A INPUT -j kidobo-input\n"
                    } else {
                        "-P INPUT ACCEPT\n"
                    }))
                }
                ("iptables-nft", ["-w", "5", "-D", "INPUT", "-j", "kidobo-input"]) => {
                    self.legacy_jump.set(false);
                    Ok(output(""))
                }
                ("iptables-nft", ["-w", "5", "-X", "kidobo-input"]) => {
                    self.legacy_chain.set(false);
                    Ok(output(""))
                }
                (
                    "iptables-nft",
                    ["-w", "5", "-F", _] | ["-w", "5", "-X", "kidobo-input-stage"],
                ) => Ok(output("")),
                _ => panic!("unexpected {binary}: {arguments:?}"),
            }
        }
    }

    impl IpsetCommandRunner for Kernel {
        fn run_os(
            &self,
            binary: &str,
            arguments: &[&OsStr],
        ) -> Result<CommandResult, CommandRunnerError> {
            let arguments = arguments
                .iter()
                .map(|arg| arg.to_str().expect("UTF-8 command"))
                .collect::<Vec<_>>();
            match (binary, arguments.as_slice()) {
                ("nft", ["-j", "list", "chains", family]) => {
                    Ok(output(if *family == "ip" && self.legacy_chain.get() {
                        r#"{"nftables":[{"chain":{"family":"ip","table":"filter","name":"kidobo-input"}}]}"#
                    } else {
                        r#"{"nftables":[]}"#
                    }))
                }
                ("nft", ["-j", "-t", "-s", "-a", "list", "table", family, "kidobo"]) => {
                    self.nft_family_reads
                        .borrow_mut()
                        .push((*family).to_owned());
                    if *family == "ip" && self.nft_fail_ipv4.get() {
                        return Ok(CommandResult {
                            status: ProcessStatus::Exited(2),
                            ..absent("Error: permission denied")
                        });
                    }
                    Ok(absent(
                        "Error: Could not process rule: No such file or directory",
                    ))
                }
                ("nft", ["-j", "list", "tables", _]) => Ok(output(r#"{"nftables":[]}"#)),
                ("ipset", ["version"]) => Ok(output("ipset")),
                ("ipset", ["list", "original-name", "-terse"]) => Ok(output(
                    "Name: original-name\nType: hash:net\nHeader: family inet\n",
                )),
                ("ipset", ["destroy", "original-name"]) => {
                    Ok(if self.fail_destroy_once.replace(false) {
                        absent("set is busy")
                    } else {
                        output("")
                    })
                }
                _ => panic!("unexpected {binary}: {arguments:?}"),
            }
        }
    }

    #[test]
    fn invalid_receipts_stop_switch_and_cleanup_without_changing_state() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let path = receipt_path(&input).expect("receipt path");
        let kernel = Kernel::default();
        kernel.legacy_chain.set(true);
        kernel.legacy_jump.set(true);

        let binding = |name: &str| LegacyWiring {
            backend: LegacyBackend::Nft,
            ipv6: false,
            sets: BTreeSet::from([name.to_owned()]),
            replacement: None,
        };
        for (native, pending, legacy) in [
            (false, true, vec![]),
            (true, false, vec![binding("original-name")]),
            (true, true, vec![binding("original-name"), binding("other")]),
            (true, true, vec![binding("")]),
            (true, true, vec![binding("-invalid")]),
            (true, true, vec![binding("invalid/name")]),
            (true, true, vec![binding(&"x".repeat(32))]),
        ] {
            let receipt = Receipt {
                native,
                pending,
                legacy,
                ..Receipt::default()
            };
            store_receipt(&path, &receipt).expect("seed private receipt");
            let bytes = limited_io::read_bytes_with_limit(&path, RECEIPT_LIMIT).expect("receipt");
            for error in [
                prepare(&kernel, &input, &plan(FirewallBackend::Nftables))
                    .expect_err("unsafe switch"),
                prepare_flush(
                    &kernel,
                    &input,
                    FirewallBackend::Nftables,
                    CleanupMode::Preflight,
                )
                .expect_err("unsafe flush"),
            ] {
                assert!(
                    error.contains("invalid firewall backend state"),
                    "{receipt:?}: {error}"
                );
            }
            assert_eq!(
                limited_io::read_bytes_with_limit(&path, RECEIPT_LIMIT).expect("preserved receipt"),
                bytes
            );
            assert!(kernel.legacy_jump.get() && kernel.legacy_chain.get());
        }
    }

    #[test]
    fn failed_created_set_receipt_write_attempts_verified_cleanup() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        let native = plan(FirewallBackend::Nftables);
        let mut rollback = plan(FirewallBackend::Iptables);
        rollback.ipv4.set_name = "original-name".to_owned();
        prepare(&kernel, &input, &native).expect("native");
        prepare(&kernel, &input, &rollback).expect("pending rollback");
        kernel.fail_destroy_once.set(true);
        let error = crate::limited_io::directory_sync_test::fail_once_at(
            temp.path(),
            io::Error::other("receipt sync failed"),
            || record_created_set(&kernel, &input, &rollback.ipv4),
        )
        .expect_err("receipt sync must be confirmed");
        assert!(
            error.contains("receipt sync failed") && error.contains("set is busy"),
            "{error}"
        );
        assert!(pending(&input, native.backend).expect("retained retry state"));
        prepare(&kernel, &input, &native).expect("retry native");
        finish_switch(&kernel, &input, &native).expect("retry tracked cleanup");
    }

    #[test]
    fn invalid_set_ownership_receipts_prevent_cleanup() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let path = receipt_path(&input).expect("path");
        let kernel = Kernel::default();
        for (version, pending, names) in [
            (2, true, vec!["unknown"]),
            (3, false, vec!["already-completed"]),
            (3, true, vec!["-unsafe"]),
            (3, true, vec!["duplicate", "duplicate"]),
            (3, true, vec![]),
        ] {
            let receipt = Receipt {
                version,
                native: true,
                pending,
                created_sets: names
                    .into_iter()
                    .map(|name| CreatedSet {
                        name: name.into(),
                        set_type: DEFAULT_IPSET_TYPE.to_owned(),
                        ipv6: false,
                    })
                    .collect(),
                ..Receipt::default()
            };
            store_receipt(&path, &receipt).expect("seed receipt");
            let error = prepare_flush(
                &kernel,
                &input,
                FirewallBackend::Nftables,
                CleanupMode::Execute,
            )
            .expect_err("invalid ownership must stop cleanup");
            assert!(error.contains("invalid firewall backend state"), "{error}");
        }
        assert!(kernel.nft_family_reads.borrow().is_empty());
    }

    #[test]
    fn pending_receipt_can_track_both_families_on_both_legacy_backends() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let mut receipt = Receipt {
            native: true,
            pending: true,
            ..Receipt::default()
        };
        for backend in [LegacyBackend::Xtables, LegacyBackend::Nft] {
            for ipv6 in [false, true] {
                receipt.legacy.push(LegacyWiring {
                    backend,
                    ipv6,
                    sets: BTreeSet::from(["x".repeat(31)]),
                    replacement: None,
                });
            }
        }
        let path = receipt_path(&input).expect("receipt path");
        store_receipt(&path, &receipt).expect("seed private receipt");
        assert_eq!(
            read_receipt(&path).expect("four distinct bindings"),
            receipt
        );
    }

    #[test]
    fn restored_rules_are_rediscovered_even_with_a_completed_receipt() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        assert!(!prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("fresh native"));
        kernel.legacy_chain.set(true);
        kernel.legacy_jump.set(true);
        assert!(
            prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("restored wiring")
        );
        assert!(pending(&input, FirewallBackend::Nftables).expect("pending"));
        assert!(
            kernel.legacy_jump.get(),
            "keep old wiring until verification"
        );
        finish_switch(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("cleanup");
        assert!(!kernel.legacy_jump.get() && !kernel.legacy_chain.get());
    }

    #[test]
    fn migration_retains_discovered_set_identity_after_its_chain_is_removed() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        kernel.legacy_chain.set(true);
        kernel.legacy_jump.set(true);
        kernel.fail_destroy_once.set(true);
        assert!(prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("prepare"));
        assert!(kernel.legacy_jump.get());
        let failure = finish_switch(&kernel, &input, &plan(FirewallBackend::Nftables))
            .expect_err("busy old set");
        assert!(failure.contains("original-name"));
        assert!(!kernel.legacy_chain.get());
        assert!(pending(&input, FirewallBackend::Nftables).expect("pending receipt"));
        assert!(prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("retry"));
        finish_switch(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("finish cleanup");
        let path = receipt_path(&input).expect("receipt path");
        let receipt = read_receipt(&path).expect("completed receipt");
        assert!(receipt.native);
        assert!(!receipt.pending);
        assert!(!pending(&input, FirewallBackend::Nftables).expect("complete"));
    }

    #[test]
    fn retry_rejects_changed_set_references_before_activation_or_flush() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        kernel.legacy_chain.set(true);
        kernel.legacy_jump.set(true);
        let path = receipt_path(&input).expect("receipt path");
        let saved = Receipt {
            native: true,
            pending: true,
            legacy: vec![LegacyWiring {
                backend: LegacyBackend::Nft,
                ipv6: false,
                sets: BTreeSet::from(["previous-name".to_owned()]),
                replacement: None,
            }],
            ..Receipt::default()
        };
        store_receipt(&path, &saved).expect("previous switch");
        for error in [
            prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect_err("unsafe switch"),
            prepare_flush(
                &kernel,
                &input,
                FirewallBackend::Nftables,
                CleanupMode::Preflight,
            )
            .expect_err("unsafe flush"),
        ] {
            assert!(error.contains("set references changed"), "{error}");
            assert_eq!(read_receipt(&path).expect("preserved receipt"), saved);
            assert!(kernel.legacy_jump.get() && kernel.legacy_chain.get());
        }
    }

    #[test]
    fn rollback_attempts_both_native_families_after_an_error() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        assert!(!prepare(&kernel, &input, &plan(FirewallBackend::Nftables)).expect("fresh native"));
        assert!(prepare(&kernel, &input, &plan(FirewallBackend::Iptables)).expect("rollback"));
        kernel.nft_fail_ipv4.set(true);
        finish_switch(&kernel, &input, &plan(FirewallBackend::Iptables))
            .expect_err("IPv4 cleanup failure");
        assert_eq!(*kernel.nft_family_reads.borrow(), ["ip", "ip6"]);
        assert!(pending(&input, FirewallBackend::Iptables).expect("preserved receipt"));
        kernel.nft_fail_ipv4.set(false);
        finish_switch(&kernel, &input, &plan(FirewallBackend::Iptables)).expect("finish rollback");
        assert!(!pending(&input, FirewallBackend::Iptables).expect("complete"));
    }
}
