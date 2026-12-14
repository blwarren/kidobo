//! Discovery and retry-safe cleanup for switching firewall backends.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use kidobo_app::paths::PathResolutionInput;
use kidobo_core::AddressFamily;
use kidobo_core::config::{FirewallBackend, IPSET_NAME_MAX_LEN};
use serde::{Deserialize, Serialize};

use crate::command_runner::{CommandResult, CommandRunnerError};
use crate::ipset::{IpsetCommandRunner, destroy_managed_ipset};
use crate::iptables::{
    FirewallCommandRunner, FirewallFamily, KIDOBO_CHAIN_NAME, KIDOBO_STAGING_CHAIN_NAME,
    check_managed_references, cleanup_firewall_wiring, managed_block_rule, matches_reply_exemption,
    rule_body,
};
use crate::{limited_io, lock, nftables, path};

const RECEIPT_LIMIT: usize = 64 * 1024;
const RECEIPT_VERSION: u8 = 2;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum LegacyBackend {
    Xtables,
    Nft,
}

impl LegacyBackend {
    fn program(self, family: FirewallFamily) -> &'static str {
        match (self, family) {
            (Self::Xtables, FirewallFamily::Ipv4) => "iptables-legacy",
            (Self::Xtables, FirewallFamily::Ipv6) => "ip6tables-legacy",
            (Self::Nft, FirewallFamily::Ipv4) => "iptables-nft",
            (Self::Nft, FirewallFamily::Ipv6) => "ip6tables-nft",
        }
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyWiring {
    backend: LegacyBackend,
    ipv6: bool,
    sets: BTreeSet<String>,
}

impl LegacyWiring {
    fn family(&self) -> FirewallFamily {
        family(self.ipv6)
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
struct Receipt {
    version: u8,
    native: bool,
    pending: bool,
    legacy: Vec<LegacyWiring>,
}

impl Default for Receipt {
    fn default() -> Self {
        Self {
            version: RECEIPT_VERSION,
            native: false,
            pending: false,
            legacy: Vec::new(),
        }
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
    if receipt.version != RECEIPT_VERSION
        || (receipt.pending && !receipt.native)
        || (!receipt.pending && !receipt.legacy.is_empty())
        || receipt.legacy.len() > 4
        || receipt
            .legacy
            .iter()
            .any(|wiring| !bindings.insert((wiring.backend, wiring.ipv6)))
        || receipt
            .legacy
            .iter()
            .flat_map(|wiring| &wiring.sets)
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

/// Reports whether discovery has already completed for native enforcement in this namespace.
///
/// # Errors
///
/// Returns a diagnostic if the receipt cannot be read or validated.
pub fn native_active(input: &PathResolutionInput) -> Result<bool, String> {
    let receipt = read_receipt(&receipt_path(input)?)?;
    Ok(receipt.native && !receipt.pending)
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
            let family = family(ipv6);
            let binary = backend.program(family);
            let listing = checked(
                FirewallCommandRunner::run(runner, binary, &["-w", "5", "-S"]),
                binary,
            )?;
            if let Some(sets) = legacy_sets(family, &listing.stdout)? {
                discovered.push(LegacyWiring {
                    backend,
                    ipv6,
                    sets,
                });
            }
        }
    }
    Ok(discovered)
}

fn legacy_sets(family: FirewallFamily, listing: &str) -> Result<Option<BTreeSet<String>>, String> {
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
    Ok(owned.then_some(sets))
}

fn observe<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
) -> Result<Receipt, String> {
    let mut receipt = read_receipt(&receipt_path(input)?)?;
    if desired == FirewallBackend::Nftables && (!receipt.native || receipt.pending) {
        // Preserve the identities of busy sets even after their chains have been removed.
        for found in discover_legacy(runner, input)? {
            if let Some(saved) = receipt
                .legacy
                .iter()
                .find(|saved| saved.backend == found.backend && saved.ipv6 == found.ipv6)
            {
                saved.verify_references(&found.sets)?;
            } else {
                receipt.legacy.push(found);
            }
        }
    }
    Ok(receipt)
}

fn verify_cleanup_tools<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    receipt: &Receipt,
    desired: FirewallBackend,
) -> Result<(), String> {
    if desired == FirewallBackend::Iptables && receipt.native {
        checked(
            FirewallCommandRunner::run(runner, "nft", &["--version"]),
            "cleanup requires nft",
        )?;
    }
    if desired == FirewallBackend::Nftables && !receipt.legacy.is_empty() {
        for wiring in &receipt.legacy {
            let binary = wiring.backend.program(wiring.family());
            checked(FirewallCommandRunner::run(runner, binary, &["-V"]), binary)?;
        }
        if receipt.legacy.iter().any(|wiring| !wiring.sets.is_empty()) {
            checked(
                IpsetCommandRunner::run(runner, "ipset", &["version"]),
                "cleanup requires ipset",
            )?;
        }
    }
    Ok(())
}

/// Inspects the other backend's cleanup requirements without writing state.
///
/// # Errors
///
/// Returns an error when a previous backend cannot be safely inspected or cleaned up.
pub fn check_cleanup<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
) -> Result<(), String> {
    let receipt = observe(runner, input, desired)?;
    verify_cleanup_tools(runner, &receipt, desired)
}

pub(crate) fn prepare<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
) -> Result<bool, String> {
    let mut receipt = observe(runner, input, desired)?;
    verify_cleanup_tools(runner, &receipt, desired)?;
    let switching = match desired {
        FirewallBackend::Iptables => receipt.native,
        FirewallBackend::Nftables => receipt.pending || !receipt.legacy.is_empty(),
    };
    let native = receipt.native || desired == FirewallBackend::Nftables;
    if receipt.native != native || switching {
        receipt.pending = switching;
        receipt.native = native;
        store_receipt(&receipt_path(input)?, &receipt)?;
    }
    Ok(switching)
}

fn cleanup_legacy<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    receipt: &Receipt,
) -> Result<(), String> {
    let mut sets = BTreeSet::new();
    let mut failed_sets = BTreeSet::new();
    let mut failures = Vec::new();
    for wiring in &receipt.legacy {
        let family = wiring.family();
        let binary = wiring.backend.program(family);
        let legacy = LegacyRunner { runner, binary };
        match remove_legacy_wiring(&legacy, wiring) {
            Ok(()) => sets.extend(wiring.sets.iter().map(|name| (name, wiring.ipv6))),
            Err(err) => {
                failures.push(err);
                failed_sets.extend(&wiring.sets);
            }
        }
    }
    for (set, ipv6) in sets {
        if !failed_sets.contains(set)
            && let Err(err) = destroy_managed_ipset(runner, set, "hash:net", address_family(ipv6))
        {
            failures.push(err);
        }
    }
    if failures.is_empty() {
        Ok(())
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
    let listing = checked(runner.run(binary, &["-w", "5", "-S"]), binary)?;
    if let Some(current) = legacy_sets(family, &listing.stdout)? {
        wiring.verify_references(&current)?;
        cleanup_firewall_wiring(runner, family).map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Completes only the handoff prepared before activation, after both families verify.
pub(crate) fn finish_switch<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
) -> Result<(), String> {
    let path = receipt_path(input)?;
    let receipt = read_receipt(&path)?;
    if !receipt.pending {
        return Err("missing pending firewall backend state".to_owned());
    }
    remove_residue(runner, &receipt, desired)?;
    store_receipt(
        &path,
        &Receipt {
            native: desired == FirewallBackend::Nftables,
            ..Receipt::default()
        },
    )
}

/// Removes the other backend's artifacts during full flush, preserving retry state.
///
/// # Errors
///
/// Returns an error if any remaining artifact cannot be verified or removed.
pub fn cleanup_residue<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    input: &PathResolutionInput,
    desired: FirewallBackend,
) -> Result<(), String> {
    let mut receipt = observe(runner, input, desired)?;
    if desired == FirewallBackend::Nftables && !receipt.legacy.is_empty() {
        receipt.pending = true;
        receipt.native = true;
        store_receipt(&receipt_path(input)?, &receipt)?;
    }
    remove_residue(runner, &receipt, desired)
}

fn remove_residue<R: FirewallCommandRunner + IpsetCommandRunner>(
    runner: &R,
    receipt: &Receipt,
    desired: FirewallBackend,
) -> Result<(), String> {
    match desired {
        FirewallBackend::Nftables => cleanup_legacy(runner, receipt),
        FirewallBackend::Iptables if receipt.native => {
            let failures = [AddressFamily::Ipv4, AddressFamily::Ipv6]
                .into_iter()
                .filter_map(|family| {
                    nftables::remove(
                        |args| IpsetCommandRunner::run_os(runner, "nft", args),
                        family,
                    )
                    .err()
                })
                .map(|err| err.to_string())
                .collect::<Vec<_>>();
            if !failures.is_empty() {
                return Err(failures.join("; "));
            }
            Ok(())
        }
        FirewallBackend::Iptables => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::ffi::OsStr;

    use super::*;
    use crate::command_runner::ProcessStatus;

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
                prepare(&kernel, &input, FirewallBackend::Nftables).expect_err("unsafe switch"),
                check_cleanup(&kernel, &input, FirewallBackend::Nftables)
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
    fn migration_retains_discovered_set_identity_after_its_chain_is_removed() {
        let temp = tempfile::tempdir().expect("state directory");
        let input = fixture_input(&temp);
        let kernel = Kernel::default();
        kernel.legacy_chain.set(true);
        kernel.legacy_jump.set(true);
        kernel.fail_destroy_once.set(true);
        assert!(prepare(&kernel, &input, FirewallBackend::Nftables).expect("prepare"));
        assert!(kernel.legacy_jump.get());
        let failure =
            finish_switch(&kernel, &input, FirewallBackend::Nftables).expect_err("busy old set");
        assert!(failure.contains("original-name"));
        assert!(!kernel.legacy_chain.get());
        assert!(pending(&input, FirewallBackend::Nftables).expect("pending receipt"));
        assert!(prepare(&kernel, &input, FirewallBackend::Nftables).expect("retry"));
        finish_switch(&kernel, &input, FirewallBackend::Nftables).expect("finish cleanup");
        assert!(native_active(&input).expect("completed receipt"));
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
            }],
            ..Receipt::default()
        };
        store_receipt(&path, &saved).expect("previous switch");
        for error in [
            prepare(&kernel, &input, FirewallBackend::Nftables).expect_err("unsafe switch"),
            check_cleanup(&kernel, &input, FirewallBackend::Nftables).expect_err("unsafe flush"),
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
        assert!(!prepare(&kernel, &input, FirewallBackend::Nftables).expect("fresh native"));
        assert!(prepare(&kernel, &input, FirewallBackend::Iptables).expect("rollback"));
        kernel.nft_fail_ipv4.set(true);
        finish_switch(&kernel, &input, FirewallBackend::Iptables)
            .expect_err("IPv4 cleanup failure");
        assert_eq!(*kernel.nft_family_reads.borrow(), ["ip", "ip6"]);
        assert!(pending(&input, FirewallBackend::Iptables).expect("preserved receipt"));
        kernel.nft_fail_ipv4.set(false);
        finish_switch(&kernel, &input, FirewallBackend::Iptables).expect("finish rollback");
        assert!(!pending(&input, FirewallBackend::Iptables).expect("complete"));
    }
}
