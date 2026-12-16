//! Read-only health checks and machine-readable doctor report types.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kidobo_core::config::{AsnProvider, FirewallBackend};
use serde::Serialize;

use crate::AppError;
use crate::paths::{ConfigRequirement, PathResolutionInput, ResolvedPaths};
use crate::ports::{ConfigRepository, PathResolver};
use crate::temporary_bans::TemporaryBanReader;

/// Aggregate doctor result used by human and JSON renderers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DoctorOverall {
    /// Every required check succeeded or was intentionally skipped.
    #[serde(rename = "OK")]
    Ok,
    /// At least one required check failed.
    #[serde(rename = "FAIL")]
    Fail,
}

/// Stable status of one doctor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DoctorCheckStatus {
    /// Check succeeded.
    #[serde(rename = "OK")]
    Ok,
    /// Check failed.
    #[serde(rename = "FAIL")]
    Fail,
    /// Check was not applicable or could not safely be attempted.
    #[serde(rename = "SKIP")]
    Skip,
}

/// One named, operator-visible doctor check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    /// Stable machine-readable check name.
    pub name: String,
    /// Check status.
    pub status: DoctorCheckStatus,
    /// Human-readable evidence or failure detail.
    pub detail: String,
}

/// Complete deterministic doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// Aggregate status.
    pub overall: DoctorOverall,
    /// Ordered individual checks.
    pub checks: Vec<DoctorCheck>,
}

/// One provider's activity over a UTC reporting interval.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResolverTotals {
    /// Logical attempts to resolve an ASN.
    pub attempts: u64,
    /// HTTP requests or subprocess invocations, depending on the provider.
    pub requests: u64,
    /// Attempts without a usable result.
    pub failures: u64,
    /// Successful resolutions after an earlier provider failed.
    pub fallbacks: u64,
    /// Combined duration of all attempts, in milliseconds.
    pub elapsed_ms: u64,
}

impl ResolverTotals {
    fn describe(self, unit: &str) -> String {
        let average = self
            .elapsed_ms
            .checked_div(self.attempts)
            .map_or_else(|| "unavailable".to_string(), |ms| format!("{ms} ms"));
        format!(
            "{unit} {}, attempts {}, failures {}, fallbacks {}, mean latency {average}",
            self.requests, self.attempts, self.failures, self.fallbacks
        )
    }
}

/// Persisted ASN resolver activity, excluding read-only previews.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResolverUsage {
    /// Activity since midnight UTC.
    pub today: ResolverTotals,
    /// Activity over today and the preceding 29 UTC calendar days.
    pub last_30_days: ResolverTotals,
}

/// Readiness of the configured cache location without creating it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheReadiness {
    /// The cache path is already a directory.
    ExistingDirectory,
    /// The cache path is absent but has an existing writable-parent candidate.
    CreatableFromParent {
        /// Existing ancestor used for the readiness check.
        parent: PathBuf,
    },
}

/// Failure from a bounded, read-only external diagnostic probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    /// The command could not be executed.
    Execution {
        /// Execution diagnostic.
        reason: String,
    },
    /// The command ran but returned an unsuccessful status.
    Exit {
        /// Rendered exit status.
        status: String,
        /// Bounded standard-error diagnostic.
        stderr: String,
    },
}

/// Read-only operating-system probes used by the doctor workflow.
pub trait DoctorProbe {
    /// Finds an executable by name without running it.
    fn find_binary(&self, binary: &str) -> Option<PathBuf>;

    /// Returns whether a path exists without mutating it.
    ///
    /// # Errors
    ///
    /// Returns the filesystem failure when existence cannot be determined.
    fn path_exists(&self, path: &Path) -> std::io::Result<bool>;

    /// Returns whether a valid local blocklist exists, using sync's line and size rules.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, oversized, or malformed blocklists.
    fn validate_existing_blocklist(&self, path: &Path) -> std::io::Result<bool>;

    /// Reads local usage history without creating or refreshing it.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable or malformed statistics.
    fn asn_usage(&self, cache_dir: &Path) -> std::io::Result<BTreeMap<AsnProvider, ResolverUsage>>;

    /// Inspects whether a cache directory exists or could plausibly be created.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic when the relevant filesystem metadata cannot be inspected.
    fn cache_readiness(
        &self,
        path: &Path,
    ) -> Result<CacheReadiness, Box<dyn std::error::Error + Send + Sync>>;

    /// Runs one bounded, read-only privileged probe.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeFailure`] when the command cannot execute or exits unsuccessfully.
    fn run_sudo_probe(&self, command: &str, args: &[&str]) -> Result<(), ProbeFailure>;
}

/// Ports required by the read-only doctor workflow.
pub struct DoctorDependencies<'a> {
    /// Cooperative cancellation outside a started mutation.
    pub cancellation: &'a dyn crate::ports::Cancellation,
    /// Runtime path resolver.
    pub paths: &'a dyn PathResolver,
    /// Validated configuration repository.
    pub configs: &'a dyn ConfigRepository,
    /// Optional temporary-ban file repository.
    pub temporary_bans: &'a dyn TemporaryBanReader,
    /// Read-only host probe adapter.
    pub probes: &'a dyn DoctorProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6Mode {
    Enabled,
    Disabled,
    Unknown,
}

/// Runs all applicable read-only checks and returns a deterministic report.
///
/// Individual failures are represented in the report rather than returned as workflow errors.
///
/// # Errors
///
/// Returns [`AppError::Interrupted`] when cancellation is observed between checks.
pub fn execute(
    request: &PathResolutionInput,
    dependencies: &DoctorDependencies<'_>,
) -> Result<DoctorReport, AppError> {
    dependencies.cancellation.check()?;
    let mut checks = Vec::new();
    let paths_result = dependencies
        .paths
        .resolve(request, ConfigRequirement::Required);
    let (backend, ipv6_mode, providers) = match &paths_result {
        Ok(paths) => match dependencies.configs.load(&paths.config_file) {
            Ok(config) => {
                checks.push(ok_check(
                    "config_parse",
                    format!("config parsed: {}", paths.config_file.display()),
                ));
                let ipv6_mode = if config.ipset.enable_ipv6 {
                    Ipv6Mode::Enabled
                } else {
                    Ipv6Mode::Disabled
                };
                (config.firewall.backend, ipv6_mode, config.asn.providers)
            }
            Err(error) => {
                checks.push(fail_check(
                    "config_parse",
                    format!("failed to parse {}: {error}", paths.config_file.display()),
                ));
                (FirewallBackend::Iptables, Ipv6Mode::Unknown, Vec::new())
            }
        },
        Err(error) => {
            checks.push(fail_check("config_parse", error.to_string()));
            (FirewallBackend::Iptables, Ipv6Mode::Unknown, Vec::new())
        }
    };

    let mut available = BTreeMap::new();
    let firewall_binaries: &[(&str, &str)] = match backend {
        FirewallBackend::Iptables => &[("binary_ipset", "ipset"), ("binary_iptables", "iptables")],
        FirewallBackend::Nftables => &[("binary_nft", "nft")],
    };
    dependencies.cancellation.check()?;
    available.insert(
        "sudo",
        push_binary_check(&mut checks, dependencies.probes, "binary_sudo", "sudo"),
    );
    dependencies.cancellation.check()?;
    checks.push(bgpq4_check(dependencies.probes, &providers));
    for &(check_name, binary) in firewall_binaries {
        dependencies.cancellation.check()?;
        available.insert(
            binary,
            push_binary_check(&mut checks, dependencies.probes, check_name, binary),
        );
    }
    if backend == FirewallBackend::Iptables {
        let ip6_available = if let Some(reason) = ipv6_skip_reason(ipv6_mode) {
            checks.push(skip_check("binary_ip6tables", reason));
            false
        } else {
            push_binary_check(
                &mut checks,
                dependencies.probes,
                "binary_ip6tables",
                "ip6tables",
            )
        };
        available.insert("ip6tables", ip6_available);
    }

    push_path_checks(
        &mut checks,
        &paths_result,
        dependencies.probes,
        dependencies.temporary_bans,
    );
    if let Ok(paths) = &paths_result {
        dependencies.cancellation.check()?;
        push_usage_checks(
            &mut checks,
            dependencies.probes,
            &paths.cache_dir.join("asn"),
        );
    }
    dependencies.cancellation.check()?;
    match backend {
        FirewallBackend::Iptables => push_iptables_sudo_checks(
            &mut checks,
            ipv6_mode,
            &available,
            dependencies.probes,
            dependencies.cancellation,
        )?,
        FirewallBackend::Nftables => checks.push(sudo_check(
            "sudo_probe_nft",
            "nft",
            &["-j", "list", "tables"],
            &available,
            dependencies.probes,
        )),
    }
    dependencies.cancellation.check()?;
    Ok(DoctorReport::from_checks(checks))
}

fn bgpq4_check(probe: &dyn DoctorProbe, providers: &[AsnProvider]) -> DoctorCheck {
    let name = "binary_bgpq4";
    if providers.is_empty() {
        return skip_check(name, "configuration unavailable");
    }
    if !providers.contains(&AsnProvider::Bgpq4) {
        return skip_check(name, "bgpq4 is disabled in asn.providers");
    }
    if let Some(path) = probe.find_binary("bgpq4") {
        ok_check(name, format!("found on PATH: {}", path.display()))
    } else if providers.contains(&AsnProvider::Ripe) {
        skip_check(name, "bgpq4 is missing from PATH. RIPE is also configured.")
    } else {
        fail_check(
            name,
            "bgpq4 is missing from PATH and is the only configured ASN provider".to_string(),
        )
    }
}

fn push_usage_checks(checks: &mut Vec<DoctorCheck>, probe: &dyn DoctorProbe, cache_dir: &Path) {
    match probe.asn_usage(cache_dir) {
        Ok(usage) if usage.is_empty() => checks.push(skip_check(
            "asn_usage_history",
            "No resolver activity recorded in the last 30 days",
        )),
        Ok(usage) => {
            for (provider, history) in usage {
                let (name, unit) = match provider {
                    AsnProvider::Ripe => ("asn_usage_ripe", "HTTP requests"),
                    AsnProvider::Bgpq4 => ("asn_usage_bgpq4", "subprocesses"),
                };
                checks.push(ok_check(
                    name,
                    format!(
                        "Today (UTC) {}. Last 30 days {}.",
                        history.today.describe(unit),
                        history.last_30_days.describe(unit),
                    ),
                ));
            }
        }
        Err(error) => checks.push(skip_check(
            "asn_usage_history",
            format!(
                "Cannot read {}: {error}",
                cache_dir.join("usage.json").display()
            ),
        )),
    }
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let overall = if checks
            .iter()
            .any(|check| check.status == DoctorCheckStatus::Fail)
        {
            DoctorOverall::Fail
        } else {
            DoctorOverall::Ok
        };
        Self { overall, checks }
    }
}

fn push_binary_check(
    checks: &mut Vec<DoctorCheck>,
    probe: &dyn DoctorProbe,
    check_name: &'static str,
    binary: &str,
) -> bool {
    if let Some(path) = probe.find_binary(binary) {
        checks.push(ok_check(
            check_name,
            format!("found on PATH: {}", path.display()),
        ));
        true
    } else {
        checks.push(fail_check(
            check_name,
            format!("{binary} not found on PATH"),
        ));
        false
    }
}

fn push_path_checks(
    checks: &mut Vec<DoctorCheck>,
    paths: &Result<ResolvedPaths, AppError>,
    probe: &dyn DoctorProbe,
    temporary_bans: &dyn TemporaryBanReader,
) {
    let Ok(paths) = paths else {
        let reason = match paths {
            Err(AppError::PathResolution { source }) => source.to_string(),
            Err(error) => error.to_string(),
            Ok(_) => String::new(),
        };
        for name in [
            "file_config",
            "file_blocklist",
            "file_temporary_bans",
            "cache_writable",
        ] {
            checks.push(fail_check(
                name,
                format!("path resolution unavailable: {reason}"),
            ));
        }
        return;
    };
    checks.push(file_check(
        "file_config",
        &paths.config_file,
        probe.path_exists(&paths.config_file),
    ));
    checks.push(file_check(
        "file_blocklist",
        &paths.blocklist_file,
        probe.validate_existing_blocklist(&paths.blocklist_file),
    ));
    let temporary_bans_path = paths.temporary_bans_file();
    checks.push(match temporary_bans.load(&temporary_bans_path) {
        Ok(_) => ok_check(
            "file_temporary_bans",
            format!(
                "temporary-ban state is valid or absent: {}",
                temporary_bans_path.display()
            ),
        ),
        Err(error) => fail_check(
            "file_temporary_bans",
            format!("failed to parse {}: {error}", temporary_bans_path.display()),
        ),
    });
    checks.push(match probe.cache_readiness(&paths.remote_cache_dir) {
        Ok(CacheReadiness::ExistingDirectory) => skip_check(
            "cache_writable",
            format!(
                "remote cache directory has plausible write and traversal bits, but effective access was not mutated to verify it: {}",
                paths.remote_cache_dir.display()
            ),
        ),
        Ok(CacheReadiness::CreatableFromParent { parent }) => skip_check(
            "cache_writable",
            format!(
                "remote cache parent has plausible write and traversal bits, but creation was not attempted: {}",
                parent.display()
            ),
        ),
        Err(reason) => fail_check(
            "cache_writable",
            format!(
                "remote cache path is not writable at {}: {reason}",
                paths.remote_cache_dir.display()
            ),
        ),
    });
}

fn file_check(name: &'static str, path: &Path, exists: std::io::Result<bool>) -> DoctorCheck {
    match exists {
        Ok(true) => ok_check(name, format!("exists: {}", path.display())),
        Ok(false) => fail_check(name, format!("missing: {}", path.display())),
        Err(error) => fail_check(
            name,
            format!("failed to inspect {}: {error}", path.display()),
        ),
    }
}

fn push_iptables_sudo_checks(
    checks: &mut Vec<DoctorCheck>,
    ipv6_mode: Ipv6Mode,
    available: &BTreeMap<&str, bool>,
    probe: &dyn DoctorProbe,
    cancellation: &dyn crate::ports::Cancellation,
) -> Result<(), AppError> {
    for (name, binary, arguments) in [
        ("sudo_probe_ipset", "ipset", &["list", "-name"][..]),
        ("sudo_probe_iptables", "iptables", &["-S"][..]),
    ] {
        cancellation.check()?;
        checks.push(sudo_check(name, binary, arguments, available, probe));
    }
    cancellation.check()?;
    if let Some(reason) = ipv6_skip_reason(ipv6_mode) {
        checks.push(skip_check("sudo_probe_ip6tables", reason));
    } else {
        checks.push(sudo_check(
            "sudo_probe_ip6tables",
            "ip6tables",
            &["-S"],
            available,
            probe,
        ));
    }
    Ok(())
}

fn sudo_check(
    name: &'static str,
    binary: &str,
    arguments: &[&str],
    available: &BTreeMap<&str, bool>,
    probe: &dyn DoctorProbe,
) -> DoctorCheck {
    if !available.get("sudo").copied().unwrap_or(false) {
        return skip_check(name, "sudo binary is unavailable");
    }
    if !available.get(binary).copied().unwrap_or(false) {
        return skip_check(name, format!("{binary} binary is unavailable"));
    }
    let command = format!("{binary} {}", arguments.join(" "));
    match probe.run_sudo_probe(binary, arguments) {
        Ok(()) => ok_check(name, format!("sudo -n {command} succeeded")),
        Err(ProbeFailure::Execution { reason }) => fail_check(
            name,
            format!("sudo -n {command} execution failed: {reason}"),
        ),
        Err(ProbeFailure::Exit { status, stderr }) => fail_check(
            name,
            format!(
                "sudo -n {command} failed with status {}: {}",
                status,
                stderr_detail(&stderr)
            ),
        ),
    }
}

fn ipv6_skip_reason(mode: Ipv6Mode) -> Option<&'static str> {
    match mode {
        Ipv6Mode::Enabled => None,
        Ipv6Mode::Disabled => Some("ipv6 disabled in config"),
        Ipv6Mode::Unknown => Some("config unavailable; ipv6 state unknown"),
    }
}

fn stderr_detail(stderr: &str) -> &str {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        "no stderr"
    } else {
        trimmed
    }
}

fn ok_check(name: &'static str, detail: String) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: DoctorCheckStatus::Ok,
        detail,
    }
}

fn fail_check(name: &'static str, detail: String) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: DoctorCheckStatus::Fail,
        detail,
    }
}

fn skip_check(name: &'static str, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: DoctorCheckStatus::Skip,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use kidobo_core::config::{Config, FirewallBackend};

    use super::{
        CacheReadiness, DoctorCheckStatus, DoctorDependencies, DoctorOverall, DoctorProbe,
        ProbeFailure, execute,
    };
    use crate::AppError;
    use crate::paths::{ConfigRequirement, PathResolutionInput, ResolvedPaths};
    use crate::ports::{ConfigRepository, PathResolver};
    use crate::temporary_bans::TemporaryBanReader;
    use kidobo_core::temporary_bans::TemporaryBans;

    struct Paths;
    impl PathResolver for Paths {
        fn resolve(
            &self,
            _input: &PathResolutionInput,
            _requirement: ConfigRequirement,
        ) -> Result<ResolvedPaths, AppError> {
            Ok(ResolvedPaths {
                root_override: Some(PathBuf::from("/root")),
                config_dir: PathBuf::from("/root/config"),
                config_file: PathBuf::from("/root/config/config.toml"),
                data_dir: PathBuf::from("/root/data"),
                blocklist_file: PathBuf::from("/root/data/blocklist.txt"),
                cache_dir: PathBuf::from("/root/cache"),
                remote_cache_dir: PathBuf::from("/root/cache/remote"),
                lock_file: PathBuf::from("/root/cache/lock"),
            })
        }
    }

    struct Configs(FirewallBackend);
    impl ConfigRepository for Configs {
        fn load(&self, _path: &Path) -> Result<Config, AppError> {
            let mut config =
                Config::from_toml_str("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n")?;
            config.firewall.backend = self.0;
            Ok(config)
        }
    }

    struct TemporaryBansRepository;
    impl TemporaryBanReader for TemporaryBansRepository {
        fn load(&self, _path: &Path) -> Result<TemporaryBans, AppError> {
            Ok(TemporaryBans::default())
        }
    }

    #[derive(Default)]
    struct Probes(Mutex<Vec<String>>);
    impl DoctorProbe for Probes {
        fn find_binary(&self, binary: &str) -> Option<PathBuf> {
            self.0
                .lock()
                .expect("probes")
                .push(format!("find:{binary}"));
            Some(PathBuf::from(format!("/usr/bin/{binary}")))
        }

        fn path_exists(&self, _path: &Path) -> std::io::Result<bool> {
            Ok(true)
        }

        fn validate_existing_blocklist(&self, _path: &Path) -> std::io::Result<bool> {
            Ok(true)
        }

        fn asn_usage(
            &self,
            _cache_dir: &Path,
        ) -> std::io::Result<std::collections::BTreeMap<super::AsnProvider, super::ResolverUsage>>
        {
            Ok(std::collections::BTreeMap::new())
        }

        fn cache_readiness(
            &self,
            _path: &Path,
        ) -> Result<CacheReadiness, Box<dyn std::error::Error + Send + Sync>> {
            Ok(CacheReadiness::ExistingDirectory)
        }

        fn run_sudo_probe(&self, command: &str, _args: &[&str]) -> Result<(), ProbeFailure> {
            self.0.lock().expect("probes").push(command.to_string());
            Ok(())
        }
    }

    fn request() -> PathResolutionInput {
        PathResolutionInput {
            explicit_config_path: None,
            temp_dir: PathBuf::from("/tmp"),
            env: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn disabled_ipv6_skips_binary_and_probe_without_invoking_them() {
        let probes = Probes::default();
        let report = execute(
            &request(),
            &DoctorDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths,
                configs: &Configs(FirewallBackend::Iptables),
                temporary_bans: &TemporaryBansRepository,
                probes: &probes,
            },
        );

        let report = report.expect("doctor report");
        assert_eq!(report.overall, DoctorOverall::Ok);
        let ip6_checks = report
            .checks
            .iter()
            .filter(|check| check.name.contains("ip6tables"))
            .collect::<Vec<_>>();
        assert_eq!(ip6_checks.len(), 2);
        assert!(
            ip6_checks
                .iter()
                .all(|check| check.status == DoctorCheckStatus::Skip)
        );
        assert!(
            ip6_checks
                .iter()
                .all(|check| check.detail == "ipv6 disabled in config")
        );
        assert_eq!(
            *probes.0.lock().expect("probes"),
            [
                "find:sudo",
                "find:bgpq4",
                "find:ipset",
                "find:iptables",
                "ipset",
                "iptables",
            ]
        );
    }

    #[test]
    fn native_doctor_probes_nft_without_requiring_legacy_firewall_tools() {
        let probes = Probes::default();
        let report = execute(
            &request(),
            &DoctorDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths,
                configs: &Configs(FirewallBackend::Nftables),
                temporary_bans: &TemporaryBansRepository,
                probes: &probes,
            },
        )
        .expect("native doctor report");

        assert_eq!(report.overall, DoctorOverall::Ok);
        assert_eq!(
            *probes.0.lock().expect("probes"),
            ["find:sudo", "find:bgpq4", "find:nft", "nft"]
        );
        for name in ["binary_nft", "sudo_probe_nft"] {
            assert!(
                report
                    .checks
                    .iter()
                    .any(|check| { check.name == name && check.status == DoctorCheckStatus::Ok })
            );
        }
    }
}
