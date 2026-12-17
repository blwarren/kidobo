//! Best-effort cleanup workflow for Kidobo-owned runtime artifacts.

use std::path::Path;

use kidobo_core::config::{FirewallBackend, IPSET_NAME_MAX_LEN};

use crate::AppError;
use crate::paths::{ConfigRequirement, PathResolutionInput};
use crate::ports::{ConfigRepository, LockManager, PathResolver};
use crate::sync::{EnforcementPlan, ManagedSetSpec};

/// Firewall command family selected for cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallFamily {
    /// IPv4 firewall through `iptables`.
    Ipv4,
    /// IPv6 firewall through `ip6tables`.
    Ipv6,
}

/// Request for cache-only or complete managed-artifact cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushRequest {
    /// Runtime path inputs.
    pub paths: PathResolutionInput,
    /// Whether to skip firewall and ipset cleanup.
    pub cache_only: bool,
}

/// One scoped cleanup step that could not be completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupFailure {
    /// Operator-visible name of the attempted operation.
    pub operation: String,
    /// Backend diagnostic explaining the failure.
    pub reason: String,
}

/// Complete ledger of successful and failed cleanup attempts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlushOutcome {
    /// Names of successfully completed operations.
    pub completed: Vec<String>,
    /// Failures retained after every scoped operation was attempted.
    pub failed: Vec<CleanupFailure>,
}

impl FlushOutcome {
    #[must_use]
    /// Joins backend failure diagnostics for the stable incomplete-flush error.
    pub fn failure_details(&self) -> String {
        self.failed
            .iter()
            .map(|failure| failure.reason.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Whether to preserve discovered identities for a locked full flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupMode {
    /// Inspect prerequisites without writing a receipt.
    Preflight,
    /// Record discovered wiring before removing anything under the firewall lock.
    Execute,
}

/// Identity to verify against the kernel before destroying one managed ipset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupSet {
    /// Name used when the set was created or referenced.
    pub set_name: String,
    /// Expected kernel set type.
    pub set_type: String,
    /// Address family of the original set.
    pub family: kidobo_core::AddressFamily,
}

impl From<&ManagedSetSpec> for CleanupSet {
    fn from(spec: &ManagedSetSpec) -> Self {
        Self {
            set_name: spec.set_name.clone(),
            set_type: spec.set_type.clone(),
            family: spec.family,
        }
    }
}

/// Independent results from cleaning one locked cache root.
#[derive(Debug)]
pub struct CacheCleanup {
    /// Remote feeds and GitHub metadata.
    pub remote: std::io::Result<()>,
    /// ASN prefixes and snapshots, preserving request history.
    pub asn: std::io::Result<()>,
    /// Obsolete blocklist normalization state.
    pub legacy: std::io::Result<()>,
}

/// Adapter boundary for Kidobo-owned firewall, ipset, and cache cleanup.
pub trait FlushBackend {
    /// Verifies that the tools required for full cleanup can run before removing managed state.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic naming the unavailable tool.
    fn prepare_cleanup(&self, backend: FirewallBackend, mode: CleanupMode) -> Result<(), String>;

    /// Removes managed wiring for one family and returns the identities to verify before set removal.
    /// An interrupted migration may own different sets from the current configuration.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic when required firewall cleanup fails.
    fn cleanup_firewall(
        &self,
        backend: FirewallBackend,
        family: FirewallFamily,
        configured_set: Option<&ManagedSetSpec>,
    ) -> Result<Vec<CleanupSet>, String>;

    /// Destroys one managed ipset.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic when the set cannot be removed or confirmed absent.
    fn destroy_ipset(&self, spec: &CleanupSet) -> Result<(), String>;

    /// Clears the receipt once all wiring and set cleanup succeeded.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic if the receipt cannot be removed.
    fn finish_cleanup(&self) -> Result<(), String>;

    /// Clears all source caches without replacing the lock or ASN usage history.
    ///
    /// # Errors
    ///
    /// Returns an error if the cache root cannot be opened safely.
    fn clear_caches(&self, root: &Path) -> std::io::Result<CacheCleanup>;
}

/// Ports required by the flush workflow.
pub struct FlushDependencies<'a> {
    /// Cooperative cancellation outside a started mutation.
    pub cancellation: &'a dyn crate::ports::Cancellation,
    /// Runtime path resolver.
    pub paths: &'a dyn PathResolver,
    /// Validated configuration repository.
    pub configs: &'a dyn ConfigRepository,
    /// Nonblocking process lock manager.
    pub locks: &'a dyn LockManager,
    /// Exclusive transaction lock shared by workflows that modify the live firewall.
    pub firewall_lock: &'a dyn crate::ports::FirewallTransactionLock,
    /// Managed-artifact cleanup backend.
    pub backend: &'a dyn FlushBackend,
}

/// Verifies full-cleanup prerequisites without mutating configuration, the firewall, or caches.
///
/// # Errors
///
/// Returns an error when configuration or cleanup prerequisites cannot be verified.
pub fn preflight(
    request: &PathResolutionInput,
    dependencies: &FlushDependencies<'_>,
) -> Result<(), AppError> {
    dependencies.cancellation.check()?;
    let paths = dependencies
        .paths
        .resolve(request, ConfigRequirement::Required)?;
    let config = dependencies.configs.load(&paths.config_file)?;
    dependencies.cancellation.check()?;
    let checked = dependencies
        .backend
        .prepare_cleanup(config.firewall.backend, CleanupMode::Preflight);
    dependencies.cancellation.check()?;
    checked.map_err(|details| AppError::FlushIncomplete {
        failures: 1,
        details,
    })
}

/// Runs cache-only cleanup or a best-effort full managed-artifact flush.
///
/// # Errors
///
/// Returns an error when paths, locking, or required configuration loading fails. Individual
/// cleanup failures are recorded in the returned [`FlushOutcome`].
pub fn execute(
    request: &FlushRequest,
    dependencies: &FlushDependencies<'_>,
) -> Result<FlushOutcome, AppError> {
    dependencies.cancellation.check()?;
    let requirement = if request.cache_only {
        ConfigRequirement::Optional
    } else {
        ConfigRequirement::Required
    };
    let paths = dependencies.paths.resolve(&request.paths, requirement)?;
    let _lock = dependencies.locks.acquire(&paths.lock_file)?;

    let mut outcome = FlushOutcome::default();
    if request.cache_only {
        dependencies.cancellation.check()?;
        clear_caches(&mut outcome, dependencies.backend, &paths.cache_dir);
        return Ok(outcome);
    }

    let config = dependencies.configs.load(&paths.config_file)?;
    dependencies.cancellation.check()?;
    let firewall_lock = dependencies.firewall_lock.acquire_firewall()?;
    let plan = EnforcementPlan::from_config(&config);
    let backend = plan.backend;
    if let Err(reason) = dependencies
        .backend
        .prepare_cleanup(backend, CleanupMode::Execute)
    {
        outcome.failed.push(CleanupFailure {
            operation: "cleanup prerequisites".to_string(),
            reason,
        });
        return Ok(outcome);
    }
    dependencies.cancellation.check()?;
    // Once cleanup starts, continue independent steps even if cancellation arrives.
    let mut sets = Vec::new();
    for (family, label, spec) in [
        (FirewallFamily::Ipv4, "IPv4 firewall", &plan.ipv4),
        (FirewallFamily::Ipv6, "IPv6 firewall", &plan.ipv6),
    ] {
        // With IPv6 disabled its derived name can be too long or equal to IPv4's.
        let configured_set = (backend == FirewallBackend::Iptables
            && (family == FirewallFamily::Ipv4
                || (spec.set_name != plan.ipv4.set_name
                    && spec.set_name.len() <= IPSET_NAME_MAX_LEN)))
            .then_some(spec);
        match dependencies
            .backend
            .cleanup_firewall(backend, family, configured_set)
        {
            Ok(family_sets) => {
                outcome.completed.push(label.to_owned());
                sets.extend(family_sets);
            }
            Err(reason) => outcome.failed.push(CleanupFailure {
                operation: label.to_owned(),
                reason,
            }),
        }
    }
    // A recorded set may still be referenced through another iptables variant.
    // Finish every wiring attempt before destroying any set.
    for set in sets {
        attempt(
            &mut outcome,
            format!("ipset `{}`", set.set_name),
            dependencies.backend.destroy_ipset(&set),
        );
    }
    if outcome.failed.is_empty()
        && let Err(reason) = dependencies.backend.finish_cleanup()
    {
        outcome.failed.push(CleanupFailure {
            operation: "firewall backend receipt".to_owned(),
            reason,
        });
    }
    drop(firewall_lock);
    clear_caches(&mut outcome, dependencies.backend, &paths.cache_dir);
    Ok(outcome)
}

fn clear_caches(outcome: &mut FlushOutcome, backend: &dyn FlushBackend, root: &Path) {
    let results = match backend.clear_caches(root) {
        Ok(results) => results,
        Err(error) => {
            outcome.failed.push(CleanupFailure {
                operation: "Source caches".into(),
                reason: format!("failed to open cache root at {}: {error}", root.display()),
            });
            return;
        }
    };
    for (label, name, result) in [
        ("Remote source cache", "remote", results.remote),
        ("ASN cache", "asn", results.asn),
    ] {
        attempt(
            outcome,
            label,
            result
                .map_err(|error| format!("failed to clear {}: {error}", root.join(name).display())),
        );
    }
    if let Err(error) = results.legacy {
        outcome.failed.push(CleanupFailure {
            operation: "Legacy blocklist cache".into(),
            reason: format!(
                "failed to remove legacy blocklist cache in {}: {error}",
                root.display()
            ),
        });
    }
}

fn attempt(outcome: &mut FlushOutcome, operation: impl Into<String>, result: Result<(), String>) {
    let operation = operation.into();
    match result {
        Ok(()) => outcome.completed.push(operation),
        Err(reason) => outcome.failed.push(CleanupFailure { operation, reason }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use kidobo_core::config::{Config, FirewallBackend};

    use super::{
        CleanupSet, FirewallFamily, FlushBackend, FlushDependencies, FlushOutcome, FlushRequest,
        ManagedSetSpec, execute, preflight,
    };
    use crate::AppError;
    use crate::paths::{ConfigRequirement, PathResolutionInput, ResolvedPaths};
    use crate::ports::{ConfigRepository, LockGuard, LockManager, PathResolver};

    fn config() -> Config {
        Config::from_toml_str("[ipset]\nset_name='kidobo'\nset_name_v6='kidobo-v6'\n")
            .expect("config")
    }

    fn paths() -> ResolvedPaths {
        ResolvedPaths {
            root_override: Some(PathBuf::from("/root")),
            config_dir: PathBuf::from("/root/config"),
            config_file: PathBuf::from("/root/config/config.toml"),
            data_dir: PathBuf::from("/root/data"),
            blocklist_file: PathBuf::from("/root/data/blocklist.txt"),
            cache_dir: PathBuf::from("/root/cache"),
            remote_cache_dir: PathBuf::from("/root/cache/remote"),
            lock_file: PathBuf::from("/root/cache/sync.lock"),
        }
    }

    struct Paths(ConfigRequirement);
    impl PathResolver for Paths {
        fn resolve(
            &self,
            _input: &PathResolutionInput,
            requirement: ConfigRequirement,
        ) -> Result<ResolvedPaths, AppError> {
            assert_eq!(requirement, self.0);
            Ok(paths())
        }
    }

    struct Configs;
    impl ConfigRepository for Configs {
        fn load(&self, _path: &Path) -> Result<Config, AppError> {
            Ok(config())
        }
    }

    struct NativeConfigs;
    impl ConfigRepository for NativeConfigs {
        fn load(&self, _path: &Path) -> Result<Config, AppError> {
            let mut config = config();
            config.firewall.backend = FirewallBackend::Nftables;
            Ok(config)
        }
    }

    struct UnusedConfigs;
    impl ConfigRepository for UnusedConfigs {
        fn load(&self, _: &Path) -> Result<Config, AppError> {
            panic!("cache-only flush must not load configuration")
        }
    }

    struct Guard;
    impl LockGuard for Guard {}

    struct Locks;
    impl LockManager for Locks {
        fn acquire(&self, _path: &Path) -> Result<Box<dyn LockGuard>, AppError> {
            Ok(Box::new(Guard))
        }
    }

    impl crate::ports::FirewallTransactionLock for Locks {
        fn acquire_firewall(&self) -> Result<Box<dyn LockGuard>, AppError> {
            Ok(Box::new(Guard))
        }
    }

    struct UnusedFirewallLock;
    impl crate::ports::FirewallTransactionLock for UnusedFirewallLock {
        fn acquire_firewall(&self) -> Result<Box<dyn LockGuard>, AppError> {
            panic!("cache-only flush must not acquire the firewall lock")
        }
    }

    struct Backend {
        events: Mutex<Vec<String>>,
        fail: fn(&str) -> bool,
    }

    impl FlushBackend for Backend {
        fn prepare_cleanup(
            &self,
            backend: FirewallBackend,
            _: super::CleanupMode,
        ) -> Result<(), String> {
            match backend {
                FirewallBackend::Iptables => Ok(()),
                FirewallBackend::Nftables => self.run("nft prerequisites"),
            }
        }

        fn cleanup_firewall(
            &self,
            backend: FirewallBackend,
            family: FirewallFamily,
            configured_set: Option<&ManagedSetSpec>,
        ) -> Result<Vec<CleanupSet>, String> {
            let event = match backend {
                FirewallBackend::Iptables => format!("firewall:{family:?}"),
                FirewallBackend::Nftables => format!("nft:{family:?}"),
            };
            self.run(&event)?;
            Ok(configured_set.into_iter().map(CleanupSet::from).collect())
        }

        fn destroy_ipset(&self, spec: &CleanupSet) -> Result<(), String> {
            self.run(&format!("ipset:{}", spec.set_name))
        }

        fn finish_cleanup(&self) -> Result<(), String> {
            self.run("finish")
        }

        fn clear_caches(&self, root: &Path) -> std::io::Result<super::CacheCleanup> {
            assert_eq!(root, paths().cache_dir);
            Ok(super::CacheCleanup {
                remote: self.run("remote").map_err(std::io::Error::other),
                asn: self.run("asn").map_err(std::io::Error::other),
                legacy: Ok(()),
            })
        }
    }

    impl Backend {
        fn run(&self, event: &str) -> Result<(), String> {
            self.events.lock().expect("events").push(event.to_string());
            if (self.fail)(event) {
                Err(format!("{event} failed"))
            } else {
                Ok(())
            }
        }
    }

    impl crate::ports::Cancellation for Backend {
        fn is_cancelled(&self) -> bool {
            !self.events.lock().expect("events").is_empty()
        }
    }

    fn request(cache_only: bool) -> FlushRequest {
        FlushRequest {
            paths: PathResolutionInput {
                explicit_config_path: None,
                temp_dir: PathBuf::from("/tmp"),
                env: std::collections::BTreeMap::new(),
            },
            cache_only,
        }
    }

    const CLEANUP_EVENTS: [&str; 7] = [
        "firewall:Ipv4",
        "firewall:Ipv6",
        "ipset:kidobo",
        "ipset:kidobo-v6",
        "finish",
        "remote",
        "asn",
    ];

    #[test]
    fn ipv4_only_flush_destroys_only_possible_set_names() {
        struct ParsedConfigs(Config);
        impl ConfigRepository for ParsedConfigs {
            fn load(&self, _: &Path) -> Result<Config, AppError> {
                Ok(self.0.clone())
            }
        }

        for (name_length, explicit_v6, expected_v6) in [
            (28, None, Some(format!("{}-v6", "a".repeat(28)))),
            (29, None, None),
            (31, None, None),
            (31, Some("custom-v6"), Some("custom-v6".to_string())),
        ] {
            let name = "a".repeat(name_length);
            let extra =
                explicit_v6.map_or_else(String::new, |name| format!("set_name_v6 = '{name}'\n"));
            let configs = ParsedConfigs(
                Config::from_toml_str(&format!(
                    "[ipset]\nset_name = '{name}'\nenable_ipv6 = false\n{extra}"
                ))
                .expect("valid IPv4-only configuration"),
            );
            let backend = Backend {
                events: Mutex::new(Vec::new()),
                fail: |_| false,
            };
            let outcome = execute(
                &request(false),
                &FlushDependencies {
                    cancellation: &crate::ports::NoCancellation,
                    paths: &Paths(ConfigRequirement::Required),
                    configs: &configs,
                    locks: &Locks,
                    firewall_lock: &Locks,
                    backend: &backend,
                },
            )
            .expect("flush");
            let mut events = vec![
                "firewall:Ipv4".to_string(),
                "firewall:Ipv6".to_string(),
                format!("ipset:{name}"),
            ];
            let mut completed = vec![
                "IPv4 firewall".to_string(),
                "IPv6 firewall".to_string(),
                format!("ipset `{name}`"),
            ];
            if let Some(name) = expected_v6 {
                events.push(format!("ipset:{name}"));
                completed.push(format!("ipset `{name}`"));
            }
            events.push("finish".to_string());
            events.extend(["remote".to_string(), "asn".to_string()]);
            completed.extend(["Remote source cache".to_string(), "ASN cache".to_string()]);
            assert_eq!(*backend.events.lock().expect("events"), events);
            assert_eq!(outcome.completed, completed);
            assert_eq!(outcome.failed, Vec::<super::CleanupFailure>::new());
        }
    }

    fn assert_failed_cleanup(outcome: &FlushOutcome, backend: &Backend) {
        assert_eq!(
            *backend.events.lock().expect("events"),
            ["firewall:Ipv4", "firewall:Ipv6", "remote", "asn"]
        );
        assert_eq!(outcome.completed, [] as [String; 0]);
        assert_eq!(
            outcome
                .failed
                .iter()
                .map(|failure| (failure.operation.as_str(), failure.reason.as_str()))
                .collect::<Vec<_>>(),
            [
                ("IPv4 firewall", "firewall:Ipv4 failed"),
                ("IPv6 firewall", "firewall:Ipv6 failed"),
                (
                    "Remote source cache",
                    "failed to clear /root/cache/remote: remote failed"
                ),
                ("ASN cache", "failed to clear /root/cache/asn: asn failed"),
            ]
        );
    }

    #[test]
    fn cancellation_during_flush_does_not_skip_remaining_cleanup() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |_| true,
        };
        let outcome = execute(
            &request(false),
            &FlushDependencies {
                cancellation: &backend,
                paths: &Paths(ConfigRequirement::Required),
                configs: &Configs,
                locks: &Locks,
                firewall_lock: &Locks,
                backend: &backend,
            },
        )
        .expect("complete cleanup ledger");
        assert_failed_cleanup(&outcome, &backend);
        assert!(matches!(
            execute(
                &request(false),
                &FlushDependencies {
                    cancellation: &backend,
                    paths: &Paths(ConfigRequirement::Required),
                    configs: &Configs,
                    locks: &Locks,
                    firewall_lock: &Locks,
                    backend: &backend
                }
            ),
            Err(AppError::Interrupted)
        ));
        assert_eq!(
            *backend.events.lock().expect("events"),
            ["firewall:Ipv4", "firewall:Ipv6", "remote", "asn"]
        );
    }

    #[test]
    fn full_flush_attempts_every_cleanup_in_order() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |_| false,
        };
        let outcome = execute(
            &request(false),
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Required),
                configs: &Configs,
                locks: &Locks,
                firewall_lock: &Locks,
                backend: &backend,
            },
        )
        .expect("flush");

        assert_eq!(outcome.failed.len(), 0);
        assert_eq!(*backend.events.lock().expect("events"), CLEANUP_EVENTS);
        assert_eq!(
            outcome.completed,
            [
                "IPv4 firewall",
                "IPv6 firewall",
                "ipset `kidobo`",
                "ipset `kidobo-v6`",
                "Remote source cache",
                "ASN cache"
            ]
        );
    }

    #[test]
    fn failed_firewall_cleanup_retains_that_set_and_continues_independent_cleanup() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |event| event == "firewall:Ipv4",
        };
        let outcome = execute(
            &request(false),
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Required),
                configs: &Configs,
                locks: &Locks,
                firewall_lock: &Locks,
                backend: &backend,
            },
        )
        .expect("cleanup ledger");

        assert_eq!(
            *backend.events.lock().expect("events"),
            [
                "firewall:Ipv4",
                "firewall:Ipv6",
                "ipset:kidobo-v6",
                "remote",
                "asn"
            ]
        );
        assert_eq!(outcome.failed.len(), 1);
        assert_eq!(outcome.failed[0].operation, "IPv4 firewall");
    }

    #[test]
    fn full_flush_records_every_failure_without_stopping() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |_| true,
        };
        let outcome = execute(
            &request(false),
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Required),
                configs: &Configs,
                locks: &Locks,
                firewall_lock: &Locks,
                backend: &backend,
            },
        )
        .expect("typed outcome");

        assert_failed_cleanup(&outcome, &backend);
    }

    #[test]
    fn cache_only_flush_does_not_run_firewall_or_load_config() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |_| false,
        };
        execute(
            &request(true),
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Optional),
                configs: &UnusedConfigs,
                locks: &Locks,
                firewall_lock: &UnusedFirewallLock,
                backend: &backend,
            },
        )
        .expect("cache flush");
        assert_eq!(*backend.events.lock().expect("events"), ["remote", "asn"]);
    }

    #[test]
    fn native_preflight_only_checks_prerequisites() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |_| false,
        };
        preflight(
            &request(false).paths,
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Required),
                configs: &NativeConfigs,
                locks: &Locks,
                firewall_lock: &UnusedFirewallLock,
                backend: &backend,
            },
        )
        .expect("native preflight");
        assert_eq!(
            *backend.events.lock().expect("events"),
            ["nft prerequisites"]
        );
    }

    #[test]
    fn native_flush_continues_independent_cleanup_if_one_family_fails() {
        let backend = Backend {
            events: Mutex::new(Vec::new()),
            fail: |event| event == "nft:Ipv4",
        };
        let outcome = execute(
            &request(false),
            &FlushDependencies {
                cancellation: &crate::ports::NoCancellation,
                paths: &Paths(ConfigRequirement::Required),
                configs: &NativeConfigs,
                locks: &Locks,
                firewall_lock: &Locks,
                backend: &backend,
            },
        )
        .expect("native flush");
        assert_eq!(outcome.failure_details(), "nft:Ipv4 failed");
        assert_eq!(
            *backend.events.lock().expect("events"),
            ["nft prerequisites", "nft:Ipv4", "nft:Ipv6", "remote", "asn"]
        );
    }
}
