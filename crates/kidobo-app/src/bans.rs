//! Read-only inventory of permanent and temporary operator-managed bans.

use kidobo_core::network::CanonicalCidr;
use kidobo_core::temporary_bans::TemporaryBans;

use crate::AppError;
use crate::paths::{ConfigRequirement, PathResolutionInput, ResolvedPaths};
use crate::ports::{Cancellation, ConfigRepository, PathResolver};
use crate::temporary_bans::Clock;

/// Default maximum number of saved records shown by the CLI.
pub const DEFAULT_BAN_LIST_LIMIT: usize = 50;

/// Which saved lifetimes are included in an inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanLifetimeFilter {
    /// Include permanent records and every saved temporary record.
    All,
    /// Include active and expired temporary records only.
    Temporary,
    /// Include permanent local and configured ASN records only.
    Permanent,
}

/// One saved source record; it does not establish live firewall enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedBan {
    /// Canonical CIDR or AS-prefixed ASN identity.
    pub target: String,
    /// Absolute Unix expiry, or `None` for a permanent record.
    pub expires_at: Option<u64>,
}

/// Boundedly parsed operator-managed IP and temporary source state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SavedBanSources {
    /// Permanent local identities; duplicate canonical entries are permitted on input.
    pub local: Vec<CanonicalCidr>,
    /// All saved temporary records, including expired identities awaiting pruning.
    pub temporary: TemporaryBans,
}

/// Required handling of the permanent local blocklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalBanSelection {
    /// Validate each record and retain it for the selected inventory.
    Include,
    /// Report the same file and line errors without collecting excluded records.
    ValidateOnly,
}

/// Read-only capability that cannot fetch feeds, resolve ASNs, or write source state.
pub trait SavedBanReader {
    /// Reads the local blocklist and temporary state using their existing validation rules.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, oversized, or invalid saved source state. Missing source
    /// files represent empty state and are not created.
    fn read(
        &self,
        paths: &ResolvedPaths,
        local: LocalBanSelection,
    ) -> Result<SavedBanSources, AppError>;
}

/// Selection and output bound for a saved-ban inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanListRequest {
    /// Runtime path inputs.
    pub paths: PathResolutionInput,
    /// Whether permanent, temporary, or both lifetimes are selected.
    pub lifetime: BanLifetimeFilter,
    /// Restricts the result to configured and temporary ASN identities.
    pub asn_only: bool,
    /// Maximum displayed records; `None` requests all records within storage limits.
    pub limit: Option<usize>,
}

/// Deterministic source inventory with one consistent expiry cutoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanListOutcome {
    /// Selected records in kind, lifetime, and canonical identity order.
    pub records: Vec<SavedBan>,
    /// Unix timestamp used for every active/expired decision.
    pub cutoff: u64,
    /// Total selected records before applying the display limit.
    pub total: usize,
    /// Selected records excluded by the display limit.
    pub omitted: usize,
}

/// Read-only capabilities needed by the saved-ban inventory.
pub struct BanListDependencies<'a> {
    /// Cooperative cancellation checked between bounded reads and record groups.
    pub cancellation: &'a dyn Cancellation,
    /// Resolves runtime paths without creating files.
    pub paths: &'a dyn PathResolver,
    /// Loads validated configuration, including permanent ASN identities.
    pub configs: &'a dyn ConfigRepository,
    /// Supplies a single inventory-wide expiry cutoff.
    pub clock: &'a dyn Clock,
    /// Reads only local permanent and temporary source state.
    pub reader: &'a dyn SavedBanReader,
}

/// Lists only operator-managed saved bans without consulting imported feeds or live enforcement.
///
/// Exact duplicates within a lifetime are removed. A target saved both permanently and temporarily
/// remains two records because the underlying sources and expiry consequences are distinct.
///
/// # Errors
///
/// Returns an error when required configuration, saved source state, or time is unavailable or
/// invalid, or when cancellation is requested.
pub fn execute(
    request: &BanListRequest,
    dependencies: &BanListDependencies<'_>,
) -> Result<BanListOutcome, AppError> {
    dependencies.cancellation.check()?;
    let paths = dependencies
        .paths
        .resolve(&request.paths, ConfigRequirement::Required)?;
    dependencies.cancellation.check()?;
    let mut config = dependencies.configs.load(&paths.config_file)?;
    dependencies.cancellation.check()?;
    let cutoff = dependencies.clock.now_unix_secs()?;
    let local = if request.asn_only || request.lifetime == BanLifetimeFilter::Temporary {
        LocalBanSelection::ValidateOnly
    } else {
        LocalBanSelection::Include
    };
    let mut sources = dependencies.reader.read(&paths, local)?;
    dependencies.cancellation.check()?;
    let mut records = Vec::new();
    let limit = request.limit.unwrap_or(usize::MAX);
    let mut total = 0;

    if !request.asn_only {
        if local == LocalBanSelection::Include {
            sources.local.sort_unstable();
            sources.local.dedup();
            total += sources.local.len();
            for target in sources.local.into_iter().take(limit) {
                records.push(SavedBan {
                    target: target.to_string(),
                    expires_at: None,
                });
            }
        }
        if request.lifetime != BanLifetimeFilter::Permanent {
            total += sources.temporary.ips.len();
            for (target, expiry) in sources
                .temporary
                .ips
                .into_iter()
                .take(limit - records.len())
            {
                records.push(SavedBan {
                    target: target.to_string(),
                    expires_at: Some(expiry),
                });
            }
        }
    }
    dependencies.cancellation.check()?;
    if request.lifetime != BanLifetimeFilter::Temporary {
        config.asn.banned.sort_unstable();
        config.asn.banned.dedup();
        total += config.asn.banned.len();
        for asn in config.asn.banned.into_iter().take(limit - records.len()) {
            records.push(SavedBan {
                target: format!("AS{asn}"),
                expires_at: None,
            });
        }
    }
    if request.lifetime != BanLifetimeFilter::Permanent {
        total += sources.temporary.asns.len();
        for (asn, expiry) in sources
            .temporary
            .asns
            .into_iter()
            .take(limit - records.len())
        {
            records.push(SavedBan {
                target: format!("AS{asn}"),
                expires_at: Some(expiry),
            });
        }
    }
    dependencies.cancellation.check()?;
    Ok(BanListOutcome {
        omitted: total - records.len(),
        records,
        cutoff,
        total,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    use kidobo_core::config::Config;
    use kidobo_core::network::parse_ip_cidr_strict;

    use super::*;
    use crate::ports::NoCancellation;

    struct Paths;

    impl PathResolver for Paths {
        fn resolve(
            &self,
            _: &PathResolutionInput,
            requirement: ConfigRequirement,
        ) -> Result<ResolvedPaths, AppError> {
            assert_eq!(requirement, ConfigRequirement::Required);
            Ok(ResolvedPaths {
                root_override: Some(PathBuf::from("/fixture")),
                config_dir: PathBuf::from("/fixture/config"),
                config_file: PathBuf::from("/fixture/config/config.toml"),
                data_dir: PathBuf::from("/fixture/data"),
                blocklist_file: PathBuf::from("/fixture/data/blocklist.txt"),
                cache_dir: PathBuf::from("/fixture/cache"),
                remote_cache_dir: PathBuf::from("/fixture/cache/remote"),
                lock_file: PathBuf::from("/fixture/cache/sync.lock"),
            })
        }
    }

    struct Configs(&'static str);

    impl ConfigRepository for Configs {
        fn load(&self, path: &Path) -> Result<Config, AppError> {
            assert_eq!(path, Path::new("/fixture/config/config.toml"));
            Config::from_toml_str(self.0).map_err(AppError::from)
        }
    }

    struct FixedClock(Cell<usize>);

    impl Clock for FixedClock {
        fn now_unix_secs(&self) -> Result<u64, AppError> {
            self.0.set(self.0.get() + 1);
            Ok(100)
        }
    }

    struct Reader;

    impl SavedBanReader for Reader {
        fn read(
            &self,
            paths: &ResolvedPaths,
            _: LocalBanSelection,
        ) -> Result<SavedBanSources, AppError> {
            assert_eq!(
                paths.blocklist_file,
                Path::new("/fixture/data/blocklist.txt")
            );
            let ip = |text| parse_ip_cidr_strict(text).expect("fixture network");
            Ok(SavedBanSources {
                local: vec![ip("203.0.113.7"), ip("203.0.113.7/32"), ip("2001:db8::1")],
                temporary: TemporaryBans {
                    ips: [(ip("198.51.100.9"), 101), (ip("203.0.113.7"), 100)].into(),
                    asns: [(64496, 99), (64497, 200)].into(),
                },
            })
        }
    }

    struct UnreachableReader;

    impl SavedBanReader for UnreachableReader {
        fn read(
            &self,
            _: &ResolvedPaths,
            _: LocalBanSelection,
        ) -> Result<SavedBanSources, AppError> {
            panic!("source reader must not be reached");
        }
    }

    const CONFIG: &str = "[ipset]\nset_name='kidobo'\n[asn]\nbanned=[64498,64496,64496]\n";

    fn request() -> BanListRequest {
        BanListRequest {
            paths: PathResolutionInput {
                explicit_config_path: None,
                temp_dir: PathBuf::from("/tmp"),
                env: BTreeMap::new(),
            },
            lifetime: BanLifetimeFilter::All,
            asn_only: false,
            limit: None,
        }
    }

    fn run(request: &BanListRequest, clock: &FixedClock) -> BanListOutcome {
        execute(
            request,
            &BanListDependencies {
                cancellation: &NoCancellation,
                paths: &Paths,
                configs: &Configs(CONFIG),
                clock,
                reader: &Reader,
            },
        )
        .expect("saved inventory")
    }

    #[test]
    fn inventory_filters_preserve_order_and_distinct_lifetimes_including_expired_bans() {
        use BanLifetimeFilter::{All, Permanent, Temporary};

        let permanent_ips = [("203.0.113.7/32", None), ("2001:db8::1/128", None)];
        let temporary_ips = [
            ("198.51.100.9/32", Some(101)),
            ("203.0.113.7/32", Some(100)),
        ];
        let permanent_asns = [("AS64496", None), ("AS64498", None)];
        let temporary_asns = [("AS64496", Some(99)), ("AS64497", Some(200))];
        for (lifetime, asn_only, expected) in [
            (
                All,
                false,
                [permanent_ips, temporary_ips, permanent_asns, temporary_asns].concat(),
            ),
            (Permanent, false, [permanent_ips, permanent_asns].concat()),
            (Temporary, false, [temporary_ips, temporary_asns].concat()),
            (All, true, [permanent_asns, temporary_asns].concat()),
            (Permanent, true, permanent_asns.to_vec()),
            (Temporary, true, temporary_asns.to_vec()),
        ] {
            let mut request = request();
            request.lifetime = lifetime;
            request.asn_only = asn_only;
            let clock = FixedClock(Cell::new(0));
            let outcome = run(&request, &clock);
            assert_eq!(clock.0.get(), 1);
            assert_eq!(outcome.cutoff, 100);
            assert_eq!(outcome.omitted, 0);
            assert_eq!(
                outcome.total,
                expected.len(),
                "{lifetime:?}, ASN only={asn_only}"
            );
            assert_eq!(
                outcome
                    .records
                    .iter()
                    .map(|ban| (ban.target.as_str(), ban.expires_at))
                    .collect::<Vec<_>>(),
                expected,
                "{lifetime:?}, ASN only={asn_only}"
            );
        }
    }

    #[test]
    fn display_limit_reports_total_and_omitted_after_filtering() {
        let mut request = request();
        let all = run(&request, &FixedClock(Cell::new(0))).records;
        for limit in 0..=all.len() + 1 {
            request.limit = Some(limit);
            let limited = run(&request, &FixedClock(Cell::new(0)));
            assert_eq!(limited.records, all[..limit.min(all.len())]);
            assert_eq!(limited.total, all.len());
            assert_eq!(limited.omitted, all.len().saturating_sub(limit));
        }
        request.asn_only = true;
        request.lifetime = BanLifetimeFilter::Temporary;
        request.limit = Some(1);
        let filtered = run(&request, &FixedClock(Cell::new(0)));
        assert_eq!(filtered.total, 2);
        assert_eq!(filtered.omitted, 1);
        assert_eq!(filtered.records[0].target, "AS64496");
        assert_eq!(filtered.records[0].expires_at, Some(99));
    }

    #[test]
    fn invalid_configuration_and_cancellation_stop_before_source_reads() {
        let clock = FixedClock(Cell::new(0));
        let cancelled = AtomicBool::new(true);
        let config = Configs("not TOML");
        let mut dependencies = BanListDependencies {
            cancellation: &cancelled,
            paths: &Paths,
            configs: &config,
            clock: &clock,
            reader: &UnreachableReader,
        };
        assert!(matches!(
            execute(&request(), &dependencies),
            Err(AppError::Interrupted)
        ));
        assert_eq!(clock.0.get(), 0);
        dependencies.cancellation = &NoCancellation;
        assert!(matches!(
            execute(&request(), &dependencies),
            Err(AppError::ConfigParse { .. })
        ));
        assert_eq!(clock.0.get(), 0);
    }
}
