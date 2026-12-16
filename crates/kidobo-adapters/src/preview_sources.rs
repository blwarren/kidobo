//! Read-only counterparts of built-in sync sources, returning data without cache work handles.

use std::collections::BTreeSet;
use std::thread;
use std::time::Duration;

use kidobo_app::AppError;
use kidobo_app::preview::{
    PreviewSourceContext, PreviewSourceLoad, PreviewSourceProvider, PreviewSourceRegistry,
};
use kidobo_app::source::{
    Notice, SourceObservation, SourceProvenance, SyncSourceBatch, SyncSourceDescriptor,
};
use kidobo_core::url_redaction::redact_http_url;

use crate::asn::{AsnPrefixResolver, Providers, Session};
use crate::blocklist_file::load_blocklist_networks;
use crate::builtin_sources::BuiltinSource;
use crate::github_meta::read_github_meta_for_preview;
use crate::http_cache::{ReadOnlyIplist, ReadOnlyIplistError, read_iplist_for_preview};
use crate::http_client::{CancellableHttpClient, HttpClient, ReqwestHttpClient};
use crate::sync_sources::{MAX_REMOTE_FETCH_WORKERS, remote_aggregate_limit};

struct Provider {
    source: BuiltinSource,
    user_agent: String,
}

impl PreviewSourceProvider for Provider {
    fn descriptor(&self) -> SyncSourceDescriptor {
        self.source.descriptor()
    }

    fn load(&self, context: &PreviewSourceContext<'_>) -> Result<PreviewSourceLoad, AppError> {
        context.sync.cancellation.check()?;
        match self.source {
            BuiltinSource::Local => local(context),
            BuiltinSource::Temporary => Ok(PreviewSourceLoad::ready(SyncSourceBatch {
                networks: context.sync.temporary_bans.active_ips(context.sync.cutoff),
                notices: Vec::new(),
            })),
            BuiltinSource::Safelist => Ok(PreviewSourceLoad::ready(SyncSourceBatch {
                networks: context.sync.config.safe.ips.clone(),
                notices: Vec::new(),
            })),
            BuiltinSource::Remote => remote(context, &self.user_agent),
            BuiltinSource::Github => github(context, &self.user_agent),
            BuiltinSource::Asn => asns(context, &self.user_agent),
        }
    }
}

/// Builds the same ordered provider identities and roles as normal sync, using data-only readers.
///
/// # Errors
///
/// Returns an error if a built-in provider identity is duplicated.
pub fn build_preview_source_registry(
    product_version: &str,
) -> Result<PreviewSourceRegistry, AppError> {
    let mut registry = PreviewSourceRegistry::new();
    for source in BuiltinSource::ORDERED {
        registry.register(Provider {
            source,
            user_agent: format!("kidobo/{product_version}"),
        })?;
    }
    Ok(registry)
}

fn disabled(id: &str) -> PreviewSourceLoad {
    PreviewSourceLoad {
        observations: vec![SourceObservation {
            label: id.to_string(),
            provenance: SourceProvenance::Disabled,
        }],
        ..PreviewSourceLoad::default()
    }
}

fn local(context: &PreviewSourceContext<'_>) -> Result<PreviewSourceLoad, AppError> {
    Ok(PreviewSourceLoad::ready(SyncSourceBatch {
        networks: load_blocklist_networks(&context.sync.paths.blocklist_file)?,
        notices: Vec::new(),
    }))
}

fn client(context: &PreviewSourceContext<'_>, user_agent: &str) -> Option<ReqwestHttpClient> {
    context.allow_network.then(|| {
        ReqwestHttpClient::with_user_agent_and_timeout(
            user_agent,
            Duration::from_secs(u64::from(context.sync.config.remote.timeout_secs.get())),
        )
    })
}

fn remote(
    context: &PreviewSourceContext<'_>,
    user_agent: &str,
) -> Result<PreviewSourceLoad, AppError> {
    let source_id = BuiltinSource::Remote.descriptor().id;
    let mut urls = context
        .sync
        .config
        .remote
        .urls
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    urls.sort_unstable();
    urls.dedup();
    if urls.is_empty() {
        return Ok(disabled(source_id));
    }
    let client = client(context, user_agent);
    let limit = remote_aggregate_limit(context.sync.config.ipset.maxelem.get());
    let mut aggregate = BTreeSet::new();
    let mut observations = Vec::new();
    let mut notices = Vec::new();
    for chunk in urls.chunks(MAX_REMOTE_FETCH_WORKERS) {
        context.sync.cancellation.check()?;
        let results = read_chunk(context, chunk, client.as_ref())?;
        context.sync.cancellation.check()?;
        for RemoteRead { url, result } in results {
            let loaded = match result {
                Ok(loaded) => loaded,
                Err(ReadOnlyIplistError::CacheRead(source)) => {
                    observations.push(SourceObservation {
                        label: url.to_string(),
                        provenance: SourceProvenance::Unavailable,
                    });
                    notices.push(Notice::warning(format!(
                        "Preview remote cache unavailable for {}: {source}",
                        redact_http_url(url)
                    )));
                    continue;
                }
                Err(ReadOnlyIplistError::NormalizedLimit { bytes, limit }) => {
                    return Err(AppError::PreviewSourceBudget {
                        provider: source_id,
                        reason: format!(
                            "normalized source {} has {bytes} bytes; limit={limit}",
                            redact_http_url(url)
                        ),
                    });
                }
            };
            observations.push(SourceObservation {
                label: url.to_string(),
                provenance: loaded.provenance,
            });
            notices.extend(loaded.notices);
            for network in loaded.networks {
                aggregate.insert(network);
                if aggregate.len() > limit {
                    return Err(AppError::SourceAggregateBudgetExceeded {
                        entries: aggregate.len(),
                        limit,
                    });
                }
            }
        }
    }
    Ok(PreviewSourceLoad {
        primary: SyncSourceBatch {
            networks: aggregate.into_iter().collect(),
            notices,
        },
        fallback: Vec::new(),
        observations,
    })
}

struct RemoteRead<'a> {
    url: &'a str,
    result: Result<ReadOnlyIplist, ReadOnlyIplistError>,
}

fn read_chunk<'a>(
    context: &PreviewSourceContext<'_>,
    urls: &[&'a str],
    client: Option<&ReqwestHttpClient>,
) -> Result<Vec<RemoteRead<'a>>, AppError> {
    read_chunk_with(
        context.sync.cancellation,
        urls,
        || Ok(()),
        |url| {
            let client = client.map(|inner| CancellableHttpClient {
                inner,
                cancellation: context.sync.cancellation,
            });
            let client = client.as_ref().map(|client| -> &dyn HttpClient { client });
            read_iplist_for_preview(
                client,
                url,
                &context.sync.paths.remote_cache_dir,
                context.sync.env,
                context.sync.config.ipset.maxelem.get(),
            )
        },
    )
}

fn read_chunk_with<'a, F>(
    cancellation: &dyn kidobo_app::ports::Cancellation,
    urls: &[&'a str],
    mut before_spawn: impl FnMut() -> std::io::Result<()>,
    read: F,
) -> Result<Vec<RemoteRead<'a>>, AppError>
where
    F: Fn(&'a str) -> Result<ReadOnlyIplist, ReadOnlyIplistError> + Sync,
{
    let mut results = Vec::new();
    results.resize_with(urls.len(), || None);
    thread::scope(|scope| {
        for (url, result) in urls.iter().copied().zip(&mut results) {
            if cancellation.is_cancelled() {
                break;
            }
            let read = &read;
            before_spawn()
                .and_then(|()| {
                    thread::Builder::new().spawn_scoped(scope, move || {
                        if !cancellation.is_cancelled() {
                            *result = Some(RemoteRead {
                                url,
                                result: read(url),
                            });
                        }
                    })
                })
                .map_err(|source| AppError::SourceWorker {
                    provider: BuiltinSource::Remote.descriptor().id,
                    source,
                })?;
        }
        Ok::<(), AppError>(())
    })?;
    Ok(results.into_iter().flatten().collect())
}

fn github(
    context: &PreviewSourceContext<'_>,
    user_agent: &str,
) -> Result<PreviewSourceLoad, AppError> {
    let source_id = BuiltinSource::Github.descriptor().id;
    if !context.sync.config.safe.include_github_meta {
        return Ok(disabled(source_id));
    }
    let client = client(context, user_agent);
    let cancellable = client.as_ref().map(|inner| CancellableHttpClient {
        inner,
        cancellation: context.sync.cancellation,
    });
    let loaded = read_github_meta_for_preview(
        cancellable
            .as_ref()
            .map(|client| -> &dyn HttpClient { client }),
        &context.sync.paths.remote_cache_dir,
        &context.sync.config.safe.github_meta_url,
        &context.sync.config.safe.github_meta_category_mode(),
        context.sync.env,
    );
    context.sync.cancellation.check()?;
    Ok(PreviewSourceLoad {
        primary: SyncSourceBatch {
            networks: loaded.primary.networks,
            notices: loaded.notices,
        },
        fallback: loaded
            .fallback
            .into_iter()
            .map(|networks| SyncSourceBatch {
                networks,
                notices: Vec::new(),
            })
            .collect(),
        observations: vec![SourceObservation {
            label: source_id.to_string(),
            provenance: loaded.primary.provenance,
        }],
    })
}

fn asns(
    context: &PreviewSourceContext<'_>,
    user_agent: &str,
) -> Result<PreviewSourceLoad, AppError> {
    let source_id = BuiltinSource::Asn.descriptor().id;
    let config = context.sync.config;
    let mut asns = config.asn.banned.clone();
    asns.extend(context.sync.temporary_bans.active_asns(context.sync.cutoff));
    asns.sort_unstable();
    asns.dedup();
    if asns.is_empty() {
        return Ok(disabled(source_id));
    }
    let resolver = context
        .allow_network
        .then(|| Providers::new(config, context.sync.env, user_agent));
    let resolver = resolver
        .as_ref()
        .map(|resolver| -> &dyn AsnPrefixResolver { resolver });
    let mut networks = BTreeSet::new();
    let mut observations = Vec::new();
    let mut notices = Vec::new();
    let dir = context.sync.paths.cache_dir.join("asn");
    Session::new(&dir, config, context.sync.cancellation, resolver, false).run(
        asns,
        |asn, loaded| {
            notices.extend(loaded.notices);
            observations.push(SourceObservation {
                label: format!("AS{asn}"),
                provenance: loaded.source,
            });
            if let Some(reason) = loaded.stale_reason {
                notices.push(Notice::warning(format!(
                    "Preview uses stale cached ASN prefixes for AS{asn} ({reason})"
                )));
            }
            networks.extend(loaded.prefixes);
        },
    )?;
    context.sync.cancellation.check()?;
    Ok(PreviewSourceLoad {
        primary: SyncSourceBatch {
            networks: networks.into_iter().collect(),
            notices,
        },
        fallback: Vec::new(),
        observations,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::Path;

    use super::*;
    use crate::http_client::{HttpClientError, HttpRequest, HttpResponse};
    use kidobo_app::paths::ResolvedPaths;
    use kidobo_app::source::SyncSourceContext;
    use kidobo_core::config::Config;
    use kidobo_core::temporary_bans::TemporaryBans;

    fn paths(root: &Path) -> ResolvedPaths {
        ResolvedPaths {
            root_override: Some(root.to_path_buf()),
            config_dir: root.join("config"),
            config_file: root.join("config/config.toml"),
            data_dir: root.join("data"),
            blocklist_file: root.join("data/blocklist.txt"),
            cache_dir: root.join("cache"),
            remote_cache_dir: root.join("cache/remote"),
            lock_file: root.join("cache/sync.lock"),
        }
    }

    fn context<'a>(
        paths: &'a ResolvedPaths,
        config: &'a Config,
        temporary: &'a TemporaryBans,
        env: &'a BTreeMap<OsString, OsString>,
    ) -> PreviewSourceContext<'a> {
        PreviewSourceContext {
            sync: SyncSourceContext {
                cancellation: &kidobo_app::ports::NoCancellation,
                paths,
                config,
                temporary_bans: temporary,
                cutoff: 100,
                env,
            },
            allow_network: false,
        }
    }

    struct FixtureHttp(Vec<u8>);
    impl HttpClient for FixtureHttp {
        fn fetch(&self, _: HttpRequest) -> Result<HttpResponse, HttpClientError> {
            Ok(HttpResponse {
                validator_scope: None,
                status: reqwest::StatusCode::OK,
                body: self.0.clone(),
                etag: None,
                last_modified: None,
            })
        }
    }

    fn cached(paths: &ResolvedPaths, url: &str, body: &str) {
        crate::http_cache::fetch_iplist_with_cache(
            &FixtureHttp(body.as_bytes().to_vec()),
            url,
            &paths.remote_cache_dir,
            &BTreeMap::new(),
        )
        .expect("seed validated cache fixture");
    }

    #[test]
    fn preview_and_normal_sync_register_identical_roles_order_and_failure_policy() {
        assert_eq!(
            build_preview_source_registry("test")
                .expect("preview registry")
                .descriptors(),
            crate::sync_sources::build_sync_source_registry("test")
                .expect("sync registry")
                .descriptors()
        );
    }

    #[test]
    fn pre_cancelled_chunk_starts_no_workers_or_cache_reads() {
        struct Cancelled(std::sync::atomic::AtomicUsize);
        impl kidobo_app::ports::Cancellation for Cancelled {
            fn is_cancelled(&self) -> bool {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                true
            }
        }
        let cancelled = Cancelled(std::sync::atomic::AtomicUsize::new(0));
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let results = read_chunk_with(
            &cancelled,
            &["https://a.test", "https://b.test", "https://c.test"],
            || Ok(()),
            |_| {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(ReadOnlyIplist {
                    networks: Vec::new(),
                    provenance: SourceProvenance::Unavailable,
                    notices: Vec::new(),
                })
            },
        )
        .expect("cancel without starting a worker");
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(cancelled.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn cancellation_after_spawn_is_checked_again_before_cache_io() {
        struct CancelAfterSpawn(std::sync::atomic::AtomicUsize);
        impl kidobo_app::ports::Cancellation for CancelAfterSpawn {
            fn is_cancelled(&self) -> bool {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0
            }
        }
        let cancelled = CancelAfterSpawn(std::sync::atomic::AtomicUsize::new(0));
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let results = read_chunk_with(
            &cancelled,
            &["https://a.test"],
            || Ok(()),
            |_| {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(ReadOnlyIplist {
                    networks: Vec::new(),
                    provenance: SourceProvenance::Unavailable,
                    notices: Vec::new(),
                })
            },
        )
        .expect("cancel before cache reads");
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(cancelled.0.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn preview_worker_startup_failure_discards_partial_remote_results() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for failed_launch in [1, 2] {
            let entered = Barrier::new(2);
            let finished = AtomicUsize::new(0);
            let mut launches = 0;
            let result = read_chunk_with(
                &kidobo_app::ports::NoCancellation,
                &["https://a.test", "https://b.test", "https://c.test"],
                || {
                    launches += 1;
                    if launches == failed_launch {
                        if failed_launch > 1 {
                            entered.wait();
                        }
                        return Err(std::io::Error::other("fixture worker startup failure"));
                    }
                    Ok(())
                },
                |url| {
                    assert_eq!(url, "https://a.test");
                    entered.wait();
                    finished.fetch_add(1, Ordering::Relaxed);
                    Ok(ReadOnlyIplist {
                        networks: Vec::new(),
                        provenance: SourceProvenance::Cache,
                        notices: Vec::new(),
                    })
                },
            );
            assert!(matches!(
                result,
                Err(AppError::SourceWorker {
                    provider: "remote-feeds",
                    source,
                }) if source.to_string() == "fixture worker startup failure"
            ));
            assert_eq!(launches, failed_launch);
            assert_eq!(finished.load(Ordering::Relaxed), failed_launch - 1);
        }
    }

    #[test]
    fn local_preview_returns_saved_entries_without_sidecars_or_rewrites() {
        let root = tempfile::tempdir().expect("root");
        let paths = paths(root.path());
        fs::create_dir_all(&paths.data_dir).expect("data");
        let original = "# preserve\r\n192.0.2.128/25\r\n192.0.2.0/25\r\n192.0.2.1\n";
        fs::write(&paths.blocklist_file, original).expect("source");
        let config = Config::from_toml_str("[ipset]\nset_name='kidobo'\n").expect("config");
        let load = local(&context(
            &paths,
            &config,
            &TemporaryBans::default(),
            &BTreeMap::new(),
        ))
        .expect("read-only local plan");
        assert_eq!(
            load.primary
                .networks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.128/25", "192.0.2.0/25", "192.0.2.1/32"]
        );
        assert_eq!(
            crate::limited_io::read_to_string_with_limit(
                &paths.blocklist_file,
                crate::blocklist_file::BLOCKLIST_READ_LIMIT
            )
            .expect("preserved source"),
            original
        );
        assert!(!paths.cache_dir.exists());
    }

    #[test]
    fn offline_remote_observations_are_unique_ordered_and_aggregate_cidrs_are_deduplicated() {
        let root = tempfile::tempdir().expect("root");
        let paths = paths(root.path());
        let config = Config::from_toml_str("[ipset]\nset_name='kidobo'\n[remote]\nurls=['https://z.test/feed','https://a.test/feed','https://a.test/feed']\n").expect("config");
        for url in &config.remote.urls {
            cached(&paths, url, "203.0.113.0/24\n");
        }
        let load = remote(
            &context(&paths, &config, &TemporaryBans::default(), &BTreeMap::new()),
            "test",
        )
        .expect("offline remote data");
        assert_eq!(load.primary.networks.len(), 1);
        assert_eq!(
            load.observations
                .iter()
                .map(|source| source.label.as_str())
                .collect::<Vec<_>>(),
            ["https://a.test/feed", "https://z.test/feed"]
        );
        assert!(
            load.observations
                .iter()
                .all(|source| source.provenance == SourceProvenance::Cache)
        );
    }

    #[test]
    fn preview_remote_aggregate_rejects_many_individually_acceptable_feeds() {
        let root = tempfile::tempdir().expect("root");
        let paths = paths(root.path());
        let config = Config::from_toml_str("[ipset]\nset_name='kidobo'\nmaxelem=1\n[remote]\nurls=['https://a.test/feed','https://b.test/feed','https://c.test/feed']\n").expect("config");
        for (group, url) in (0..3_u32).zip(&config.remote.urls) {
            let body = (0..3000_u32).fold(String::new(), |mut body, entry| {
                writeln!(
                    body,
                    "{}/32",
                    Ipv4Addr::from((10_u32 << 24) + (group << 16) + entry)
                )
                .expect("fixture body");
                body
            });
            cached(&paths, url, &body);
        }
        match remote(
            &context(&paths, &config, &TemporaryBans::default(), &BTreeMap::new()),
            "test",
        )
        .expect_err("aggregate admission enforced")
        {
            AppError::SourceAggregateBudgetExceeded { entries, limit } => {
                assert_eq!(entries, 8193);
                assert_eq!(limit, 8192);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
