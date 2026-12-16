//! Offline lookup source adapter.

use std::sync::Arc;

use thiserror::Error;

use crate::asn::{AsnError, inspect_cache};
use crate::blocklist_file::{BLOCKLIST_READ_LIMIT, map_invalid_blocklist_line};
use crate::cached_sources::visit_remote_sources;
use crate::github_meta::load_cached_github_meta_safelist;
use crate::limited_io::read_optional_string_with_limit;
use crate::source_files::parse_cidr_source_line;
use crate::source_load::SourceLoadError;
use kidobo_app::AppError;
use kidobo_app::source::{
    Notice, OfflineLookupContext, OfflineLookupProvider, OfflineLookupRegistry,
};
use kidobo_core::blocklist::parse_blocklist_entry;
use kidobo_core::lookup::LookupSourceEntry;
use kidobo_core::network::CanonicalCidr;

#[derive(Debug, Error)]
enum LookupSourceLoadError {
    #[error(transparent)]
    Source(#[from] SourceLoadError),

    #[error(transparent)]
    Asn(#[from] AsnError),
}

/// Offline provider for the operator-managed local blocklist.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalBlocklistLookupProvider;

impl OfflineLookupProvider for LocalBlocklistLookupProvider {
    fn id(&self) -> &'static str {
        "local-blocklist"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        _notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        let path = &context.paths.blocklist_file;
        let Some(contents) =
            read_optional_string_with_limit(path, BLOCKLIST_READ_LIMIT).map_err(|source| {
                map_lookup_error(
                    SourceLoadError::Source {
                        path: path.clone(),
                        source,
                    }
                    .into(),
                )
            })?
        else {
            return Ok(());
        };
        let source_label: Arc<str> = Arc::from("internal:blocklist");
        let original_len = entries.len();
        for (index, line) in contents.lines().enumerate() {
            match parse_blocklist_entry(line, index + 1) {
                Ok(Some(cidr)) if context.filter.accepts(cidr) => entries.push(LookupSourceEntry {
                    source_label: Arc::clone(&source_label),
                    source_line: line.trim().to_owned(),
                    cidr,
                }),
                Ok(_) => {}
                Err(error) => {
                    entries.truncate(original_len);
                    return Err(map_invalid_blocklist_line(path, error));
                }
            }
        }
        Ok(())
    }
}

/// Offline provider for active temporary IP bans and cached temporary ASN prefixes.
#[derive(Debug, Default, Clone, Copy)]
pub struct TemporaryBanLookupProvider;

impl OfflineLookupProvider for TemporaryBanLookupProvider {
    fn id(&self) -> &'static str {
        "temporary-bans"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        append_canonical_entries(
            context,
            entries,
            "temporary:blocklist",
            context.temporary_bans.active_ips(context.cutoff),
        );
        let cache_dir = context.paths.cache_dir.join("asn");
        for asn in context.temporary_bans.active_asns(context.cutoff) {
            context.cancellation.check()?;
            let prefixes = inspect_cache(asn, &cache_dir, context.config, notices)
                .map_err(|error| map_lookup_error(LookupSourceLoadError::from(error)))?;
            if let Some(prefixes) = prefixes {
                append_canonical_entries(
                    context,
                    entries,
                    &format!("temporary:asn:AS{asn}"),
                    prefixes,
                );
            } else {
                notices.push(Notice::warning(format!("lookup ASN cache unavailable for temporary AS{asn}; this temporary ASN was not evaluated")));
            }
        }
        Ok(())
    }
}

/// Offline provider for validated v2 and legacy remote-feed caches.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemoteCacheLookupProvider;

impl OfflineLookupProvider for RemoteCacheLookupProvider {
    fn id(&self) -> &'static str {
        "remote-cache"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        _notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        let original_len = entries.len();
        let result = visit_remote_sources(&context.paths.remote_cache_dir, |_, label, contents| {
            append_source_lines(context, contents, &Arc::from(label), entries);
        });
        if result.is_err() {
            entries.truncate(original_len);
        }
        result.map_err(|error| map_lookup_error(LookupSourceLoadError::from(error)))
    }
}

/// Offline provider for explicit configuration safelist entries.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConfigSafelistLookupProvider;

impl OfflineLookupProvider for ConfigSafelistLookupProvider {
    fn id(&self) -> &'static str {
        "config-safelist"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        _notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        if let Some(config) = context.config {
            append_canonical_entries(
                context,
                entries,
                "safelist:config",
                config.safe.ips.iter().copied(),
            );
        }
        Ok(())
    }
}

/// Offline provider for a validated GitHub metadata cache.
#[derive(Debug, Default, Clone, Copy)]
pub struct GithubMetaLookupProvider;

impl OfflineLookupProvider for GithubMetaLookupProvider {
    fn id(&self) -> &'static str {
        "github-meta-cache"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        let Some(config) = context
            .config
            .filter(|config| config.safe.include_github_meta)
        else {
            return Ok(());
        };
        let Some(networks) = load_cached_github_meta_safelist(
            &context.paths.remote_cache_dir,
            &config.safe.github_meta_url,
            &config.safe.github_meta_category_mode(),
        ) else {
            notices.push(Notice::warning(
                "lookup GitHub meta safelist cache unavailable; GitHub safelist was not evaluated",
            ));
            return Ok(());
        };
        append_canonical_entries(context, entries, "safelist:github-meta", networks);
        Ok(())
    }
}

/// Offline provider for non-empty configured ASN caches.
#[derive(Debug, Default, Clone, Copy)]
pub struct AsnCacheLookupProvider;

impl OfflineLookupProvider for AsnCacheLookupProvider {
    fn id(&self) -> &'static str {
        "asn-cache"
    }

    fn append_offline(
        &self,
        context: &OfflineLookupContext<'_>,
        entries: &mut Vec<LookupSourceEntry>,
        notices: &mut Vec<Notice>,
    ) -> Result<(), AppError> {
        let Some(config) = context.config else {
            return Ok(());
        };
        let cache_dir = context.paths.cache_dir.join("asn");
        for asn in &config.asn.banned {
            let prefixes = inspect_cache(*asn, &cache_dir, context.config, notices)
                .map_err(|error| map_lookup_error(LookupSourceLoadError::from(error)))?;
            if let Some(prefixes) = prefixes {
                append_canonical_entries(context, entries, &format!("asn:AS{asn}"), prefixes);
            } else {
                notices.push(Notice::warning(format!("lookup ASN cache unavailable for AS{asn}; this configured ASN was not evaluated")));
            }
        }
        Ok(())
    }
}

/// Builds the complete deterministic registry of offline lookup providers.
///
/// # Errors
///
/// Returns [`AppError::DuplicateSourceProvider`] if the built-in provider IDs are not unique.
pub fn build_offline_lookup_registry() -> Result<OfflineLookupRegistry, AppError> {
    let mut registry = OfflineLookupRegistry::new();
    registry.register(LocalBlocklistLookupProvider)?;
    registry.register(TemporaryBanLookupProvider)?;
    registry.register(RemoteCacheLookupProvider)?;
    registry.register(ConfigSafelistLookupProvider)?;
    registry.register(GithubMetaLookupProvider)?;
    registry.register(AsnCacheLookupProvider)?;
    Ok(registry)
}

fn map_lookup_error(error: LookupSourceLoadError) -> AppError {
    AppError::LookupSourceLoad {
        source: Box::new(error),
    }
}

fn append_canonical_entries<I>(
    context: &OfflineLookupContext<'_>,
    entries: &mut Vec<LookupSourceEntry>,
    source_label: &str,
    cidrs: I,
) where
    I: IntoIterator<Item = CanonicalCidr>,
{
    let source_label: Arc<str> = Arc::from(source_label);
    entries.extend(
        cidrs
            .into_iter()
            .filter(|cidr| context.filter.accepts(*cidr))
            .map(|cidr| LookupSourceEntry {
                source_label: Arc::clone(&source_label),
                source_line: cidr.to_string(),
                cidr,
            }),
    );
}

fn append_source_lines(
    context: &OfflineLookupContext<'_>,
    contents: &str,
    source_label: &Arc<str>,
    entries: &mut Vec<LookupSourceEntry>,
) {
    entries.extend(
        contents
            .lines()
            .filter_map(parse_cidr_source_line)
            .filter(|(cidr, _)| context.filter.accepts(*cidr))
            .map(|(cidr, token)| LookupSourceEntry {
                source_label: Arc::clone(source_label),
                source_line: token.to_string(),
                cidr,
            }),
    );
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::build_offline_lookup_registry;
    use crate::hash::sha256_hex;
    use crate::path::ResolvedPaths;
    use crate::source_files::parse_cidr_source_line;
    use kidobo_app::AppError;
    use kidobo_app::source::OfflineLookupContext;
    use kidobo_core::config::Config;

    fn test_paths(root: &std::path::Path) -> ResolvedPaths {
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

    fn load_registry_sources(
        paths: &ResolvedPaths,
        config: Option<&Config>,
    ) -> Result<Vec<kidobo_core::lookup::LookupSourceEntry>, AppError> {
        build_offline_lookup_registry()?.load(
            &OfflineLookupContext {
                filter: kidobo_core::lookup::LookupFilter::All,
                temporary_bans: &kidobo_core::temporary_bans::TemporaryBans::default(),
                cutoff: 100,
                paths,
                config,
                cancellation: &kidobo_app::ports::NoCancellation,
            },
            &mut Vec::new(),
        )
    }

    #[test]
    fn temporary_lookup_uses_active_records_without_config_and_preserves_cache_files() {
        use kidobo_core::network::parse_ip_cidr_token;
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        fs::create_dir_all(paths.cache_dir.join("asn/as64513.iplist"))
            .expect("expired unusable cache");
        let cache_path = paths.cache_dir.join("asn/as64512.iplist");
        let cache_text = "192.0.2.0/24\n2001:db8:1::/64\n";
        fs::write(&cache_path, cache_text).expect("temporary ASN cache");
        let temporary = kidobo_core::temporary_bans::TemporaryBans {
            ips: [
                (parse_ip_cidr_token("198.51.100.0/24").expect("v4"), 101),
                (parse_ip_cidr_token("2001:db8::/64").expect("v6"), 100),
            ]
            .into(),
            asns: [(64512, 101), (64513, 100), (64514, 101)].into(),
        };
        let entries = build_offline_lookup_registry()
            .expect("registry")
            .load(
                &OfflineLookupContext {
                    filter: kidobo_core::lookup::LookupFilter::All,
                    paths: &paths,
                    config: None,
                    cancellation: &kidobo_app::ports::NoCancellation,
                    temporary_bans: &temporary,
                    cutoff: 100,
                },
                &mut Vec::new(),
            )
            .expect("offline temporary sources");
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.source_label.as_ref(), entry.source_line.as_str()))
                .collect::<Vec<_>>(),
            [
                ("temporary:asn:AS64512", "192.0.2.0/24"),
                ("temporary:asn:AS64512", "2001:db8:1::/64"),
                ("temporary:blocklist", "198.51.100.0/24"),
            ]
        );
        assert_eq!(
            crate::limited_io::read_to_string_with_limit(&cache_path, 1024)
                .expect("preserved cache"),
            cache_text
        );
        assert!(!paths.cache_dir.join("asn/as64514.iplist").exists());
        assert_eq!(temporary.asns[&64513], 100);
        assert!(!paths.data_dir.exists());
    }

    #[test]
    fn lookup_retains_both_source_labels_for_permanent_and_temporary_asn_overlap() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        fs::create_dir_all(paths.cache_dir.join("asn")).expect("cache dir");
        fs::write(paths.cache_dir.join("asn/as64512.iplist"), "192.0.2.0/24\n").expect("cache");
        let config = Config::from_toml_str("[ipset]\nset_name = 'kidobo'\n[safe]\ninclude_github_meta = false\n[asn]\nbanned = [64512]\n").expect("config");
        let temporary = kidobo_core::temporary_bans::TemporaryBans {
            ips: std::collections::BTreeMap::default(),
            asns: [(64512, 101)].into(),
        };
        for (cutoff, expected) in [
            (100, vec!["asn:AS64512", "temporary:asn:AS64512"]),
            (101, vec!["asn:AS64512"]),
        ] {
            let entries = build_offline_lookup_registry()
                .expect("registry")
                .load(
                    &OfflineLookupContext {
                        filter: kidobo_core::lookup::LookupFilter::All,
                        paths: &paths,
                        config: Some(&config),
                        cancellation: &kidobo_app::ports::NoCancellation,
                        temporary_bans: &temporary,
                        cutoff,
                    },
                    &mut Vec::new(),
                )
                .expect("lookup");
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.source_label.as_ref())
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(
                entries
                    .iter()
                    .all(|entry| entry.source_line == "192.0.2.0/24")
            );
        }
    }

    #[test]
    fn offline_registry_has_stable_cache_only_provider_order() {
        assert_eq!(
            build_offline_lookup_registry()
                .expect("registry")
                .provider_ids(),
            [
                "local-blocklist",
                "temporary-bans",
                "remote-cache",
                "config-safelist",
                "github-meta-cache",
                "asn-cache",
            ]
        );
    }

    #[test]
    fn loads_blocklist_and_remote_cached_sources() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());

        fs::create_dir_all(paths.blocklist_file.parent().expect("parent")).expect("mkdir data");
        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote");

        fs::write(
            &paths.blocklist_file,
            "10.0.0.0/24\n# full-line comment\n\n  198.51.100.7 \n",
        )
        .expect("write blocklist");

        fs::write(paths.remote_cache_dir.join("a.iplist"), "2001:db8::/64\n")
            .expect("write remote a");
        fs::write(
            paths.remote_cache_dir.join("a.meta.json"),
            r#"{"url":"https://example.com/allowlist.txt"}"#,
        )
        .expect("write remote meta");
        fs::write(paths.remote_cache_dir.join("ignore.txt"), "10.0.0.1\n").expect("write ignore");

        let entries = load_registry_sources(&paths, None).expect("load sources");

        let labels = entries
            .iter()
            .map(|entry| entry.source_label.as_ref())
            .collect::<Vec<_>>();
        let lines = entries
            .iter()
            .map(|entry| entry.source_line.as_str())
            .collect::<Vec<_>>();

        assert_eq!(
            labels,
            vec![
                "https://example.com/allowlist.txt",
                "internal:blocklist",
                "internal:blocklist"
            ]
        );
        assert_eq!(lines, vec!["2001:db8::/64", "10.0.0.0/24", "198.51.100.7"]);
    }

    #[test]
    fn single_lookup_retains_direct_and_mapped_lines_only() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        fs::create_dir_all(&paths.data_dir).expect("directory");
        fs::write(
            &paths.blocklist_file,
            "192.0.2.7\n192.0.2.8\n2002:c000:207::/48\n2001:db8::/32\n",
        )
        .expect("write");
        let context = OfflineLookupContext {
            filter: kidobo_core::lookup::LookupFilter::single("2002:c000:207::1", true),
            temporary_bans: &kidobo_core::temporary_bans::TemporaryBans::default(),
            cutoff: 100,
            paths: &paths,
            config: None,
            cancellation: &kidobo_app::ports::NoCancellation,
        };
        let registry = build_offline_lookup_registry().expect("registry");
        let entries = registry.load(&context, &mut Vec::new()).expect("load");
        assert_eq!(
            entries
                .iter()
                .map(|e| e.source_line.as_str())
                .collect::<Vec<_>>(),
            ["192.0.2.7", "2002:c000:207::/48"]
        );
        fs::write(&paths.blocklist_file, "192.0.2.7\ninvalid\n").expect("write");
        assert!(matches!(
            registry.load(&context, &mut Vec::new()),
            Err(AppError::BlocklistParseLine { line: 2, .. })
        ));
    }

    #[test]
    fn invalid_local_line_rolls_back_only_this_providers_entries() {
        use super::{LocalBlocklistLookupProvider, LookupSourceEntry, OfflineLookupProvider};
        use kidobo_core::network::parse_ip_cidr_strict;

        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        fs::create_dir_all(&paths.data_dir).expect("data directory");
        let invalid = "198.51.100.8 trailing junk";
        fs::write(
            &paths.blocklist_file,
            format!("\n198.51.100.7\n{invalid}\n"),
        )
        .expect("write blocklist");
        let prior = LookupSourceEntry {
            source_label: "prior".into(),
            source_line: "192.0.2.0/24".into(),
            cidr: parse_ip_cidr_strict("192.0.2.0/24").expect("valid range"),
        };
        let mut entries = vec![prior.clone()];

        let error = LocalBlocklistLookupProvider
            .append_offline(
                &OfflineLookupContext {
                    filter: kidobo_core::lookup::LookupFilter::All,
                    temporary_bans: &kidobo_core::temporary_bans::TemporaryBans::default(),
                    cutoff: 100,
                    paths: &paths,
                    config: None,
                    cancellation: &kidobo_app::ports::NoCancellation,
                },
                &mut entries,
                &mut Vec::new(),
            )
            .expect_err("reject trailing junk");
        assert!(
            matches!(error, AppError::BlocklistParseLine { path, line: 3, content }
            if path == paths.blocklist_file && content == invalid)
        );
        assert_eq!(entries, [prior]);
    }

    #[test]
    fn lookup_loads_previous_v2_and_legacy_feeds_with_original_tokens() {
        use crate::cache_generation::{GenerationFile, commit_generation, generation_candidates};
        use crate::http_cache::{RemoteCacheMetadata, remote_generation_store, url_hash_prefix};

        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let cache = &paths.remote_cache_dir;
        let url = "https://example.com/v2";
        let store = remote_generation_store(cache, url);
        let commit = |iplist: &str, previous: Option<&str>| {
            let metadata = serde_json::to_vec(&RemoteCacheMetadata {
                validator_scope: None,
                url: url.to_string(),
                etag: None,
                last_modified: None,
                sha256_raw: sha256_hex(iplist.as_bytes()),
                sha256_iplist: sha256_hex(iplist.as_bytes()),
            })
            .expect("metadata");
            commit_generation(
                &store,
                &[
                    GenerationFile {
                        name: "raw",
                        contents: iplist.as_bytes(),
                    },
                    GenerationFile {
                        name: "iplist",
                        contents: iplist.as_bytes(),
                    },
                    GenerationFile {
                        name: "meta.json",
                        contents: &metadata,
                    },
                ],
                previous,
            )
            .expect("generation")
        };
        let previous = commit("203.0.113.9/24 # previous\n", None);
        commit("192.0.2.0/24\n", Some(&previous));
        fs::write(
            generation_candidates(&store)[0].directory.join("iplist"),
            "2001:db8:ffff::/64\n",
        )
        .expect("corrupt current");
        let legacy_name = format!("{}.iplist", url_hash_prefix(url));
        fs::write(cache.join(&legacy_name), "198.51.100.0/24\n").expect("shadowed legacy");
        fs::write(
            cache.join("legacy.iplist"),
            "invalid\n2001:0db8::1/64 # legacy\n",
        )
        .expect("unshadowed legacy");

        let entries = load_registry_sources(&paths, None).expect("lookup sources");
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.source_label.as_ref(), entry.source_line.as_str()))
                .collect::<Vec<_>>(),
            [
                (url, "203.0.113.9/24"),
                ("remote:legacy.iplist", "2001:0db8::1/64"),
            ]
        );
        assert_eq!(entries[0].cidr.to_string(), "203.0.113.0/24");
        assert_eq!(entries[1].cidr.to_string(), "2001:db8::/64");

        fs::remove_dir_all(&generation_candidates(&store)[1].directory)
            .expect("remove previous generation");
        let fallback = load_registry_sources(&paths, None).expect("legacy fallback");
        assert_eq!(fallback.len(), 2);
        assert_eq!(
            fallback[0].source_label.as_ref(),
            format!("remote:{legacy_name}")
        );
        assert_eq!(fallback[0].source_line, "198.51.100.0/24");
        assert_eq!(fallback[1], entries[1]);
    }

    #[test]
    fn multiple_remote_files_with_same_label_are_all_loaded() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());

        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote");
        fs::write(paths.remote_cache_dir.join("a.iplist"), "2001:db8::/64\n")
            .expect("write remote a");
        fs::write(paths.remote_cache_dir.join("b.iplist"), "10.0.0.0/24\n")
            .expect("write remote b");
        fs::write(
            paths.remote_cache_dir.join("a.meta.json"),
            r#"{"url":"https://example.com/shared.txt"}"#,
        )
        .expect("write remote meta a");
        fs::write(
            paths.remote_cache_dir.join("b.meta.json"),
            r#"{"url":"https://example.com/shared.txt"}"#,
        )
        .expect("write remote meta b");

        let entries = load_registry_sources(&paths, None).expect("load sources");
        let rendered = entries
            .iter()
            .map(|entry| {
                (
                    entry.source_label.as_ref().to_string(),
                    entry.source_line.clone(),
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            rendered,
            vec![
                (
                    "https://example.com/shared.txt".to_string(),
                    "10.0.0.0/24".to_string(),
                ),
                (
                    "https://example.com/shared.txt".to_string(),
                    "2001:db8::/64".to_string(),
                ),
            ]
        );
    }

    #[test]
    fn loads_all_configured_safelist_and_cached_asn_sources() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let config = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             enable_ipv6 = false\n\
             [safe]\n\
             ips = ['10.0.0.0/24', '2001:db8::/64']\n\
             include_github_meta = true\n\
             github_meta_categories = ['api']\n\
             [asn]\n\
             banned = [64512, 64513]\n",
        )
        .expect("valid config");

        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote cache");
        fs::create_dir_all(paths.cache_dir.join("asn")).expect("mkdir ASN cache");
        fs::write(
            paths.remote_cache_dir.join("github-meta.raw.json"),
            r#"{"api":["192.0.2.0/24","2001:db8:1::/64"]}"#,
        )
        .expect("write GitHub cache");
        fs::write(
            paths.remote_cache_dir.join("github-meta.categories.json"),
            r#"{"mode":"selected","categories":["api"]}"#,
        )
        .expect("write GitHub category cache");
        fs::write(
            paths.cache_dir.join("asn/as64512.iplist"),
            "# kidobo-asn-cache-v1\n198.51.100.0/24\n192.0.2.0/24\n2001:db8:2::/64\n",
        )
        .expect("write first ASN cache");
        fs::write(
            paths.cache_dir.join("asn/as64513.iplist"),
            "203.0.113.0/24\n192.0.2.0/24\n",
        )
        .expect("write second ASN cache");
        fs::write(
            paths.cache_dir.join("asn/as64514.iplist"),
            "100.64.0.0/10\n",
        )
        .expect("write unconfigured ASN cache");

        let entries = load_registry_sources(&paths, Some(&config)).expect("load sources");
        let rendered = entries
            .iter()
            .map(|entry| (entry.source_label.as_ref(), entry.source_line.as_str()))
            .collect::<Vec<_>>();

        assert_eq!(
            rendered,
            vec![
                ("asn:AS64512", "192.0.2.0/24"),
                ("asn:AS64512", "198.51.100.0/24"),
                ("asn:AS64512", "2001:db8:2::/64"),
                ("asn:AS64513", "192.0.2.0/24"),
                ("asn:AS64513", "203.0.113.0/24"),
                ("safelist:config", "10.0.0.0/24"),
                ("safelist:config", "2001:db8::/64"),
                ("safelist:github-meta", "192.0.2.0/24"),
                ("safelist:github-meta", "2001:db8:1::/64"),
            ]
        );
    }

    #[test]
    fn loads_static_safelist_without_cache_directories() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let config = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             [safe]\n\
             ips = ['192.0.2.0/24']\n\
             include_github_meta = false\n",
        )
        .expect("valid config");

        let entries = load_registry_sources(&paths, Some(&config)).expect("load sources");

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source_label.as_ref(), "safelist:config");
        assert_eq!(entries[0].source_line, "192.0.2.0/24");
    }

    #[test]
    fn github_safelist_respects_custom_url_and_selected_categories() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let github_meta_url = "https://example.com/meta.json";
        let config = Config::from_toml_str(&format!(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             [safe]\n\
             include_github_meta = true\n\
             github_meta_url = '{github_meta_url}'\n\
             github_meta_categories = ['api']\n"
        ))
        .expect("valid config");
        let raw = br#"{"api":["192.0.2.0/24"],"actions":["198.51.100.0/24"]}"#;

        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote cache");
        fs::write(paths.remote_cache_dir.join("github-meta.raw.json"), raw)
            .expect("write GitHub cache");
        fs::write(
            paths.remote_cache_dir.join("github-meta.meta.json"),
            format!(
                r#"{{"url":"{github_meta_url}","etag":null,"last_modified":null,"sha256_raw":"{}"}}"#,
                sha256_hex(raw)
            ),
        )
        .expect("write GitHub metadata");
        fs::write(
            paths.remote_cache_dir.join("github-meta.categories.json"),
            r#"{"mode":"selected","categories":["api"]}"#,
        )
        .expect("write GitHub category cache");

        let entries = load_registry_sources(&paths, Some(&config)).expect("load sources");
        let rendered = entries
            .iter()
            .map(|entry| (entry.source_label.as_ref(), entry.source_line.as_str()))
            .collect::<Vec<_>>();

        assert_eq!(rendered, vec![("safelist:github-meta", "192.0.2.0/24")]);
    }

    #[test]
    fn missing_configured_asn_cache_is_not_resolved_or_globbed() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let config = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             [safe]\n\
             include_github_meta = false\n\
             [asn]\n\
             banned = [64512]\n",
        )
        .expect("valid config");

        fs::create_dir_all(paths.cache_dir.join("asn")).expect("mkdir ASN cache");
        fs::write(
            paths.cache_dir.join("asn/as64513.iplist"),
            "203.0.113.0/24\n",
        )
        .expect("write unconfigured ASN cache");

        let entries = load_registry_sources(&paths, Some(&config)).expect("load sources");

        assert_eq!(entries.len(), 0);
    }

    #[test]
    fn disabled_github_safelist_cache_is_not_loaded() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());
        let config = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             [safe]\n\
             include_github_meta = false\n\
             github_meta_categories = ['api']\n",
        )
        .expect("valid config");

        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote cache");
        fs::write(
            paths.remote_cache_dir.join("github-meta.raw.json"),
            r#"{"api":["192.0.2.0/24"]}"#,
        )
        .expect("write GitHub cache");
        fs::write(
            paths.remote_cache_dir.join("github-meta.categories.json"),
            r#"{"mode":"selected","categories":["api"]}"#,
        )
        .expect("write GitHub category cache");

        let entries = load_registry_sources(&paths, Some(&config)).expect("load sources");

        assert_eq!(entries.len(), 0);
    }

    #[test]
    fn missing_source_files_return_empty_entries() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());

        let entries = load_registry_sources(&paths, None).expect("load sources");
        assert_eq!(entries.len(), 0);
    }

    #[test]
    fn source_read_errors_are_reported() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());

        fs::create_dir_all(paths.blocklist_file.parent().expect("parent")).expect("mkdir data");
        fs::create_dir_all(&paths.blocklist_file).expect("make dir instead of file");

        let err = load_registry_sources(&paths, None).expect_err("must fail");
        assert!(err.to_string().contains("failed to read source file"));
    }

    #[test]
    fn oversized_remote_iplist_is_rejected() {
        let temp = TempDir::new().expect("tempdir");
        let paths = test_paths(temp.path());

        fs::create_dir_all(&paths.remote_cache_dir).expect("mkdir remote");
        fs::write(
            paths.remote_cache_dir.join("a.iplist"),
            "1".repeat(crate::source_files::SOURCE_FILE_READ_LIMIT + 1),
        )
        .expect("write oversized iplist");

        let err = load_registry_sources(&paths, None).expect_err("must fail");
        assert!(err.to_string().contains("file exceeds 16777216 byte limit"));
    }

    #[test]
    fn parse_lookup_source_line_tolerates_comments_and_blank_lines() {
        assert!(parse_cidr_source_line("# comment").is_none());
        assert!(parse_cidr_source_line("   ").is_none());

        let parsed = parse_cidr_source_line("203.0.113.1 # trailing").expect("parse");
        assert_eq!(parsed.1, "203.0.113.1");
    }
}
