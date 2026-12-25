//! Cached source loading adapter.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::http_cache::visit_offline_remote_generations;
use crate::source_files::{
    REMOTE_META_READ_LIMIT, RemoteCacheFilesError, SOURCE_FILE_READ_LIMIT,
    collect_remote_cache_files, parse_cidr_source_line, read_labeled_remote_cache,
};
use crate::source_load::SourceLoadError;
use kidobo_core::network::CanonicalCidr;

/// One canonical entry retained from an offline remote cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRemoteEntry {
    /// Canonical CIDR used by lookup.
    pub cidr: CanonicalCidr,
    /// Original cached source line shown to the operator.
    pub source_line: String,
}

/// One validated legacy or v2 remote cache source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRemoteSource {
    /// Selected iplist file path.
    pub path: PathBuf,
    /// Configured URL when valid metadata is available, otherwise a stable cache label.
    pub label: String,
    /// Parsed canonical entries.
    pub entries: Vec<CachedRemoteEntry>,
}

/// Loads cached remote feeds in deterministic label and path order.
///
/// # Errors
///
/// Returns [`SourceLoadError`] when the cache directory cannot be enumerated or a selected source
/// cannot be read within its configured bound.
pub fn load_remote_sources(
    remote_cache_dir: &Path,
) -> Result<Vec<CachedRemoteSource>, SourceLoadError> {
    let mut sources = Vec::new();
    visit_remote_sources(remote_cache_dir, |path, label, contents| {
        sources.push(CachedRemoteSource {
            path,
            label,
            entries: parse_cached_entries(contents),
        });
    })?;
    sources.sort_by(|left, right| {
        (left.label.as_str(), left.path.as_os_str())
            .cmp(&(right.label.as_str(), right.path.as_os_str()))
    });
    Ok(sources)
}

pub(crate) fn visit_remote_sources(
    remote_cache_dir: &Path,
    mut visit: impl FnMut(PathBuf, String, &str),
) -> Result<(), SourceLoadError> {
    let mut remote_files = match collect_remote_cache_files(remote_cache_dir) {
        Ok(files) => files,
        Err(RemoteCacheFilesError::ReadDir(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(RemoteCacheFilesError::ReadDir(source)) => {
            return Err(SourceLoadError::CacheDir {
                path: remote_cache_dir.to_path_buf(),
                source,
            });
        }
        Err(RemoteCacheFilesError::ReadDirEntry(source)) => {
            return Err(SourceLoadError::CacheDirEntry {
                path: remote_cache_dir.to_path_buf(),
                source,
            });
        }
    };

    let mut generation_hashes = BTreeSet::new();
    visit_offline_remote_generations(remote_cache_dir, |source| {
        generation_hashes.insert(source.url_hash);
        visit(source.iplist_path, source.label, &source.iplist);
    })
    .map_err(|source| SourceLoadError::CacheDir {
        path: remote_cache_dir.join("v2/remote"),
        source,
    })?;

    remote_files.sort();
    for path in remote_files {
        if path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| generation_hashes.contains(stem))
        {
            continue;
        }
        let (label, contents) =
            read_labeled_remote_cache(&path, SOURCE_FILE_READ_LIMIT, REMOTE_META_READ_LIMIT)
                .map_err(|err| SourceLoadError::Source {
                    path: path.clone(),
                    source: err,
                })?;

        visit(path, label, &contents);
    }
    Ok(())
}

fn parse_cached_entries(contents: &str) -> Vec<CachedRemoteEntry> {
    contents
        .lines()
        .filter_map(parse_cidr_source_line)
        .map(|(cidr, token)| CachedRemoteEntry {
            cidr,
            source_line: token.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::load_remote_sources;
    use crate::cache_generation::{GenerationFile, commit_generation};
    use crate::hash::sha256_hex;
    use crate::http_cache::{RemoteCacheMetadata, remote_generation_store, url_hash_prefix};
    use crate::source_load::SourceLoadError;

    #[test]
    fn legacy_cache_lookup_accepts_remote_feed_tokens() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join("feed.iplist"),
            "\u{feff}192.0.2.1\n198.51.100.0/24,description\n203.0.113.0/24 comment\n\
             # header\ninvalid,ignored\n2001:DB8::/64,description\n",
        )
        .expect("legacy cache");
        let sources = load_remote_sources(temp.path()).expect("load");
        assert_eq!(sources.len(), 1);
        assert_eq!(
            sources[0]
                .entries
                .iter()
                .map(|entry| entry.source_line.as_str())
                .collect::<Vec<_>>(),
            [
                "192.0.2.1",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "2001:DB8::/64"
            ]
        );
    }

    #[test]
    fn loads_remote_sources_and_sorts_by_resolved_label() {
        let temp = TempDir::new().expect("tempdir");
        let remote_cache_dir = temp.path().join("remote");
        fs::create_dir_all(&remote_cache_dir).expect("mkdir remote");

        fs::write(remote_cache_dir.join("a.iplist"), "2001:db8::/64\n").expect("write a");
        fs::write(remote_cache_dir.join("b.iplist"), "10.0.0.0/24\n").expect("write b");
        fs::write(
            remote_cache_dir.join("a.meta.json"),
            r#"{"url":"https://example.com/z.txt"}"#,
        )
        .expect("write a meta");
        fs::write(
            remote_cache_dir.join("b.meta.json"),
            serde_json::json!({
                "url": " https://example.com/a.txt ",
                "sha256_raw": sha256_hex(b"raw"),
                "sha256_iplist": sha256_hex(b"10.0.0.0/24\n"),
            })
            .to_string(),
        )
        .expect("write b meta");

        let sources = load_remote_sources(&remote_cache_dir).expect("load");
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].label, "https://example.com/a.txt");
        assert_eq!(sources[0].entries[0].source_line, "10.0.0.0/24");
        assert_eq!(sources[1].label, "https://example.com/z.txt");
    }

    #[test]
    fn label_falls_back_when_metadata_is_missing_or_invalid() {
        for metadata in [None, Some("{"), Some(r#"{"url":"   "}"#)] {
            let temp = TempDir::new().expect("tempdir");
            let remote = temp.path().join("remote");
            fs::create_dir_all(&remote).expect("mkdir remote");
            fs::write(remote.join("a.iplist"), "2001:db8::/64\n").expect("write");
            if let Some(metadata) = metadata {
                fs::write(remote.join("a.meta.json"), metadata).expect("metadata");
            }
            let sources = load_remote_sources(&remote).expect("load");
            assert_eq!(sources.len(), 1);
            assert_eq!(sources[0].label, "remote:a.iplist");
            assert_eq!(sources[0].entries[0].source_line, "2001:db8::/64");
        }
    }

    #[test]
    fn legacy_label_and_checksum_match_their_respective_schemas() {
        let temp = TempDir::new().expect("tempdir");
        let contents = "203.0.113.0/24\n";
        let url = "https://example.com/feed";
        fs::write(temp.path().join("a.iplist"), contents).expect("write a");

        for (metadata, label) in [
            (
                serde_json::json!({"url": url, "sha256_iplist": "mismatch"}),
                url,
            ),
            (
                serde_json::json!([
                    url,
                    null,
                    null,
                    null,
                    "raw",
                    sha256_hex(contents.as_bytes())
                ]),
                "remote:a.iplist",
            ),
        ] {
            fs::write(temp.path().join("a.meta.json"), metadata.to_string())
                .expect("write metadata");
            let sources = load_remote_sources(temp.path()).expect("load");
            assert_eq!(sources[0].label, label);
            assert_eq!(sources[0].entries[0].source_line, "203.0.113.0/24");
        }
    }

    #[test]
    fn hash_mismatch_is_reported() {
        let temp = TempDir::new().expect("tempdir");
        let remote_cache_dir = temp.path().join("remote");
        fs::create_dir_all(&remote_cache_dir).expect("mkdir remote");
        fs::write(remote_cache_dir.join("a.iplist"), "203.0.113.0/24\n").expect("write a");
        fs::write(
            remote_cache_dir.join("a.meta.json"),
            format!(
                "{{\"url\":\"https://example.com/a.txt\",\"etag\":null,\"last_modified\":null,\"sha256_raw\":\"{}\",\"sha256_iplist\":\"{}\"}}",
                sha256_hex(b"raw"),
                sha256_hex(b"198.51.100.0/24\n")
            ),
        )
        .expect("write meta");

        let err = load_remote_sources(&remote_cache_dir).expect_err("must fail");
        match err {
            SourceLoadError::Source { path, source } => {
                assert_eq!(path, remote_cache_dir.join("a.iplist"));
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
                assert!(source.to_string().contains("hash mismatch"));
            }
            _ => panic!("unexpected error variant"),
        }
    }

    #[test]
    fn loads_v2_generations_deterministically_without_duplicate_legacy_entries() {
        let temp = TempDir::new().expect("tempdir");
        let remote_cache_dir = temp.path().join("remote");
        fs::create_dir_all(&remote_cache_dir).expect("mkdir remote");
        let sources = [
            ("https://example.com/z.txt", "2001:db8::/64"),
            ("https://example.com/a.txt", "10.0.0.0/24"),
        ];
        for (url, iplist) in sources {
            let raw = iplist.as_bytes();
            let metadata = serde_json::to_vec_pretty(&RemoteCacheMetadata {
                validator_scope: None,
                url: url.to_string(),
                etag: None,
                last_modified: None,
                sha256_raw: sha256_hex(raw),
                sha256_iplist: sha256_hex(iplist.as_bytes()),
            })
            .expect("metadata");
            commit_generation(
                &remote_generation_store(&remote_cache_dir, url),
                &[
                    GenerationFile {
                        name: "raw",
                        contents: raw,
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
                None,
            )
            .expect("commit generation");
        }

        let duplicate_hash = url_hash_prefix("https://example.com/a.txt");
        fs::write(
            remote_cache_dir.join(format!("{duplicate_hash}.iplist")),
            "203.0.113.0/24\n",
        )
        .expect("write duplicate legacy cache");

        let loaded = load_remote_sources(&remote_cache_dir).expect("load");

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].label, "https://example.com/a.txt");
        assert_eq!(loaded[0].entries[0].source_line, "10.0.0.0/24");
        assert_eq!(loaded[1].label, "https://example.com/z.txt");
        assert_eq!(loaded[1].entries[0].source_line, "2001:db8::/64");
    }
}
