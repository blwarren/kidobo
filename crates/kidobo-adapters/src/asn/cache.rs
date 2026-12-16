//! Bounded ASN cache. A single comment keeps the metadata atomic with its CIDRs.

use super::{Answer, AsnError, RipeMetadata, is_default_route};
use crate::limited_io::{read_to_string_with_limit, write_string_atomic_with_limit};
use kidobo_app::asn::CachedSource;
use kidobo_core::config::AsnProvider;
use kidobo_core::network::{CanonicalCidr, parse_ip_cidr_token};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(super) const ASN_CACHE_FILE_READ_LIMIT: usize = 8 * 1024 * 1024;
const HEADER: &str = "# kidobo-asn-cache-v2 ";

pub(super) fn asn_cache_file(cache_dir: &Path, asn: u32) -> PathBuf {
    cache_dir.join(format!("as{asn}.iplist"))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    asn: u32,
    provider: AsnProvider,
    providers: Vec<AsnProvider>,
    fetched_at: u64,
    v4: usize,
    v6: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    ripe: Option<RipeMetadata>,
    // Retain the regression guard when bgpq4 replaces a RIS cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_ripe_query: Option<u64>,
}

pub(super) struct CacheEntry {
    meta: Metadata,
    pub(super) prefixes: Vec<CanonicalCidr>,
}

impl CacheEntry {
    pub(super) fn new(
        asn: u32,
        provider: AsnProvider,
        providers: &[AsnProvider],
        fetched_at: u64,
        answer: Answer,
        previous: Option<u64>,
    ) -> Self {
        let v4 = answer
            .prefixes
            .iter()
            .filter(|p| matches!(p, CanonicalCidr::V4(_)))
            .count();
        let v6 = answer.prefixes.len() - v4;
        Self {
            meta: Metadata {
                asn,
                provider,
                providers: providers.to_vec(),
                fetched_at,
                v4,
                v6,
                ripe: answer.ripe,
                previous_ripe_query: previous.filter(|_| provider != AsnProvider::Ripe),
            },
            prefixes: answer.prefixes,
        }
    }

    pub(super) fn source(&self) -> CachedSource<'_> {
        CachedSource {
            provider: self.meta.provider,
            order: &self.meta.providers,
            fetched_at: self.meta.fetched_at,
            snapshot: self.meta.ripe.as_ref().map(|r| r.query_time),
        }
    }

    pub(super) fn last_snapshot(&self) -> Option<u64> {
        self.source().snapshot.or(self.meta.previous_ripe_query)
    }

    pub(super) fn read(path: &Path, asn: u32) -> Result<Option<Self>, AsnError> {
        let error = |source| AsnError::CacheRead {
            path: path.to_owned(),
            source,
        };
        let metadata = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        let modified = metadata
            .modified()
            .map_err(error)?
            .duration_since(UNIX_EPOCH)
            .map_or(0, |t| t.as_secs());
        let text = read_to_string_with_limit(path, ASN_CACHE_FILE_READ_LIMIT).map_err(error)?;
        Ok(Self::parse(&text, asn, modified))
    }

    fn parse(text: &str, asn: u32, modified: u64) -> Option<Self> {
        let mut meta: Option<Metadata> = None;
        let mut prefixes = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with("# kidobo-asn-cache-") {
                if i != 0 {
                    return None;
                }
                if line != "# kidobo-asn-cache-v1" {
                    meta = Some(serde_json::from_str(line.strip_prefix(HEADER)?).ok()?);
                }
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cidr = parse_ip_cidr_token(line)?;
            if is_default_route(cidr) {
                return None;
            }
            prefixes.push(cidr);
        }
        if prefixes.is_empty() {
            return None;
        }
        let count = prefixes.len();
        prefixes.sort_unstable();
        prefixes.dedup();
        let Some(meta) = meta else {
            return Some(Self::new(
                asn,
                AsnProvider::Bgpq4,
                &[AsnProvider::Bgpq4],
                modified,
                Answer {
                    prefixes,
                    ripe: None,
                },
                None,
            ));
        };
        let v4 = prefixes.partition_point(|p| matches!(p, CanonicalCidr::V4(_)));
        if meta.asn != asn
            || meta.v4 != v4
            || meta.v6 != prefixes.len() - v4
            || prefixes.len() != count
            || !meta.providers.contains(&meta.provider)
            || meta.providers.len() > 2
            || meta
                .providers
                .windows(2)
                .any(|pair| pair.first() == pair.last())
            || (meta.provider == AsnProvider::Ripe) != meta.ripe.is_some()
            || meta.ripe.as_ref().is_some_and(|r| {
                !r.valid()
                    || !prefixes.iter().copied().all(super::ripe::allowed)
                    || r.query_time > meta.fetched_at
                    || meta.previous_ripe_query.is_some()
            })
            || meta.previous_ripe_query.is_some_and(|t| {
                t > meta.fetched_at || !t.is_multiple_of(super::ripe::SNAPSHOT_INTERVAL)
            })
        {
            return None;
        }
        Some(Self { meta, prefixes })
    }

    fn serialize(&self) -> io::Result<String> {
        let mut output = format!("{HEADER}{}\n", serde_json::to_string(&self.meta)?);
        for prefix in &self.prefixes {
            let prefix = prefix.to_string();
            if output.len() + prefix.len() + 1 > ASN_CACHE_FILE_READ_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("file exceeds {ASN_CACHE_FILE_READ_LIMIT} byte limit"),
                ));
            }
            output.push_str(&prefix);
            output.push('\n');
        }
        Ok(output)
    }

    pub(super) fn publish(&self, path: &Path, persist: bool) -> Result<(), AsnError> {
        let error = |source| AsnError::CacheWrite {
            path: path.to_owned(),
            source,
        };
        let output = self.serialize().map_err(error)?;
        if persist {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|source| AsnError::CacheWrite {
                    path: parent.to_owned(),
                    source,
                })?;
            }
            write_string_atomic_with_limit(path, &output, ASN_CACHE_FILE_READ_LIMIT)
                .map_err(error)?;
        }
        Ok(())
    }
}
