//! GitHub metadata safelist adapter.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use log::warn;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::cache_generation::{
    GenerationCandidate, GenerationFile, GenerationFileLimit, StagedGeneration,
    generation_candidates, prepare_online_generations, read_verified_generation,
    serialize_metadata, stage_generation,
};
use crate::cached_fetch::{
    cache_hash_matches, parse_json_lossy, read_optional_json_lossy, read_validated_bytes_lossy,
};
use crate::hash::sha256_hex;
use crate::http_client::{HttpClient, HttpResponse, max_http_body_bytes};
use crate::http_fetch::{
    CachedHttpValidators, ConditionalFetchResult, fetch_with_conditional_cache,
};
use kidobo_app::source::{Notice, SourceProvenance};
use kidobo_core::config::{
    DEFAULT_GITHUB_META_CATEGORIES, DEFAULT_GITHUB_META_URL, GithubMetaCategoryMode,
};
use kidobo_core::network::{
    CanonicalCidr, collapse_ipv4, collapse_ipv6, parse_ip_cidr_non_strict, split_by_family,
};

const GITHUB_META_RAW_CACHE_FILE: &str = "github-meta.raw.json";
const GITHUB_META_META_CACHE_FILE: &str = "github-meta.meta.json";
const GITHUB_META_CATEGORY_CACHE_FILE: &str = "github-meta.categories.json";
const GITHUB_META_V2_STORE: &str = "v2/github-meta";
const GENERATION_RAW_FILE: &str = "raw.json";
const GENERATION_META_FILE: &str = "meta.json";
const GENERATION_CATEGORY_FILE: &str = "categories.json";

const GITHUB_META_CACHE_READ_LIMIT: usize = 8 * 1024 * 1024;
const GITHUB_META_META_READ_LIMIT: usize = 512 * 1024;
const GITHUB_META_CATEGORY_READ_LIMIT: usize = 256 * 1024;
const GITHUB_META_MAX_ENTRIES: usize = 4_096;
const GITHUB_META_MIN_IPV4_PREFIX: u8 = 8;
const GITHUB_META_MIN_IPV6_PREFIX: u8 = 16;
const GITHUB_META_IPV4_COVERAGE_LIMIT: u64 = 1_u64 << 28;
const GITHUB_META_IPV6_COVERAGE_LIMIT: u128 = 1_u128 << 124;

/// HTTP validators and checksum bound to a GitHub metadata cache body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubMetaCacheMetadata {
    /// Configured endpoint URL whose response was cached.
    pub url: String,
    /// SHA-256 of the effective HTTP resource URL, when recorded by the transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_scope: Option<String>,
    /// Optional HTTP entity tag.
    pub etag: Option<String>,
    /// Optional HTTP last-modified validator.
    pub last_modified: Option<String>,
    /// Lowercase SHA-256 checksum of the raw response bytes.
    pub sha256_raw: String,
}

/// Category selection recorded with a GitHub metadata cache generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubMetaCategorySidecar {
    /// Stable selection mode identifier.
    pub mode: String,
    /// Sorted selected categories when the mode is explicit.
    pub categories: Vec<String>,
}

/// Origin of a GitHub metadata load result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GithubMetaSource {
    /// Newly validated network response.
    Network,
    /// Existing cache accepted after HTTP 304.
    CacheNotModified,
    /// Existing cache used after a failed or invalid refresh.
    FallbackCache,
    /// No usable network or cache data was available.
    Empty,
}

/// Selected GitHub networks and cache provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubMetaLoadResult {
    /// Canonical networks from categories compatible with the requested scope.
    pub networks: Vec<CanonicalCidr>,
    /// Data provenance.
    pub source: GithubMetaSource,
    /// Validated HTTP metadata when available.
    pub metadata: Option<GithubMetaCacheMetadata>,
}

pub(crate) struct PreparedGithubMetaLoad {
    pub(crate) primary: GithubMetaLoadResult,
    pub(crate) fallback: Vec<GithubMetaLoadResult>,
    pub(crate) pending_promotion: Option<StagedGeneration>,
    pub(crate) staging_failure: Option<GithubMetaLoadError>,
}

/// One admissible preview candidate without metadata-persistence capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadOnlyGithubBatch {
    pub(crate) networks: Vec<CanonicalCidr>,
    pub(crate) provenance: SourceProvenance,
}

/// Data-only current and fallback candidates for the application's safelist admission checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadOnlyGithubMeta {
    pub(crate) primary: ReadOnlyGithubBatch,
    pub(crate) fallback: Vec<Vec<CanonicalCidr>>,
    pub(crate) notices: Vec<Notice>,
}

/// Failure to persist a fully validated GitHub metadata generation.
#[derive(Debug, Error)]
pub enum GithubMetaLoadError {
    /// The selected manifest could not be made durable before reuse.
    #[error("failed to synchronize github meta cache manifest directory {path}: {source}")]
    SyncManifestDirectory {
        /// Cache generation store path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// A generation member or manifest could not be atomically written.
    #[error("failed to write github meta cache file {path}: {source}")]
    WriteCacheFile {
        /// Cache generation store path.
        path: PathBuf,
        /// Serialization or filesystem diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CategorySelection {
    All,
    Selected(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachePaths {
    raw: PathBuf,
    metadata: PathBuf,
    category_sidecar: PathBuf,
    generation_store: PathBuf,
    cache_root: PathBuf,
}

#[derive(Debug, Clone, Default)]
struct GithubMetaCache {
    networks: Option<Vec<CanonicalCidr>>,
    meta: Option<GithubMetaCacheMetadata>,
    generation_id: Option<String>,
    previous: Vec<GithubMetaLoadResult>,
}

impl CachePaths {
    fn from_cache_dir(cache_dir: &Path) -> Self {
        Self {
            raw: cache_dir.join(GITHUB_META_RAW_CACHE_FILE),
            metadata: cache_dir.join(GITHUB_META_META_CACHE_FILE),
            category_sidecar: cache_dir.join(GITHUB_META_CATEGORY_CACHE_FILE),
            generation_store: cache_dir.join(GITHUB_META_V2_STORE),
            cache_root: cache_dir.to_path_buf(),
        }
    }
}

/// Loads the selected GitHub metadata networks with conditional cache fallback.
///
/// # Errors
///
/// Returns [`GithubMetaLoadError::WriteCacheFile`] when a valid network response cannot be
/// persisted atomically and no compatible fallback exists, or when promotion fails. Network and
/// invalid-response failures otherwise use a validated fallback.
#[cfg(test)]
pub fn load_github_meta_safelist(
    client: &dyn HttpClient,
    cache_dir: &Path,
    github_meta_url: &str,
    category_mode: &GithubMetaCategoryMode,
    env: &BTreeMap<OsString, OsString>,
) -> Result<GithubMetaLoadResult, GithubMetaLoadError> {
    let prepared =
        prepare_github_meta_safelist(client, cache_dir, github_meta_url, category_mode, env)?;
    if let Some(promotion) = prepared.pending_promotion {
        promotion
            .promote()
            .map_err(|err| GithubMetaLoadError::WriteCacheFile {
                path: CachePaths::from_cache_dir(cache_dir)
                    .generation_store
                    .join("current.json"),
                source: Box::new(err),
            })?;
    }
    Ok(prepared.primary)
}

pub(crate) fn prepare_github_meta_safelist(
    client: &dyn HttpClient,
    cache_dir: &Path,
    github_meta_url: &str,
    category_mode: &GithubMetaCategoryMode,
    env: &BTreeMap<OsString, OsString>,
) -> Result<PreparedGithubMetaLoad, GithubMetaLoadError> {
    let selection = CategorySelection::from_mode(category_mode);
    let max_bytes = max_http_body_bytes(env).min(GITHUB_META_CACHE_READ_LIMIT);
    let paths = CachePaths::from_cache_dir(cache_dir);
    prepare_online_generations(&paths.generation_store, cache_dir).map_err(|source| {
        GithubMetaLoadError::SyncManifestDirectory {
            path: paths.generation_store.clone(),
            source,
        }
    })?;
    let cache = read_github_meta_cache(&paths, &selection, github_meta_url);

    match fetch_with_conditional_cache(
        client,
        github_meta_url,
        max_bytes,
        cache.http_validators(),
        cache.networks.is_some(),
        "github meta",
    ) {
        ConditionalFetchResult::CacheNotModified => {
            let mut cache = cache;
            if let Some(networks) = cache.networks.take() {
                let metadata = cache.meta.take();
                Ok(PreparedGithubMetaLoad {
                    staging_failure: None,
                    primary: GithubMetaLoadResult {
                        networks,
                        source: GithubMetaSource::CacheNotModified,
                        metadata,
                    },
                    fallback: cache.previous,
                    pending_promotion: None,
                })
            } else {
                Ok(prepared_github_fallback(cache))
            }
        }
        ConditionalFetchResult::FallbackCache => Ok(prepared_github_fallback(cache)),
        ConditionalFetchResult::Network(response) => handle_network_response(
            response,
            &paths,
            github_meta_url,
            max_bytes,
            cache,
            &selection,
        ),
    }
}

#[must_use]
/// Loads a validated compatible GitHub metadata cache without network access.
///
/// The current v2 generation is preferred, followed by previous and legacy data.
pub fn load_cached_github_meta_safelist(
    cache_dir: &Path,
    github_meta_url: &str,
    category_mode: &GithubMetaCategoryMode,
) -> Option<Vec<CanonicalCidr>> {
    let selection = CategorySelection::from_mode(category_mode);
    let paths = CachePaths::from_cache_dir(cache_dir);

    read_github_meta_cache(&paths, &selection, github_meta_url).networks
}

/// Selects compatible cached GitHub data, optionally refreshing in memory, without cache writes.
pub(crate) fn read_github_meta_for_preview(
    client: Option<&dyn HttpClient>,
    cache_dir: &Path,
    github_meta_url: &str,
    category_mode: &GithubMetaCategoryMode,
    env: &BTreeMap<OsString, OsString>,
) -> ReadOnlyGithubMeta {
    let selection = CategorySelection::from_mode(category_mode);
    let cache = read_github_meta_cache(
        &CachePaths::from_cache_dir(cache_dir),
        &selection,
        github_meta_url,
    );
    let Some(client) = client else {
        return read_only_github_cached(cache, SourceProvenance::Cache, true);
    };
    let max_bytes = max_http_body_bytes(env).min(GITHUB_META_CACHE_READ_LIMIT);
    match fetch_with_conditional_cache(
        client,
        github_meta_url,
        max_bytes,
        cache.http_validators(),
        cache.networks.is_some(),
        "github meta",
    ) {
        ConditionalFetchResult::CacheNotModified => {
            read_only_github_cached(cache, SourceProvenance::Cache, false)
        }
        ConditionalFetchResult::FallbackCache => {
            read_only_github_cached(cache, SourceProvenance::FallbackCache, false)
        }
        ConditionalFetchResult::Network(response) => {
            let Some(networks) = validate_github_response(&response, max_bytes, &selection) else {
                return read_only_github_cached(cache, SourceProvenance::FallbackCache, false);
            };
            ReadOnlyGithubMeta {
                primary: ReadOnlyGithubBatch {
                    networks,
                    provenance: SourceProvenance::Network,
                },
                fallback: cache
                    .into_fallback_results()
                    .into_iter()
                    .map(|fallback| fallback.networks)
                    .collect(),
                notices: Vec::new(),
            }
        }
    }
}

fn read_only_github_cached(
    cache: GithubMetaCache,
    provenance: SourceProvenance,
    offline: bool,
) -> ReadOnlyGithubMeta {
    let GithubMetaCache {
        networks, previous, ..
    } = cache;
    let fallback = previous
        .into_iter()
        .map(|fallback| fallback.networks)
        .collect();
    let Some(networks) = networks else {
        return ReadOnlyGithubMeta {
            primary: ReadOnlyGithubBatch {
                networks: Vec::new(),
                provenance: SourceProvenance::Unavailable,
            },
            fallback,
            notices: vec![Notice::warning(
                "no compatible GitHub metadata is available for this preview",
            )],
        };
    };
    let notices = if offline {
        vec![Notice::info(
            "preview uses validated cached GitHub metadata without refreshing it; freshness is unknown",
        )]
    } else if provenance == SourceProvenance::FallbackCache {
        vec![Notice::warning(
            "GitHub metadata refresh was unavailable or rejected; preview uses validated cached data",
        )]
    } else {
        Vec::new()
    };
    ReadOnlyGithubMeta {
        primary: ReadOnlyGithubBatch {
            networks,
            provenance,
        },
        fallback,
        notices,
    }
}

fn read_github_meta_cache(
    paths: &CachePaths,
    selection: &CategorySelection,
    github_meta_url: &str,
) -> GithubMetaCache {
    let mut selected: Option<GithubMetaCache> = None;
    for candidate in generation_candidates(&paths.generation_store) {
        let Some(cache) = read_github_meta_generation(candidate, selection, github_meta_url) else {
            continue;
        };
        if let Some(primary) = &mut selected {
            primary.previous.extend(cache.into_fallback_results());
        } else {
            selected = Some(cache);
        }
    }

    let legacy = read_legacy_github_meta_cache(paths, selection, github_meta_url);
    if let Some(mut primary) = selected {
        primary.previous.extend(legacy.into_fallback_results());
        primary
    } else {
        legacy
    }
}

fn read_github_meta_generation(
    candidate: GenerationCandidate,
    selection: &CategorySelection,
    github_meta_url: &str,
) -> Option<GithubMetaCache> {
    let [raw, metadata_bytes, sidecar_bytes]: [Vec<u8>; 3] = read_verified_generation(
        &candidate,
        &[
            GenerationFileLimit {
                name: GENERATION_RAW_FILE,
                read_limit: GITHUB_META_CACHE_READ_LIMIT,
            },
            GenerationFileLimit {
                name: GENERATION_META_FILE,
                read_limit: GITHUB_META_META_READ_LIMIT,
            },
            GenerationFileLimit {
                name: GENERATION_CATEGORY_FILE,
                read_limit: GITHUB_META_CATEGORY_READ_LIMIT,
            },
        ],
    )?
    .try_into()
    .ok()?;
    let meta = parse_json_lossy(
        &metadata_bytes,
        &candidate.directory.join(GENERATION_META_FILE),
        "github meta cache file",
    );
    drop(metadata_bytes);
    if !github_meta_cache_url_compatible(meta.as_ref(), github_meta_url, false) {
        return None;
    }
    let meta = meta?;
    let raw_is_valid = cache_hash_matches(
        &raw,
        &meta.sha256_raw,
        &candidate.directory.join(GENERATION_RAW_FILE),
        "github meta raw cache",
        "raw body",
    );
    let sidecar = parse_json_lossy(
        &sidecar_bytes,
        &candidate.directory.join(GENERATION_CATEGORY_FILE),
        "github meta cache file",
    )?;
    drop(sidecar_bytes);
    let networks = parse_cached_github_networks(
        raw_is_valid.then_some(raw.as_slice()),
        Some(&sidecar),
        selection,
    )?;
    Some(GithubMetaCache {
        networks: Some(networks),
        meta: Some(meta),
        generation_id: Some(candidate.id),
        previous: Vec::new(),
    })
}

fn read_legacy_github_meta_cache(
    paths: &CachePaths,
    selection: &CategorySelection,
    github_meta_url: &str,
) -> GithubMetaCache {
    let meta = read_optional_json_lossy(
        &paths.metadata,
        GITHUB_META_META_READ_LIMIT,
        "github meta cache file",
    );
    if !github_meta_cache_url_compatible(meta.as_ref(), github_meta_url, true) {
        return GithubMetaCache::default();
    }
    let raw = read_validated_bytes_lossy(
        &paths.raw,
        GITHUB_META_CACHE_READ_LIMIT,
        "github meta cache file",
        meta.as_ref().map(|metadata| metadata.sha256_raw.as_str()),
        "github meta raw cache",
        "raw body",
    );
    let sidecar = read_optional_json_lossy(
        &paths.category_sidecar,
        GITHUB_META_CATEGORY_READ_LIMIT,
        "github meta cache file",
    );
    GithubMetaCache {
        networks: parse_cached_github_networks(raw.as_deref(), sidecar.as_ref(), selection),
        meta,
        ..GithubMetaCache::default()
    }
}

fn parse_cached_github_networks(
    raw: Option<&[u8]>,
    sidecar: Option<&GithubMetaCategorySidecar>,
    selection: &CategorySelection,
) -> Option<Vec<CanonicalCidr>> {
    let raw = raw?;
    if !cache_scope_compatible(selection, sidecar) {
        warn!("github meta cache scope is incompatible with current category filter");
        return None;
    }
    let networks = parse_and_extract_networks(raw, selection);
    if networks.is_none() {
        warn!("github meta cache is invalid JSON or category data; ignoring stale cache");
    }
    networks
}

impl GithubMetaCache {
    fn http_validators(&self) -> CachedHttpValidators {
        self.meta
            .as_ref()
            .map_or_else(CachedHttpValidators::default, |meta| CachedHttpValidators {
                scope: meta.validator_scope.clone(),
                etag: meta.etag.clone(),
                last_modified: meta.last_modified.clone(),
            })
    }

    fn into_fallback_results(self) -> Vec<GithubMetaLoadResult> {
        self.networks
            .map(|networks| GithubMetaLoadResult {
                networks,
                source: GithubMetaSource::FallbackCache,
                metadata: self.meta,
            })
            .into_iter()
            .chain(self.previous)
            .collect()
    }
}

fn handle_network_response(
    response: HttpResponse,
    paths: &CachePaths,
    github_meta_url: &str,
    max_bytes: usize,
    cached: GithubMetaCache,
    selection: &CategorySelection,
) -> Result<PreparedGithubMetaLoad, GithubMetaLoadError> {
    let Some(networks) = validate_github_response(&response, max_bytes, selection) else {
        return Ok(prepared_github_fallback(cached));
    };
    let mut metadata = GithubMetaCacheMetadata {
        url: github_meta_url.to_string(),
        validator_scope: response.validator_scope,
        etag: response.etag,
        last_modified: response.last_modified,
        sha256_raw: sha256_hex(&response.body),
    };

    let pending_promotion = match stage_cache(
        paths,
        &response.body,
        &mut metadata,
        selection,
        cached.generation_id.as_deref(),
    ) {
        Ok(promotion) => promotion,
        Err(error) => {
            let mut fallback = prepared_github_fallback(cached);
            if fallback.primary.source == GithubMetaSource::Empty {
                return Err(error);
            }
            warn!("github meta cache staging failed; using validated cache: {error}");
            fallback.staging_failure = Some(error);
            return Ok(fallback);
        }
    };

    let fallback = cached.into_fallback_results();
    Ok(PreparedGithubMetaLoad {
        primary: GithubMetaLoadResult {
            networks,
            source: GithubMetaSource::Network,
            metadata: Some(metadata),
        },
        fallback,
        pending_promotion: Some(pending_promotion),
        staging_failure: None,
    })
}

fn validate_github_response(
    response: &HttpResponse,
    max_bytes: usize,
    selection: &CategorySelection,
) -> Option<Vec<CanonicalCidr>> {
    if response.status != reqwest::StatusCode::OK {
        warn!(
            "github meta fetch failed: unexpected status {}",
            response.status
        );
        return None;
    }

    if response.body.len() > max_bytes {
        warn!(
            "github meta fetch failed: body size {} exceeds max {} bytes",
            response.body.len(),
            max_bytes
        );
        return None;
    }

    let Some(networks) = parse_and_extract_networks(&response.body, selection) else {
        warn!("github meta fetch failed: response body has invalid JSON or category data");
        return None;
    };
    Some(networks)
}

fn stage_cache(
    paths: &CachePaths,
    raw: &[u8],
    metadata: &mut GithubMetaCacheMetadata,
    selection: &CategorySelection,
    previous_generation: Option<&str>,
) -> Result<StagedGeneration, GithubMetaLoadError> {
    let write_error = |err: std::io::Error| GithubMetaLoadError::WriteCacheFile {
        path: paths.generation_store.join("current.json"),
        source: Box::new(err),
    };
    let sidecar = selection.to_sidecar();
    let sidecar_bytes = serde_json::to_vec_pretty(&sidecar)
        .map_err(|err| write_error(std::io::Error::new(std::io::ErrorKind::InvalidData, err)))?;
    let metadata_bytes = serialize_metadata(metadata, GITHUB_META_META_READ_LIMIT, |metadata| {
        metadata.validator_scope = None;
        metadata.etag = None;
        metadata.last_modified = None;
    })
    .map_err(|err| write_error(std::io::Error::new(std::io::ErrorKind::InvalidData, err)))?;
    stage_generation(
        &paths.generation_store,
        &paths.cache_root,
        &[
            GenerationFile::bounded(GENERATION_RAW_FILE, raw, GITHUB_META_CACHE_READ_LIMIT)
                .map_err(write_error)?,
            GenerationFile::bounded(
                GENERATION_CATEGORY_FILE,
                &sidecar_bytes,
                GITHUB_META_CATEGORY_READ_LIMIT,
            )
            .map_err(write_error)?,
            GenerationFile::bounded(
                GENERATION_META_FILE,
                &metadata_bytes,
                GITHUB_META_META_READ_LIMIT,
            )
            .map_err(write_error)?,
        ],
        previous_generation,
    )
    .map_err(write_error)
}

fn prepared_github_fallback(cached: GithubMetaCache) -> PreparedGithubMetaLoad {
    let GithubMetaCache {
        networks,
        meta,
        previous,
        generation_id: _,
    } = cached;
    let (networks, source) = match networks {
        Some(networks) => (networks, GithubMetaSource::FallbackCache),
        None => (Vec::new(), GithubMetaSource::Empty),
    };
    PreparedGithubMetaLoad {
        primary: GithubMetaLoadResult {
            networks,
            source,
            metadata: meta,
        },
        fallback: previous,
        pending_promotion: None,
        staging_failure: None,
    }
}

fn parse_and_extract_networks(
    raw: &[u8],
    selection: &CategorySelection,
) -> Option<Vec<CanonicalCidr>> {
    let value: Value = serde_json::from_slice(raw).ok()?;
    let selected_values = match selection {
        CategorySelection::All => None,
        CategorySelection::Selected(categories) => {
            let Value::Object(root) = &value else {
                return None;
            };
            let values = categories
                .iter()
                .map(|category| root.get(category))
                .collect::<Option<Vec<_>>>()?;
            Some(values)
        }
    };

    let networks = extract_networks(&value, selection);
    if networks.is_empty() {
        let intentionally_empty = selected_values.as_ref().map_or_else(
            || is_empty_container_tree(&value),
            |values| values.iter().all(|entry| is_empty_container_tree(entry)),
        );
        if !intentionally_empty {
            return None;
        }
    }

    if !github_meta_networks_within_envelope(&networks) {
        return None;
    }

    Some(networks)
}

fn github_meta_networks_within_envelope(networks: &[CanonicalCidr]) -> bool {
    if networks.len() > GITHUB_META_MAX_ENTRIES
        || networks.iter().any(|network| match network {
            CanonicalCidr::V4(cidr) => cidr.prefix() < GITHUB_META_MIN_IPV4_PREFIX,
            CanonicalCidr::V6(cidr) => cidr.prefix() < GITHUB_META_MIN_IPV6_PREFIX,
        })
    {
        return false;
    }

    let families = split_by_family(networks);
    let ipv4_coverage = collapse_ipv4(&families.ipv4)
        .iter()
        .map(|cidr| 1_u64 << (32 - u32::from(cidr.prefix())))
        .try_fold(0_u64, u64::checked_add);
    let ipv6_coverage = collapse_ipv6(&families.ipv6)
        .iter()
        .map(|cidr| 1_u128 << (128 - u32::from(cidr.prefix())))
        .try_fold(0_u128, u128::checked_add);

    ipv4_coverage.is_some_and(|coverage| coverage <= GITHUB_META_IPV4_COVERAGE_LIMIT)
        && ipv6_coverage.is_some_and(|coverage| coverage <= GITHUB_META_IPV6_COVERAGE_LIMIT)
}

fn is_empty_container_tree(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().all(is_empty_container_tree),
        Value::Object(values) => values.values().all(is_empty_container_tree),
        _ => false,
    }
}

fn extract_networks(value: &Value, selection: &CategorySelection) -> Vec<CanonicalCidr> {
    let mut extracted = Vec::new();

    match selection {
        CategorySelection::All => collect_networks_recursively(value, &mut extracted),
        CategorySelection::Selected(categories) => {
            if let Value::Object(root) = value {
                for category in categories {
                    if let Some(category_value) = root.get(category) {
                        collect_networks_recursively(category_value, &mut extracted);
                    }
                }
            }
        }
    }

    extracted.sort_unstable();
    extracted.dedup();
    extracted
}

fn collect_networks_recursively(value: &Value, extracted: &mut Vec<CanonicalCidr>) {
    let mut queue = VecDeque::from([value]);

    while let Some(next) = queue.pop_front() {
        match next {
            Value::String(value) => {
                if let Some(cidr) = parse_ip_cidr_non_strict(value) {
                    extracted.push(cidr);
                }
            }
            Value::Array(values) => {
                for entry in values {
                    queue.push_back(entry);
                }
            }
            Value::Object(map) => {
                for entry in map.values() {
                    queue.push_back(entry);
                }
            }
            _ => {}
        }
    }
}

fn cache_scope_compatible(
    selection: &CategorySelection,
    sidecar: Option<&GithubMetaCategorySidecar>,
) -> bool {
    match selection {
        CategorySelection::All => true,
        CategorySelection::Selected(categories) => {
            let Some(sidecar) = sidecar else {
                return false;
            };

            if sidecar.mode != "selected" {
                return false;
            }

            normalize_categories(sidecar.categories.iter().map(String::as_str)) == *categories
        }
    }
}

fn github_meta_cache_url_compatible(
    meta: Option<&GithubMetaCacheMetadata>,
    configured_url: &str,
    legacy: bool,
) -> bool {
    match meta {
        Some(meta) if meta.url.trim() == configured_url.trim() => true,
        None if legacy && configured_url == DEFAULT_GITHUB_META_URL => true,
        Some(_) => {
            warn!("github meta cache URL differs from configured URL; ignoring stale cache");
            false
        }
        None => {
            warn!("github meta cache metadata is missing for custom URL; ignoring stale cache");
            false
        }
    }
}

impl CategorySelection {
    fn from_mode(mode: &GithubMetaCategoryMode) -> Self {
        match mode {
            GithubMetaCategoryMode::All => Self::All,
            GithubMetaCategoryMode::Default => {
                Self::Selected(normalize_categories(DEFAULT_GITHUB_META_CATEGORIES))
            }
            GithubMetaCategoryMode::Explicit(values) => {
                Self::Selected(normalize_categories(values.iter().map(String::as_str)))
            }
        }
    }

    fn to_sidecar(&self) -> GithubMetaCategorySidecar {
        match self {
            CategorySelection::All => GithubMetaCategorySidecar {
                mode: "all".to_string(),
                categories: Vec::new(),
            },
            CategorySelection::Selected(categories) => GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: categories.clone(),
            },
        }
    }
}

fn normalize_categories<I, S>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut unique = BTreeSet::new();

    for value in values {
        let normalized = value.as_ref().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            unique.insert(normalized);
        }
    }

    unique.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    use std::fs;
    use std::time::Duration;

    use reqwest::StatusCode;
    use tempfile::TempDir;

    use super::{
        CachePaths, CategorySelection, GITHUB_META_CATEGORY_CACHE_FILE,
        GITHUB_META_CATEGORY_READ_LIMIT, GITHUB_META_META_CACHE_FILE, GITHUB_META_META_READ_LIMIT,
        GITHUB_META_RAW_CACHE_FILE, GithubMetaCacheMetadata, GithubMetaCategorySidecar,
        GithubMetaLoadResult, GithubMetaSource, load_github_meta_safelist,
        parse_and_extract_networks, prepare_github_meta_safelist, read_github_meta_for_preview,
    };
    use crate::cache_generation::{GenerationFile, commit_generation, generation_candidates};
    use crate::hash::sha256_hex;
    use crate::http_cache::test_support::snapshot;
    use crate::http_client::test_support::{CrossOriginRedirectFixture, MockHttpClient};
    use crate::http_client::{HttpClientError, HttpResponse, ReqwestHttpClient};
    use crate::limited_io::read_bytes_with_limit;
    use kidobo_app::source::SourceProvenance;
    use kidobo_core::config::GithubMetaCategoryMode;
    use kidobo_core::network::{CanonicalCidr, Ipv4Cidr, Ipv6Cidr};

    const TEST_GITHUB_META_URL: &str = "https://api.github.com/meta";

    fn network_response(body: &[u8]) -> HttpResponse {
        HttpResponse {
            validator_scope: Some("test-resource-scope".into()),
            status: StatusCode::OK,
            body: body.to_vec(),
            etag: Some("etag-1".to_string()),
            last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_string()),
        }
    }

    fn assert_has(result: &GithubMetaLoadResult, cidr: CanonicalCidr) {
        assert!(result.networks.contains(&cidr));
    }

    fn current_generation_dir(cache_dir: &std::path::Path) -> std::path::PathBuf {
        generation_candidates(&CachePaths::from_cache_dir(cache_dir).generation_store)
            .into_iter()
            .next()
            .expect("current GitHub cache generation")
            .directory
    }

    #[test]
    fn metadata_budget_keeps_exact_limit_and_sheds_oversized_validators() {
        let env = BTreeMap::new();
        let mode = GithubMetaCategoryMode::All;
        let body = br#"{"api":["192.0.2.0/24"]}"#;
        for oversized in [false, true] {
            let temp = TempDir::new().expect("cache");
            let mut response = network_response(body);
            let mut metadata = GithubMetaCacheMetadata {
                url: TEST_GITHUB_META_URL.into(),
                validator_scope: response.validator_scope.clone(),
                etag: Some(String::new()),
                last_modified: response.last_modified.clone(),
                sha256_raw: sha256_hex(body),
            };
            let limit = GITHUB_META_META_READ_LIMIT;
            let remaining = limit - serde_json::to_vec_pretty(&metadata).expect("JSON").len();
            let etag = if oversized {
                "\\".repeat(remaining / 2 + 1)
            } else {
                "x".repeat(remaining)
            };
            metadata.etag = Some(etag.clone());
            response.etag = Some(etag);
            assert_eq!(
                serde_json::to_vec_pretty(&metadata).expect("JSON").len() > limit,
                oversized
            );
            let loaded = load_github_meta_safelist(
                &MockHttpClient::new(vec![Ok(response)]),
                temp.path(),
                TEST_GITHUB_META_URL,
                &mode,
                &env,
            )
            .expect("publish valid metadata");
            if oversized {
                metadata.validator_scope = None;
                metadata.etag = None;
                metadata.last_modified = None;
            }
            assert!(
                loaded.metadata.as_ref() == Some(&metadata),
                "returned metadata must match the persisted validator policy"
            );
            let saved = read_bytes_with_limit(
                &current_generation_dir(temp.path()).join(super::GENERATION_META_FILE),
                limit,
            )
            .expect("bounded metadata");
            assert!(
                saved == serde_json::to_vec_pretty(&metadata).expect("JSON"),
                "saved metadata must match the persisted validator policy"
            );
            let offline =
                read_github_meta_for_preview(None, temp.path(), TEST_GITHUB_META_URL, &mode, &env);
            assert_eq!(offline.primary.provenance, SourceProvenance::Cache);
            assert_eq!(offline.primary.networks, loaded.networks);
            let outage = MockHttpClient::new(vec![Err(HttpClientError::Request {
                reason: "offline".into(),
            })]);
            let cached =
                load_github_meta_safelist(&outage, temp.path(), TEST_GITHUB_META_URL, &mode, &env)
                    .expect("outage fallback");
            assert_eq!(cached.source, GithubMetaSource::FallbackCache);
            assert_eq!(cached.networks, loaded.networks);
            let requests = outage.requests();
            assert_eq!(requests[0].validator_scope, metadata.validator_scope);
            assert_eq!(requests[0].if_none_match, metadata.etag);
            assert_eq!(requests[0].if_modified_since, metadata.last_modified);
        }
    }

    #[test]
    fn unsalvageable_category_sidecar_preserves_selected_generations_and_requires_fallback() {
        let env = BTreeMap::new();
        let temp = TempDir::new().expect("cache");
        let raw = |category: &str, network: &str| format!(r#"{{"{category}":["{network}"]}}"#);
        let mut sidecar = GithubMetaCategorySidecar {
            mode: "selected".into(),
            categories: vec![String::new()],
        };
        let category = "x".repeat(
            GITHUB_META_CATEGORY_READ_LIMIT - serde_json::to_vec(&sidecar).expect("JSON").len(),
        );
        sidecar.categories[0] = category.clone();
        let sidecar_bytes = serde_json::to_vec(&sidecar).expect("compact sidecar");
        assert_eq!(sidecar_bytes.len(), GITHUB_META_CATEGORY_READ_LIMIT);

        let mode = GithubMetaCategoryMode::Explicit(vec![category.clone()]);
        let url = TEST_GITHUB_META_URL;
        let client = || {
            MockHttpClient::new(vec![Ok(network_response(
                raw(&category, "192.0.2.0/24").as_bytes(),
            ))])
        };
        let rejected = load_github_meta_safelist(&client(), temp.path(), url, &mode, &env)
            .expect_err("no fallback");
        assert!(matches!(
            rejected,
            super::GithubMetaLoadError::WriteCacheFile { .. }
        ));
        let store = CachePaths::from_cache_dir(temp.path()).generation_store;
        assert!(!store.exists());

        let mut previous = None;
        for network in ["198.51.100.0/24", "203.0.113.0/24"] {
            let raw = raw(&category, network);
            let metadata = serde_json::to_vec(&GithubMetaCacheMetadata {
                url: url.into(),
                validator_scope: None,
                etag: None,
                last_modified: None,
                sha256_raw: sha256_hex(raw.as_bytes()),
            })
            .expect("metadata");
            previous = Some(
                commit_generation(
                    &store,
                    &[
                        GenerationFile {
                            name: super::GENERATION_RAW_FILE,
                            contents: raw.as_bytes(),
                        },
                        GenerationFile {
                            name: super::GENERATION_CATEGORY_FILE,
                            contents: &sidecar_bytes,
                        },
                        GenerationFile {
                            name: super::GENERATION_META_FILE,
                            contents: &metadata,
                        },
                    ],
                    previous.as_deref(),
                )
                .expect("selected generation"),
            );
        }
        let before = snapshot(temp.path());
        let fallback = load_github_meta_safelist(&client(), temp.path(), url, &mode, &env)
            .expect("usable fallback");
        assert_eq!(fallback.source, GithubMetaSource::FallbackCache);
        assert_eq!(fallback.networks[0].to_string(), "203.0.113.0/24");
        assert!(snapshot(temp.path()) == before, "cache generations changed");
    }

    #[test]
    fn preview_keeps_current_previous_legacy_and_unselected_git_cache_state_unchanged() {
        for (corrupt, expected, fallback) in [
            (
                0,
                "203.0.113.0/24",
                &["198.51.100.0/24", "192.0.2.0/24"][..],
            ),
            (1, "198.51.100.0/24", &["192.0.2.0/24"][..]),
            (2, "192.0.2.0/24", &[][..]),
        ] {
            let temp = TempDir::new().expect("root");
            fs::write(
                temp.path().join(GITHUB_META_RAW_CACHE_FILE),
                br#"{"api":["192.0.2.0/24"]}"#,
            )
            .expect("legacy cache");
            for body in [
                br#"{"api":["198.51.100.0/24"]}"#.as_slice(),
                br#"{"api":["203.0.113.0/24"]}"#.as_slice(),
            ] {
                load_github_meta_safelist(
                    &MockHttpClient::new(vec![Ok(network_response(body))]),
                    temp.path(),
                    TEST_GITHUB_META_URL,
                    &GithubMetaCategoryMode::All,
                    &BTreeMap::new(),
                )
                .expect("seed GitHub cache");
            }
            let paths = CachePaths::from_cache_dir(temp.path());
            for candidate in generation_candidates(&paths.generation_store)
                .into_iter()
                .take(corrupt)
            {
                fs::write(
                    candidate.directory.join(super::GENERATION_RAW_FILE),
                    "corrupt raw member",
                )
                .expect("corrupt generation");
            }
            for name in ["b".repeat(64), ".staging-preview-fixture".to_string()] {
                let orphan = paths.generation_store.join("generations").join(name);
                fs::create_dir(&orphan).expect("unselected directory");
                fs::write(orphan.join("partial"), "retain unselected state").expect("partial file");
            }
            let before = snapshot(temp.path());
            let loaded = read_github_meta_for_preview(
                None,
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            );
            assert_eq!(loaded.primary.provenance, SourceProvenance::Cache);
            assert_eq!(
                loaded
                    .primary
                    .networks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                [expected]
            );
            assert_eq!(
                loaded
                    .fallback
                    .iter()
                    .map(|networks| networks.iter().map(ToString::to_string).collect::<Vec<_>>())
                    .collect::<Vec<_>>(),
                fallback
                    .iter()
                    .map(|target| vec![target.to_string()])
                    .collect::<Vec<_>>()
            );
            assert_eq!(snapshot(temp.path()), before);
        }
    }

    #[test]
    fn partial_github_response_keeps_the_selected_metadata() {
        let temp = TempDir::new().expect("root");
        let env = BTreeMap::new();
        let mode = GithubMetaCategoryMode::All;
        let body = br#"{"api":["192.0.2.0/24","203.0.113.0/24"]}"#;
        let expected = load_github_meta_safelist(
            &MockHttpClient::new(vec![Ok(network_response(body))]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &env,
        )
        .expect("seed metadata");
        let before = snapshot(temp.path());
        let mut partial = network_response(br#"{"api":["192.0.2.0/24"]}"#);
        partial.status = StatusCode::PARTIAL_CONTENT;

        let client = MockHttpClient::new(vec![Ok(partial.clone())]);
        let sync = super::prepare_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &env,
        )
        .expect("sync metadata fallback");
        assert_eq!(sync.primary.source, GithubMetaSource::FallbackCache);
        assert_eq!(sync.primary.networks, expected.networks);
        assert!(sync.pending_promotion.is_none());

        let client = MockHttpClient::new(vec![Ok(partial)]);
        let preview = read_github_meta_for_preview(
            Some(&client),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &env,
        );
        assert_eq!(preview.primary.provenance, SourceProvenance::FallbackCache);
        assert_eq!(preview.primary.networks, expected.networks);
        assert_eq!(snapshot(temp.path()), before);
    }

    #[test]
    fn preview_github_refresh_admission_and_conditional_cache_never_persist() {
        let temp = TempDir::new().expect("root");
        load_github_meta_safelist(
            &MockHttpClient::new(vec![Ok(network_response(br#"{"api":["203.0.113.0/24"]}"#))]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("seed cache");
        let before = snapshot(temp.path());
        for (response, provenance, expected) in [
            (
                Ok(network_response(br#"{"api":["198.51.100.0/24"]}"#)),
                SourceProvenance::Network,
                "198.51.100.0/24",
            ),
            (
                Ok(network_response(b"invalid JSON")),
                SourceProvenance::FallbackCache,
                "203.0.113.0/24",
            ),
            (
                Ok(network_response(br#"{"api":["0.0.0.0/0"]}"#)),
                SourceProvenance::FallbackCache,
                "203.0.113.0/24",
            ),
            (
                Err(HttpClientError::Request {
                    reason: "offline".to_string(),
                }),
                SourceProvenance::FallbackCache,
                "203.0.113.0/24",
            ),
            (
                Ok(HttpResponse {
                    validator_scope: Some("test-resource-scope".into()),
                    status: StatusCode::NOT_MODIFIED,
                    body: Vec::new(),
                    etag: None,
                    last_modified: None,
                }),
                SourceProvenance::Cache,
                "203.0.113.0/24",
            ),
        ] {
            let client = MockHttpClient::new(vec![response]);
            let loaded = read_github_meta_for_preview(
                Some(&client),
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            );
            assert_eq!(loaded.primary.provenance, provenance);
            assert_eq!(
                loaded
                    .primary
                    .networks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                [expected]
            );
            if provenance == SourceProvenance::Network {
                assert_eq!(
                    loaded
                        .fallback
                        .first()
                        .expect("fresh candidate cache fallback")
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                    ["203.0.113.0/24"]
                );
            }
            let requests = client.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].if_none_match.as_deref(), Some("etag-1"));
            assert_eq!(
                requests[0].max_body_bytes,
                super::GITHUB_META_CACHE_READ_LIMIT
            );
            assert_eq!(snapshot(temp.path()), before);
        }
    }

    #[test]
    fn preview_github_missing_cache_category_mismatch_and_304_are_read_only() {
        let temp = TempDir::new().expect("root");
        let cache = temp.path().join("missing-cache");
        let before = snapshot(temp.path());
        let offline = read_github_meta_for_preview(
            None,
            &cache,
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        );
        assert_eq!(offline.primary.provenance, SourceProvenance::Unavailable);
        assert_eq!(offline.primary.networks, []);
        let client = MockHttpClient::new(vec![
            Ok(HttpResponse {
                validator_scope: None,
                status: StatusCode::NOT_MODIFIED,
                body: Vec::new(),
                etag: None,
                last_modified: None,
            }),
            Ok(network_response(br#"{"api":["198.51.100.0/24"]}"#)),
        ]);
        let loaded = read_github_meta_for_preview(
            Some(&client),
            &cache,
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        );
        assert_eq!(loaded.primary.provenance, SourceProvenance::Network);
        assert_eq!(client.requests().len(), 2);
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{"api":["198.51.100.0/24"]}"#,
        ))]);
        let mismatch = read_github_meta_for_preview(
            Some(&client),
            &cache,
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string()]),
            &BTreeMap::new(),
        );
        assert_eq!(mismatch.primary.provenance, SourceProvenance::Unavailable);
        assert_eq!(mismatch.primary.networks, []);
        assert_eq!(snapshot(temp.path()), before);
    }

    #[test]
    fn preview_github_enforces_body_cap_and_accepts_in_memory_data_when_staging_is_blocked() {
        let temp = TempDir::new().expect("root");
        fs::write(temp.path().join("v2"), "prevent persistent staging").expect("staging blocker");
        let before = snapshot(temp.path());
        let body = br#"{"api":["198.51.100.0/24"]}"#;
        let client = MockHttpClient::new(vec![Ok(network_response(body))]);
        let large_override = BTreeMap::from([(
            crate::http_client::ENV_KIDOBO_MAX_HTTP_BODY_BYTES.into(),
            crate::http_client::MAX_HTTP_BODY_BYTES.to_string().into(),
        )]);
        let loaded = read_github_meta_for_preview(
            Some(&client),
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &large_override,
        );
        assert_eq!(loaded.primary.provenance, SourceProvenance::Network);
        assert_eq!(
            client.requests()[0].max_body_bytes,
            super::GITHUB_META_CACHE_READ_LIMIT
        );
        for (limit, expected) in [
            (body.len(), SourceProvenance::Network),
            (body.len() - 1, SourceProvenance::Unavailable),
        ] {
            let client = MockHttpClient::new(vec![Ok(network_response(body))]);
            let env = BTreeMap::from([(
                crate::http_client::ENV_KIDOBO_MAX_HTTP_BODY_BYTES.into(),
                limit.to_string().into(),
            )]);
            let result = read_github_meta_for_preview(
                Some(&client),
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &env,
            );
            assert_eq!(result.primary.provenance, expected);
            assert_eq!(client.requests()[0].max_body_bytes, limit);
        }
        assert_eq!(snapshot(temp.path()), before);
    }

    #[test]
    fn fetches_and_filters_default_categories() {
        let temp = TempDir::new().expect("tempdir");
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{
                "api": ["192.30.252.0/22", "2001:db8::1"],
                "git": ["198.51.100.7"],
                "hooks": ["10.0.0.0/24"],
                "packages": ["203.0.113.0/24"],
                "actions": ["203.0.114.0/24"]
            }"#,
        ))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);
        let mut networks = result
            .networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        networks.sort();
        assert_eq!(
            networks,
            [
                "10.0.0.0/24",
                "192.30.252.0/22",
                "198.51.100.7/32",
                "2001:db8::1/128",
                "203.0.113.0/24",
            ]
        );

        let requests = client.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, TEST_GITHUB_META_URL);
    }

    #[test]
    fn explicit_category_filter_is_applied() {
        let temp = TempDir::new().expect("tempdir");
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{
                "api": ["192.30.252.0/22"],
                "hooks": ["10.0.0.0/24"],
                "packages": ["203.0.113.0/24"]
            }"#,
        ))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);
        assert_eq!(
            result.networks,
            vec![CanonicalCidr::V4(
                Ipv4Cidr::new(std::net::Ipv4Addr::from(0x0a00_0000_u32), 24)
                    .expect("valid test CIDR")
            )]
        );
    }

    #[test]
    fn staging_failure_retains_current_or_previous_github_generation() {
        for corrupt_current in [false, true] {
            let temp = TempDir::new().expect("tempdir");
            for body in [
                br#"{"hooks":["203.0.113.0/24"]}"#.as_slice(),
                br#"{"hooks":["198.51.100.0/24"]}"#.as_slice(),
            ] {
                let client = MockHttpClient::new(vec![Ok(network_response(body))]);
                load_github_meta_safelist(
                    &client,
                    temp.path(),
                    TEST_GITHUB_META_URL,
                    &GithubMetaCategoryMode::All,
                    &BTreeMap::new(),
                )
                .expect("seed");
            }
            if corrupt_current {
                fs::write(
                    current_generation_dir(temp.path()).join(super::GENERATION_RAW_FILE),
                    b"corrupt",
                )
                .expect("corrupt");
            }
            let client = crate::http_cache::test_support::StagingFailureClient {
                cache_dir: temp.path(),
                response: network_response(br#"{"hooks":["192.0.2.0/24"]}"#),
            };
            let result = super::prepare_github_meta_safelist(
                &client,
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            );
            client.restore_store();
            let prepared = result.expect("fallback");
            assert_eq!(prepared.primary.source, GithubMetaSource::FallbackCache);
            assert_eq!(
                prepared.primary.networks[0].to_string(),
                if corrupt_current {
                    "203.0.113.0/24"
                } else {
                    "198.51.100.0/24"
                }
            );
            assert!(prepared.staging_failure.is_some());
            assert!(prepared.pending_promotion.is_none());
        }
    }

    #[test]
    fn staging_failure_retains_legacy_fallback_and_rejects_absent_cache() {
        for raw in [
            Some(br#"{"hooks":["203.0.113.0/24"]}"#.as_slice()),
            Some(b"{}".as_slice()),
            None,
        ] {
            let temp = TempDir::new().expect("tempdir");
            fs::write(temp.path().join("v2"), b"block generation staging").expect("block");
            if let Some(raw) = raw {
                fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), raw).expect("legacy");
            }
            let client = MockHttpClient::new(vec![Ok(network_response(
                br#"{"hooks":["198.51.100.0/24"]}"#,
            ))]);
            let result = super::prepare_github_meta_safelist(
                &client,
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            );
            if let Some(raw) = raw {
                let prepared = result.expect("fallback");
                assert_eq!(prepared.primary.source, GithubMetaSource::FallbackCache);
                assert!(prepared.staging_failure.is_some());
                assert!(prepared.pending_promotion.is_none());
                assert_eq!(prepared.primary.networks.len(), usize::from(raw != b"{}"));
                if raw != b"{}" {
                    assert_eq!(prepared.primary.networks[0].to_string(), "203.0.113.0/24");
                }
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn unchanged_refresh_retains_previous_and_repairs_identical_corruption() {
        let temp = TempDir::new().expect("tempdir");
        let first = br#"{"hooks":["203.0.113.0/24"]}"#;
        let second = br#"{"hooks":["198.51.100.0/24"]}"#;
        for body in [first.as_slice(), second.as_slice(), second.as_slice()] {
            let client = MockHttpClient::new(vec![Ok(network_response(body))]);
            load_github_meta_safelist(
                &client,
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            )
            .expect("refresh");
        }
        let candidates = crate::cache_generation::generation_candidates(
            &super::CachePaths::from_cache_dir(temp.path()).generation_store,
        );
        assert_eq!(candidates.len(), 2);
        fs::write(
            candidates[0].directory.join(super::GENERATION_RAW_FILE),
            b"corrupt",
        )
        .expect("corrupt");
        let offline = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);
        let fallback = load_github_meta_safelist(
            &offline,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("previous");
        assert_eq!(fallback.networks[0].to_string(), "203.0.113.0/24");
        let client = MockHttpClient::new(vec![Ok(network_response(second))]);
        load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("repair");
        assert_eq!(
            read_bytes_with_limit(
                &candidates[0].directory.join(super::GENERATION_RAW_FILE),
                1024
            )
            .expect("repaired"),
            second
        );
    }

    #[test]
    fn selected_mode_rejects_missing_category_without_overwriting_cache() {
        let temp = TempDir::new().expect("tempdir");
        let cached_raw = br#"{"hooks":["10.0.0.0/24"],"packages":[]}"#;
        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), cached_raw)
            .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec!["hooks".to_string(), "packages".to_string()],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{"hooks":["198.51.100.0/24"]}"#,
        ))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string(), "packages".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::FallbackCache);
        assert_eq!(result.networks[0].to_string(), "10.0.0.0/24");
        assert_eq!(
            read_bytes_with_limit(
                &temp.path().join(GITHUB_META_RAW_CACHE_FILE),
                super::GITHUB_META_CACHE_READ_LIMIT,
            )
            .expect("read cache"),
            cached_raw
        );
    }

    #[test]
    fn selected_mode_accepts_present_empty_categories() {
        let temp = TempDir::new().expect("tempdir");
        let client =
            MockHttpClient::new(vec![Ok(network_response(br#"{"hooks":[],"packages":{}}"#))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string(), "packages".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);
        assert_eq!(result.networks.len(), 0);
        assert!(
            current_generation_dir(temp.path())
                .join(super::GENERATION_RAW_FILE)
                .exists()
        );
    }

    #[test]
    fn all_mode_distinguishes_empty_from_nonempty_invalid_trees() {
        let empty_temp = TempDir::new().expect("tempdir");
        let empty_client = MockHttpClient::new(vec![Ok(network_response(br"{}"))]);
        let empty = load_github_meta_safelist(
            &empty_client,
            empty_temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("load empty");
        assert_eq!(empty.source, GithubMetaSource::Network);

        let invalid_temp = TempDir::new().expect("tempdir");
        let invalid_client = MockHttpClient::new(vec![Ok(network_response(
            br#"{"nested":["not-a-network"]}"#,
        ))]);
        let invalid = load_github_meta_safelist(
            &invalid_client,
            invalid_temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("load invalid");
        assert_eq!(invalid.source, GithubMetaSource::Empty);
        assert_eq!(invalid.networks, []);
        assert!(
            !CachePaths::from_cache_dir(invalid_temp.path())
                .generation_store
                .exists()
        );
        assert!(
            !invalid_temp
                .path()
                .join(GITHUB_META_RAW_CACHE_FILE)
                .exists()
        );
    }

    #[test]
    fn all_mode_extracts_recursively() {
        let temp = TempDir::new().expect("tempdir");
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{
                "nested": {
                    "layer": [
                        {"value": "198.51.100.7"},
                        ["2001:db8::/126", "invalid"]
                    ]
                }
            }"#,
        ))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);
        assert_eq!(result.networks.len(), 2);
        assert_has(
            &result,
            CanonicalCidr::V4(
                Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6407_u32), 32)
                    .expect("valid test CIDR"),
            ),
        );
        assert_has(
            &result,
            CanonicalCidr::V6(
                Ipv6Cidr::new(
                    std::net::Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000_u128),
                    126,
                )
                .expect("valid test CIDR"),
            ),
        );
    }

    #[test]
    fn writes_metadata_and_category_sidecar() {
        let temp = TempDir::new().expect("tempdir");
        let client =
            MockHttpClient::new(vec![Ok(network_response(br#"{"hooks":["10.0.0.0/24"]}"#))]);

        let _ = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        let generation = current_generation_dir(temp.path());
        let metadata: GithubMetaCacheMetadata = serde_json::from_slice(
            &read_bytes_with_limit(
                &generation.join(super::GENERATION_META_FILE),
                GITHUB_META_META_READ_LIMIT,
            )
            .expect("read metadata"),
        )
        .expect("metadata json");
        assert_eq!(metadata.url, TEST_GITHUB_META_URL);

        let sidecar: GithubMetaCategorySidecar = serde_json::from_slice(
            &read_bytes_with_limit(
                &generation.join(super::GENERATION_CATEGORY_FILE),
                GITHUB_META_CATEGORY_READ_LIMIT,
            )
            .expect("read sidecar"),
        )
        .expect("sidecar json");
        assert_eq!(sidecar.mode, "selected");
        assert_eq!(sidecar.categories, vec!["hooks".to_string()]);

        assert!(generation.join(super::GENERATION_RAW_FILE).exists());
    }

    #[test]
    fn corrupt_current_generation_falls_back_to_previous_then_legacy() {
        let temp = TempDir::new().expect("tempdir");
        let mode = GithubMetaCategoryMode::Explicit(vec!["hooks".to_string()]);
        load_github_meta_safelist(
            &MockHttpClient::new(vec![Ok(network_response(br#"{"hooks":["10.0.0.0/24"]}"#))]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &BTreeMap::new(),
        )
        .expect("first generation");
        load_github_meta_safelist(
            &MockHttpClient::new(vec![Ok(network_response(
                br#"{"hooks":["198.51.100.0/24"]}"#,
            ))]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &BTreeMap::new(),
        )
        .expect("second generation");

        let store = CachePaths::from_cache_dir(temp.path()).generation_store;
        let candidates = generation_candidates(&store);
        assert_eq!(candidates.len(), 2);
        fs::write(
            candidates[0].directory.join(super::GENERATION_RAW_FILE),
            b"corrupt",
        )
        .expect("corrupt current");
        let fallback = load_github_meta_safelist(
            &MockHttpClient::new(vec![Err(HttpClientError::Request {
                reason: "offline".to_string(),
            })]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &BTreeMap::new(),
        )
        .expect("previous fallback");
        assert_eq!(fallback.source, GithubMetaSource::FallbackCache);
        assert_eq!(fallback.networks[0].to_string(), "10.0.0.0/24");

        fs::write(
            candidates[1].directory.join(super::GENERATION_RAW_FILE),
            b"also corrupt",
        )
        .expect("corrupt previous");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"hooks":["203.0.113.0/24"]}"#,
        )
        .expect("write legacy raw");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec!["hooks".to_string()],
            })
            .expect("serialize legacy sidecar"),
        )
        .expect("write legacy sidecar");
        let fallback = load_github_meta_safelist(
            &MockHttpClient::new(vec![Err(HttpClientError::Request {
                reason: "offline".to_string(),
            })]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &mode,
            &BTreeMap::new(),
        )
        .expect("legacy fallback");
        assert_eq!(fallback.networks[0].to_string(), "203.0.113.0/24");
    }

    #[test]
    fn first_github_store_and_304_retry_require_durable_directory_entries() {
        use crate::limited_io::directory_sync_test::fail_once_at;

        let temp = TempDir::new().expect("tempdir");
        let cache_root = temp.path().join("remote");
        let store = CachePaths::from_cache_dir(&cache_root).generation_store;
        let mode = GithubMetaCategoryMode::All;
        let env = BTreeMap::new();
        let response = network_response(br#"{"api":["192.0.2.0/25"]}"#);
        let client = MockHttpClient::new(vec![Ok(response.clone())]);
        let failed = fail_once_at(
            store.parent().expect("GitHub store parent"),
            std::io::Error::from_raw_os_error(nix::libc::EIO),
            || {
                prepare_github_meta_safelist(
                    &client,
                    &cache_root,
                    TEST_GITHUB_META_URL,
                    &mode,
                    &env,
                )
            },
        );
        assert!(matches!(
            failed,
            Err(super::GithubMetaLoadError::WriteCacheFile { .. })
        ));
        assert_eq!(client.requests().len(), 1);
        assert!(!store.join("current.json").exists());

        let client = MockHttpClient::new(vec![Ok(response.clone())]);
        let pending =
            prepare_github_meta_safelist(&client, &cache_root, TEST_GITHUB_META_URL, &mode, &env)
                .expect("retry first-store sync")
                .pending_promotion
                .expect("staged generation");
        let error = fail_once_at(
            &store,
            std::io::Error::from_raw_os_error(nix::libc::EIO),
            || pending.promote(),
        )
        .expect_err("published manifest directory sync failed");
        assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
        let selected = current_generation_dir(&cache_root);
        let orphan = store.join("generations/.unselected");
        fs::create_dir(&orphan).expect("unselected staging directory");
        let client = MockHttpClient::new(vec![Ok(HttpResponse {
            status: StatusCode::NOT_MODIFIED,
            body: Vec::new(),
            ..response
        })]);
        for directory in [&selected, &store, &cache_root] {
            let failed = fail_once_at(
                directory,
                std::io::Error::from_raw_os_error(nix::libc::EIO),
                || {
                    prepare_github_meta_safelist(
                        &client,
                        &cache_root,
                        TEST_GITHUB_META_URL,
                        &mode,
                        &env,
                    )
                },
            );
            assert!(matches!(
                failed,
                Err(super::GithubMetaLoadError::SyncManifestDirectory { source, .. })
                    if source.raw_os_error() == Some(nix::libc::EIO)
            ));
            assert_eq!(client.requests().len(), 0);
            assert!(orphan.exists());
        }
        let retry =
            prepare_github_meta_safelist(&client, &cache_root, TEST_GITHUB_META_URL, &mode, &env)
                .expect("directories are now durable");
        assert_eq!(retry.primary.source, GithubMetaSource::CacheNotModified);
        assert!(!orphan.exists());
    }

    #[test]
    fn refresh_passes_compatible_cache_batches_in_admission_order() {
        let temp = TempDir::new().expect("tempdir");
        let mode = GithubMetaCategoryMode::All;
        let env = BTreeMap::new();
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["203.0.113.0/25"]}"#,
        )
        .expect("legacy cache");
        for body in [
            br#"{"api":["192.0.2.0/25"]}"#.as_slice(),
            br#"{"api":["198.51.100.0/25"]}"#.as_slice(),
        ] {
            load_github_meta_safelist(
                &MockHttpClient::new(vec![Ok(network_response(body))]),
                temp.path(),
                TEST_GITHUB_META_URL,
                &mode,
                &env,
            )
            .expect("populate generation");
        }

        for (response, expected, expected_fallbacks) in [
            (
                Ok(network_response(br#"{"api":["198.51.100.128/25"]}"#)),
                "198.51.100.128/25",
                &["198.51.100.0/25", "192.0.2.0/25", "203.0.113.0/25"][..],
            ),
            (
                Err(HttpClientError::Request {
                    reason: "offline".to_string(),
                }),
                "198.51.100.0/25",
                &["192.0.2.0/25", "203.0.113.0/25"][..],
            ),
        ] {
            let client = MockHttpClient::new(vec![response.clone()]);
            let prepared = prepare_github_meta_safelist(
                &client,
                temp.path(),
                TEST_GITHUB_META_URL,
                &mode,
                &env,
            )
            .expect("prepare admission candidates");
            assert_eq!(prepared.primary.networks[0].to_string(), expected);
            assert_eq!(
                prepared
                    .fallback
                    .iter()
                    .map(|batch| batch.networks[0].to_string())
                    .collect::<Vec<_>>(),
                expected_fallbacks
            );
            drop(prepared);
            let before = snapshot(temp.path());
            let client = MockHttpClient::new(vec![response]);
            let preview = read_github_meta_for_preview(
                Some(&client),
                temp.path(),
                TEST_GITHUB_META_URL,
                &mode,
                &env,
            );
            assert_eq!(preview.primary.networks[0].to_string(), expected);
            assert_eq!(
                preview
                    .fallback
                    .iter()
                    .map(|batch| batch[0].to_string())
                    .collect::<Vec<_>>(),
                expected_fallbacks
            );
            assert_eq!(snapshot(temp.path()), before);
        }
    }

    #[test]
    fn network_error_falls_back_to_compatible_cache() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#,
        )
        .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::FallbackCache);
        assert_eq!(result.networks.len(), 1);
        assert_eq!(result.networks[0].to_string(), "192.30.252.0/22");
    }

    #[test]
    fn blocked_github_meta_redirect_preserves_compatible_cache() {
        let temp = TempDir::new().expect("tempdir");
        let fixture = CrossOriginRedirectFixture::new();
        let cached_raw = br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#;
        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), cached_raw)
            .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCacheMetadata {
                validator_scope: None,
                url: fixture.source_url().to_string(),
                etag: None,
                last_modified: None,
                sha256_raw: sha256_hex(cached_raw),
            })
            .expect("metadata json"),
        )
        .expect("write metadata");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");
        let client = ReqwestHttpClient::with_timeout(Duration::from_secs(1));

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            fixture.source_url(),
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        fixture.finish();
        assert_eq!(result.source, GithubMetaSource::FallbackCache);
        assert_eq!(result.networks.len(), 1);
        assert_eq!(result.networks[0].to_string(), "192.30.252.0/22");
        assert_eq!(
            read_bytes_with_limit(
                &temp.path().join(GITHUB_META_RAW_CACHE_FILE),
                super::GITHUB_META_CACHE_READ_LIMIT,
            )
            .expect("read cache"),
            cached_raw
        );
    }

    #[test]
    fn cache_with_different_url_is_not_reused() {
        const CACHED_URL: &str = "https://example.com/old-meta";
        let temp = TempDir::new().expect("tempdir");
        let raw = br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#;
        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), raw).expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCacheMetadata {
                validator_scope: Some(sha256_hex(CACHED_URL.as_bytes())),
                url: CACHED_URL.to_string(),
                etag: Some("old-etag".to_string()),
                last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_string()),
                sha256_raw: sha256_hex(raw),
            })
            .expect("meta json"),
        )
        .expect("write metadata");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let offline = Err(HttpClientError::Request {
            reason: "offline".into(),
        });
        let client = MockHttpClient::new(vec![offline.clone(), offline]);
        let load = |url| {
            load_github_meta_safelist(
                &client,
                temp.path(),
                url,
                &GithubMetaCategoryMode::Default,
                &BTreeMap::new(),
            )
            .expect("load")
        };
        let matching = load(CACHED_URL);
        assert_eq!(matching.source, GithubMetaSource::FallbackCache);
        assert_eq!(matching.networks[0].to_string(), "192.30.252.0/22");
        let different = load(TEST_GITHUB_META_URL);
        assert_eq!(different.source, GithubMetaSource::Empty);
        assert_eq!(different.networks, []);

        let requests = client.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].if_none_match.as_deref(), Some("old-etag"));
        assert_eq!(
            requests[0].if_modified_since.as_deref(),
            Some("Mon, 01 Jan 2024 00:00:00 GMT")
        );
        assert_eq!(requests[1].validator_scope, None);
        assert_eq!(requests[1].if_none_match, None);
        assert_eq!(requests[1].if_modified_since, None);
    }

    #[test]
    fn cache_without_metadata_is_not_reused_for_custom_url() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#,
        )
        .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            "https://example.com/custom-meta",
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Empty);
        assert_eq!(result.networks.len(), 0);

        let requests = client.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].if_none_match, None);
        assert_eq!(requests[0].if_modified_since, None);
    }

    #[test]
    fn all_mode_uses_cache_without_sidecar() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"nested":{"values":["198.51.100.7"]}}"#,
        )
        .expect("write raw cache");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::FallbackCache);
        assert_eq!(
            result.networks,
            vec![CanonicalCidr::V4(
                Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6407_u32), 32)
                    .expect("valid test CIDR")
            )]
        );
    }

    #[test]
    fn selected_mode_cache_compatibility_ignores_order_case_and_duplicates() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["192.30.252.0/22"],"hooks":["198.51.100.7"]}"#,
        )
        .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "HOOKS".to_string(),
                    " api ".to_string(),
                    "hooks".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["api".to_string(), "hooks".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::FallbackCache);
        assert_eq!(
            result.networks,
            vec![
                CanonicalCidr::V4(
                    Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc01e_fc00_u32), 22)
                        .expect("valid test CIDR")
                ),
                CanonicalCidr::V4(
                    Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6407_u32), 32)
                        .expect("valid test CIDR")
                ),
            ]
        );
    }

    #[test]
    fn filtered_mode_refuses_cache_without_compatible_sidecar() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["192.30.252.0/22"],"actions":["203.0.114.0/24"]}"#,
        )
        .expect("write raw cache");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Empty);
        assert_eq!(result.networks.len(), 0);
    }

    #[test]
    fn selected_mode_refuses_cache_for_superset_request() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"hooks":["10.0.0.0/24"],"packages":["203.0.113.0/24"]}"#,
        )
        .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec!["hooks".to_string()],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string(), "packages".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Empty);
        assert_eq!(result.networks.len(), 0);
    }

    #[test]
    fn selected_mode_dedupes_duplicate_networks_across_categories() {
        let temp = TempDir::new().expect("tempdir");
        let client = MockHttpClient::new(vec![Ok(network_response(
            br#"{
                "api": ["192.30.252.0/22", "198.51.100.7"],
                "hooks": ["192.30.252.0/22", "198.51.100.7"]
            }"#,
        ))]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Explicit(vec!["hooks".to_string(), "api".to_string()]),
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);
        assert_eq!(
            result.networks,
            vec![
                CanonicalCidr::V4(
                    Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc01e_fc00_u32), 22)
                        .expect("valid test CIDR")
                ),
                CanonicalCidr::V4(
                    Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6407_u32), 32)
                        .expect("valid test CIDR")
                ),
            ]
        );
    }

    #[test]
    fn status_304_uses_cache_when_compatible() {
        let temp = TempDir::new().expect("tempdir");
        let raw = br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#;

        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), raw).expect("write raw cache");

        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCacheMetadata {
                validator_scope: Some("test-resource-scope".into()),
                url: TEST_GITHUB_META_URL.to_string(),
                etag: Some("etag-1".to_string()),
                last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_string()),
                sha256_raw: sha256_hex(raw),
            })
            .expect("meta json"),
        )
        .expect("write metadata");

        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar json"),
        )
        .expect("write sidecar");

        let client = MockHttpClient::new(vec![Ok(HttpResponse {
            validator_scope: Some("test-resource-scope".into()),
            status: StatusCode::NOT_MODIFIED,
            body: Vec::new(),
            etag: None,
            last_modified: None,
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");
        assert_eq!(result.source, GithubMetaSource::CacheNotModified);
        assert_eq!(
            result
                .networks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.30.252.0/22"]
        );

        let requests = client.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].if_none_match.as_deref(), Some("etag-1"));
        assert_eq!(
            requests[0].if_modified_since.as_deref(),
            Some("Mon, 01 Jan 2024 00:00:00 GMT")
        );
    }

    #[test]
    fn status_304_without_cache_triggers_unconditional_refetch() {
        let temp = TempDir::new().expect("tempdir");
        let client = MockHttpClient::new(vec![
            Ok(HttpResponse {
                validator_scope: None,
                status: StatusCode::NOT_MODIFIED,
                body: Vec::new(),
                etag: None,
                last_modified: None,
            }),
            Ok(network_response(
                br#"{"api":["192.30.252.0/22"],"git":[],"hooks":[],"packages":[]}"#,
            )),
        ]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Network);

        let requests = client.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].if_none_match, None);
        assert_eq!(requests[1].if_modified_since, None);
    }

    #[test]
    fn cached_state_keeps_empty_current_and_previous_on_304() {
        let temp = TempDir::new().expect("tempdir");
        for raw in [
            br#"{"hooks":["192.0.2.0/24"]}"#.as_slice(),
            br"{}".as_slice(),
        ] {
            load_github_meta_safelist(
                &MockHttpClient::new(vec![Ok(network_response(raw))]),
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All,
                &BTreeMap::new(),
            )
            .expect("seed generation");
        }
        let store = CachePaths::from_cache_dir(temp.path()).generation_store;
        let manifest =
            read_bytes_with_limit(&store.join("current.json"), 16 * 1024).expect("manifest");
        let prepared = prepare_github_meta_safelist(
            &MockHttpClient::new(vec![Ok(HttpResponse {
                validator_scope: Some("test-resource-scope".into()),
                status: StatusCode::NOT_MODIFIED,
                body: Vec::new(),
                etag: None,
                last_modified: None,
            })]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("cached empty generation");
        assert_eq!(prepared.primary.source, GithubMetaSource::CacheNotModified);
        assert_eq!(prepared.primary.networks, []);
        assert_eq!(
            prepared
                .fallback
                .first()
                .expect("previous generation")
                .networks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.0/24"]
        );
        assert!(prepared.pending_promotion.is_none());
        assert_eq!(
            super::load_cached_github_meta_safelist(
                temp.path(),
                TEST_GITHUB_META_URL,
                &GithubMetaCategoryMode::All
            ),
            Some(Vec::new())
        );
        assert_eq!(
            read_bytes_with_limit(&store.join("current.json"), 16 * 1024).expect("manifest"),
            manifest
        );
    }

    #[test]
    fn invalid_cached_payload_requires_an_unconditional_refresh() {
        let temp = TempDir::new().expect("tempdir");
        let raw = b"invalid JSON";
        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), raw).expect("raw cache");
        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec(&GithubMetaCacheMetadata {
                validator_scope: None,
                url: TEST_GITHUB_META_URL.to_string(),
                etag: Some("cached-etag".to_string()),
                last_modified: None,
                sha256_raw: sha256_hex(raw),
            })
            .expect("metadata JSON"),
        )
        .expect("metadata cache");
        let client = MockHttpClient::new(vec![
            Ok(HttpResponse {
                validator_scope: None,
                status: StatusCode::NOT_MODIFIED,
                body: Vec::new(),
                etag: None,
                last_modified: None,
            }),
            Ok(network_response(br#"{"hooks":["192.0.2.0/24"]}"#)),
        ]);
        let loaded = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("unconditional refresh");
        assert_eq!(loaded.source, GithubMetaSource::Network);
        assert_eq!(
            loaded
                .networks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.0/24"]
        );
        let requests = client.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].if_none_match, None);
        assert_eq!(requests[1].if_none_match, None);
        assert_eq!(requests[1].if_modified_since, None);
    }

    #[test]
    fn matching_generation_id_still_requires_valid_github_members() {
        let raw = br#"{"api":["198.51.100.0/24"]}"#;
        let sidecar = br#"{"mode":"all","categories":[]}"#;
        for (sha256_raw, sidecar) in [
            (sha256_hex(b"wrong"), sidecar.as_slice()),
            (sha256_hex(raw), b"invalid JSON".as_slice()),
        ] {
            let temp = TempDir::new().expect("tempdir");
            let mode = GithubMetaCategoryMode::All;
            let env = BTreeMap::new();
            load_github_meta_safelist(
                &MockHttpClient::new(vec![Ok(network_response(br#"{"api":["192.0.2.0/24"]}"#))]),
                temp.path(),
                TEST_GITHUB_META_URL,
                &mode,
                &env,
            )
            .expect("seed valid previous generation");
            let store = CachePaths::from_cache_dir(temp.path()).generation_store;
            let previous = generation_candidates(&store).remove(0).id;
            let metadata = serde_json::to_vec(&GithubMetaCacheMetadata {
                url: TEST_GITHUB_META_URL.to_string(),
                validator_scope: None,
                etag: None,
                last_modified: None,
                sha256_raw,
            })
            .expect("metadata JSON");
            commit_generation(
                &store,
                &[
                    GenerationFile {
                        name: super::GENERATION_RAW_FILE,
                        contents: raw,
                    },
                    GenerationFile {
                        name: super::GENERATION_META_FILE,
                        contents: &metadata,
                    },
                    GenerationFile {
                        name: super::GENERATION_CATEGORY_FILE,
                        contents: sidecar,
                    },
                ],
                Some(&previous),
            )
            .expect("commit generation with matching content ID");

            let networks =
                super::load_cached_github_meta_safelist(temp.path(), TEST_GITHUB_META_URL, &mode)
                    .expect("read previous generation");
            assert_eq!(networks.len(), 1);
            assert_eq!(networks[0].to_string(), "192.0.2.0/24");
        }
    }

    #[test]
    fn raw_hash_mismatch_blocks_cached_fallback() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join(GITHUB_META_RAW_CACHE_FILE),
            br#"{"api":["192.30.252.0/22"]}"#,
        )
        .expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCacheMetadata {
                validator_scope: None,
                url: TEST_GITHUB_META_URL.to_string(),
                etag: Some("etag-1".to_string()),
                last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_string()),
                sha256_raw: sha256_hex(br#"{"hooks":["10.0.0.0/24"]}"#),
            })
            .expect("meta json"),
        )
        .expect("write metadata");

        let client = MockHttpClient::new(vec![Err(HttpClientError::Request {
            reason: "offline".to_string(),
        })]);

        let result = load_github_meta_safelist(
            &client,
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::All,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Empty);
        assert_eq!(result.networks.len(), 0);
    }

    #[test]
    fn fixed_envelope_rejects_universal_broad_coverage_and_count_cases() {
        let selection = CategorySelection::All;
        for raw in [
            br#"{"ranges":["0.0.0.0/0"]}"#.as_slice(),
            br#"{"ranges":["::/0"]}"#.as_slice(),
            br#"{"ranges":["0.0.0.0/1","128.0.0.0/1"]}"#.as_slice(),
            br#"{"ranges":["2001:db8::/15"]}"#.as_slice(),
        ] {
            assert!(parse_and_extract_networks(raw, &selection).is_none());
        }

        let mut coverage_ranges = String::new();
        for octet in 0..17 {
            if octet > 0 {
                coverage_ranges.push(',');
            }
            write!(coverage_ranges, "\"{octet}.0.0.0/8\"").expect("write coverage fixture");
        }
        let excessive_coverage = format!("{{\"ranges\":[{coverage_ranges}]}}");
        assert!(parse_and_extract_networks(excessive_coverage.as_bytes(), &selection).is_none());

        let mut count_ranges = String::new();
        for index in 0..4_097 {
            if index > 0 {
                count_ranges.push(',');
            }
            write!(
                count_ranges,
                "\"198.18.{}.{}\"",
                (index / 256) % 256,
                index % 256
            )
            .expect("write count fixture");
        }
        let excessive_count = format!("{{\"ranges\":[{count_ranges}]}}");
        assert!(parse_and_extract_networks(excessive_count.as_bytes(), &selection).is_none());
    }

    #[test]
    fn fixed_envelope_accepts_exact_coverage_boundary() {
        let mut ranges = String::new();
        for octet in 0..16 {
            if octet > 0 {
                ranges.push(',');
            }
            write!(ranges, "\"{octet}.0.0.0/8\"").expect("write boundary fixture");
        }
        let raw = format!("{{\"ranges\":[{ranges}]}}");

        let networks = parse_and_extract_networks(raw.as_bytes(), &CategorySelection::All)
            .expect("one-sixteenth coverage is permitted");
        assert_eq!(
            networks.iter().map(ToString::to_string).collect::<Vec<_>>(),
            (0..16)
                .map(|octet| format!("{octet}.0.0.0/8"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn poisoned_legacy_cache_is_ignored_under_the_fixed_envelope() {
        let temp = TempDir::new().expect("tempdir");
        let raw = br#"{"api":["0.0.0.0/0"],"git":[],"hooks":[],"packages":[]}"#;
        fs::write(temp.path().join(GITHUB_META_RAW_CACHE_FILE), raw).expect("write raw cache");
        fs::write(
            temp.path().join(GITHUB_META_META_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCacheMetadata {
                validator_scope: None,
                url: TEST_GITHUB_META_URL.to_string(),
                etag: None,
                last_modified: None,
                sha256_raw: sha256_hex(raw),
            })
            .expect("metadata"),
        )
        .expect("write metadata");

        fs::write(
            temp.path().join(GITHUB_META_CATEGORY_CACHE_FILE),
            serde_json::to_vec_pretty(&GithubMetaCategorySidecar {
                mode: "selected".to_string(),
                categories: vec![
                    "api".to_string(),
                    "git".to_string(),
                    "hooks".to_string(),
                    "packages".to_string(),
                ],
            })
            .expect("sidecar"),
        )
        .expect("write sidecar");

        let result = load_github_meta_safelist(
            &MockHttpClient::new(vec![Err(HttpClientError::Request {
                reason: "offline".to_string(),
            })]),
            temp.path(),
            TEST_GITHUB_META_URL,
            &GithubMetaCategoryMode::Default,
            &BTreeMap::new(),
        )
        .expect("load");

        assert_eq!(result.source, GithubMetaSource::Empty);
        assert_eq!(result.networks.len(), 0);
    }
}
