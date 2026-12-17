//! ASN resolver composition and per-operation accounting.

mod batch;
mod bgpq4;
mod cache;
mod ripe;
#[cfg(test)]
mod tests;
pub(crate) mod usage;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::http_client::{ReqwestHttpClient, max_http_body_bytes};
use bgpq4::Bgpq4AsnPrefixResolver;
use cache::{CacheEntry, asn_cache_file};
use kidobo_app::asn::{Selection, select};
use kidobo_app::ports::Cancellation;
use kidobo_app::source::{Notice, SourceProvenance};
use kidobo_core::config::{AsnProvider, Config};
use kidobo_core::network::CanonicalCidr;
use ripe::RipeMetadata;
use thiserror::Error;
use usage::{Outcome, Usage};

/// Failure while resolving, reading, or writing ASN prefixes.
#[derive(Debug, Error)]
pub enum AsnError {
    /// Resolution was cancelled.
    #[error("interrupted")]
    Interrupted,

    /// Configured providers could not produce a non-empty, family-correct prefix set.
    #[error("failed to resolve ASN {asn} prefixes: {reason}")]
    ResolveFailed {
        /// Autonomous-system number being resolved.
        asn: u32,
        /// Execution or strict-output-validation diagnostic.
        reason: String,
    },

    /// An existing ASN cache could not be read safely.
    #[error("ASN cache read failed at {path}: {source}")]
    CacheRead {
        /// Cache file path.
        path: PathBuf,
        /// Bounded-read or parse diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// An ASN cache could not be atomically updated.
    #[error("ASN cache write failed at {path}: {source}")]
    CacheWrite {
        /// Cache file path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },
}

/// Deletes one ASN cache file, reporting whether it existed.
///
/// # Errors
///
/// Returns [`AsnError::CacheWrite`] when an existing cache file cannot be removed.
pub fn delete_asn_cache_file(asn: u32, cache_dir: &Path) -> Result<bool, AsnError> {
    let path = asn_cache_file(cache_dir, asn);
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(AsnError::CacheWrite { path, source }),
    }
}

fn is_default_route(cidr: CanonicalCidr) -> bool {
    match cidr {
        CanonicalCidr::V4(v) => v.prefix() == 0,
        CanonicalCidr::V6(v) => v.prefix() == 0,
    }
}

/// Loads a bounded ASN cache without network or subprocess access.
///
/// # Errors
///
/// Returns a cache error when a file cannot be inspected or read.
pub fn load_cached_asn_prefixes(
    asn: u32,
    cache_dir: &Path,
) -> Result<Option<Vec<CanonicalCidr>>, AsnError> {
    Ok(CacheEntry::read(&asn_cache_file(cache_dir, asn), asn)?.map(|c| c.prefixes))
}

pub(crate) fn inspect_cache(
    asn: u32,
    cache_dir: &Path,
    config: Option<&Config>,
    notices: &mut Vec<Notice>,
) -> Result<Option<Vec<CanonicalCidr>>, AsnError> {
    let Some(entry) = CacheEntry::read(&asn_cache_file(cache_dir, asn), asn)? else {
        return Ok(None);
    };
    if let Some(config) = config {
        warn_if_excluded(asn, entry.source().provider, &config.asn.providers, notices);
    }
    Ok(Some(entry.prefixes))
}

fn warn_if_excluded(
    asn: u32,
    provider: AsnProvider,
    providers: &[AsnProvider],
    notices: &mut Vec<Notice>,
) {
    if !providers.contains(&provider) {
        notices.push(Notice::warning(format!(
            "AS{asn} cache is from disabled provider {provider}; online sync requires new data"
        )));
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) struct Answer {
    pub(crate) prefixes: Vec<CanonicalCidr>,
    ripe: Option<RipeMetadata>,
}

impl Answer {
    pub(crate) fn bgpq4(prefixes: Vec<CanonicalCidr>) -> Self {
        Self {
            prefixes,
            ripe: None,
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum FetchError {
    #[error(transparent)]
    Ripe(#[from] ripe::RipeError),
    #[error("{0}")]
    Other(String),
}

pub(crate) trait AsnPrefixResolver: Sync {
    fn resolve(
        &self,
        provider: AsnProvider,
        asn: u32,
        cancellation: &dyn Cancellation,
        requests: &mut u64,
    ) -> Result<Answer, FetchError>;
}

pub(crate) struct Providers<'a> {
    client: OnceLock<ReqwestHttpClient>,
    user_agent: &'a str,
    timeout: Duration,
    max_body_bytes: usize,
}

impl<'a> Providers<'a> {
    pub(crate) fn new(
        config: &Config,
        env: &BTreeMap<OsString, OsString>,
        user_agent: &'a str,
    ) -> Self {
        Self {
            client: OnceLock::new(),
            user_agent,
            timeout: Duration::from_secs(u64::from(config.remote.timeout_secs.get())),
            max_body_bytes: max_http_body_bytes(env),
        }
    }
}

impl AsnPrefixResolver for Providers<'_> {
    fn resolve(
        &self,
        provider: AsnProvider,
        asn: u32,
        cancellation: &dyn Cancellation,
        requests: &mut u64,
    ) -> Result<Answer, FetchError> {
        match provider {
            AsnProvider::Ripe => {
                let client = self.client.get_or_init(|| {
                    ReqwestHttpClient::with_user_agent_and_timeout(self.user_agent, self.timeout)
                });
                let (prefixes, meta) = ripe::fetch(
                    |request| client.fetch_api(&request, requests),
                    asn,
                    self.max_body_bytes,
                    now(),
                )?;
                Ok(Answer {
                    prefixes,
                    ripe: Some(meta),
                })
            }
            AsnProvider::Bgpq4 => Bgpq4AsnPrefixResolver::with_default_timeout()
                .fetch(asn, cancellation, requests)
                .map(Answer::bgpq4)
                .map_err(|error| {
                    FetchError::Other(match error {
                        AsnError::ResolveFailed { reason, .. } => reason,
                        other => other.to_string(),
                    })
                }),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CachedAsnPrefixes {
    pub prefixes: Vec<CanonicalCidr>,
    pub stale_reason: Option<String>,
    pub source: SourceProvenance,
    pub notices: Vec<Notice>,
}

enum RipeState {
    Initial,
    Active,
    Suspended(String),
}

/// Permissions for one ASN batch. Only mutating commands can publish data.
#[derive(Clone, Copy)]
pub(crate) enum ResolutionMode<'a> {
    Offline,
    Preview(&'a dyn AsnPrefixResolver),
    Persist(&'a dyn AsnPrefixResolver),
}

impl<'a> ResolutionMode<'a> {
    fn resolver(self) -> Option<&'a dyn AsnPrefixResolver> {
        match self {
            Self::Offline => None,
            Self::Preview(resolver) | Self::Persist(resolver) => Some(resolver),
        }
    }

    fn persists(self) -> bool {
        matches!(self, Self::Persist(_))
    }
}

/// One ordered ASN batch.
pub(crate) struct Session<'a> {
    dir: &'a Path,
    providers: &'a [AsnProvider],
    interval: u64,
    mode: ResolutionMode<'a>,
    cancellation: &'a dyn Cancellation,
    clock: fn() -> u64,
    usage: Usage,
    ripe: RipeState,
}

impl<'a> Session<'a> {
    pub(crate) fn new(
        dir: &'a Path,
        config: &'a Config,
        cancellation: &'a dyn Cancellation,
        mode: ResolutionMode<'a>,
    ) -> Self {
        Self {
            dir,
            providers: &config.asn.providers,
            interval: u64::from(config.asn.cache_stale_after_secs.get()),
            mode,
            cancellation,
            clock: now,
            usage: Usage::default(),
            ripe: RipeState::Initial,
        }
    }

    fn record(&mut self, provider: AsnProvider, asn: u32, backup: bool, attempt: &Attempt) {
        let Attempt {
            result,
            requests,
            elapsed,
            day,
        } = attempt;
        if provider == AsnProvider::Ripe && matches!(self.ripe, RipeState::Initial) {
            self.ripe = RipeState::Active;
        }
        let outcome = match result {
            Ok(_) if backup => Outcome::Fallback,
            Ok(_) => Outcome::Success,
            Err(FetchError::Ripe(e)) if e.suspend() => {
                if !matches!(self.ripe, RipeState::Suspended(_)) {
                    self.ripe = RipeState::Suspended(e.to_string());
                }
                if e.rate_limited() {
                    Outcome::RateLimited
                } else {
                    Outcome::Failure
                }
            }
            Err(_) => Outcome::Failure,
        };
        self.usage
            .attempt(*day, provider, *elapsed, outcome, *requests);
        log::debug!(
            "AS{asn} provider={provider} requests={requests} elapsed_ms={} result={}",
            elapsed.as_millis(),
            result
                .as_ref()
                .map_or_else(ToString::to_string, |(answer, _)| format!(
                    "{} prefixes",
                    answer.prefixes.len()
                ))
        );
    }
}

struct Attempt {
    result: Result<(Answer, u64), FetchError>,
    requests: u64,
    elapsed: Duration,
    day: jiff::civil::Date,
}

impl Attempt {
    fn fetch(
        resolver: &dyn AsnPrefixResolver,
        provider: AsnProvider,
        asn: u32,
        cancellation: &dyn Cancellation,
        previous: Option<u64>,
        clock: fn() -> u64,
    ) -> Self {
        let start = Instant::now();
        let mut requests = 0;
        let result = resolver
            .resolve(provider, asn, cancellation, &mut requests)
            .and_then(|answer| {
                if answer.prefixes.is_empty() {
                    return Err(FetchError::Other(
                        "resolver returned no IPv4 or IPv6 prefixes".into(),
                    ));
                }
                if let (Some(previous), Some(meta)) = (previous, &answer.ripe)
                    && meta.query_time < previous
                {
                    return Err(FetchError::Other(format!(
                        "RIS snapshot {} precedes previously accepted {previous}",
                        meta.query_time
                    )));
                }
                Ok((answer, clock()))
            });
        Self {
            result,
            requests,
            elapsed: start.elapsed(),
            day: usage::today(),
        }
    }

    fn into_result(self) -> Result<(Answer, u64), String> {
        self.result.map_err(|e| {
            let mut reason = e.to_string();
            // A subprocess can return a long diagnostic for every ASN in a batch.
            reason.truncate(reason.floor_char_boundary(512));
            reason
        })
    }
}

struct Lookup {
    asn: u32,
    cached: Option<CacheEntry>,
    at: u64,
    previous: Option<u64>,
    ripe: Option<Attempt>,
}

impl Session<'_> {
    fn prepare(&self, asn: u32) -> Result<Lookup, AsnError> {
        let cached = CacheEntry::read(&asn_cache_file(self.dir, asn), asn)?;
        let at = (self.clock)();
        let previous = cached
            .as_ref()
            .and_then(CacheEntry::last_snapshot)
            .filter(|snapshot| *snapshot <= at);
        Ok(Lookup {
            asn,
            cached,
            at,
            previous,
            ripe: None,
        })
    }

    fn load(&mut self, asn: u32) -> Result<CachedAsnPrefixes, AsnError> {
        let lookup = self.prepare(asn)?;
        self.complete(lookup)
    }

    fn complete(&mut self, lookup: Lookup) -> Result<CachedAsnPrefixes, AsnError> {
        let Lookup {
            asn,
            cached,
            at,
            previous,
            mut ripe,
        } = lookup;
        let source = cached.as_ref().map(CacheEntry::source);
        let (providers, interval, cancellation) =
            (self.providers, self.interval, self.cancellation);
        let fetch = self.mode.resolver().map(|resolver| {
            let session = &mut *self;
            move |provider, backup| {
                if provider == AsnProvider::Ripe {
                    if let Some(attempt) = ripe.take() {
                        return attempt.into_result();
                    }
                    if let RipeState::Suspended(reason) = &session.ripe {
                        return Err(format!("skipped after {reason}"));
                    }
                }
                let attempt = Attempt::fetch(
                    resolver,
                    provider,
                    asn,
                    cancellation,
                    previous,
                    session.clock,
                );
                session.record(provider, asn, backup, &attempt);
                attempt.into_result()
            }
        });
        let selected = select(
            providers,
            source.as_ref(),
            at,
            interval,
            cancellation,
            fetch,
        );
        let mut notices = Vec::new();
        let (entry, source, stale_reason) = match selected {
            Selection::Interrupted => return Err(AsnError::Interrupted),
            Selection::Unavailable(reason) => return Err(AsnError::ResolveFailed { asn, reason }),
            Selection::Cached { stale_reason } => {
                let stale = stale_reason.is_some();
                let entry = cached.ok_or_else(|| AsnError::ResolveFailed {
                    asn,
                    reason: "no cached prefixes".into(),
                })?;
                let provider = entry.source().provider;
                warn_if_excluded(asn, provider, providers, &mut notices);
                self.usage.hit(provider, stale);
                log::debug!("AS{asn} cache provider={provider} stale={stale}");
                let source = if stale && self.mode.resolver().is_some() {
                    SourceProvenance::FallbackCache
                } else {
                    SourceProvenance::Cache
                };
                (entry, source, stale_reason)
            }
            Selection::Resolved {
                provider,
                answer: (answer, fetched),
                failures,
            } => {
                if !failures.is_empty() {
                    notices.push(Notice::warning(format!(
                        "AS{asn} using backup {provider} ({})",
                        failures.join("; ")
                    )));
                }
                let entry = CacheEntry::new(asn, provider, providers, fetched, answer, previous);
                if cancellation.is_cancelled() {
                    return Err(AsnError::Interrupted);
                }
                entry.publish(&asn_cache_file(self.dir, asn), self.mode.persists())?;
                (entry, SourceProvenance::Network, None)
            }
        };
        if let Some(snapshot) = entry.source().snapshot
            && at.saturating_sub(snapshot) > 86400
        {
            notices.push(Notice::warning(format!(
                "AS{asn} RIPE snapshot is more than 24 hours old"
            )));
        }
        Ok(CachedAsnPrefixes {
            prefixes: entry.prefixes,
            stale_reason,
            source,
            notices,
        })
    }
}
