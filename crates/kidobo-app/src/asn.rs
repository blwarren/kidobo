//! Provider priority and cache eligibility shared by ASN bans, sync and preview.

use crate::ports::Cancellation;
use kidobo_core::config::AsnProvider;

/// Validated cache facts used to select a result. Times are Unix seconds.
pub struct CachedSource<'a> {
    /// Provider that supplied the prefixes.
    pub provider: AsnProvider,
    /// Priority at retrieval time.
    pub order: &'a [AsnProvider],
    /// Time of successful retrieval.
    pub fetched_at: u64,
    /// RIS dump time for a RIPE result.
    pub snapshot: Option<u64>,
}

impl CachedSource<'_> {
    /// A recent retrieval can still contain a RIS snapshot older than a day.
    #[must_use]
    pub fn old_snapshot(&self, now: u64) -> bool {
        self.snapshot
            .is_some_and(|snapshot| now.saturating_sub(snapshot) > 86_400)
    }

    fn wait_for_dump(&self, providers: &[AsnProvider], now: u64) -> bool {
        self.order == providers
            && self.fetched_at <= now
            && self
                .snapshot
                .is_some_and(|snapshot| now < snapshot.saturating_add(8 * 3600))
    }

    /// Whether selection will reuse this entry without contacting any provider.
    #[must_use]
    pub fn reusable(&self, providers: &[AsnProvider], now: u64, interval: u64) -> bool {
        if self.old_snapshot(now) {
            return false;
        }
        let fresh = self.order == providers
            && now
                .checked_sub(self.fetched_at)
                .is_some_and(|age| age < interval);
        // A newer RIS dump cannot exist before the next eight-hour boundary.
        fresh
            || (providers.first() == Some(&AsnProvider::Ripe) && self.wait_for_dump(providers, now))
    }
}

/// Source selected for one ASN. The caller owns provider-specific data and persistence.
pub enum Selection<T> {
    /// Reuse the cache, indicating whether it needs refresh.
    Cached {
        /// Why this result could not be refreshed, if it needs a refresh.
        stale_reason: Option<String>,
    },
    /// A single provider supplied the entire result.
    Resolved {
        /// Successful provider.
        provider: AsnProvider,
        /// Validated response.
        answer: T,
        /// Higher priority providers that failed, if any.
        failures: Vec<String>,
    },
    /// No permitted result could be obtained.
    Unavailable(String),
    /// Stop without attempting another provider or publishing results.
    Interrupted,
}

/// Select a complete response, with stale fallback only from an enabled provider.
/// A missing fetch function represents offline inspection.
pub fn select<T>(
    providers: &[AsnProvider],
    cached: Option<&CachedSource<'_>>,
    now: u64,
    interval: u64,
    cancellation: &dyn Cancellation,
    mut fetch: Option<impl FnMut(AsnProvider, bool) -> Result<T, String>>,
) -> Selection<T> {
    if cancellation.is_cancelled() {
        return Selection::Interrupted;
    }
    if cached.is_some_and(|c| c.reusable(providers, now, interval)) {
        return Selection::Cached { stale_reason: None };
    }
    let Some(ref mut fetch) = fetch else {
        return if cached.is_some() {
            Selection::Cached {
                stale_reason: Some("offline".into()),
            }
        } else {
            Selection::Unavailable("offline preview has no usable cached prefixes; use --allow-network to resolve this ASN".into())
        };
    };
    let mut failures = Vec::new();
    for &provider in providers {
        if cancellation.is_cancelled() {
            return Selection::Interrupted;
        }
        // With RIPE as backup, still give the preferred provider its usual attempt.
        if provider == AsnProvider::Ripe && cached.is_some_and(|c| c.wait_for_dump(providers, now))
        {
            break;
        }
        let result = fetch(provider, !failures.is_empty());
        if cancellation.is_cancelled() {
            return Selection::Interrupted;
        }
        match result {
            Ok(answer) => {
                return Selection::Resolved {
                    provider,
                    answer,
                    failures,
                };
            }
            Err(reason) => failures.push(format!("{provider}: {reason}")),
        }
    }
    if cached.is_some_and(|c| providers.contains(&c.provider)) {
        Selection::Cached {
            stale_reason: Some(failures.join("; ")),
        }
    } else {
        Selection::Unavailable(failures.join("; "))
    }
}
