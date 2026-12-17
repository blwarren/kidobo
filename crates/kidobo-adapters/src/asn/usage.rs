//! Best-effort ASN resolver usage, recorded under the existing storage lock.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use kidobo_app::doctor::{ResolverTotals, ResolverUsage};
use kidobo_core::config::AsnProvider;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};

use crate::limited_io::{read_optional_string_with_limit, write_private_string_atomic_with_limit};

pub(crate) const USAGE_FILE: &str = "usage.json";
const USAGE_LIMIT: usize = 64 * 1024;
const RIPE_ADVISORY: u64 = 1_000;

#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Success,
    Fallback,
    Failure,
    RateLimited,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    attempts: u64,
    successes: u64,
    failures: u64,
    http_requests: u64,
    rate_limits: u64,
    subprocesses: u64,
    fallbacks: u64,
    cache_hits: u64,
    stale_hits: u64,
    elapsed_ms: u64,
}

impl Counts {
    fn add(&mut self, other: Self) {
        self.attempts = self.attempts.saturating_add(other.attempts);
        self.successes = self.successes.saturating_add(other.successes);
        self.failures = self.failures.saturating_add(other.failures);
        self.http_requests = self.http_requests.saturating_add(other.http_requests);
        self.rate_limits = self.rate_limits.saturating_add(other.rate_limits);
        self.subprocesses = self.subprocesses.saturating_add(other.subprocesses);
        self.fallbacks = self.fallbacks.saturating_add(other.fallbacks);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.stale_hits = self.stale_hits.saturating_add(other.stale_hits);
        self.elapsed_ms = self.elapsed_ms.saturating_add(other.elapsed_ms);
    }

    fn totals(self) -> ResolverTotals {
        ResolverTotals {
            attempts: self.attempts,
            requests: self.http_requests.saturating_add(self.subprocesses),
            failures: self.failures,
            fallbacks: self.fallbacks,
            elapsed_ms: self.elapsed_ms,
        }
    }
}

type Providers = BTreeMap<AsnProvider, Counts>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Usage {
    version: u8,
    days: BTreeMap<String, Providers>,
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            version: 1,
            days: BTreeMap::new(),
        }
    }
}

pub(super) fn today() -> Date {
    Timestamp::now().to_zoned_datetime(TimeZone::UTC).date()
}

impl Usage {
    pub(crate) fn attempt(
        &mut self,
        day: Date,
        provider: AsnProvider,
        elapsed: Duration,
        outcome: Outcome,
        requests: u64,
    ) {
        let mut count = Counts {
            attempts: 1,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            ..Counts::default()
        };
        match provider {
            AsnProvider::Ripe => count.http_requests = requests,
            AsnProvider::Bgpq4 => count.subprocesses = requests,
        }
        match outcome {
            Outcome::Success | Outcome::Fallback => {
                count.successes = 1;
                count.fallbacks = u64::from(matches!(outcome, Outcome::Fallback));
            }
            Outcome::Failure | Outcome::RateLimited => {
                count.failures = 1;
                count.rate_limits = u64::from(matches!(outcome, Outcome::RateLimited));
            }
        }
        self.record(day, provider, count);
    }

    pub(crate) fn hit(&mut self, provider: AsnProvider, stale: bool) {
        self.record(
            today(),
            provider,
            Counts {
                cache_hits: u64::from(!stale),
                stale_hits: u64::from(stale),
                ..Counts::default()
            },
        );
    }

    fn record(&mut self, day: Date, provider: AsnProvider, counts: Counts) {
        self.days
            .entry(day.to_string())
            .or_default()
            .entry(provider)
            .or_default()
            .add(counts);
    }

    fn totals(&self) -> Providers {
        let mut totals = Providers::new();
        for day in self.days.values() {
            for (&provider, &count) in day {
                totals.entry(provider).or_default().add(count);
            }
        }
        totals
    }

    pub(crate) fn finish(self, cache_dir: &Path, persist: bool, wall: Duration) {
        if self.days.is_empty() {
            return;
        }
        let totals = self.totals();
        let ripe = totals.get(&AsnProvider::Ripe).copied().unwrap_or_default();
        let bgpq4 = totals.get(&AsnProvider::Bgpq4).copied().unwrap_or_default();
        info!(target: "kidobo::asn_timer",
            "ASN resolution wall_ms={} ripe_attempts={} ripe_elapsed_ms={} bgpq4_attempts={} bgpq4_elapsed_ms={} cache_hits={} stale_hits={} fallbacks={}",
            wall.as_millis(), ripe.attempts, ripe.elapsed_ms, bgpq4.attempts, bgpq4.elapsed_ms,
            ripe.cache_hits + bgpq4.cache_hits, ripe.stale_hits + bgpq4.stale_hits, ripe.fallbacks + bgpq4.fallbacks);
        for (provider, count) in totals {
            if count.attempts == 0 {
                debug!(
                    "ASN provider={provider} cache_hits={} stale_hits={}",
                    count.cache_hits, count.stale_hits
                );
                continue;
            }
            info!(target: "kidobo::asn_usage",
                "ASN provider={provider} attempts={} successes={} failures={} http_requests={} rate_limits={} subprocesses={} fallbacks={} cache_hits={} stale_hits={} elapsed_ms={}",
                count.attempts, count.successes, count.failures, count.http_requests, count.rate_limits,
                count.subprocesses, count.fallbacks, count.cache_hits, count.stale_hits, count.elapsed_ms);
        }
        if persist {
            match self.save(cache_dir, today()) {
                Ok(advisories) => {
                    for day in advisories {
                        warn!(
                            "RIPEstat reached {RIPE_ADVISORY} requests on {day} UTC. Register with RIPE NCC if regularly exceeding this volume."
                        );
                    }
                }
                Err(error) => warn!(
                    "Cannot update ASN usage statistics at {}: {error}",
                    cache_dir.join(USAGE_FILE).display()
                ),
            }
        }
    }

    fn read(cache_dir: &Path, now: Date) -> io::Result<Self> {
        let Some(contents) =
            read_optional_string_with_limit(&cache_dir.join(USAGE_FILE), USAGE_LIMIT)?
        else {
            return Ok(Self::default());
        };
        let mut history: Self = serde_json::from_str(&contents).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed ASN usage history")
        })?;
        if history.version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported ASN usage version",
            ));
        }
        for (day, providers) in &history.days {
            if !day
                .parse::<Date>()
                .is_ok_and(|date| date.to_string() == *day)
                || providers.values().any(|c| {
                    c.successes.checked_add(c.failures) != Some(c.attempts)
                        || c.fallbacks > c.successes
                        || c.rate_limits > c.failures
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid ASN usage records",
                ));
            }
        }
        let first = now
            .saturating_sub(Duration::from_hours(29 * 24))
            .to_string();
        let last = now.to_string();
        history.days.retain(|day, _| day >= &first && day <= &last);
        Ok(history)
    }

    fn save(self, cache_dir: &Path, now: Date) -> io::Result<Vec<String>> {
        let mut history = Self::read(cache_dir, now)?;
        let mut advisories = Vec::new();
        for (date, providers) in self.days {
            let day = history.days.entry(date.clone()).or_default();
            for (provider, counts) in providers {
                let current = day.entry(provider).or_default();
                let before = current.http_requests;
                current.add(counts);
                if before < RIPE_ADVISORY && current.http_requests >= RIPE_ADVISORY {
                    advisories.push(date.clone());
                }
            }
        }
        fs::create_dir_all(cache_dir)?;
        let contents = serde_json::to_string(&history)?;
        write_private_string_atomic_with_limit(&cache_dir.join(USAGE_FILE), &contents, USAGE_LIMIT)
            .map_err(crate::limited_io::AtomicWriteError::into_io_error)?;
        Ok(advisories)
    }
}

pub(crate) fn summary(cache_dir: &Path) -> io::Result<BTreeMap<AsnProvider, ResolverUsage>> {
    let now = today();
    let history = Usage::read(cache_dir, now)?;
    let current = history.days.get(&now.to_string());
    Ok(history
        .totals()
        .into_iter()
        .map(|(provider, count)| {
            let today = current
                .and_then(|day| day.get(&provider))
                .copied()
                .unwrap_or_default();
            (
                provider,
                ResolverUsage {
                    today: today.totals(),
                    last_30_days: count.totals(),
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::{Counts, Outcome, USAGE_LIMIT, Usage, summary, today};
    use crate::limited_io::read_to_string_with_limit;
    use jiff::civil::date;
    use kidobo_core::config::AsnProvider::{Bgpq4, Ripe};
    use std::fs;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn usage_counts_attempts_requests_and_cache_reads_independently() {
        let root = TempDir::new().expect("root");
        let cache = root.path().join("asn");
        let mut preview = Usage::default();
        preview.attempt(
            today(),
            Ripe,
            Duration::from_millis(75),
            Outcome::Success,
            1,
        );
        preview.finish(&cache, false, Duration::ZERO);
        assert!(summary(&cache).expect("absent history").is_empty());
        assert!(!cache.exists());

        let mut first = Usage::default();
        first.attempt(
            today(),
            Ripe,
            Duration::from_millis(100),
            Outcome::RateLimited,
            1,
        );
        first.attempt(
            today(),
            Bgpq4,
            Duration::from_millis(200),
            Outcome::Fallback,
            2,
        );
        first.finish(&cache, true, Duration::ZERO);
        let mut second = Usage::default();
        second.attempt(
            today(),
            Bgpq4,
            Duration::from_millis(10),
            Outcome::Failure,
            1,
        );
        second.hit(Bgpq4, false);
        second.hit(Bgpq4, true);
        second.finish(&cache, true, Duration::ZERO);
        let path = cache.join("usage.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path)
                    .expect("private file")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let before = read_to_string_with_limit(&path, USAGE_LIMIT).expect("stats");
        let totals = Usage::read(&cache, today())
            .expect("persisted history")
            .totals();
        assert_eq!(totals[&Ripe].rate_limits, 1);
        assert_eq!(totals[&Ripe].successes, 0);
        assert_eq!(totals[&Bgpq4].cache_hits, 1);
        assert_eq!(totals[&Bgpq4].stale_hits, 1);
        let report = summary(&cache).expect("read-only totals");
        assert_eq!(report[&Ripe].last_30_days.requests, 1);
        let total = report[&Bgpq4].last_30_days;
        assert_eq!(total.requests, 3);
        assert_eq!(total.attempts, 2);
        assert_eq!(total.failures, 1);
        assert_eq!(total.fallbacks, 1);
        assert_eq!(total.elapsed_ms, 210);
        assert_eq!(
            read_to_string_with_limit(&path, USAGE_LIMIT).expect("unchanged"),
            before
        );
    }

    #[test]
    fn daily_advisory_crosses_once_and_history_rolls_at_utc_day_thirty() {
        let root = TempDir::new().expect("root");
        let add = |day, requests| {
            let mut usage = Usage::default();
            usage.record(
                day,
                Ripe,
                Counts {
                    http_requests: requests,
                    attempts: requests,
                    successes: requests,
                    ..Counts::default()
                },
            );
            usage.save(root.path(), day).expect("save")
        };
        let first = date(2026, 12, 31);
        let next = date(2027, 1, 1);
        assert_eq!(add(first, 999), Vec::<String>::new());
        assert_eq!(add(first, 1), ["2026-12-31"]);
        assert_eq!(add(first, 1), Vec::<String>::new());
        assert_eq!(add(next, 1_001), ["2027-01-01"]);
        assert_eq!(add(date(2027, 1, 29), 1), Vec::<String>::new());
        let day_29 = Usage::read(root.path(), date(2027, 1, 29)).expect("history");
        assert_eq!(day_29.totals()[&Ripe].http_requests, 2_003);
        assert_eq!(add(date(2027, 1, 30), 1), Vec::<String>::new());
        let persisted = read_to_string_with_limit(&root.path().join("usage.json"), USAGE_LIMIT)
            .expect("history");
        assert!(!persisted.contains("2026-12-31"));
        let day_30 = Usage::read(root.path(), date(2027, 1, 30)).expect("history");
        assert_eq!(day_30.totals()[&Ripe].http_requests, 1_003);
    }

    #[test]
    fn corrupt_or_unknown_history_is_reported_without_overwriting_it() {
        let root = TempDir::new().expect("root");
        let path = root.path().join("usage.json");
        for contents in [
            "{",
            r#"{"version":2,"days":{}}"#,
            r#"{"version":1,"days":{"not-a-day":{}}}"#,
        ] {
            fs::write(&path, contents).expect("fixture");
            let mut usage = Usage::default();
            usage.hit(Ripe, true);
            usage.finish(root.path(), true, Duration::ZERO);
            assert_eq!(
                summary(root.path()).expect_err("invalid history").kind(),
                std::io::ErrorKind::InvalidData
            );
            assert_eq!(
                read_to_string_with_limit(&path, USAGE_LIMIT).expect("unchanged"),
                contents
            );
        }
    }
}
