//! Only RIPE requests overlap. Selection, fallback and publication stay in ASN order.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

use kidobo_app::AppError;
use kidobo_app::source::Notice;
use kidobo_core::config::AsnProvider::Ripe;

use super::{
    AsnError, AsnPrefixResolver, Attempt, CachedAsnPrefixes, FetchError, Lookup, RipeState, Session,
};
use crate::builtin_sources::BuiltinSource;

// These requests wait on network I/O even on a single CPU. Leave headroom
// below RIPEstat's per-IP limit of eight concurrent requests.
const MAX_RIPE_REQUESTS: usize = 4;

fn load_error(error: AsnError) -> AppError {
    match error {
        AsnError::Interrupted => AppError::Interrupted,
        other => AppError::Asn {
            source: Box::new(other),
        },
    }
}

impl Session<'_> {
    /// Deliver results in order and return one age warning for the selected snapshots.
    pub(crate) fn run(
        self,
        asns: impl IntoIterator<Item = u32>,
        mut accept: impl FnMut(u32, CachedAsnPrefixes),
    ) -> Result<Option<Notice>, AppError> {
        let mut count = 0_usize;
        let mut last_asn = 0;
        self.run_with(
            asns,
            |asn, loaded| {
                if loaded.old_snapshot {
                    log::debug!("AS{asn} RIPE snapshot is more than 24 hours old");
                    count += 1;
                    last_asn = asn;
                }
                accept(asn, loaded);
            },
            || Ok(()),
        )?;
        Ok(match count {
            0 => None,
            1 => Some(Notice::warning(format!(
                "AS{last_asn} RIPE snapshot is more than 24 hours old"
            ))),
            _ => Some(Notice::warning(format!(
                "{count} ASNs are using RIPE snapshots more than 24 hours old"
            ))),
        })
    }

    pub(super) fn run_with(
        mut self,
        asns: impl IntoIterator<Item = u32>,
        accept: impl FnMut(u32, CachedAsnPrefixes),
        mut before_spawn: impl FnMut() -> std::io::Result<()>,
    ) -> Result<(), AppError> {
        let start = Instant::now();
        let result = self.process(asns.into_iter(), accept, &mut before_spawn);
        if self.mode.resolver().is_some() {
            self.usage
                .finish(self.dir, self.mode.persists(), start.elapsed());
        }
        result
    }

    fn process(
        &mut self,
        mut asns: impl Iterator<Item = u32>,
        mut accept: impl FnMut(u32, CachedAsnPrefixes),
        before_spawn: &mut impl FnMut() -> std::io::Result<()>,
    ) -> Result<(), AppError> {
        let primary = self
            .mode
            .resolver()
            .filter(|_| self.providers.first() == Some(&Ripe));
        let mut group = Vec::new();
        while let Some(asn) = asns.next() {
            self.cancellation.check()?;
            // Let the first actual request detect throttling before starting workers.
            let Some(resolver) = primary.filter(|_| matches!(self.ripe, RipeState::Active)) else {
                let loaded = self.load(asn).map_err(load_error)?;
                accept(asn, loaded);
                continue;
            };
            let mut read_error = None;
            for asn in std::iter::once(asn)
                .chain(&mut asns)
                .take(MAX_RIPE_REQUESTS)
            {
                self.cancellation.check()?;
                match self.prepare(asn) {
                    Ok(lookup) => group.push(lookup),
                    Err(error) => {
                        // Finish earlier ASNs first, just as in the serial path.
                        read_error = Some(error);
                        break;
                    }
                }
            }
            self.prefetch(resolver, &mut group, before_spawn)?;
            for lookup in group.drain(..) {
                self.cancellation.check()?;
                accept(lookup.asn, self.complete(lookup).map_err(load_error)?);
            }
            if let Some(error) = read_error {
                return Err(load_error(error));
            }
        }
        Ok(())
    }

    fn prefetch(
        &mut self,
        resolver: &dyn AsnPrefixResolver,
        group: &mut [Lookup],
        before_spawn: &mut impl FnMut() -> std::io::Result<()>,
    ) -> Result<(), AppError> {
        let cancellation = self.cancellation;
        let stop = AtomicBool::new(false);
        let started = thread::scope(|scope| {
            for lookup in &mut *group {
                if stop.load(Ordering::Relaxed) || cancellation.is_cancelled() {
                    break;
                }
                if lookup.cached.as_ref().is_some_and(|entry| {
                    entry
                        .source()
                        .reusable(self.providers, lookup.at, self.interval)
                }) {
                    continue;
                }
                let spawn = before_spawn().and_then(|()| {
                    thread::Builder::new().spawn_scoped(scope, || {
                        if stop.load(Ordering::Relaxed) || cancellation.is_cancelled() {
                            return;
                        }
                        let attempt = Attempt::fetch(
                            resolver,
                            Ripe,
                            lookup.asn,
                            cancellation,
                            lookup.previous,
                            self.clock,
                        );
                        if matches!(&attempt.result, Err(FetchError::Ripe(e)) if e.suspend()) {
                            stop.store(true, Ordering::Relaxed);
                        }
                        lookup.ripe = Some(attempt);
                    })
                });
                if let Err(source) = spawn {
                    stop.store(true, Ordering::Relaxed);
                    return Err(AppError::SourceWorker {
                        provider: BuiltinSource::Asn.descriptor().id,
                        source,
                    });
                }
            }
            Ok(())
        });
        // The scope has joined every started worker. Account for all attempts,
        // even when a launch error or interruption prevents using the answers.
        for lookup in group {
            if let Some(attempt) = &lookup.ripe {
                self.record(Ripe, lookup.asn, false, attempt);
            }
        }
        started?;
        cancellation.check()
    }
}
