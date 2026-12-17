use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use kidobo_app::AppError;
use kidobo_app::source::SourceProvenance;

use super::super::{ripe::RipeError, usage};
use super::{
    Answer, AsnPrefixResolver, AsnProvider, Bgpq4, Cancellation, DUMP, FetchError, ResolutionMode,
    Ripe, Session, TempDir, one, routes, snapshot,
};

struct Resolver<F>(F);

impl<F> AsnPrefixResolver for Resolver<F>
where
    F: Fn(AsnProvider, u32) -> Result<Answer, FetchError> + Sync,
{
    fn resolve(
        &self,
        provider: AsnProvider,
        asn: u32,
        _: &dyn Cancellation,
        requests: &mut u64,
    ) -> Result<Answer, FetchError> {
        *requests = if provider == Ripe { 1 } else { 2 };
        (self.0)(provider, asn)
    }
}

fn batch<'a>(root: &'a TempDir, resolver: &'a dyn AsnPrefixResolver) -> Session<'a> {
    let mut session = one(
        root.path(),
        Duration::from_hours(24),
        ResolutionMode::Persist(resolver),
    );
    session.providers = &[Ripe, Bgpq4];
    session.clock = || DUMP + 1;
    session
}

#[test]
fn four_requests_overlap_after_first_lookup_and_publish_in_asn_order() {
    const ORDER: [u32; 8] = [64516, 64515, 64514, 64513, 64520, 64519, 64518, 64517];
    let root = TempDir::new().expect("root");
    let progress = Mutex::new((0, Vec::new()));
    let changed = Condvar::new();
    let resolver = Resolver(|provider, asn| {
        assert_eq!(provider, Ripe);
        if asn == 64512 {
            return Ok(routes(Some(DUMP)));
        }
        assert!(root.path().join("as64512.iplist").is_file());
        // Hold each group until all four requests arrive, then finish in reverse.
        let mut state = progress.lock().expect("progress");
        state.0 += 1;
        assert!(state.0 - state.1.len() <= 4);
        changed.notify_all();
        let (mut state, timeout) = changed
            .wait_timeout_while(state, Duration::from_secs(5), |(started, finished)| {
                let group = finished.len() / 4;
                *started < (group + 1) * 4 || asn != ORDER[finished.len()]
            })
            .expect("wait");
        assert!(!timeout.timed_out(), "four RIPE requests must overlap");
        state.1.push(asn);
        changed.notify_all();
        Ok(routes(Some(DUMP)))
    });
    let mut accepted = Vec::new();
    batch(&root, &resolver)
        .run(64512..=64520, |asn, loaded| {
            assert_eq!(loaded.source, SourceProvenance::Network);
            assert!(root.path().join(format!("as{asn}.iplist")).is_file());
            assert!(!root.path().join(format!("as{}.iplist", asn + 1)).exists());
            accepted.push(asn);
        })
        .expect("complete");
    assert_eq!(accepted, (64512..=64520).collect::<Vec<_>>());
    assert_eq!(progress.into_inner().expect("progress").1, ORDER);
}

#[test]
fn fresh_entries_skip_network_and_empty_origins_fall_back_during_read_only_preview() {
    let root = TempDir::new().expect("root");
    let seed = Resolver(|_, _| Ok(routes(Some(DUMP))));
    batch(&root, &seed)
        .run([64512, 64514], |_, _| {})
        .expect("seed");
    let before = snapshot(root.path());
    let resolver = Resolver(|provider, asn| match (provider, asn) {
        (Ripe, 64513 | 64516) => Ok(routes(Some(DUMP))),
        (Ripe, 64515) => Err(RipeError::NoOrigins.into()),
        (Bgpq4, 64515) => Ok(routes(None)),
        _ => panic!("unexpected {provider} request for {asn}"),
    });
    let mut session = batch(&root, &resolver);
    session.mode = ResolutionMode::Preview(&resolver);
    let mut cached = Vec::new();
    let mut notices = Vec::new();
    session
        .run(64512..=64516, |asn, loaded| {
            if loaded.source == SourceProvenance::Cache {
                cached.push(asn);
            }
            if asn == 64515 {
                assert_eq!(loaded.prefixes, routes(None).prefixes);
                assert_eq!(loaded.source, SourceProvenance::Network);
            }
            notices.extend(loaded.notices.into_iter().map(|notice| notice.message));
        })
        .expect("preview");
    assert_eq!(cached, [64512, 64514]);
    assert_eq!(
        notices,
        ["AS64515 using backup bgpq4 (ripe: no originating prefixes)"]
    );
    assert_eq!(snapshot(root.path()), before);
}

#[test]
fn online_preview_refreshes_old_snapshots_and_warns_only_for_selected_old_data() {
    let root = TempDir::new().expect("root");
    let seed = Resolver(|_, asn| {
        Ok(routes(Some(if asn == 64513 {
            DUMP
        } else {
            DUMP - 28_800
        })))
    });
    batch(&root, &seed)
        .run(64512..=64515, |_, _| {})
        .expect("seed");
    let before = snapshot(root.path());
    let resolver = Resolver(|provider, asn| match (provider, asn) {
        (Ripe, 64512 | 64514) => Ok(routes(Some(DUMP + 57_600))),
        (_, 64515) => Err(FetchError::Other("timeout".into())),
        _ => panic!("unexpected {provider} request for {asn}"),
    });
    let mut preview = batch(&root, &resolver);
    preview.clock = || DUMP + 57_601;
    preview.mode = ResolutionMode::Preview(&resolver);
    let mut sources = Vec::new();
    let warning = preview
        .run(64512..=64515, |asn, loaded| {
            assert_eq!(loaded.notices, []);
            if asn == 64515 {
                assert_eq!(
                    loaded.stale_reason.as_deref(),
                    Some("ripe: timeout; bgpq4: timeout")
                );
            }
            sources.push(loaded.source);
        })
        .expect("preview")
        .expect("single old snapshot");
    assert_eq!(
        sources,
        [
            SourceProvenance::Network,
            SourceProvenance::Cache,
            SourceProvenance::Network,
            SourceProvenance::FallbackCache,
        ]
    );
    assert_eq!(
        warning.message,
        "AS64515 RIPE snapshot is more than 24 hours old"
    );
    assert_eq!(snapshot(root.path()), before);
}

#[test]
fn suspension_keeps_in_flight_answers_and_stops_further_ripe_requests() {
    for error in [
        RipeError::Http(reqwest::StatusCode::TOO_MANY_REQUESTS),
        RipeError::Maintenance,
    ] {
        let root = TempDir::new().expect("root");
        let suspend = Mutex::new(Some(error));
        let started = Mutex::new(Vec::new());
        let changed = Condvar::new();
        let backups = Mutex::new(Vec::new());
        let resolver = Resolver(|provider, asn| {
            if provider == Bgpq4 {
                backups.lock().expect("fallback").push(asn);
                return Ok(routes(None));
            }
            let mut calls = started.lock().expect("requests");
            calls.push(asn);
            changed.notify_all();
            if asn == 64513 {
                // AS64514 must already be in flight when the suspension arrives.
                let (_calls, timeout) = changed
                    .wait_timeout_while(calls, Duration::from_secs(5), |calls| {
                        !calls.contains(&64514)
                    })
                    .expect("other request");
                assert!(!timeout.timed_out());
                return Err(suspend
                    .lock()
                    .expect("error")
                    .take()
                    .expect("one failure")
                    .into());
            }
            Ok(routes(Some(DUMP)))
        });
        let mut accepted = Vec::new();
        batch(&root, &resolver)
            .run(64512..=64518, |asn, loaded| {
                if asn == 64514 {
                    assert_eq!(loaded.prefixes, routes(Some(DUMP)).prefixes);
                }
                accepted.push(asn);
            })
            .expect("fallback");
        assert_eq!(accepted, (64512..=64518).collect::<Vec<_>>());
        let calls = started.into_inner().expect("calls");
        assert!(calls.iter().all(|asn| *asn <= 64516));
        let expected: Vec<_> = (64512..=64518)
            .filter(|asn| *asn == 64513 || !calls.contains(asn))
            .collect();
        assert_eq!(backups.into_inner().expect("backups"), expected);
        let usage = usage::summary(root.path()).expect("totals");
        assert_eq!(usage[&Ripe].last_30_days.requests, calls.len() as u64);
        assert_eq!(usage[&Ripe].last_30_days.failures, 1);
        assert_eq!(usage[&Bgpq4].last_30_days.fallbacks, expected.len() as u64);
    }
}

#[test]
fn cancelled_or_incomplete_groups_account_for_started_requests_without_publication() {
    for interrupt in [false, true] {
        let root = TempDir::new().expect("root");
        let cancelled = AtomicBool::new(false);
        let (entered, started) = std::sync::mpsc::channel();
        let resolver = Resolver(|provider, asn| {
            assert_eq!(provider, Ripe);
            if asn != 64512 {
                assert_eq!(asn, 64513);
                if interrupt {
                    cancelled.store(true, Ordering::SeqCst);
                }
                entered.send(()).expect("entered");
            }
            Ok(routes(Some(DUMP)))
        });
        let mut accepted = Vec::new();
        let mut session = batch(&root, &resolver);
        session.cancellation = &cancelled;
        let mut launches = 0;
        let error = session
            .run_with(
                64512..=64517,
                |asn, _| accepted.push(asn),
                || {
                    launches += 1;
                    if launches == 2 {
                        started
                            .recv_timeout(Duration::from_secs(5))
                            .expect("first worker");
                        if !interrupt {
                            return Err(std::io::Error::other("injected launch failure"));
                        }
                    }
                    Ok(())
                },
            )
            .expect_err("incomplete group");
        if interrupt {
            assert!(matches!(error, AppError::Interrupted));
        } else {
            assert!(matches!(
                error,
                AppError::SourceWorker {
                    provider: "asn-bans",
                    ..
                }
            ));
        }
        assert_eq!(accepted, [64512]);
        assert!(root.path().join("as64512.iplist").is_file());
        assert!(!root.path().join("as64513.iplist").exists());
        let usage = usage::summary(root.path()).expect("usage");
        assert_eq!(usage[&Ripe].last_30_days.requests, 2);
        assert!(!usage.contains_key(&Bgpq4));
    }
}

#[test]
fn first_required_failure_discards_later_successes_but_counts_their_requests() {
    let root = TempDir::new().expect("root");
    let calls = AtomicUsize::new(0);
    let resolver = Resolver(|provider, asn| {
        assert_eq!(provider, Ripe);
        calls.fetch_add(1, Ordering::Relaxed);
        match asn {
            64514 | 64515 => Err(RipeError::NoOrigins.into()),
            _ => Ok(routes(Some(DUMP))),
        }
    });
    let mut session = batch(&root, &resolver);
    session.providers = &[Ripe];
    let mut accepted = Vec::new();
    let error = session
        .run(64512..=64517, |asn, _| accepted.push(asn))
        .expect_err("required");
    assert!(error.to_string().contains("64514"), "{error}");
    assert_eq!(accepted, [64512, 64513]);
    assert!(!root.path().join("as64516.iplist").exists());
    assert_eq!(calls.load(Ordering::Relaxed), 5);
    let usage = usage::summary(root.path()).expect("usage");
    assert_eq!(usage[&Ripe].last_30_days.requests, 5);
    assert_eq!(usage[&Ripe].last_30_days.failures, 2);
}

#[test]
fn cache_read_failure_preserves_earlier_asns_and_stops_before_later_requests() {
    let root = TempDir::new().expect("root");
    std::fs::create_dir(root.path().join("as64514.iplist")).expect("unreadable as a file");
    let resolver = Resolver(|provider, asn| {
        assert_eq!(provider, Ripe);
        assert!(asn < 64514);
        Ok(routes(Some(DUMP)))
    });
    let mut accepted = Vec::new();
    let error = batch(&root, &resolver)
        .run(64512..=64516, |asn, _| accepted.push(asn))
        .expect_err("unreadable cache");
    assert!(error.to_string().contains("as64514.iplist"), "{error}");
    assert_eq!(accepted, [64512, 64513]);
    assert!(root.path().join("as64513.iplist").is_file());
}

#[test]
fn bgpq4_first_uses_ripe_only_for_failed_lookups() {
    let root = TempDir::new().expect("root");
    let resolver = super::Script::from([
        (Bgpq4, Err(FetchError::Other("offline".into()))),
        (Ripe, Ok(routes(Some(DUMP)))),
        (Bgpq4, Ok(routes(None))),
        (Bgpq4, Ok(routes(None))),
    ]);
    let mut session = batch(&root, &resolver);
    session.providers = &[Bgpq4, Ripe];
    let mut answers = Vec::new();
    session
        .run(64512..=64514, |_, loaded| answers.push(loaded.prefixes))
        .expect("ordered provider lookup");
    assert_eq!(
        answers,
        [
            routes(Some(DUMP)).prefixes,
            routes(None).prefixes,
            routes(None).prefixes
        ]
    );
}
