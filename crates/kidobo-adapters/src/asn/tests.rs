mod batch;

use std::collections::VecDeque;
use std::fs;
use std::sync::Mutex;
use std::time::Duration;

use tempfile::TempDir;

use super::{
    Answer, AsnError, AsnPrefixResolver, Bgpq4AsnPrefixResolver, CachedAsnPrefixes, FetchError,
    ResolutionMode, Session, cache::ASN_CACHE_FILE_READ_LIMIT, delete_asn_cache_file,
};
use crate::command_runner::{
    CommandExecutor, CommandRequest, CommandResult, CommandRunnerError, ProcessStatus,
};
use crate::http_cache::test_support::snapshot;
use crate::limited_io::read_to_string_with_limit;
use kidobo_app::source::SourceProvenance;
use kidobo_core::network::{CanonicalCidr, Ipv4Cidr, Ipv6Cidr, parse_ip_cidr_token};

use kidobo_app::ports::{Cancellation, NoCancellation};
use kidobo_core::config::AsnProvider::{self, Bgpq4, Ripe};
use std::path::Path;

fn one<'a>(dir: &'a Path, interval: Duration, mode: ResolutionMode<'a>) -> Session<'a> {
    Session {
        dir,
        providers: &[Bgpq4],
        interval: interval.as_secs(),
        mode,
        cancellation: &NoCancellation,
        clock: super::now,
        usage: super::Usage::default(),
        ripe: super::RipeState::Initial,
    }
}
fn load_asn_prefixes_with_cache(
    asn: u32,
    dir: &Path,
    interval: Duration,
    resolver: &dyn AsnPrefixResolver,
) -> Result<CachedAsnPrefixes, AsnError> {
    one(dir, interval, ResolutionMode::Persist(resolver)).load(asn)
}
fn read_asn_for_preview(
    asn: u32,
    dir: &Path,
    interval: Duration,
    resolver: Option<&dyn AsnPrefixResolver>,
) -> Result<CachedAsnPrefixes, AsnError> {
    let mode = resolver.map_or(ResolutionMode::Offline, ResolutionMode::Preview);
    one(dir, interval, mode).load(asn)
}

struct MockResolver {
    responses: VecDeque<Result<Vec<CanonicalCidr>, AsnError>>,
}

impl MockResolver {
    fn new(responses: Vec<Result<Vec<CanonicalCidr>, AsnError>>) -> Self {
        Self {
            responses: VecDeque::from(responses),
        }
    }
}

impl AsnPrefixResolver for Mutex<MockResolver> {
    fn resolve(
        &self,
        provider: AsnProvider,
        _asn: u32,
        _: &dyn Cancellation,
        _: &mut u64,
    ) -> Result<Answer, FetchError> {
        assert_eq!(provider, Bgpq4);
        self.lock()
            .expect("lock")
            .responses
            .pop_front()
            .expect("response")
            .map(Answer::bgpq4)
            .map_err(|e| match e {
                AsnError::ResolveFailed { reason, .. } => FetchError::Other(reason),
                _ => panic!("unexpected error"),
            })
    }
}

struct MockCommandExecutor {
    requests: Mutex<Vec<CommandRequest>>,
    responses: Mutex<VecDeque<Result<CommandResult, CommandRunnerError>>>,
}

impl MockCommandExecutor {
    fn new(responses: Vec<Result<CommandResult, CommandRunnerError>>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::from(responses)),
        }
    }

    fn requests(&self) -> Vec<CommandRequest> {
        self.requests.lock().expect("lock").clone()
    }
}

impl CommandExecutor for &MockCommandExecutor {
    fn execute(&self, request: &CommandRequest) -> Result<CommandResult, CommandRunnerError> {
        self.requests.lock().expect("lock").push(request.clone());
        self.responses
            .lock()
            .expect("lock")
            .pop_front()
            .expect("response")
    }
}

#[test]
fn bgpq4_usage_counts_children_started_before_resolution_failed() {
    let spawn_error = || CommandRunnerError::Spawn {
        command: "bgpq4".into(),
        source: std::io::Error::from(std::io::ErrorKind::NotFound),
    };
    let ipv4_success = || CommandResult {
        status: ProcessStatus::Exited(0),
        stdout: "203.0.113.0/24\n".into(),
        stderr: String::new(),
    };
    for (responses, expected_count) in [
        (vec![Err(spawn_error())], 0),
        (vec![Ok(ipv4_success()), Err(spawn_error())], 1),
        (
            vec![Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                ..ipv4_success()
            })],
            1,
        ),
        (
            vec![Err(CommandRunnerError::Timeout {
                command: "bgpq4".into(),
                timeout_ms: 5000,
            })],
            1,
        ),
        (
            vec![Ok(CommandResult {
                stdout: "malformed data\n".into(),
                ..ipv4_success()
            })],
            1,
        ),
    ] {
        let executor = MockCommandExecutor::new(responses);
        let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));
        let mut launches = 0;
        resolver
            .fetch(64512, &NoCancellation, &mut launches)
            .expect_err("resolution must fail");
        assert_eq!(launches, expected_count);
    }
}

#[test]
fn bgpq4_resolver_executes_both_families_and_dedupes_prefixes() {
    let executor = MockCommandExecutor::new(vec![
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "203.0.113.0/24\n198.51.100.0/24\n".to_string(),
            stderr: String::new(),
        }),
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "2001:db8::/64\n2001:db8::/64\n".to_string(),
            stderr: String::new(),
        }),
    ]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let prefixes = resolver.resolve_prefixes(64512).expect("resolve");
    let rendered = prefixes
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        rendered,
        vec!["198.51.100.0/24", "203.0.113.0/24", "2001:db8::/64"]
    );

    let requests = executor.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].program, "bgpq4");
    assert_eq!(requests[0].args, vec!["-4", "-F", "%n/%l\n", "AS64512"]);
    assert_eq!(requests[1].args, vec!["-6", "-F", "%n/%l\n", "AS64512"]);
}

#[test]
fn bgpq4_resolver_rejects_malformed_noncomment_output() {
    let executor = MockCommandExecutor::new(vec![Ok(CommandResult {
        status: ProcessStatus::Exited(0),
        stdout: "203.0.113.0/24\nmalformed\n".to_string(),
        stderr: String::new(),
    })]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let error = resolver
        .resolve_prefixes(64512)
        .expect_err("malformed output must fail");

    assert!(matches!(error, AsnError::ResolveFailed { asn: 64512, .. }));
    assert_eq!(executor.requests().len(), 1);
}

#[test]
fn bgpq4_resolver_rejects_wrong_family_output() {
    let executor = MockCommandExecutor::new(vec![Ok(CommandResult {
        status: ProcessStatus::Exited(0),
        stdout: "2001:db8::/64\n".to_string(),
        stderr: String::new(),
    })]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let error = resolver
        .resolve_prefixes(64512)
        .expect_err("wrong family must fail");

    assert!(matches!(error, AsnError::ResolveFailed { asn: 64512, .. }));
}

#[test]
fn bgpq4_resolver_rejects_an_empty_combined_result() {
    let executor = MockCommandExecutor::new(vec![
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "# no IPv4 routes\n".to_string(),
            stderr: String::new(),
        }),
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "\n".to_string(),
            stderr: String::new(),
        }),
    ]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let error = resolver
        .resolve_prefixes(64512)
        .expect_err("empty result must fail");

    assert!(matches!(error, AsnError::ResolveFailed { asn: 64512, .. }));
}

#[test]
fn bgpq4_resolver_accepts_a_single_populated_family() {
    let executor = MockCommandExecutor::new(vec![
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "203.0.113.0/24\n".to_string(),
            stderr: String::new(),
        }),
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "# no IPv6 routes\n".to_string(),
            stderr: String::new(),
        }),
    ]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let prefixes = resolver.resolve_prefixes(64512).expect("single-family ASN");

    assert_eq!(
        prefixes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["203.0.113.0/24"]
    );
}

#[test]
fn bgpq4_resolver_reports_nonzero_exit_with_stderr() {
    let executor = MockCommandExecutor::new(vec![Ok(CommandResult {
        status: ProcessStatus::Exited(1),
        stdout: String::new(),
        stderr: "no route object".to_string(),
    })]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let err = resolver.resolve_prefixes(64512).expect_err("must fail");
    match err {
        AsnError::ResolveFailed { asn, reason } => {
            assert_eq!(asn, 64512);
            assert!(reason.contains("bgpq4 -4 -F"));
            assert!(reason.contains("failed: no route object"));
        }
        _ => panic!("unexpected error variant"),
    }
}

#[test]
fn bgpq4_resolver_reports_nonzero_exit_without_stderr() {
    let executor = MockCommandExecutor::new(vec![Ok(CommandResult {
        status: ProcessStatus::Exited(2),
        stdout: String::new(),
        stderr: "   ".to_string(),
    })]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let err = resolver.resolve_prefixes(64512).expect_err("must fail");
    match err {
        AsnError::ResolveFailed { asn, reason } => {
            assert_eq!(asn, 64512);
            assert!(reason.contains("exited with Exited(2)"));
        }
        _ => panic!("unexpected error variant"),
    }
}

#[test]
fn bgpq4_resolver_propagates_second_family_failure_after_ipv4_success() {
    let executor = MockCommandExecutor::new(vec![
        Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "203.0.113.0/24\n".to_string(),
            stderr: String::new(),
        }),
        Ok(CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "ipv6 failed".to_string(),
        }),
    ]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(5));

    let mut launches = 0;
    let err = resolver
        .fetch(64512, &NoCancellation, &mut launches)
        .expect_err("must fail");
    assert_eq!(launches, 2);
    match err {
        AsnError::ResolveFailed { asn, reason } => {
            assert_eq!(asn, 64512);
            assert!(reason.contains("bgpq4 -6 -F"));
            assert!(reason.contains("ipv6 failed"));
        }
        _ => panic!("unexpected error variant"),
    }

    let requests = executor.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].args[0], "-4");
    assert_eq!(requests[1].args[0], "-6");
}

#[test]
fn fresh_legacy_and_versioned_asn_caches_load_without_resolving() {
    for (contents, expected) in [
        ("203.0.113.0/24\n", &["203.0.113.0/24"][..]),
        (
            "# kidobo-asn-cache-v1\n2001:db8::/64\n203.0.113.0/24\n# comment\n203.0.113.0/24\n",
            &["203.0.113.0/24", "2001:db8::/64"][..],
        ),
    ] {
        let temp = TempDir::new().expect("tempdir");
        fs::write(temp.path().join("as64512.iplist"), contents).expect("write");
        let resolver = Mutex::new(MockResolver::new(vec![]));

        let loaded =
            load_asn_prefixes_with_cache(64512, temp.path(), Duration::from_hours(24), &resolver)
                .expect("load");

        assert_eq!(
            loaded
                .prefixes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            expected
        );
        assert!(loaded.stale_reason.is_none());
        assert_eq!(loaded.source, SourceProvenance::Cache);
    }
}

#[test]
fn invalid_cache_line_triggers_refresh() {
    let temp = TempDir::new().expect("tempdir");
    let cache_dir = temp.path();
    fs::write(
        cache_dir.join("as64512.iplist"),
        "# kidobo-asn-cache-v1\n2001:db8::/64\ninvalid\n",
    )
    .expect("write cache");
    let resolver = Mutex::new(MockResolver::new(vec![Ok(vec![CanonicalCidr::V4(
        Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6400_u32), 24).expect("valid test CIDR"),
    )])]));

    let loaded =
        load_asn_prefixes_with_cache(64512, cache_dir, Duration::from_hours(24), &resolver)
            .expect("load");

    assert_eq!(
        loaded,
        CachedAsnPrefixes {
            notices: vec![],
            old_snapshot: false,
            prefixes: vec![CanonicalCidr::V4(
                Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6400_u32), 24)
                    .expect("valid test CIDR")
            )],
            stale_reason: None,
            source: kidobo_app::source::SourceProvenance::Network,
        }
    );
}

#[test]
fn invalid_cache_line_does_not_fallback_when_refresh_fails() {
    let temp = TempDir::new().expect("tempdir");
    let cache_dir = temp.path();
    fs::write(
        cache_dir.join("as64512.iplist"),
        "# kidobo-asn-cache-v1\n203.0.113.0/24\ninvalid\n",
    )
    .expect("write cache");
    let resolver = Mutex::new(MockResolver::new(vec![Err(AsnError::ResolveFailed {
        asn: 64512,
        reason: "boom".to_string(),
    })]));

    let err = load_asn_prefixes_with_cache(64512, cache_dir, Duration::from_secs(0), &resolver)
        .expect_err("invalid cache must not be reused");
    assert!(
        matches!(err, AsnError::ResolveFailed { asn: 64512, reason } if reason == "bgpq4: boom")
    );
}

#[test]
fn stale_cache_fallback_parses_valid_prefixes_only() {
    let temp = TempDir::new().expect("tempdir");
    let cache_dir = temp.path();
    fs::write(
        cache_dir.join("as64512.iplist"),
        "# kidobo-asn-cache-v1\n2001:db8::/64\n203.0.113.0/24\n2001:db8::/64\n",
    )
    .expect("write cache");
    let resolver = Mutex::new(MockResolver::new(vec![Err(AsnError::ResolveFailed {
        asn: 64512,
        reason: "boom".to_string(),
    })]));

    let loaded = load_asn_prefixes_with_cache(64512, cache_dir, Duration::from_secs(0), &resolver)
        .expect("load");

    assert!(loaded.stale_reason.is_some());
    assert_eq!(
        loaded
            .prefixes
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["203.0.113.0/24", "2001:db8::/64"]
    );
}

#[test]
fn empty_refresh_uses_nonempty_stale_cache_without_overwriting_it() {
    let temp = TempDir::new().expect("tempdir");
    let cache_path = temp.path().join("as64512.iplist");
    fs::write(&cache_path, "203.0.113.0/24\n").expect("write cache");
    let resolver = Mutex::new(MockResolver::new(vec![Ok(Vec::new())]));

    let loaded =
        load_asn_prefixes_with_cache(64512, temp.path(), Duration::from_secs(0), &resolver)
            .expect("stale fallback");

    assert!(loaded.stale_reason.is_some());
    assert_eq!(loaded.prefixes.len(), 1);
    assert_eq!(
        read_to_string_with_limit(&cache_path, ASN_CACHE_FILE_READ_LIMIT).expect("read cache"),
        "203.0.113.0/24\n"
    );
}

#[test]
fn empty_refresh_without_cache_fails_and_is_not_persisted() {
    let temp = TempDir::new().expect("tempdir");
    let resolver = Mutex::new(MockResolver::new(vec![Ok(Vec::new())]));

    let error = load_asn_prefixes_with_cache(64512, temp.path(), Duration::from_secs(0), &resolver)
        .expect_err("empty result must fail");

    assert!(matches!(error, AsnError::ResolveFailed { asn: 64512, .. }));
    assert!(!temp.path().join("as64512.iplist").exists());
}

#[test]
fn cache_load_refreshes_and_persists_when_cache_is_missing() {
    let temp = TempDir::new().expect("tempdir");
    let cache_dir = temp.path();
    let resolver = Mutex::new(MockResolver::new(vec![Ok(vec![
        CanonicalCidr::V4(
            Ipv4Cidr::new(std::net::Ipv4Addr::from(0xcb00_7100_u32), 24).expect("valid test CIDR"),
        ),
        CanonicalCidr::V4(
            Ipv4Cidr::new(std::net::Ipv4Addr::from(0xc633_6400_u32), 24).expect("valid test CIDR"),
        ),
    ])]));

    let first = load_asn_prefixes_with_cache(64512, cache_dir, Duration::from_hours(24), &resolver)
        .expect("initial load");
    assert!(first.stale_reason.is_none());
    assert_eq!(first.prefixes.len(), 2);

    let cache_file = cache_dir.join("as64512.iplist");
    let cache_contents =
        read_to_string_with_limit(&cache_file, ASN_CACHE_FILE_READ_LIMIT).expect("read cache");
    assert!(cache_contents.starts_with("# kidobo-asn-cache-v2 {"));
    assert!(cache_contents.contains("203.0.113.0/24\n"));
    assert!(cache_contents.contains("198.51.100.0/24\n"));

    let second =
        load_asn_prefixes_with_cache(64512, cache_dir, Duration::from_hours(24), &resolver)
            .expect("cached load");
    assert!(second.stale_reason.is_none());
    assert_eq!(
        second
            .prefixes
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["198.51.100.0/24", "203.0.113.0/24"]
    );
}

fn cache_limit_prefixes(tail: &str) -> Vec<CanonicalCidr> {
    // 190,647 distinct 44-byte lines plus the 120-byte v2 header leave 20 bytes.
    // The final CIDR varies that remainder by one byte on either side.
    let mut prefixes = (0..190_647_u32)
        .map(|index| {
            CanonicalCidr::V6(
                Ipv6Cidr::new(
                    std::net::Ipv6Addr::new(
                        0x2001,
                        0x1234,
                        0x5678,
                        0x9abc,
                        0xdef0,
                        0x1111,
                        0x8000 | u16::try_from(index >> 15).expect("high segment"),
                        0x8000 | u16::try_from(index & 0x7fff).expect("low segment"),
                    ),
                    128,
                )
                .expect("valid CIDR"),
            )
        })
        .collect::<Vec<_>>();
    prefixes.push(parse_ip_cidr_token(tail).expect("valid tail"));
    prefixes.sort_unstable();
    prefixes
}

#[test]
fn cache_refresh_accepts_content_up_to_the_serialized_read_limit() {
    for (tail, bytes) in [
        ("2001:db8::abcd/128", ASN_CACHE_FILE_READ_LIMIT - 1),
        ("2001:db8::1:2:3/128", ASN_CACHE_FILE_READ_LIMIT),
    ] {
        let prefixes = cache_limit_prefixes(tail);
        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("as64512.iplist");
        let resolver = Mutex::new(MockResolver::new(vec![Ok(prefixes.clone())]));
        let loaded = load_asn_prefixes_with_cache(64512, temp.path(), Duration::ZERO, &resolver)
            .expect("bounded refresh");
        assert!(loaded.stale_reason.is_none());
        assert_eq!(loaded.prefixes, prefixes);
        assert_eq!(
            fs::metadata(&path).expect("cache metadata").len(),
            u64::try_from(bytes).expect("byte count")
        );
        let no_refresh = Mutex::new(MockResolver::new(vec![]));
        let cached =
            load_asn_prefixes_with_cache(64512, temp.path(), Duration::from_hours(24), &no_refresh)
                .expect("read accepted cache");
        assert_eq!(cached.prefixes, prefixes);
        assert!(cached.stale_reason.is_none());
    }
}

#[test]
fn preview_accepts_exact_serialized_limit_without_changing_missing_or_stale_cache() {
    let prefixes = cache_limit_prefixes("2001:db8::1:2:3/128");
    for existing in [false, true] {
        let temp = TempDir::new().expect("tempdir");
        let cache_dir = temp.path().join("cache");
        if existing {
            fs::create_dir(&cache_dir).expect("cache directory");
            fs::write(cache_dir.join("as64512.iplist"), "203.0.113.0/24\n")
                .expect("seed stale cache");
        }
        let before = snapshot(temp.path());
        let resolver = Mutex::new(MockResolver::new(vec![Ok(prefixes.clone())]));
        let loaded = read_asn_for_preview(64512, &cache_dir, Duration::ZERO, Some(&resolver))
            .expect("exact-limit preview");
        assert_eq!(loaded.source, SourceProvenance::Network);
        assert!(loaded.stale_reason.is_none());
        assert_eq!(loaded.prefixes, prefixes);
        assert_eq!(snapshot(temp.path()), before);
    }
}

#[test]
fn oversized_refresh_and_preview_preserve_existing_or_absent_cache() {
    let prefixes = cache_limit_prefixes("2001:db8::11:2:3/128");
    let effective = kidobo_core::sync::compute_effective_blocklists(
        &prefixes,
        &[],
        kidobo_core::config::Ipv6Policy::Independent,
    );
    assert_eq!(effective.ipv4.len(), 0);
    assert!(effective.ipv6.len() < 64, "collapsed output fits capacity");
    for (existing, preview) in [(false, true), (true, true), (false, false), (true, false)] {
        let temp = TempDir::new().expect("tempdir");
        let cache_dir = temp.path().join("cache");
        let path = cache_dir.join("as64512.iplist");
        let original = "# kidobo-asn-cache-v1\n203.0.113.0/24\n";
        if existing {
            fs::create_dir(&cache_dir).expect("cache directory");
            fs::write(&path, original).expect("seed cache");
        }
        let before = snapshot(temp.path());
        let resolver = Mutex::new(MockResolver::new(vec![Ok(prefixes.clone())]));
        let result = if preview {
            read_asn_for_preview(64512, &cache_dir, Duration::ZERO, Some(&resolver))
        } else {
            load_asn_prefixes_with_cache(64512, &cache_dir, Duration::ZERO, &resolver)
        };
        let Err(error) = result else {
            panic!("oversized refresh must be rejected");
        };
        match error {
            AsnError::CacheWrite {
                path: failed_path,
                source,
            } => {
                assert_eq!(failed_path, path);
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
                assert_eq!(source.to_string(), "file exceeds 8388608 byte limit");
            }
            error => panic!("unexpected error: {error}"),
        }
        if existing {
            assert_eq!(
                read_to_string_with_limit(&path, ASN_CACHE_FILE_READ_LIMIT)
                    .expect("retained cache"),
                original
            );
        } else {
            assert!(!path.try_exists().expect("inspect cache"));
        }
        assert_eq!(snapshot(temp.path()), before);
    }
}

#[test]
fn cache_load_without_cache_propagates_refresh_error() {
    let temp = TempDir::new().expect("tempdir");
    let resolver = Mutex::new(MockResolver::new(vec![Err(AsnError::ResolveFailed {
        asn: 64512,
        reason: "boom".to_string(),
    })]));

    let err = load_asn_prefixes_with_cache(64512, temp.path(), Duration::from_secs(1), &resolver)
        .expect_err("must fail");
    assert!(
        matches!(err, AsnError::ResolveFailed { asn: 64512, reason } if reason == "bgpq4: boom")
    );
}

#[test]
fn cache_file_delete_is_best_effort_for_missing_files() {
    let temp = TempDir::new().expect("tempdir");
    assert!(!delete_asn_cache_file(64512, temp.path()).expect("delete"));
    fs::write(temp.path().join("as64512.iplist"), "203.0.113.0/24\n").expect("write");
    assert!(delete_asn_cache_file(64512, temp.path()).expect("delete"));
}

#[test]
fn preview_offline_cache_staleness_is_truthful_and_never_refreshes_or_writes() {
    let temp = TempDir::new().expect("root");
    let path = temp.path().join("as64512.iplist");
    fs::write(&path, "# kidobo-asn-cache-v1\n203.0.113.0/24\n").expect("cached ASN");
    fs::File::open(&path)
        .expect("cache file")
        .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
        .expect("stale cache mtime");
    let before = snapshot(temp.path());
    let loaded = read_asn_for_preview(64512, temp.path(), Duration::from_hours(24), None)
        .expect("offline cached ASN");
    assert_eq!(loaded.source, SourceProvenance::Cache);
    assert!(loaded.stale_reason.is_some());
    assert_eq!(
        loaded
            .prefixes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["203.0.113.0/24"]
    );
    assert_eq!(snapshot(temp.path()), before);
    let recent = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(3600))
        .expect("recent time");
    fs::File::open(&path)
        .expect("cache file")
        .set_times(fs::FileTimes::new().set_modified(recent))
        .expect("fresh cache mtime");
    let before = snapshot(temp.path());
    let unused = Mutex::new(MockResolver::new(Vec::new()));
    let fresh = read_asn_for_preview(64512, temp.path(), Duration::from_hours(24), Some(&unused))
        .expect("fresh cache");
    assert_eq!(fresh.source, SourceProvenance::Cache);
    assert!(fresh.stale_reason.is_none());
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
fn preview_missing_or_malformed_required_asn_cache_fails_without_creating_state() {
    let temp = TempDir::new().expect("root");
    let cache = temp.path().join("missing-cache");
    let before = snapshot(temp.path());
    let error = read_asn_for_preview(64512, &cache, Duration::from_hours(24), None)
        .expect_err("required missing cache");
    assert!(
        matches!(error, AsnError::ResolveFailed { asn: 64512, reason } if reason.contains("--allow-network"))
    );
    assert_eq!(snapshot(temp.path()), before);
    fs::write(temp.path().join("as64512.iplist"), "malformed prefix\n")
        .expect("malformed ASN cache");
    let before = snapshot(temp.path());
    assert!(matches!(
        read_asn_for_preview(64512, temp.path(), Duration::from_hours(24), None),
        Err(AsnError::ResolveFailed { asn: 64512, .. })
    ));
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
fn preview_asn_network_results_and_stale_fallback_never_update_the_cache() {
    let temp = TempDir::new().expect("root");
    let path = temp.path().join("as64512.iplist");
    fs::write(&path, "203.0.113.0/24\n").expect("stale ASN cache");
    fs::File::open(&path)
        .expect("cache file")
        .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
        .expect("stale mtime");
    let before = snapshot(temp.path());
    for (response, provenance, expected, stale) in [
        (
            Ok(vec![
                parse_ip_cidr_token("198.51.100.0/24").expect("network"),
            ]),
            SourceProvenance::Network,
            "198.51.100.0/24",
            false,
        ),
        (
            Err(AsnError::ResolveFailed {
                asn: 64512,
                reason: "offline".to_string(),
            }),
            SourceProvenance::FallbackCache,
            "203.0.113.0/24",
            true,
        ),
        (
            Ok(Vec::new()),
            SourceProvenance::FallbackCache,
            "203.0.113.0/24",
            true,
        ),
    ] {
        let resolver = Mutex::new(MockResolver::new(vec![response]));
        let loaded = read_asn_for_preview(
            64512,
            temp.path(),
            Duration::from_hours(24),
            Some(&resolver),
        )
        .expect("ASN preview");
        assert_eq!(loaded.source, provenance);
        assert_eq!(loaded.stale_reason.is_some(), stale);
        assert_eq!(
            loaded
                .prefixes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [expected]
        );
        assert_eq!(snapshot(temp.path()), before);
    }
}

#[test]
fn preview_asn_fresh_resolution_does_not_create_a_cache_and_unreadable_cache_stops_reads() {
    let temp = TempDir::new().expect("root");
    let cache = temp.path().join("missing-cache");
    let before = snapshot(temp.path());
    let resolver = Mutex::new(MockResolver::new(vec![Ok(vec![
        parse_ip_cidr_token("198.51.100.0/24").expect("network"),
    ])]));
    let loaded = read_asn_for_preview(64512, &cache, Duration::from_hours(24), Some(&resolver))
        .expect("fresh prefixes");
    assert_eq!(loaded.source, SourceProvenance::Network);
    assert_eq!(
        loaded
            .prefixes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["198.51.100.0/24"]
    );
    assert_eq!(snapshot(temp.path()), before);
    fs::create_dir(temp.path().join("as64512.iplist")).expect("nonfile cache");
    let before = snapshot(temp.path());
    let unused = Mutex::new(MockResolver::new(Vec::new()));
    assert!(matches!(
        read_asn_for_preview(64512, temp.path(), Duration::from_hours(24), Some(&unused)),
        Err(AsnError::CacheRead { .. })
    ));
    assert_eq!(snapshot(temp.path()), before);
}

struct Script(Mutex<VecDeque<(AsnProvider, Result<Answer, FetchError>)>>);

impl<const N: usize> From<[(AsnProvider, Result<Answer, FetchError>); N]> for Script {
    fn from(value: [(AsnProvider, Result<Answer, FetchError>); N]) -> Self {
        Self(VecDeque::from(value).into())
    }
}

impl AsnPrefixResolver for Script {
    fn resolve(
        &self,
        provider: AsnProvider,
        _: u32,
        _: &dyn Cancellation,
        requests: &mut u64,
    ) -> Result<Answer, FetchError> {
        let (expected, answer) = self
            .0
            .lock()
            .expect("script")
            .pop_front()
            .expect("unexpected provider request");
        assert_eq!(expected, provider);
        *requests = if provider == Ripe { 1 } else { 2 };
        answer
    }
}

fn routes(snapshot: Option<u64>) -> Answer {
    let cidr = if snapshot.is_some() {
        "203.0.113.0/24"
    } else {
        "2001:db8::/48"
    };
    Answer {
        prefixes: vec![parse_ip_cidr_token(cidr).expect("cidr")],
        ripe: snapshot.map(super::ripe::test_metadata),
    }
}

const DUMP: u64 = 1_797_408_000;

#[test]
fn old_snapshot_forces_refresh_even_after_a_recent_successful_fetch() {
    for hours in [24, 168] {
        let tmp = TempDir::new().expect("cache");
        let resolver = Script::from([
            (Ripe, Ok(routes(Some(DUMP)))),
            (Ripe, Ok(routes(Some(DUMP)))),
            (Ripe, Ok(routes(Some(DUMP + 86_400)))),
        ]);
        let mut session = one(
            tmp.path(),
            Duration::from_hours(hours),
            ResolutionMode::Persist(&resolver),
        );
        session.providers = &[Ripe];
        session.clock = || DUMP + 6 * 3600;
        session
            .load(64512)
            .expect("download six hours after snapshot");
        session.clock = || DUMP + 86_399;
        assert_eq!(
            session.load(64512).expect("before boundary").source,
            SourceProvenance::Cache
        );
        session.clock = || DUMP + 86_400;
        assert_eq!(
            session.load(64512).expect("exactly one day").source,
            SourceProvenance::Cache
        );
        session.clock = || DUMP + 86_401;
        let delayed = session.load(64512).expect("RIPE still delayed");
        assert_eq!(delayed.source, SourceProvenance::Network);
        assert!(delayed.old_snapshot);
        assert_eq!(delayed.prefixes, routes(Some(DUMP)).prefixes);
        let updated = session.load(64512).expect("next run retries immediately");
        assert_eq!(updated.source, SourceProvenance::Network);
        assert!(!updated.old_snapshot);
        assert_eq!(updated.notices, []);
        assert_eq!(
            session.load(64512).expect("new snapshot cached").source,
            SourceProvenance::Cache
        );
    }
}

#[test]
fn priority_cache_and_snapshot_schedule_are_shared_with_preview() {
    let tmp = TempDir::new().expect("cache");
    let providers = Script::from([
        (Ripe, Ok(routes(Some(DUMP)))),
        (Ripe, Ok(routes(Some(DUMP)))),
        (Bgpq4, Ok(routes(None))),
    ]);
    let mut session = one(
        tmp.path(),
        Duration::from_secs(60),
        ResolutionMode::Persist(&providers),
    );
    session.providers = &[Ripe, Bgpq4];
    session.clock = || DUMP + 5;
    let load = session.load(64512).expect("RIPE alone");
    assert_eq!(load.prefixes, routes(Some(DUMP)).prefixes);
    assert_eq!(load.source, SourceProvenance::Network);
    let path = tmp.path().join("as64512.iplist");
    let first = read_to_string_with_limit(&path, 4096).expect("cache");
    assert!(first.contains(r#""provider":"ripe""#));
    assert!(first.contains(r#""query_time":1797408000"#));
    session.clock = || DUMP + 8 * 3600 - 1;
    assert_eq!(
        session.load(64512).expect("no newer snapshot").source,
        SourceProvenance::Cache
    );
    session.clock = || DUMP + 8 * 3600;
    assert_eq!(
        session
            .load(64512)
            .expect("revalidate unchanged dump")
            .source,
        SourceProvenance::Network
    );
    let second = read_to_string_with_limit(&path, 4096).expect("cache");
    assert!(second.contains(&format!(r#""fetched_at":{}"#, DUMP + 8 * 3600)));
    assert!(second.contains(r#""query_time":1797408000"#));
    session.providers = &[Bgpq4, Ripe];
    session.mode = ResolutionMode::Preview(&providers);
    let load = session
        .load(64512)
        .expect("new order refreshes immediately");
    assert_eq!(load.prefixes, routes(None).prefixes);
    assert_eq!(
        read_to_string_with_limit(&path, 4096).expect("preview"),
        second
    );
    assert_eq!(providers.0.lock().expect("script").len(), 0);
}

#[test]
fn backup_replaces_whole_batch_and_retains_ripe_regression_guard() {
    let tmp = TempDir::new().expect("cache");
    let providers = Script::from([
        (Ripe, Ok(routes(Some(DUMP)))),
        (Ripe, Err(FetchError::Other("timeout".into()))),
        (Bgpq4, Ok(routes(None))),
        (Ripe, Ok(routes(Some(DUMP - 8 * 3600)))),
        (Bgpq4, Err(FetchError::Other("missing".into()))),
        (Ripe, Ok(routes(Some(DUMP)))),
    ]);
    let mut session = one(
        tmp.path(),
        Duration::from_hours(24),
        ResolutionMode::Persist(&providers),
    );
    session.providers = &[Ripe, Bgpq4];
    session.clock = || DUMP;
    session.load(64512).expect("first");
    session.clock = || DUMP + 86_400;
    let load = session.load(64512).expect("backup");
    assert_eq!(load.prefixes, routes(None).prefixes);
    assert!(
        load.notices[0]
            .message
            .contains("backup bgpq4 (ripe: timeout)")
    );
    let before = snapshot(tmp.path());
    session.clock = || DUMP + 2 * 86_400 - 1;
    assert_eq!(
        session.load(64512).expect("normal ttl").source,
        SourceProvenance::Cache
    );
    session.clock = || DUMP + 2 * 86_400;
    let load = session.load(64512).expect("reject regression");
    assert!(
        load.stale_reason
            .expect("diagnostic")
            .contains("precedes previously accepted")
    );
    assert_eq!(load.source, SourceProvenance::FallbackCache);
    assert_eq!(load.prefixes, routes(None).prefixes);
    assert_eq!(before, snapshot(tmp.path()));
    let load = session.load(64512).expect("same snapshot revalidated");
    assert_eq!(load.prefixes, routes(Some(DUMP)).prefixes);
    assert!(load.old_snapshot);
}

#[test]
fn legacy_cache_is_inspectable_but_never_enforced_with_ripe_only() {
    let tmp = TempDir::new().expect("cache");
    let config = kidobo_core::config::Config::from_toml_str(
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['ripe']",
    )
    .expect("config");
    let dir = tmp.path();
    fs::write(dir.join("as64512.iplist"), "192.0.2.0/24\n").expect("seed");
    let mut notices = vec![];
    let prefixes = super::inspect_cache(64512, dir, Some(&config), &mut notices).expect("read");
    assert_eq!(prefixes.expect("cache").len(), 1);
    assert!(notices[0].message.contains("disabled provider bgpq4"));
    let offline = Session::new(dir, &config, &NoCancellation, ResolutionMode::Offline)
        .load(64512)
        .expect("inspect");
    assert_eq!(offline.notices, notices);
    let providers = Script::from([(Ripe, Err(FetchError::Other("offline".into())))]);
    let err = Session::new(
        dir,
        &config,
        &NoCancellation,
        ResolutionMode::Persist(&providers),
    )
    .load(64512)
    .expect_err("disabled data must not be used");
    assert!(err.to_string().contains("ripe: offline"));
}

#[test]
fn rate_limit_skips_ripe_for_rest_of_batch_and_records_actual_calls_even_on_failure() {
    let tmp = TempDir::new().expect("cache");
    let config =
        kidobo_core::config::Config::from_toml_str("[ipset]\nset_name='kidobo'").expect("defaults");
    let providers = Script::from([
        (
            Ripe,
            Err(super::ripe::RipeError::Http(reqwest::StatusCode::TOO_MANY_REQUESTS).into()),
        ),
        (Bgpq4, Ok(routes(None))),
        (Bgpq4, Err(FetchError::Other("failed".into()))),
    ]);
    let mut accepted = vec![];
    Session::new(
        tmp.path(),
        &config,
        &NoCancellation,
        ResolutionMode::Persist(&providers),
    )
    .run([64512, 64513], |asn, _| accepted.push(asn))
    .expect_err("required second ASN");
    assert_eq!(accepted, [64512]);
    let totals = super::usage::summary(tmp.path()).expect("usage");
    assert_eq!(totals[&Ripe].last_30_days.requests, 1);
    assert_eq!(totals[&Bgpq4].last_30_days.requests, 4);
    assert_eq!(totals[&Bgpq4].last_30_days.fallbacks, 1);
    assert_eq!(totals[&Bgpq4].last_30_days.failures, 1);
}

#[test]
fn interrupted_resolution_records_usage_without_fallback_or_cache_publication() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Interrupt(AtomicBool);
    impl AsnPrefixResolver for Interrupt {
        fn resolve(
            &self,
            provider: AsnProvider,
            _: u32,
            _: &dyn Cancellation,
            requests: &mut u64,
        ) -> Result<Answer, FetchError> {
            assert_eq!(provider, Ripe);
            *requests = 1;
            self.0.store(true, Ordering::SeqCst);
            Err(FetchError::Other("cancelled".into()))
        }
    }
    let tmp = TempDir::new().expect("root");
    let resolver = Interrupt(AtomicBool::new(false));
    let config =
        kidobo_core::config::Config::from_toml_str("[ipset]\nset_name='kidobo'").expect("defaults");
    let result = Session::new(
        tmp.path(),
        &config,
        &resolver.0,
        ResolutionMode::Persist(&resolver),
    )
    .run([64512], |_, _| panic!("no result"));
    assert!(matches!(result, Err(kidobo_app::AppError::Interrupted)));
    assert!(!tmp.path().join("as64512.iplist").exists());
    assert_eq!(
        super::usage::summary(tmp.path()).expect("usage")[&Ripe]
            .last_30_days
            .requests,
        1
    );
}

#[test]
fn corrupt_provenance_counts_and_default_routes_are_not_usable() {
    let tmp = TempDir::new().expect("cache");
    let resolver = Script::from([(Ripe, Ok(routes(Some(DUMP))))]);
    let mut session = one(
        tmp.path(),
        Duration::ZERO,
        ResolutionMode::Persist(&resolver),
    );
    session.providers = &[Ripe];
    session.clock = || DUMP;
    session.load(64512).expect("refresh");
    let path = tmp.path().join("as64512.iplist");
    let valid = read_to_string_with_limit(&path, 4096).expect("cache");
    assert_eq!(
        super::load_cached_asn_prefixes(64512, tmp.path()).expect("read valid cache"),
        Some(routes(Some(DUMP)).prefixes)
    );
    let (header, prefixes) = valid.split_once('\n').expect("cache header");
    let header = header
        .strip_prefix("# kidobo-asn-cache-v2 ")
        .expect("v2 header");
    let metadata: serde_json::Value = serde_json::from_str(header).expect("metadata");
    let with_metadata = |key: &str, value: serde_json::Value| {
        let mut edited = metadata.clone();
        edited[key] = value;
        format!("# kidobo-asn-cache-v2 {edited}\n{prefixes}")
    };
    for bad in [
        valid.replace("64512", "64513"),
        valid.replace("v2 ", "v3 "),
        valid.replace(r#""v4":1"#, r#""v4":2"#),
        valid.replace("203.0.113.0/24", "0.0.0.0/0"),
        valid.replace("203.0.113.0/24", "10.0.0.0/8"),
        valid.replace(r#""provider":"ripe""#, r#""provider":"bgpq4""#),
        "::/0\n".into(),
        format!("{valid}203.0.113.0/24\n"),
        with_metadata("providers", serde_json::json!(["bgpq4"])),
        with_metadata("fetched_at", serde_json::json!(DUMP - 1)),
        with_metadata("previous_ripe_query", serde_json::json!(DUMP - 8 * 3600)),
    ] {
        fs::write(&path, &bad).expect("seed");
        assert_eq!(
            super::load_cached_asn_prefixes(64512, tmp.path()).expect("read"),
            None,
            "{bad}"
        );
    }
    let executor = MockCommandExecutor::new(vec![Ok(CommandResult {
        status: ProcessStatus::Exited(0),
        stdout: "0.0.0.0/0\n".into(),
        stderr: String::new(),
    })]);
    let resolver = Bgpq4AsnPrefixResolver::new(&executor, Duration::from_secs(1));
    assert!(
        resolver
            .resolve_prefixes(64512)
            .expect_err("default route")
            .to_string()
            .contains("default route")
    );
}
