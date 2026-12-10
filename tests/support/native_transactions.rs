use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use kidobo_adapters::limited_io::read_to_string_with_limit;
use serde_json::Value;

use super::native_firewall::Fixture;

const ORIGINAL: [&str; 2] = ["192.0.2.27/32", "2001:db8:10::27/128"];
const REPLACEMENT: [&str; 2] = ["192.0.2.26/31", "2001:db8:10::26/127"];
const LOCAL_ENTRIES: [&[&str]; 2] = [&["203.0.113.0/24", "192.0.2.7/32"], &["2001:db8::/64"]];

fn accept_feed_request(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((socket, _)) => return socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "waiting for the feed request");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept feed request: {error}"),
        }
    }
}

fn serve_feeds(listener: &TcpListener) {
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    for prefixes in [ORIGINAL, REPLACEMENT, REPLACEMENT] {
        let mut socket = accept_feed_request(listener);
        let timeout = Some(Duration::from_secs(5));
        socket.set_read_timeout(timeout).expect("request timeout");
        socket.set_write_timeout(timeout).expect("response timeout");
        let mut reader = BufReader::new(&socket);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read request line");
        assert_eq!(line.trim_end(), "GET /feed.txt HTTP/1.1");
        loop {
            line.clear();
            let count = reader
                .read_line(&mut line)
                .expect("read feed request headers");
            if line == "\r\n" {
                break;
            }
            assert!(count > 0, "feed request ended before its headers");
        }
        let body = format!("{}\n{}\n", prefixes[0], prefixes[1]);
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("send test feed");
    }
}

fn cached_prefixes(path: &Path) -> Vec<String> {
    let sources = kidobo_adapters::cached_sources::load_remote_sources(path)
        .expect("read active remote cache");
    assert_eq!(sources.len(), 1, "the test config supplies one remote feed");
    let mut prefixes: Vec<_> = sources[0]
        .entries
        .iter()
        .map(|entry| entry.cidr.to_string())
        .collect();
    prefixes.sort_unstable();
    prefixes
}

fn assert_batch_prefixes(batch: &str, remote: &str, local: &[&str]) {
    let elements: Vec<_> = batch
        .lines()
        .filter(|line| line.contains("elements = { ") || line.starts_with("add element "))
        .map(|line| line.rsplit_once(" { ").expect("element list").1)
        .map(|elements| elements.split_once(" }").expect("end of element list").0)
        .flat_map(|elements| elements.split(", "))
        .collect();
    assert_eq!(
        elements.len(),
        local.len() + 1,
        "unexpected entries in {batch}"
    );
    for prefix in local.iter().copied().chain([remote]) {
        assert!(elements.contains(&prefix), "missing {prefix} in {batch}");
    }
}

fn configure_feed(root: &Path, url: &str) {
    writeln!(
        OpenOptions::new()
            .append(true)
            .open(root.join("config/config.toml"))
            .expect("add loopback feed to config"),
        "\n[remote]\nurls = [{url:?}]\ntimeout_secs = 5"
    )
    .expect("write feed config");
}

fn read_manifest(path: &Path) -> String {
    read_to_string_with_limit(path, 4096).expect("read remote cache manifest")
}

fn assert_attempted_refills(fixture: &Fixture, old_batches: &[Option<String>; 2]) {
    for (index, family) in ["ip", "ip6"].into_iter().enumerate() {
        assert!(
            fixture.has_unrelated_table(family),
            "lost unrelated {family} table"
        );
        let attempted = fixture
            .attempted_batch(family)
            .expect("attempted replacement");
        let initial = old_batches[index].as_deref().expect("initial batch");
        let marker_prefix = format!("create chain {family} kidobo ");
        let old_marker = initial
            .lines()
            .find_map(|line| line.strip_prefix(&marker_prefix))
            .expect("initial refresh marker");
        assert_eq!(
            attempted.lines().next(),
            Some(format!("delete chain {family} kidobo {old_marker}").as_str())
        );
        assert!(
            attempted
                .lines()
                .any(|line| line == format!("flush set {family} kidobo blocked_sources"))
        );
        assert!(!attempted.contains("delete table "), "{attempted}");
        assert_batch_prefixes(&attempted, REPLACEMENT[index], LOCAL_ENTRIES[index]);
    }
}

#[test]
fn native_ipv4_refill_failure_keeps_ipv6_and_promoted_cache_and_retries() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback feed");
    let url = format!(
        "http://{}/feed.txt",
        listener.local_addr().expect("feed address")
    );
    let fixture = Fixture::new("nftables", true);
    let root = fixture.root.path();
    configure_feed(root, &url);
    let cache = root.join("cache/remote");
    let manifest_path = cache
        .join("v2/remote")
        .join(kidobo_adapters::http_cache::url_hash_prefix(&url))
        .join("current.json");
    let server = thread::spawn(move || serve_feeds(&listener));

    let initial = fixture.sync(None);
    assert!(
        initial.status.success(),
        "initial sync: {}",
        String::from_utf8_lossy(&initial.stderr)
    );
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    let old_manifest = read_manifest(&manifest_path);
    assert_eq!(cached_prefixes(&cache), ORIGINAL);
    let old_batches = [fixture.native_batch("ip"), fixture.native_batch("ip6")];
    for (index, batch) in old_batches.iter().enumerate() {
        assert_batch_prefixes(
            batch.as_deref().expect("initial applied batch"),
            ORIGINAL[index],
            LOCAL_ENTRIES[index],
        );
    }

    fixture.clear_events();
    let failed = fixture.sync(Some("apply-ip"));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("injected nft apply failure for ip"),
        "{stderr}"
    );
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    assert_attempted_refills(&fixture, &old_batches);
    assert_eq!(fixture.native_batch("ip"), old_batches[0]);
    assert_batch_prefixes(
        &fixture.native_batch("ip6").expect("committed IPv6 refill"),
        REPLACEMENT[1],
        LOCAL_ENTRIES[1],
    );
    let promoted = read_manifest(&manifest_path);
    assert_ne!(promoted, old_manifest);
    assert_eq!(cached_prefixes(&cache), REPLACEMENT);

    fixture.clear_events();
    let retry = fixture.sync(None);
    server.join().expect("serve all feed requests");
    assert!(
        retry.status.success(),
        "retry: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    for (index, family) in ["ip", "ip6"].into_iter().enumerate() {
        assert!(
            fixture.has_unrelated_table(family),
            "lost unrelated {family} table"
        );
        assert_batch_prefixes(
            &fixture
                .native_batch(family)
                .expect("applied replacement batch"),
            REPLACEMENT[index],
            LOCAL_ENTRIES[index],
        );
    }
    let old: Value = serde_json::from_str(&old_manifest).expect("initial cache manifest JSON");
    let new: Value = serde_json::from_str(&promoted).expect("promoted cache manifest JSON");
    assert_ne!(
        new["current"], old["current"],
        "the IPv4 failure must leave the promoted generation active"
    );
    assert_eq!(
        new["previous"], old["current"],
        "the promoted manifest retains the original generation"
    );
    assert_eq!(cached_prefixes(&cache), REPLACEMENT);
}
