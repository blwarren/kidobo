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
        .filter(|line| line.starts_with("add element "))
        .map(|line| line.split_once(" { ").expect("element list").1)
        .map(|elements| elements.strip_suffix(" }").expect("end of element list"))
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

#[test]
fn native_failed_second_preflight_preserves_both_families_and_cache_until_retry() {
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
    let failed = fixture.sync(Some("check-ip"));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("nft batch validation failed"), "{stderr}");
    assert!(
        stderr.contains("injected nft check failure for ip"),
        "{stderr}"
    );
    assert_eq!(fixture.events(), ["check ip6", "check ip"]);
    assert_eq!(
        [fixture.native_batch("ip"), fixture.native_batch("ip6")],
        old_batches,
        "failed IPv4 preflight must leave both active batches alone"
    );
    assert_eq!(read_manifest(&manifest_path), old_manifest);
    assert_eq!(cached_prefixes(&cache), ORIGINAL);
    for (index, family) in ["ip", "ip6"].into_iter().enumerate() {
        assert!(
            fixture.has_unrelated_table(family),
            "lost unrelated {family} table"
        );
        assert_batch_prefixes(
            &fixture
                .checked_batch(family)
                .expect("checked replacement batch"),
            REPLACEMENT[index],
            LOCAL_ENTRIES[index],
        );
    }

    fixture.clear_events();
    let retry = fixture.sync(None);
    server.join().expect("serve all three feed requests");
    assert!(
        retry.status.success(),
        "retry: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let events = fixture.events();
    assert_eq!(
        events.get(..4).unwrap_or(events.as_slice()),
        ["check ip6", "check ip", "apply ip6", "apply ip"]
    );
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
    let new: Value =
        serde_json::from_str(&read_manifest(&manifest_path)).expect("promoted cache manifest JSON");
    assert_ne!(
        new["current"], old["current"],
        "retry should publish a new generation"
    );
    assert_eq!(
        new["previous"], old["current"],
        "retry should retain the original generation"
    );
    assert_eq!(cached_prefixes(&cache), REPLACEMENT);
}
