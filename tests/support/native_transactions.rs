use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use kidobo_adapters::limited_io::read_to_string_with_limit;
use serde_json::Value;

use super::native_firewall::{Fixture, assert_batch_entries};

const ORIGINAL: [&str; 2] = ["192.0.2.27/32", "2001:db8:10::27/128"];
const REPLACEMENT: [&str; 2] = ["192.0.2.26/31", "2001:db8:10::34/127"];
const INITIAL_ENTRIES: [&[&str]; 2] = [
    &["203.0.113.0/24", "192.0.2.7", "192.0.2.27"],
    &[
        "2001:db8::/64",
        ORIGINAL[1],
        "2002:cb00:7100::/40",
        "2002:c000:207::/48",
        "2002:c000:21b::/48",
    ],
];
const REPLACEMENT_ENTRIES: [&[&str]; 2] = [
    &["203.0.113.0/24", "192.0.2.7", REPLACEMENT[0]],
    &[
        "2001:db8::/64",
        REPLACEMENT[1],
        "2002:cb00:7100::/40",
        "2002:c000:207::/48",
        "2002:c000:21a::/47",
    ],
];

// Start each deadline with the sync that will fetch this response. In particular,
// the offline preview between syncs must neither consume a request nor time out a server.
fn sync_with_feed(
    fixture: &Fixture,
    listener: &TcpListener,
    prefixes: [&str; 2],
    fault: Option<&str>,
) -> std::process::Output {
    thread::scope(|scope| {
        let no_request = || {
            assert_eq!(
                listener
                    .accept()
                    .expect_err("unexpected feed request")
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        };
        no_request();
        let sync = scope.spawn(|| fixture.sync(fault));
        let deadline = Instant::now() + Duration::from_secs(30);
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        !sync.is_finished(),
                        "sync exited without requesting the feed"
                    );
                    assert!(Instant::now() < deadline, "waiting for the feed request");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept feed request: {error}"),
            }
        };
        serve_feed(socket, prefixes);
        let output = sync.join().expect("sync with loopback feed");
        no_request();
        output
    })
}

fn serve_feed(mut socket: TcpStream, prefixes: [&str; 2]) {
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

fn enable_6to4(root: &Path) {
    let path = root.join("config/config.toml");
    let config = read_to_string_with_limit(&path, 4096).expect("read fixture config");
    fs::write(
        path,
        config.replace("[firewall]", "[firewall]\nenable_6to4 = true"),
    )
    .expect("enable 6to4");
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

fn assert_ipv6_capacity_failure_preserves_state(
    fixture: &Fixture,
    manifest_path: &Path,
    listener: &TcpListener,
) {
    let config = fixture.root.path().join("config/config.toml");
    let original = read_to_string_with_limit(&config, 4096).expect("read fixture config");
    let manifest = read_manifest(manifest_path);
    let ipv4 = fixture.native_batch("ip");
    let ipv6 = fixture.native_batch("ip6");
    let preview = fixture.run(&["sync", "--dry-run"], None);
    assert!(preview.status.success(), "{preview:?}");
    let stdout = String::from_utf8_lossy(&preview.stdout);
    for (family, entries) in ["IPv4", "IPv6"].into_iter().zip(INITIAL_ENTRIES) {
        let count = entries.len().to_string();
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().eq([family, &count, &count])),
            "{stdout}"
        );
    }

    fs::write(&config, original.replace("[ipset]", "[ipset]\nmaxelem = 4"))
        .expect("reduce capacity for three IPv4 and five IPv6 entries");
    fixture.clear_events();
    let failed = sync_with_feed(fixture, listener, REPLACEMENT, None);
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("ipv6") && stderr.contains("entries=5") && stderr.contains("maxelem=4"),
        "{stderr}"
    );
    assert!(fixture.batch_events().is_empty(), "{:?}", fixture.events());
    assert_eq!(fixture.native_batch("ip"), ipv4);
    assert_eq!(fixture.native_batch("ip6"), ipv6);
    assert_eq!(read_manifest(manifest_path), manifest);
    fs::write(&config, original).expect("restore capacity");
}

#[test]
fn ipv4_exemption_carves_an_independent_six_to_four_ban_until_removed() {
    let fixture = Fixture::new("nftables", true);
    let data = fixture.root.path().join("data");
    fs::write(data.join("temporary-bans.toml"), "version = 1\n").expect("empty temporary state");
    fs::write(
        data.join("blocklist.txt"),
        "178.128.208.77\n2002:b280:d04c::/47\n",
    )
    .expect("independent IPv4 and IPv6 bans");
    enable_6to4(fixture.root.path());
    let host = "178.128.208.77";
    for (edit, expected) in [
        (&["allow", "add", host, "--yes"][..], "2002:b280:d04c::/48"),
        (&["allow", "remove", host], "2002:b280:d04c::/47"),
    ] {
        let saved = fixture.run(edit, None);
        assert!(saved.status.success(), "{saved:?}");
        let applied = fixture.sync(None);
        assert!(applied.status.success(), "{applied:?}");
        let batch = fixture.native_batch("ip6").expect("applied IPv6 batch");
        assert_batch_entries(&batch, &[expected]);
    }
}

fn assert_dangling_source_preserves_bans(name: &str, remaining: &str) {
    let fixture = Fixture::new("nftables", true);
    let data = fixture.root.path().join("data");
    let source = data.join(name);
    let target = data.join("linked-source");
    fs::rename(&source, &target).expect("move saved source");
    symlink(&target, &source).expect("link saved source");

    let initial = fixture.sync(None);
    assert!(initial.status.success(), "{initial:?}");
    let ipv4 = fixture.native_batch("ip").expect("IPv4 batch");
    let ipv6 = fixture.native_batch("ip6").expect("IPv6 batch");
    assert_batch_entries(&ipv4, &["203.0.113.0/24", "192.0.2.7"]);
    fixture.clear_events();
    fs::remove_file(&target).expect("make source link dangling");
    for args in [
        &["sync"][..],
        &["sync", "--dry-run"],
        &["lookup", "203.0.113.7"],
        &["bans"],
    ] {
        let output = fixture.run(args, None);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(name)
                && String::from_utf8_lossy(&output.stderr).contains("dangling symlink"),
            "{output:?}"
        );
    }
    let doctor = fixture.run(&["doctor", "--format", "json"], None);
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor JSON");
    assert!(
        report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|check| {
                let detail = check["detail"].as_str().expect("detail");
                check["status"] == "FAIL"
                    && detail.contains(name)
                    && detail.contains("dangling symlink")
            }),
        "{report}"
    );
    assert!(fixture.batch_events().is_empty(), "{:?}", fixture.events());
    assert_eq!(fixture.native_batch("ip").as_ref(), Some(&ipv4));
    assert_eq!(fixture.native_batch("ip6").as_ref(), Some(&ipv6));

    fs::remove_file(&source).expect("remove dangling link");
    let absent = fixture.sync(None);
    assert!(absent.status.success(), "{absent:?}");
    assert_batch_entries(
        &fixture.native_batch("ip").expect("IPv4 batch"),
        &[remaining],
    );
}

#[test]
fn dangling_data_directory_link_preserves_bans() {
    let fixture = Fixture::new("nftables", true);
    let data = fixture.root.path().join("data");
    let target = fixture.root.path().join("saved");
    fs::rename(&data, &target).expect("move data directory");
    symlink(&target, &data).expect("link data directory");
    assert!(fixture.sync(None).status.success());
    fixture.clear_events();
    fs::rename(&target, fixture.root.path().join("offline")).expect("break directory link");
    let output = fixture.sync(None);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("dangling symlink"));
    assert!(fixture.batch_events().is_empty(), "{:?}", fixture.events());
}

#[test]
fn dangling_blocklist_link_preserves_bans() {
    assert_dangling_source_preserves_bans("blocklist.txt", "192.0.2.7");
}

#[test]
fn dangling_temporary_state_link_preserves_bans() {
    assert_dangling_source_preserves_bans("temporary-bans.toml", "203.0.113.0/24");
}

#[test]
fn asn_cleanup_requires_durable_blocklist_before_apply_and_on_retry() {
    let fixture = Fixture::new("nftables", true);
    let root = fixture.root.path();
    let cache = root.join("cache/asn");
    fs::create_dir(&cache).expect("ASN cache directory");
    fs::write(cache.join("as64512.iplist"), "203.0.113.0/24\n").expect("fresh ASN cache");
    writeln!(
        OpenOptions::new()
            .append(true)
            .open(root.join("config/config.toml"))
            .expect("open config"),
        "[asn]\nproviders = ['bgpq4']\nbanned = [64512]"
    )
    .expect("save permanent ASN");
    let data = root.join("data");
    let blocklist = data.join("blocklist.txt");
    let permissions = fs::metadata(&data).expect("data directory").permissions();
    let apply = || fixture.run(&["ban", "--asn", "64512", "--apply"], None);
    fs::set_permissions(&data, fs::Permissions::from_mode(0o300)).expect("write and traverse only");
    let first = apply();
    let published = fs::metadata(&blocklist).expect("published blocklist").ino();
    let retry = apply();
    fs::set_permissions(&data, permissions).expect("restore directory access");
    for output in [first, retry] {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("could not confirm durability"),
            "{output:?}"
        );
    }
    assert!(fixture.events().is_empty(), "{:?}", fixture.events());
    assert_eq!(
        read_to_string_with_limit(&blocklist, 1024).expect("visible cleanup"),
        "2001:db8::/64\n"
    );

    let recovered = apply();
    assert!(recovered.status.success(), "{recovered:?}");
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    assert_eq!(
        fs::metadata(&blocklist).expect("durable blocklist").ino(),
        published
    );
    assert_batch_entries(
        &fixture.native_batch("ip").expect("IPv4 batch"),
        &["203.0.113.0/24", "192.0.2.7"],
    );
}

fn assert_attempted_refills(fixture: &Fixture, old_batches: [Option<&str>; 2]) {
    for (index, family) in ["ip", "ip6"].into_iter().enumerate() {
        assert!(
            fixture.has_unrelated_table(family),
            "lost unrelated {family} table"
        );
        let attempted = fixture
            .attempted_batch(family)
            .expect("attempted replacement");
        let initial = old_batches[index].expect("previous batch");
        let marker_prefix = format!("create chain {family} kidobo kidobo_refresh_");
        let old_marker = initial
            .lines()
            .find_map(|line| line.strip_prefix(&marker_prefix))
            .expect("initial refresh marker");
        let mut commands = attempted.lines();
        assert_eq!(
            commands.next(),
            Some(format!("delete chain {family} kidobo kidobo_refresh_{old_marker}").as_str())
        );
        let new_marker = commands
            .next()
            .and_then(|line| line.strip_prefix(&marker_prefix))
            .expect("new refresh marker");
        assert_ne!(new_marker, old_marker, "{attempted}");
        assert_eq!(
            commands.next(),
            Some(format!("flush set {family} kidobo blocked_sources").as_str())
        );
        let declaration = commands.next().expect("same-name set declaration");
        assert!(
            declaration.starts_with(&format!("add set {family} kidobo blocked_sources {{ ")),
            "{attempted}"
        );
        assert!(commands.next().is_none(), "{attempted}");
        assert_batch_entries(declaration, REPLACEMENT_ENTRIES[index]);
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
    enable_6to4(root);
    configure_feed(root, &url);
    let cache = root.join("cache/remote");
    let manifest_path = cache
        .join("v2/remote")
        .join(kidobo_adapters::http_cache::url_hash_prefix(&url))
        .join("current.json");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let initial = sync_with_feed(&fixture, &listener, ORIGINAL, None);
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
        assert_batch_entries(
            batch.as_deref().expect("initial applied batch"),
            INITIAL_ENTRIES[index],
        );
    }
    assert_ipv6_capacity_failure_preserves_state(&fixture, &manifest_path, &listener);

    fixture.clear_events();
    let failed = sync_with_feed(&fixture, &listener, REPLACEMENT, Some("apply-ip"));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("injected nft apply failure for ip"),
        "{stderr}"
    );
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    assert_attempted_refills(
        &fixture,
        [old_batches[0].as_deref(), old_batches[1].as_deref()],
    );
    assert_eq!(fixture.native_batch("ip"), old_batches[0]);
    let refilled_ipv6 = fixture.native_batch("ip6");
    assert_batch_entries(
        refilled_ipv6.as_deref().expect("committed IPv6 refill"),
        REPLACEMENT_ENTRIES[1],
    );
    let promoted = read_manifest(&manifest_path);
    assert_ne!(promoted, old_manifest);
    assert_eq!(cached_prefixes(&cache), REPLACEMENT);

    fixture.clear_events();
    let retry = sync_with_feed(&fixture, &listener, REPLACEMENT, None);
    assert!(
        retry.status.success(),
        "retry: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    assert_attempted_refills(
        &fixture,
        [old_batches[0].as_deref(), refilled_ipv6.as_deref()],
    );
    for (index, family) in ["ip", "ip6"].into_iter().enumerate() {
        assert!(
            fixture.has_unrelated_table(family),
            "lost unrelated {family} table"
        );
        assert_batch_entries(
            &fixture
                .native_batch(family)
                .expect("applied replacement batch"),
            REPLACEMENT_ENTRIES[index],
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
    fixture.assert_saved_bans();
}
