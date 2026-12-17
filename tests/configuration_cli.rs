#![cfg(unix)]

use std::fs;

use kidobo_adapters::limited_io::read_to_string_with_limit;

#[path = "support/terminal.rs"]
mod terminal;

use terminal::{Fixture, OutputDestination};

const INLINE_CONFIG: &str = "# preserve this comment\nipset = { set_name = 'custom' }\nsafe = { ips = ['192.0.2.0/24'] }\nremote = { urls = ['https://feed.example/list'], timeout_secs = 30 } # preserve inline table\nasn = { banned = [64512] }\n";

fn saved_config(fixture: &Fixture) -> String {
    read_to_string_with_limit(&fixture.root().join("config/config.toml"), 65_536)
        .expect("read bounded config")
}

#[test]
fn read_only_commands_leave_existing_config_and_cache_permissions_untouched() {
    use std::os::unix::fs::PermissionsExt;

    const METADATA: &str =
        "{\"url\":\"https://alice:cache-password@feed.example/list?token=cache-token\"}";

    let fixture = Fixture::new(INLINE_CONFIG, "203.0.113.7\n");
    let config = fixture.root().join("config/config.toml");
    let cache = fixture.root().join("cache/remote");
    let legacy = cache.join("feed.meta.json");
    let generation_id = "a".repeat(64);
    let generation = cache.join(format!(
        "v2/remote/0123456789abcdef/generations/{generation_id}/meta.json"
    ));
    let github_legacy = cache.join("github-meta.meta.json");
    let github_generation = cache.join(format!(
        "v2/github-meta/generations/{generation_id}/meta.json"
    ));
    fs::create_dir_all(
        github_generation
            .parent()
            .expect("GitHub generation directory"),
    )
    .expect("GitHub cache fixture");
    fs::create_dir_all(generation.parent().expect("generation directory")).expect("cache fixture");
    for path in [&legacy, &generation, &github_legacy, &github_generation] {
        fs::write(path, METADATA).expect("cache metadata fixture");
    }
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).expect("existing config mode");
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).expect("existing cache mode");

    for arguments in [
        &["config", "show"][..],
        &["config", "path"],
        &["sources", "list"],
        &["allow", "list"],
        &["lookup", "203.0.113.7"],
        &["bans"],
        &["doctor", "--format", "json"],
    ] {
        let output = fixture
            .spawn(arguments, 100, OutputDestination::Pipe, &[])
            .wait();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        assert_eq!(
            fs::metadata(&config)
                .expect("config metadata")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&cache)
                .expect("cache metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(saved_config(&fixture), INLINE_CONFIG);
        for path in [&legacy, &generation, &github_legacy, &github_generation] {
            assert_eq!(
                read_to_string_with_limit(path, 65_536).expect("unchanged metadata"),
                METADATA
            );
        }
    }
}

#[test]
fn source_listing_is_offline_and_reports_unknown_freshness_without_ansi() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let output = fixture
        .spawn(&["sources", "list"], 80, OutputDestination::Pipe, &[])
        .wait();

    assert!(output.status.success(), "{}", output.stderr);
    assert!(output.stdout.contains("Configured remote feeds"));
    assert!(output.stdout.contains("Freshness"));
    assert!(output.stdout.contains("Unknown"));
    assert!(!output.stdout.contains("Saved settings;"));
    assert!(!output.stdout.contains("does not establish feed freshness"));
    assert!(!output.stdout.contains('\u{1b}'));
    assert_eq!(fixture.tool_log(), "");
    assert_eq!(saved_config(&fixture), INLINE_CONFIG);
}

#[test]
fn source_listing_rejects_a_legacy_cache_with_a_different_recorded_url() {
    use kidobo_adapters::hash::sha256_hex;
    use kidobo_adapters::http_cache::{RemoteCacheMetadata, cache_paths_for_url};

    let fixture = Fixture::new(INLINE_CONFIG, "");
    let url = "https://feed.example/list";
    let paths = cache_paths_for_url(&fixture.root().join("cache/remote"), url);
    let iplist = b"192.0.2.0/24\n";
    fs::write(paths.iplist_path, iplist).expect("legacy list");
    for (recorded_url, expected) in [
        (url, "Available"),
        ("https://other.example/list", "Unavailable"),
    ] {
        let meta = RemoteCacheMetadata {
            validator_scope: None,
            url: recorded_url.to_string(),
            etag: None,
            last_modified: None,
            sha256_raw: sha256_hex(iplist),
            sha256_iplist: sha256_hex(iplist),
        };
        fs::write(
            &paths.meta_path,
            serde_json::to_vec(&meta).expect("metadata JSON"),
        )
        .expect("legacy metadata");
        let output = fixture
            .spawn(&["sources", "list"], 80, OutputDestination::Pipe, &[])
            .wait();
        assert!(output.status.success(), "{}", output.stderr);
        assert!(
            output.stdout.lines().any(|line| {
                line.trim_start()
                    .strip_prefix("Cache:")
                    .is_some_and(|value| value.trim() == expected)
            }),
            "{}",
            output.stdout
        );
    }
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn source_add_preserves_comments_inline_tables_and_unrelated_configuration() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let output = fixture
        .spawn(
            &["sources", "add", "https://new.example/feed"],
            80,
            OutputDestination::Pipe,
            &[],
        )
        .wait();

    assert!(output.status.success(), "{}", output.stderr);
    assert!(output.stdout.contains("Action: Added feed"));
    assert_eq!(output.stdout.matches("Next: sudo kidobo sync").count(), 1);
    assert!(!output.stdout.contains("live enforcement is pending"));
    let contents = saved_config(&fixture);
    assert!(contents.starts_with("# preserve this comment\n"));
    assert!(contents.contains("remote = {"));
    assert!(contents.contains("# preserve inline table"));
    assert!(contents.contains("timeout_secs = 30"));
    assert!(contents.contains("https://feed.example/list"));
    assert!(contents.contains("https://new.example/feed"));
    assert!(contents.contains("set_name = 'custom'"));
    assert!(contents.contains("banned = [64512]"));
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn duplicate_or_invalid_source_add_does_not_rewrite_configuration() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    for url in ["https://FEED.example:443/list", "file:///tmp/feed"] {
        let before = saved_config(&fixture);
        let output = fixture
            .spawn(&["sources", "add", url], 80, OutputDestination::Pipe, &[])
            .wait();

        assert!(!output.status.success(), "{url} unexpectedly succeeded");
        assert_eq!(saved_config(&fixture), before);
        assert_eq!(fixture.tool_log(), "");
    }
}

#[test]
fn duplicate_source_error_does_not_echo_url_credentials_or_tokens() {
    let secret_config = "[ipset]\nset_name = 'kidobo'\n[remote]\nurls = ['https://alice:password-secret@feed.example/list?token=query-secret#fragment-secret']\n";
    let fixture = Fixture::new(secret_config, "");
    let output = fixture
        .spawn(
            &["sources", "add", "https://alice:password-secret@feed.example/list?token=query-secret#fragment-secret"],
            80,
            OutputDestination::Pipe,
            &[],
        )
        .wait();
    let rendered = format!("{}{}", output.stdout, output.stderr);

    assert!(!output.status.success());
    for secret in [
        "alice",
        "password-secret",
        "query-secret",
        "fragment-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "error leaked {secret}: {rendered}"
        );
    }
    assert_eq!(
        read_to_string_with_limit(&fixture.root().join("config/config.toml"), 65_536)
            .expect("read config"),
        secret_config
    );
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn allow_list_displays_saved_exemptions_or_an_explicit_empty_result() {
    for (ips, expected) in [
        (
            "['2001:db8::1', '192.0.2.7/24', '192.0.2.0/24']",
            "Saved exemption\n192.0.2.0/24\n2001:db8::1/128",
        ),
        ("[]", "No operator-controlled exemptions are configured."),
    ] {
        let config = format!("[ipset]\nset_name='kidobo'\n[safe]\nips={ips}\n");
        let fixture = Fixture::new(&config, "203.0.113.7\n");
        let output = fixture
            .spawn(&["allow", "list"], 80, OutputDestination::Pipe, &[])
            .wait();
        assert!(output.status.success(), "{output:?}");
        let (_, listing) = output.stdout.split_once('\n').expect("safelist heading");
        assert_eq!(listing.trim_end(), expected);
        assert_eq!(saved_config(&fixture), config);
        assert_eq!(fixture.tool_log(), "");
    }
}

#[test]
fn exact_allow_duplicate_is_a_no_op_without_confirmation() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let before = saved_config(&fixture);
    let output = fixture
        .spawn(
            &["allow", "add", "192.0.2.0/24"],
            80,
            OutputDestination::Terminal,
            &[],
        )
        .wait();

    assert!(output.status.success(), "{}", output.stderr);
    assert!(output.stdout.contains("No configuration change was needed"));
    assert!(
        !output
            .stdout
            .contains("Expand the saved safelist exemption?")
    );
    assert_eq!(saved_config(&fixture), before);
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn ipv4_coverage_skips_confirmation_for_6to4_only_when_mapping_is_enabled() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let target = "2002:c000:2ff::/48";
    let output = fixture
        .spawn(&["allow", "add", target], 80, OutputDestination::Pipe, &[])
        .wait();
    assert!(!output.status.success());
    assert!(output.stderr.contains("use --yes"), "{output:?}");
    assert_eq!(saved_config(&fixture), INLINE_CONFIG);

    let opted_in = Fixture::new(
        &format!("{INLINE_CONFIG}[firewall]\nenable_6to4 = true\n"),
        "",
    );
    for (fixture, target) in [(&fixture, "192.0.2.7"), (&opted_in, target)] {
        let output = fixture
            .spawn(&["allow", "add", target], 80, OutputDestination::Pipe, &[])
            .wait();

        assert!(output.status.success(), "{}", output.stderr);
        assert!(output.stdout.contains("Action: Added exemption"));
        assert!(
            !output
                .stdout
                .contains("Expand the saved safelist exemption?")
        );
        let saved = saved_config(fixture);
        assert!(saved.contains("192.0.2.0/24"));
        assert!(saved.contains(target));
    }
    assert_eq!(fixture.tool_log(), "");
    assert_eq!(opted_in.tool_log(), "");
}

#[test]
fn semantic_no_ops_preserve_the_config_file_without_a_final_newline() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let original = INLINE_CONFIG.trim_end_matches('\n');
    let fixture = Fixture::new(original, "");
    let path = fixture.root().join("config/config.toml");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("set fixture mode");
    let before = fs::metadata(&path).expect("original file");
    for args in [
        ["allow", "add", "192.0.2.7/24"],
        ["sources", "remove", "https://absent.example/list"],
    ] {
        let output = fixture
            .spawn(&args, 80, OutputDestination::Pipe, &[])
            .wait();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout.trim(), "No configuration change was needed.");
        assert_eq!(saved_config(&fixture), original);
        let after = fs::metadata(&path).expect("preserved file");
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    }

    let output = fixture
        .spawn(
            &["sources", "remove", "https://feed.example/list"],
            80,
            OutputDestination::Pipe,
            &[],
        )
        .wait();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.contains("sudo kidobo sync"));
    assert!(!saved_config(&fixture).contains("https://feed.example/list"));
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn expanding_allow_needs_yes_when_piped_and_tty_decline_does_not_save() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let before = saved_config(&fixture);
    let piped = fixture
        .spawn(
            &["allow", "add", "198.51.100.0/24"],
            80,
            OutputDestination::Pipe,
            &[],
        )
        .wait();
    assert_eq!(piped.status.code(), Some(2));
    assert!(piped.stderr.contains("use --yes"));
    assert_eq!(saved_config(&fixture), before);

    let declined = fixture
        .spawn(
            &["allow", "add", "198.51.100.0/24"],
            80,
            OutputDestination::Terminal,
            &[],
        )
        .respond_after("Expand the saved safelist exemption?", "n\n");
    assert!(declined.status.success(), "{}", declined.stderr);
    assert!(declined.stdout.contains("Safelist unchanged"));
    assert_eq!(saved_config(&fixture), before);
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn explicit_allow_approval_saves_configuration_without_syncing() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    let output = fixture
        .spawn(
            &["allow", "add", "198.51.100.0/24", "--yes"],
            80,
            OutputDestination::Pipe,
            &[],
        )
        .wait();

    assert!(output.status.success(), "{}", output.stderr);
    assert!(saved_config(&fixture).contains("198.51.100.0/24"));
    assert!(output.stdout.contains("Action: Added exemption"));
    assert_eq!(output.stdout.matches("Next: sudo kidobo sync").count(), 1);
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn config_show_redacts_sensitive_url_parts_and_reports_origins_and_unused_legacy_value() {
    let config = "[ipset]\nset_name = 'custom'\n[safe]\ninclude_github_meta = false\ngithub_meta_url = 'https://alice:github-secret@meta.example/old?token=meta-token#meta-fragment'\ngithub_meta_categories = ['hooks']\n[remote]\nurls = ['https://alice:password-secret@feed.example/list?token=query-secret#fragment-secret']\ncache_stale_after_secs = 123\n[asn]\nbanned = []\n";
    let fixture = Fixture::new(config, "");
    let output = fixture
        .spawn(&["config", "show"], 80, OutputDestination::Pipe, &[])
        .wait();
    let rendered = format!("{}{}", output.stdout, output.stderr);

    assert!(output.status.success(), "{}", output.stderr);
    for secret in [
        "alice",
        "password-secret",
        "query-secret",
        "fragment-secret",
        "github-secret",
        "meta-token",
        "meta-fragment",
    ] {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
    for key in [
        "safe.include_github_meta",
        "safe.github_meta_url",
        "safe.github_meta_categories",
    ] {
        assert!(output.stdout.contains(key), "{rendered}");
    }
    assert_eq!(
        output
            .stdout
            .matches("Inactive. GitHub metadata safelisting has been removed.")
            .count(),
        3
    );
    assert!(output.stdout.contains("REDACTED@meta.example/old"));
    assert!(output.stdout.contains("explicit"));
    assert!(output.stdout.contains("default"));
    assert!(output.stdout.contains("derived"));
    assert!(!output.stdout.contains("Origins: explicit values"));
    assert!(
        !output
            .stdout
            .contains("Manual file editing remains supported")
    );
    assert!(output.stdout.contains("remote.cache_stale_after_secs"));
    assert!(output.stdout.contains("asn.providers"));
    assert!(output.stdout.contains(r#"["ripe","bgpq4"]"#));
    assert!(
        output
            .stdout
            .contains("Compatibility only; this value does not control refresh")
    );
    assert!(!output.stdout.contains('\u{1b}'));
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn config_and_sources_redact_alternative_url_spellings_without_changing_saved_urls() {
    for separator in ["", "/", "//", "\\", "\\\\"] {
        let url = format!(
            "Ht\tTpS:{separator}alice:password-secret@feed.example/list?query-secret#fragment-secret"
        );
        let config = format!(
            "[ipset]\nset_name = 'custom'\n[safe]\ninclude_github_meta = false\ngithub_meta_url = '{url}'\n[remote]\nurls = ['{url}']\n"
        );
        let fixture = Fixture::new(&config, "");
        for arguments in [&["config", "show"][..], &["sources", "list"]] {
            let output = fixture
                .spawn(arguments, 120, OutputDestination::Pipe, &[])
                .wait();
            assert!(output.status.success(), "{}", output.stderr);
            let rendered = format!("{}{}", output.stdout, output.stderr);
            for secret in [
                "alice",
                "password-secret",
                "query-secret",
                "fragment-secret",
            ] {
                assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
            }
            assert!(output.stdout.contains("REDACTED@feed.example/list"));
            assert_eq!(saved_config(&fixture), config);
            assert_eq!(fixture.tool_log(), "");
        }
    }
}

#[test]
fn config_path_is_available_before_initialization_and_does_not_create_files() {
    let fixture = Fixture::new(INLINE_CONFIG, "");
    fs::remove_file(fixture.root().join("config/config.toml")).expect("remove config fixture");
    let output = fixture
        .spawn(&["config", "path"], 80, OutputDestination::Pipe, &[])
        .wait();

    assert!(output.status.success(), "{}", output.stderr);
    assert_eq!(
        output.stdout.trim(),
        fixture
            .root()
            .join("config/config.toml")
            .display()
            .to_string()
    );
    assert!(!fixture.root().join("config/config.toml").exists());
    assert_eq!(fixture.tool_log(), "");
}
