use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Output;

use kidobo_adapters::limited_io::read_to_string_with_limit;
use tempfile::TempDir;

use super::{
    BLOCKLIST_READ_LIMIT, TEMPORARY_BANS_READ_LIMIT, create_root, kidobo_with_root_command,
    write_fake_sudo_script,
};

const BLOCKLIST: &str = "203.0.113.0/24\n2001:db8::/64\n";
const TEMPORARY_BAN: &str =
    "version = 1\n[[ips]]\ncidr = '192.0.2.7/32'\nexpires_at = 4102444800\n";

pub(super) fn assert_batch_entries(batch: &str, expected: &[&str]) {
    let mut lists = batch
        .lines()
        .filter_map(|line| line.split_once("; elements = { "));
    let (_, elements) = lists.next().expect("element list");
    assert!(lists.next().is_none(), "multiple element lists in {batch}");
    let mut actual: Vec<_> = elements
        .strip_suffix(" }; }")
        .expect("end of element list")
        .split(", ")
        .collect();
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected, "unexpected entries in {batch}");
}

pub(super) struct Fixture {
    pub(super) root: TempDir,
}

impl Fixture {
    pub(super) fn new(backend: &str, enable_ipv6: bool) -> Self {
        let root = create_root("", BLOCKLIST);
        fs::write(root.path().join("data/temporary-bans.toml"), TEMPORARY_BAN)
            .expect("seed temporary ban");
        let sudo = write_fake_sudo_script(&root);
        let bin = sudo.parent().expect("fixture bin");
        fs::rename(&sudo, bin.join("iptables-fixture")).expect("retain iptables fixture");
        // Restrict PATH to the fixture and the specific shell utilities it needs.
        for tool in [
            "awk", "bash", "cat", "cp", "grep", "mkdir", "mv", "rm", "sed", "sort",
        ] {
            symlink(format!("/usr/bin/{tool}"), bin.join(tool)).expect("link fixture utility");
        }
        fs::write(&sudo, include_str!("native_firewall.sh")).expect("write firewall fixture");
        fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).expect("executable sudo");
        let fixture = Self { root };
        fs::create_dir(fixture.root.path().join("firewall")).expect("create firewall state");
        for tool in [
            "iptables-nft",
            "ip6tables-nft",
            "iptables-legacy",
            "ip6tables-legacy",
        ] {
            fs::create_dir_all(fixture.iptables_path(tool, "")).expect("create filter state");
        }
        for family in ["ip", "ip6"] {
            fs::write(
                fixture.root.path().join(format!("firewall/host-{family}")),
                "host_filter",
            )
            .expect("seed unrelated native table");
        }
        fixture.configure(backend, enable_ipv6);
        fixture
    }

    pub(super) fn configure(&self, backend: &str, enable_ipv6: bool) {
        self.configure_set(backend, enable_ipv6, "kidobo");
    }

    pub(super) fn configure_set(&self, backend: &str, enable_ipv6: bool, set: &str) {
        fs::write(
            self.root.path().join("config/config.toml"),
            format!(
                "[ipset]\nset_name = '{set}'\nenable_ipv6 = {enable_ipv6}\n\
                 [safe]\ninclude_github_meta = false\n\
                 [firewall]\nbackend = '{backend}'\n"
            ),
        )
        .expect("write firewall config");
    }

    pub(super) fn iptables_path(&self, tool: &str, chain: &str) -> PathBuf {
        let (root, family) = if let Some(family) = tool.strip_suffix("-legacy") {
            (self.root.path().join("firewall/xtables"), family)
        } else {
            (
                self.root.path().to_path_buf(),
                tool.strip_suffix("-nft").unwrap_or(tool),
            )
        };
        root.join("cache")
            .join(format!("test-{family}"))
            .join(chain)
    }

    pub(super) fn use_legacy_aliases(&self) {
        for (family, proc_file) in [("ip", "ip_tables_names"), ("ip6", "ip6_tables_names")] {
            fs::write(
                self.root.path().join(format!("firewall/alias-{family}")),
                "legacy\n",
            )
            .expect("set iptables alias");
            fs::write(self.root.path().join(proc_file), "filter\n")
                .expect("activate legacy filter");
        }
    }

    pub(super) fn use_nft_aliases(&self) {
        for family in ["ip", "ip6"] {
            fs::write(
                self.root.path().join(format!("firewall/alias-{family}")),
                "nft\n",
            )
            .expect("set iptables alias");
        }
    }

    pub(super) fn run(&self, args: &[&str], fault: Option<&str>) -> Output {
        let sandbox = self.root.path();
        let mut command = kidobo_with_root_command(sandbox, args);
        command
            .env("PATH", sandbox.join("bin"))
            .env("NO_PROXY", "*")
            .env("KIDOBO_TEST_FIREWALL_FAULT", fault.unwrap_or(""))
            .env_remove("BASH_ENV")
            .env_remove("ENV")
            .output()
            .expect("run with isolated firewall tools")
    }

    pub(super) fn assert_saved_bans(&self) {
        let data = self.root.path().join("data");
        assert_eq!(
            read_to_string_with_limit(&data.join("blocklist.txt"), BLOCKLIST_READ_LIMIT)
                .expect("saved blocklist"),
            BLOCKLIST
        );
        assert_eq!(
            read_to_string_with_limit(&data.join("temporary-bans.toml"), TEMPORARY_BANS_READ_LIMIT)
                .expect("saved temporary ban"),
            TEMPORARY_BAN
        );
    }

    pub(super) fn sync(&self, fault: Option<&str>) -> Output {
        self.run(&["sync"], fault)
    }

    pub(super) fn native_batch(&self, family: &str) -> Option<String> {
        self.read_state(&format!("native-{family}"))
    }

    pub(super) fn has_unrelated_table(&self, family: &str) -> bool {
        self.read_state(&format!("host-{family}")).as_deref() == Some("host_filter")
    }

    pub(super) fn attempted_batch(&self, family: &str) -> Option<String> {
        self.read_state(&format!("attempted-{family}"))
    }

    fn read_state(&self, name: &str) -> Option<String> {
        match read_to_string_with_limit(
            self.root.path().join("firewall").join(name).as_path(),
            64 * 1024,
        ) {
            Ok(contents) => Some(contents),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("read fixture state {name}: {error}"),
        }
    }

    pub(super) fn events(&self) -> Vec<String> {
        self.read_state("events")
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn batch_events(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter(|line| line.starts_with("apply "))
            .collect()
    }

    pub(super) fn clear_events(&self) {
        fs::write(self.root.path().join("firewall/events"), "").expect("clear events");
    }
}
