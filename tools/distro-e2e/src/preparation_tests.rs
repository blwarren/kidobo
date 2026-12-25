//! Guest preparation regressions source the provisioning script with isolated paths and commands.
use super::{Config, Distro, read_text, tests::TestDir};
use std::fs;
use std::process::{Command, Output};

fn provision_fixture() -> TestDir {
    let temp = TestDir::new();
    let root = temp.path();
    for dir in [
        "prepared",
        "etc/selinux",
        "proc/self/net",
        "proc/sys/kernel/random",
        "var/log",
    ] {
        fs::create_dir_all(root.join(dir)).expect("guest fixture directory");
    }
    fs::write(root.join("etc/os-release"), "PRETTY_NAME=Fixture\n").expect("guest identity");
    let mut script = include_str!("../../../scripts/e2e/provision.sh")
        .replace("/opt/kidobo-e2e", "${FIXTURE_ROOT}");
    for path in [
        "/etc/",
        "/var/",
        "/usr/local/bin/kidobo",
        "/usr/bin/kidobo",
        "/proc/self/net/",
        "/proc/sys/kernel/random/boot_id",
        "/.autorelabel",
    ] {
        script = script.replace(path, &format!("${{FIXTURE_ROOT}}{path}"));
    }
    fs::write(root.join("provision.sh"), script).expect("isolated provisioning script");
    temp
}

fn run(root: &std::path::Path, body: &str) -> Output {
    Command::new("bash")
        .args(["-c", body])
        .env("FIXTURE_ROOT", root)
        .output()
        .expect("run isolated preparation helper")
}

#[test]
fn running_kernel_capabilities_are_required_regardless_of_installed_version() {
    for (failure, expected) in [
        ("", ""),
        ("ip_set", "required module ip_set cannot be loaded"),
        ("xt_set", "required module xt_set cannot be loaded"),
        (
            "ip_set_hash_net",
            "required module ip_set_hash_net cannot be loaded",
        ),
        ("iptables", "default IPv4 iptables backend is unavailable"),
        ("ip6tables", "default IPv6 iptables backend is unavailable"),
    ] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(
            root.join("prepared/packages.txt"),
            "kernel-core=6.12.0-new\n",
        )
        .expect("newer installed kernel inventory");
        let body = format!(
            r#"
source "$FIXTURE_ROOT/provision.sh"
uname() {{ printf '6.12.0-old\n'; }}
probe() {{ printf '%s\n' "$1" >> "$PREPARED/probes"; [[ "$1" != '{failure}' ]]; }}
modprobe() {{ probe "$1"; }}
printf 'iptables_selected=nf_tables\nip6tables_selected=nf_tables\n' > "$PREPARED/provision.txt"
sudo() {{
  [[ $1 == -n ]] || exit 98
  if [[ $3 == -V ]]; then printf '%s v1.8.11 (nf_tables)\n' "$2"; else probe "$2"; fi
}}
verify_running_kernel
"#
        );
        let output = run(root, &body);
        assert_eq!(output.status.success(), failure.is_empty(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("running_kernel=6.12.0-old"));
        let probes = read_text(&root.join("prepared/probes")).expect("capability probes");
        if failure.is_empty() {
            assert_eq!(
                probes,
                "ip_set\nxt_set\nip_set_hash_net\niptables\nip6tables\n"
            );
        } else {
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "{output:?}"
            );
            assert_eq!(probes.lines().last(), Some(failure));
        }
        assert!(!root.join("prepared/expected-kernel").exists());
        assert!(!root.join("prepared/expected-initramfs").exists());
    }
}

#[test]
fn firewall_probes_follow_each_family_and_reject_missing_or_unusable_tools() {
    for (v4, v6, table, missing, expected) in [
        (
            "legacy",
            "nf_tables",
            "",
            "iptables-nft",
            "IPv4 legacy requires a working iptables-nft",
        ),
        (
            "nf_tables",
            "legacy",
            "",
            "ip6tables-nft",
            "IPv6 legacy requires a working ip6tables-nft",
        ),
        (
            "nf_tables",
            "nf_tables",
            "ip",
            "iptables-legacy",
            "IPv4 nf_tables requires a working iptables-legacy",
        ),
        (
            "nf_tables",
            "nf_tables",
            "ip6",
            "ip6tables-legacy",
            "IPv6 nf_tables requires a working ip6tables-legacy",
        ),
        ("legacy", "nf_tables", "ip6", "", ""),
        ("nf_tables", "nf_tables", "", "", ""),
        (
            "nf_tables",
            "other",
            "",
            "",
            "unknown IPv6 ip6tables variant",
        ),
    ] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(
            root.join("prepared/provision.txt"),
            format!("iptables_selected={v4}\nip6tables_selected={v6}\n"),
        )
        .expect("selected aliases");
        fs::write(root.join("proc/self/net/ip_tables_names"), "nat\n")
            .expect("unrelated legacy table");
        if !table.is_empty() {
            fs::write(
                root.join(format!("proc/self/net/{table}_tables_names")),
                "nat\nfilter\n",
            )
            .expect("legacy filter");
        }
        let body = format!(
            r#"
source "$FIXTURE_ROOT/provision.sh"
modprobe() {{ :; }}
sudo() {{
  [[ $1 == -n ]] || exit 98
  case "$2 $3" in
    'iptables -V') echo 'iptables v1.8.11 ({v4})' ;;
    'ip6tables -V') echo 'ip6tables v1.8.11 ({v6})' ;;
    *)
      [[ "$3 $4 $5" == '-w 5 -S' ]] || exit 99
      echo "$2" >> "$PREPARED/probes"
      [[ $2 != '{missing}' ]] ;;
  esac
}}
verify_running_kernel
"#
        );
        let output = run(root, &body);
        if expected.is_empty() {
            assert!(output.status.success(), "{output:?}");
            let probes = read_text(&root.join("prepared/probes")).expect("firewall probes");
            let expected = if v4 == "legacy" {
                "iptables\niptables-nft\nip6tables\nip6tables-legacy\n"
            } else {
                "iptables\nip6tables\n"
            };
            assert_eq!(probes, expected);
        } else {
            assert_eq!(output.status.code(), Some(1), "{expected}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "{output:?}"
            );
        }
    }
}

#[test]
fn matrix_packages_select_legacy_for_iptables_and_nft_for_native_migration() {
    let config: Config = toml_edit::de::from_str(include_str!("../../../config/e2e.toml"))
        .expect("production matrix");
    for target in &config.distros {
        let legacy = matches!(
            target.id.as_str(),
            "fedora-44" | "fedora-45" | "almalinux-9"
        );
        for native in [false, true] {
            let temp = provision_fixture();
            let root = temp.path();
            let output = prepare_firewall(root, target, native, "normal");
            assert!(
                output.status.success(),
                "{} native={native}: {output:?}",
                target.id
            );
            let environment: serde_json::Value = serde_json::from_str(
                &read_text(&root.join("prepared/environment.json")).expect("guest evidence"),
            )
            .expect("environment");
            let expected = if native || target.id == "almalinux-10" {
                "nf_tables"
            } else if legacy {
                "legacy"
            } else {
                "default"
            };
            assert_eq!(environment["iptables_requested"], expected, "{}", target.id);
            let variant = if legacy && !native {
                "legacy"
            } else {
                "nf_tables"
            };
            for tool in ["iptables", "ip6tables"] {
                assert_eq!(
                    environment[format!("{tool}_backend")],
                    format!("{tool} v1.8.11 ({variant})")
                );
            }
            assert_eq!(
                environment["firewall_backend"],
                if native { "nftables" } else { "iptables" }
            );
            assert_eq!(
                root.join("changed").exists(),
                legacy || (native && target.family == "apt")
            );
        }
    }
}

#[test]
fn firewall_selection_failures_stop_preparation_without_repair() {
    let config: Config = toml_edit::de::from_str(include_str!("../../../config/e2e.toml")).unwrap();
    let target = config.distros.iter().find(|t| t.id == "fedora-44").unwrap();
    for (fault, native, expected) in [
        (
            "unregistered",
            false,
            "no registered IPv4 iptables-legacy alternative",
        ),
        ("refused", false, "cannot select IPv4"),
        ("ignored", true, "IPv4 iptables still uses legacy"),
        (
            "changed",
            false,
            "IPv6 ip6tables uses nf_tables after reboot, expected legacy",
        ),
        (
            "filter",
            true,
            "IPv6 legacy filter table requires ip6tables-legacy during native-only cleanup",
        ),
    ] {
        let temp = provision_fixture();
        let output = prepare_firewall(temp.path(), target, native, fault);
        assert_eq!(output.status.code(), Some(1), "{fault}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{fault}: {output:?}"
        );
        assert!(!temp.path().join("prepared/environment.json").exists());
    }
}

fn prepare_firewall(root: &std::path::Path, target: &Distro, native: bool, fault: &str) -> Output {
    // Keep even the Python environment collector on a private command path.
    let script = r#"
source "$FIXTURE_ROOT/provision.sh"
mkdir "$FIXTURE_ROOT/bin"
for name in install cp sed grep date touch uname python3; do
  ln -s "$(command -v "$name")" "$FIXTURE_ROOT/bin/$name"
done
for name in iptables ip6tables nft; do
  cat > "$FIXTURE_ROOT/bin/$name" <<'TOOL'
#!/bin/bash
tool=${0##*/}
case "$tool $*" in
  'nft --check --file -'|'nft --version') echo 'nftables v1.1.0' ;;
  *' -V'|*' --version') echo "$tool v1.8.11 ($(<"$FIXTURE_ROOT/$tool"))" ;;
  *' -w 5 -S') exit 0 ;;
  *) exit 95 ;;
esac
TOOL
  chmod +x "$FIXTURE_ROOT/bin/$name"
done
export PATH="$FIXTURE_ROOT/bin"
require_guest() { :; }
wait_for_network() { :; }
install_dependencies() {
  case "$1" in
    dnf*) [[ " $* " == *' iptables-nft '* && " $* " != *' iptables '* ]] || exit 96 ;;
    apt) [[ " $* " == *' iptables '* ]] || exit 97 ;;
  esac
}
record_packages() { echo inventory > "$2"; }
upgrade_operating_system() {
  # Simulate both possible installation orders, with initially wrong aliases
  # on the guests that have both RPMs.
  local initial=nf_tables
  if [[ -f "$PREPARED/native-nftables" && ($dual == yes || $apt == yes) ]]; then initial=legacy; fi
  echo "$initial" > "$FIXTURE_ROOT/iptables"
  echo "$initial" > "$FIXTURE_ROOT/ip6tables"
}
fake_alternatives() {
  [[ ! -f "$FIXTURE_ROOT/rebooted" ]] || exit 98
  case "$1" in
    --display)
      echo "link currently points to /usr/bin/$2-nft"
      if [[ $FAULT != unregistered ]]; then echo "/usr/sbin/$2-legacy - priority 10"; fi
      echo "/usr/bin/$2-nft - priority 10" ;;
    --set)
      [[ $FAULT != refused ]] || return 1
      [[ $FAULT != ignored ]] || return 0
      case "$3" in
        "/usr/sbin/$2-legacy") echo legacy > "$FIXTURE_ROOT/$2" ;;
        "/usr/bin/$2-nft") echo nf_tables > "$FIXTURE_ROOT/$2" ;;
        *) exit 99 ;;
      esac
      # A single alternatives group may also select the IPv6 binary.
      if [[ $dual == yes ]]; then
        [[ $2 == iptables ]] || exit 93
        cp "$FIXTURE_ROOT/iptables" "$FIXTURE_ROOT/ip6tables"
      fi
      touch "$FIXTURE_ROOT/changed" ;;
  esac
}
modprobe() { [[ ! -f "$PREPARED/native-nftables" ]]; }
sudo() {
  [[ $1 == -n ]] || exit 94
  shift
  if [[ $1 == *-nft ]]; then [[ $dual == yes && "$2 $3 $4" == '-w 5 -S' ]]; else "$@"; fi
}
dual=no
if [[ " $* " == *' iptables-legacy '* ]]; then dual=yes; fi
apt=no
if [[ $1 == apt ]]; then
  apt=yes
  update-alternatives() { fake_alternatives "$@"; }
else
  alternatives() { fake_alternatives "$@"; }
fi
provision_main --prepare "$@"
touch "$FIXTURE_ROOT/rebooted"
case "$FAULT" in
  changed) echo nf_tables > "$FIXTURE_ROOT/ip6tables" ;;
  filter) echo filter > "$FIXTURE_ROOT/proc/self/net/ip6_tables_names" ;;
esac
validate_environment
"#;
    let mut command = Command::new("bash");
    command.args(["-c", script, "guest", &target.family, "image-default"]);
    if native {
        command.arg("--native-nftables");
    }
    command
        .args(&target.packages)
        .env("FIXTURE_ROOT", root)
        .env("FAULT", fault)
        .output()
        .expect("run isolated guest provisioning")
}

#[test]
fn fresh_preparation_leaves_kernel_selection_to_the_distribution() {
    let temp = provision_fixture();
    let body = r#"
source "$FIXTURE_ROOT/provision.sh"
require_guest() { :; }
wait_for_network() { :; }
install_dependencies() { printf 'dependencies\n' >> "$FIXTURE_ROOT/events"; }
sudo() { [[ $1 == -n && $3 == -V ]] || exit 98; printf '%s v1.8.11 (nf_tables)\n' "$2"; }
upgrade_operating_system() { printf 'upgrade\n' >> "$FIXTURE_ROOT/events"; }
record_packages() { printf 'kernel-core=6.12.0-new\n' > "$2"; }
uname() { printf '6.12.0-old\n'; }
grubby() { fail 'unexpected boot selection'; }
update-grub() { fail 'unexpected GRUB generation'; }
grub2-mkconfig() { fail 'unexpected GRUB generation'; }
update-initramfs() { fail 'unexpected initramfs generation'; }
dracut() { fail 'unexpected initramfs generation'; }
provision_main --prepare dnf image-default kmod
"#;
    let output = run(temp.path(), body);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        read_text(&temp.path().join("events")).expect("provisioning events"),
        "dependencies\nupgrade\n"
    );
    assert_eq!(
        read_text(&temp.path().join("prepared/selinux-requested")).expect("security policy"),
        "image-default\n"
    );
    assert!(!temp.path().join("prepared/expected-kernel").exists());
    assert!(!temp.path().join("prepared/expected-initramfs").exists());
    assert!(
        read_text(&temp.path().join("state/provision.txt"))
            .expect("observed kernel")
            .contains("kernel=6.12.0-old")
    );
}

#[test]
fn rpm_dependencies_keep_module_packages_and_only_need_grubby_for_selinux() {
    for selinux in ["image-default", "enforcing"] {
        let temp = provision_fixture();
        let body = format!(
            r#"
source "$FIXTURE_ROOT/provision.sh"
dnf() {{ printf '%s\n' "$@" > "$FIXTURE_ROOT/packages"; }}
command() {{ [[ "$1" == -v ]]; }}
install_dependencies dnf {selinux} kmod kernel-modules-extra
"#
        );
        let output = run(temp.path(), &body);
        assert!(output.status.success(), "{output:?}");
        let packages = read_text(&temp.path().join("packages")).expect("requested packages");
        assert!(!packages.lines().any(|package| package == "kernel"));
        assert!(
            packages
                .lines()
                .any(|package| package == "kernel-modules-extra")
        );
        assert_eq!(
            packages.lines().any(|package| package == "grubby"),
            selinux == "enforcing"
        );
    }
}

#[test]
fn disabled_selinux_is_prepared_for_permissive_relabel_before_enforcement() {
    let temp = provision_fixture();
    let root = temp.path();
    let config = root.join("etc/selinux/config");
    fs::write(&config, "SELINUX=disabled\nSELINUXTYPE=targeted\n").expect("security config");
    let body = r#"
source "$FIXTURE_ROOT/provision.sh"
prepare_agent_selinux() { printf 'agent labels prepared\n' >> "$PREPARED/events"; }
systemctl() { printf 'systemctl %s\n' "$*" >> "$PREPARED/events"; }
getenforce() { printf 'Disabled\n'; }
grubby() { printf 'grubby %s\n' "$*" >> "$PREPARED/events"; }
fixfiles() { printf 'fixfiles %s\n' "$*" >> "$PREPARED/events"; }
setenforce() { printf 'unexpected enforcement\n' >> "$PREPARED/events"; exit 99; }
prepare_selinux dnf-epel enforcing
"#;
    let output = run(root, body);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        read_text(&root.join("prepared/relabel-scheduled")).expect("relabel flag"),
        "1\n"
    );
    assert!(
        read_text(&config)
            .expect("config")
            .contains("SELINUX=permissive")
    );
    let events = read_text(&root.join("prepared/events")).expect("events");
    assert!(events.contains("--args selinux=1 enforcing=0"));
    assert!(events.contains("fixfiles -F onboot"));
    assert!(!events.contains("unexpected enforcement"));
}

#[test]
fn selinux_enforcement_waits_for_relabel_and_verifies_the_transition() {
    for scenario in ["complete", "incomplete", "disabled", "denied"] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(root.join("prepared/selinux-requested"), "enforcing\n")
            .expect("security requirement");
        fs::write(root.join("etc/selinux/config"), "SELINUX=permissive\n")
            .expect("security config");
        let initial = if scenario == "disabled" {
            "Disabled"
        } else {
            "Permissive"
        };
        fs::write(root.join("prepared/mode"), initial).expect("runtime mode");
        if scenario == "incomplete" {
            fs::write(root.join(".autorelabel"), "-F\n").expect("unfinished relabel");
        }
        let body = format!(
            r#"
source "$FIXTURE_ROOT/provision.sh"
systemctl() {{ [[ "$*" != 'is-active --quiet selinux-autorelabel.service' ]]; }}
ls() {{ :; }}
stat() {{ printf 'system_u:object_r:bin_t:s0\n'; }}
sleep() {{ SECONDS=$((SECONDS + 901)); }}
getenforce() {{ cat "$PREPARED/mode"; }}
setenforce() {{
  printf 'setenforce %s\n' "$*" >> "$PREPARED/events"
  if [[ '{scenario}' != denied ]]; then printf Enforcing > "$PREPARED/mode"; fi
}}
grubby() {{ printf 'grubby %s\n' "$*" >> "$PREPARED/events"; }}
enable_selinux
"#
        );
        let output = run(root, &body);
        if scenario == "complete" {
            assert!(output.status.success(), "{output:?}");
            assert!(
                read_text(&root.join("etc/selinux/config"))
                    .expect("config")
                    .contains("SELINUX=enforcing")
            );
            let events = read_text(&root.join("prepared/events")).expect("events");
            assert!(events.starts_with("setenforce 1\n"));
            assert!(events.contains("--remove-args enforcing=0 selinux=0"));
        } else {
            assert_eq!(output.status.code(), Some(1), "{scenario}: {output:?}");
            let expected = match scenario {
                "incomplete" => "relabeling has not completed",
                "disabled" => "policy did not load",
                "denied" => "did not enter enforcing mode",
                _ => unreachable!(),
            };
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "{scenario}: {output:?}"
            );
            assert!(
                !read_text(&root.join("etc/selinux/config"))
                    .expect("config")
                    .contains("SELINUX=enforcing")
            );
        }
    }
}

#[test]
fn relabel_boot_probe_rejects_intermediate_boot_and_reports_both_identities() {
    for scenario in [
        "not-started",
        "relabel-boot",
        "marker",
        "active",
        "complete",
    ] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(root.join("prepared/relabel-scheduled"), "1\n").expect("scheduled");
        fs::write(root.join("proc/sys/kernel/random/boot_id"), "final-boot\n").expect("boot");
        if scenario != "not-started" {
            fs::write(
                root.join("prepared/relabel-boot-id"),
                if scenario == "relabel-boot" {
                    "final-boot\n"
                } else {
                    "relabel-boot\n"
                },
            )
            .expect("relabel boot");
        }
        if scenario == "marker" {
            fs::write(root.join(".autorelabel"), "-F").expect("marker");
        }
        let output = run(
            root,
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
systemctl() {{ [[ '{scenario}' == active ]]; }}
prepared_boot_status
"#
            ),
        );
        assert_eq!(
            output.status.code(),
            Some(if scenario == "complete" { 0 } else { 75 }),
            "{scenario}: {output:?}"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("current=final-boot relabel="));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            if scenario == "complete" {
                "final-boot\n"
            } else {
                ""
            }
        );
    }
}

#[test]
fn agent_label_dropin_preserves_vendor_setup_and_rejects_unknown_layout() {
    for known in [true, false] {
        let temp = provision_fixture();
        let root = temp.path();
        let output = run(
            root,
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
systemctl() {{
  if [[ "$1" == show ]]; then
    if [[ '{known}' == true ]]; then printf '{{ path=/run/incus_agent/incus-agent ; }}\n'; else printf '{{ path=/unknown ; }}\n'; fi
  fi
}}
chcon() {{ :; }}
ls() {{ :; }}
ps() {{ :; }}
prepare_agent_selinux
"#
            ),
        );
        let dropin = root.join("etc/systemd/system/incus-agent.service.d/kidobo-e2e-selinux.conf");
        if known {
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                read_text(&dropin).expect("drop-in"),
                "[Service]\nExecStartPre=/usr/bin/chcon -t bin_t /run/incus_agent/incus-agent\n"
            );
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("unsupported Incus agent executable")
            );
            assert!(!dropin.exists());
        }
    }
}

#[test]
fn enforcement_admission_requires_durable_success_and_enforcing_state() {
    for (status, mode, success) in [
        ("0", "Enforcing", true),
        ("", "Enforcing", false),
        ("17", "Enforcing", false),
        ("0", "Permissive", false),
    ] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(root.join("prepared/selinux-requested"), "enforcing").expect("requested");
        fs::write(root.join("prepared/enforcement.status"), status).expect("status");
        let output = run(
            root,
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
systemctl() {{ return 1; }}
getenforce() {{ printf '%s\n' '{mode}'; }}
finish_selinux
"#
            ),
        );
        assert_eq!(
            output.status.success(),
            success,
            "status={status} mode={mode}: {output:?}"
        );
    }
}

#[test]
fn detached_enforcement_launch_and_worker_persist_outcome_without_agent_lifetime() {
    for mode in ["launch", "success", "failure"] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::write(root.join("prepared/selinux-requested"), "enforcing").expect("requested");
        let output = run(
            root,
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
require_guest() {{ :; }}
systemd-run() {{ printf '%s\n' "$*" > "$FIXTURE_ROOT/job"; }}
enable_selinux() {{ [[ '{mode}' != launch ]] || exit 99; if [[ '{mode}' == failure ]]; then return 17; fi; }}
if [[ '{mode}' == launch ]]; then provision_main --start-enforcement; else provision_main --enforce-selinux; fi
"#
            ),
        );
        if mode == "launch" {
            assert!(output.status.success(), "{output:?}");
            let job = read_text(&root.join("job")).expect("job invocation");
            assert!(job.contains("--no-block --property=Type=oneshot"));
            assert!(job.contains("--property=TimeoutStartSec=120"));
            assert!(job.contains("--property=StandardOutput=journal"));
            assert!(job.contains("--property=StandardError=journal"));
            assert!(!job.contains("append:"));
            assert!(!job.contains("RuntimeMaxSec"));
            assert!(job.ends_with("provision.sh --enforce-selinux\n"));
            assert!(!root.join("prepared/enforcement.status").exists());
        } else {
            let expected = if mode == "success" { 0 } else { 17 };
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            assert_eq!(
                read_text(&root.join("prepared/enforcement.status")).expect("durable status"),
                format!("{expected}\n")
            );
        }
    }
}

#[test]
fn enforcement_probe_reports_terminal_unit_failure_without_waiting_for_a_marker() {
    for (active, expected) in [
        ("activating", "pending\n"),
        ("active", "pending\n"),
        (
            "failed",
            "failed unit=failed result=exit-code status=209; completion marker missing\n",
        ),
        (
            "inactive",
            "failed unit=inactive result=exit-code status=209; completion marker missing\n",
        ),
    ] {
        let temp = provision_fixture();
        let output = run(
            temp.path(),
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
require_guest() {{ :; }}
systemctl() {{
  case "$*" in
    *--property=ActiveState*) printf '%s\n' '{active}' ;;
    *--property=Result*) printf 'exit-code\n' ;;
    *--property=ExecMainStatus*) printf '209\n' ;;
    *) exit 99 ;;
  esac
}}
provision_main --enforcement-status
"#
            ),
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("E2E_CHECK\tprepared enforcement status observed\tPASS")
        );
    }
}

#[test]
fn vendor_bootstrap_assertion_requires_durable_success_active_agent_and_selinux() {
    for (status, active, selinux, success) in [
        ("0", true, "Enforcing", true),
        ("", true, "Enforcing", false),
        ("1", true, "Enforcing", false),
        ("0", false, "Enforcing", false),
        ("0", true, "Permissive", false),
    ] {
        let temp = provision_fixture();
        fs::write(
            temp.path().join("var/log/kidobo-image-bootstrap.status"),
            status,
        )
        .expect("status");
        let output = run(
            temp.path(),
            &format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
require_guest() {{ :; }}
systemctl() {{ [[ '{active}' == true ]]; }}
getenforce() {{ printf '%s\n' '{selinux}'; }}
provision_main --check-bootstrap
"#
            ),
        );
        assert_eq!(output.status.success(), success, "{output:?}");
        let expected = if success { "PASS" } else { "FAIL" };
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!(
            "E2E_CHECK\tvendor image agent bootstrap\t{expected}"
        )));
    }
}

#[test]
fn vendor_bootstrap_installs_agent_and_cleans_the_mount_on_failure() {
    for (scenario, expected_status) in [("success", 0), ("installer", 17), ("layout", 1)] {
        let temp = TestDir::new();
        let root = temp.path();
        fs::create_dir(root.join("agent")).expect("agent config disk mount");
        fs::write(
            root.join("agent/install.sh"),
            if scenario == "installer" {
                "exit 17\n"
            } else {
                "exit 0\n"
            },
        )
        .expect("inert installer");
        let script = include_str!("../../../scripts/e2e/bootstrap.sh")
            .replace("/mnt/incus-agent", "${FIXTURE_ROOT}/agent")
            .replace(
                "/var/log/kidobo-image-bootstrap",
                "${FIXTURE_ROOT}/bootstrap",
            )
            .replace("/etc/systemd/system", "${FIXTURE_ROOT}/units");
        fs::write(root.join("bootstrap.sh"), script).expect("isolated script");
        let output = run(
            root,
            &format!(
                r#"
set -euo pipefail
systemd-detect-virt() {{ [[ "$*" == --vm ]]; }}
mount() {{ printf 'mount %s\n' "$*" >> "$FIXTURE_ROOT/events"; }}
umount() {{ printf 'umount\n' >> "$FIXTURE_ROOT/events"; }}
systemctl() {{
  printf 'systemctl %s\n' "$*" >> "$FIXTURE_ROOT/events"
  if [[ "$1" == show ]]; then
    if [[ '{scenario}' == layout ]]; then printf '{{ path=/unknown ; }}\n'; else printf '{{ path=/run/incus_agent/incus-agent ; }}\n'; fi
  fi
}}
getenforce() {{ printf 'Enforcing\n'; }}
source "$FIXTURE_ROOT/bootstrap.sh"
"#
            ),
        );
        assert_eq!(output.status.code(), Some(expected_status), "{output:?}");
        assert_eq!(
            read_text(&root.join("bootstrap.status")).expect("durable bootstrap status"),
            format!("{expected_status}\n")
        );
        let events = read_text(&root.join("events")).expect("bootstrap events");
        assert!(events.starts_with("mount -o ro /dev/disk/by-label/incus-agent "));
        assert_eq!(events.lines().filter(|line| *line == "umount").count(), 1);
        if scenario == "success" {
            assert!(events.contains("systemctl start incus-agent.service"));
            assert_eq!(
                read_text(&root.join("units/incus-agent.service.d/kidobo-e2e-selinux.conf"))
                    .expect("bounded agent accommodation"),
                "[Service]\nExecStartPre=/usr/bin/chcon -t bin_t /run/incus_agent/incus-agent\n"
            );
        } else {
            assert!(!events.contains("systemctl start"));
        }
    }
}

#[test]
fn pristine_image_rejects_existing_or_dangling_kidobo_artifacts() {
    for dangling in [false, true] {
        let temp = provision_fixture();
        let root = temp.path();
        fs::create_dir_all(root.join("usr/local/bin")).expect("binary directory");
        let artifact = root.join("usr/local/bin/kidobo");
        if dangling {
            std::os::unix::fs::symlink("/does-not-exist", &artifact).expect("dangling artifact");
        } else {
            fs::write(&artifact, "candidate").expect("candidate artifact");
        }
        let output = run(
            root,
            "source \"$FIXTURE_ROOT/provision.sh\"\nassert_pristine",
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("contains Kidobo state"));
    }
}

#[test]
fn preparation_upgrade_reuses_metadata_and_accepts_only_zypper_reboot_statuses() {
    for (family, manager, accepted) in [
        ("apt", "apt-get <-y> <full-upgrade>", false),
        ("dnf", "dnf <-y> <upgrade>", false),
        ("dnf-epel", "dnf <-y> <upgrade>", false),
        (
            "zypper",
            "zypper <--no-refresh> <--non-interactive> <update>",
            true,
        ),
    ] {
        for status in [0, 102, 103, 7] {
            let temp = provision_fixture();
            let root = temp.path();
            fs::write(root.join("prepared/provision.txt"), "family=test\n").expect("metadata");
            let body = format!(
                r#"
source "$FIXTURE_ROOT/provision.sh"
exec 9>&2
package_manager() {{
  printf '%s' "$1" >> "$PREPARED/events"
  shift
  for argument in "$@"; do printf ' <%s>' "$argument" >> "$PREPARED/events"; done
  printf '\n' >> "$PREPARED/events"
  return {status}
}}
apt-get() {{ package_manager apt-get "$@"; }}
dnf() {{ package_manager dnf "$@"; }}
zypper() {{ package_manager zypper "$@"; }}
record_packages() {{ printf 'inventory\n' >> "$PREPARED/events"; printf 'pkg=1\n' > "$2"; }}
upgrade_operating_system {family}
"#
            );
            let output = run(root, &body);
            let events = read_text(&root.join("prepared/events")).expect("package events");
            let succeeds = status == 0 || (accepted && matches!(status, 102 | 103));
            assert!(events.starts_with(&format!("{manager}\n")));
            if succeeds {
                assert!(output.status.success(), "{family} {status}: {output:?}");
                assert_eq!(events, format!("{manager}\ninventory\n"));
                assert!(
                    read_text(&root.join("prepared/provision.txt"))
                        .expect("completed metadata")
                        .contains("os_upgrade_completed_utc=")
                );
            } else {
                assert_eq!(output.status.code(), Some(status));
                assert_eq!(events, format!("{manager}\n"));
                assert!(!root.join("prepared/packages.txt").exists());
                assert!(
                    !read_text(&root.join("prepared/provision.txt"))
                        .expect("failed metadata")
                        .contains("os_upgrade_completed_utc=")
                );
            }
        }
    }
}
