//! Filesystem and firewall implementation of the flush application port.

use std::fs;
use std::io;
use std::path::Path;

use kidobo_app::flush::{
    CacheCleanup, CleanupMode, CleanupSet, FirewallFamily as AppFirewallFamily, FlushBackend,
};
use kidobo_app::paths::PathResolutionInput;
use kidobo_app::sync::ManagedSetSpec;
use kidobo_core::config::FirewallBackend;

use crate::command_runner::{SudoCommandRunner, SystemCommandExecutor};
use crate::ipset::{IpsetCommandRunner, destroy_managed_ipset};
use crate::iptables::FirewallCommandRunner;

/// Flush backend using injected firewall and ipset command runners.
#[derive(Debug)]
pub struct CommandFlushBackend<R> {
    runner: R,
    input: Option<PathResolutionInput>,
}

impl<R> CommandFlushBackend<R> {
    #[must_use]
    /// Creates a flush backend around the supplied runner.
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            input: None,
        }
    }

    #[must_use]
    /// Enables inspection and cleanup of pending firewall transitions in the runtime namespace.
    pub fn with_input(mut self, input: &PathResolutionInput) -> Self {
        self.input = Some(input.clone());
        self
    }
}

impl Default for CommandFlushBackend<SudoCommandRunner<SystemCommandExecutor>> {
    fn default() -> Self {
        Self::new(SudoCommandRunner::default())
    }
}

/// Production flush backend using noninteractive bounded sudo commands.
pub type SystemFlushBackend = CommandFlushBackend<SudoCommandRunner<SystemCommandExecutor>>;

impl<R> FlushBackend for CommandFlushBackend<R>
where
    R: FirewallCommandRunner + IpsetCommandRunner,
{
    fn prepare_cleanup(&self, backend: FirewallBackend, mode: CleanupMode) -> Result<(), String> {
        let tools: &[&str] = match backend {
            FirewallBackend::Iptables => &["ipset", "iptables", "ip6tables"],
            FirewallBackend::Nftables => &["nft"],
        };
        for &tool in tools {
            let result = match tool {
                "ipset" => IpsetCommandRunner::run(&self.runner, tool, &["version"]),
                "nft" => IpsetCommandRunner::run(&self.runner, tool, &["--version"]),
                _ => FirewallCommandRunner::run(&self.runner, tool, &["-V"]),
            }
            .map_err(|error| format!("full flush requires {tool}: {error}"))?;
            if !result.status.success() {
                return Err(format!(
                    "full flush requires {tool}: version check failed ({:?}): {}",
                    result.status,
                    result.stderr.trim()
                ));
            }
        }
        if let Some(input) = &self.input {
            crate::firewall_migration::prepare_flush(&self.runner, input, backend, mode)?;
        }
        Ok(())
    }

    fn cleanup_firewall(
        &self,
        backend: FirewallBackend,
        family: AppFirewallFamily,
        configured_set: Option<&ManagedSetSpec>,
    ) -> Result<Vec<CleanupSet>, String> {
        crate::firewall_migration::flush_family(
            &self.runner,
            self.input.as_ref(),
            backend,
            family == AppFirewallFamily::Ipv6,
            configured_set,
        )
    }

    fn finish_cleanup(&self) -> Result<(), String> {
        if let Some(input) = &self.input {
            crate::firewall_migration::clear_after_flush(input)?;
        }
        Ok(())
    }

    fn destroy_ipset(&self, spec: &CleanupSet) -> Result<(), String> {
        destroy_managed_ipset(&self.runner, &spec.set_name, &spec.set_type, spec.family)
    }

    fn clear_caches(&self, root: &Path) -> io::Result<CacheCleanup> {
        #[cfg(unix)]
        {
            let parent = crate::private_fs::open_directory(root)?;
            Ok(clear_pinned_caches(&parent))
        }
        #[cfg(not(unix))]
        Ok(clear_cache_contents(root, || {
            crate::private_fs::ensure_private_dir(&root.join("remote"))
        }))
    }
}

#[cfg(unix)]
fn clear_pinned_caches(parent: &fs::File) -> CacheCleanup {
    // Keep all removals relative to the same directory, even if its pathname changes.
    clear_cache_contents(&crate::private_fs::pinned_path(parent), || {
        crate::private_fs::ensure_private_dir_at(parent, "remote".as_ref())
    })
}

fn clear_cache_contents(
    root: &Path,
    recreate_remote: impl FnOnce() -> io::Result<bool>,
) -> CacheCleanup {
    CacheCleanup {
        remote: allow_missing(fs::remove_dir_all(root.join("remote")))
            .and_then(|()| recreate_remote().map(|_| ())),
        asn: clear_asn_cache(&root.join("asn")),
        legacy: allow_missing(fs::remove_file(root.join("blocklist-normalize.fast-state"))),
    }
}

fn allow_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn clear_asn_cache(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(meta) if meta.is_symlink() => return fs::remove_file(path),
        Ok(_) => {}
    }
    #[cfg(unix)]
    let directory = crate::private_fs::open_directory(path)?;
    #[cfg(unix)]
    let path = crate::private_fs::pinned_path(&directory);

    // Keep the original usage file in place, including on a partial cleanup failure.
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_file() && entry.file_name() == crate::asn::usage::USAGE_FILE {
            continue;
        }
        if kind.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;

    use kidobo_app::flush::FlushBackend;
    use tempfile::TempDir;

    use super::{CommandFlushBackend, SystemFlushBackend};
    use crate::command_runner::{CommandResult, CommandRunnerError, ProcessStatus};
    use crate::ipset::IpsetCommandRunner;
    use crate::iptables::FirewallCommandRunner;

    struct Runner {
        outcome: RefCell<Option<Result<CommandResult, CommandRunnerError>>>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl IpsetCommandRunner for Runner {
        fn run_os(
            &self,
            command: &str,
            args: &[&std::ffi::OsStr],
        ) -> Result<CommandResult, CommandRunnerError> {
            self.calls.borrow_mut().push((
                command.to_string(),
                args.iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect(),
            ));
            if args.first() == Some(&std::ffi::OsStr::new("list")) {
                return Ok(CommandResult {
                    status: ProcessStatus::Exited(0),
                    stdout: "Name: kidobo\nType: hash:net\nHeader: family inet\n".into(),
                    stderr: String::new(),
                });
            }
            self.outcome.borrow_mut().take().expect("outcome")
        }
    }

    impl FirewallCommandRunner for Runner {
        fn run(&self, _command: &str, _args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
            unreachable!("firewall commands are outside these ipset tests")
        }
    }

    fn backend_with_outcome(
        outcome: Result<CommandResult, CommandRunnerError>,
    ) -> CommandFlushBackend<Runner> {
        CommandFlushBackend::new(Runner {
            outcome: RefCell::new(Some(outcome)),
            calls: RefCell::new(Vec::new()),
        })
    }

    fn spec() -> super::CleanupSet {
        let config = kidobo_core::config::Config::from_toml_str("[ipset]\nset_name = 'kidobo'")
            .expect("config");
        super::CleanupSet::from(&kidobo_app::sync::EnforcementPlan::from_config(&config).ipv4)
    }

    fn assert_destroy_call(backend: &CommandFlushBackend<Runner>, set_name: &str) {
        assert_eq!(
            backend.runner.calls.borrow().as_slice(),
            [
                (
                    "ipset".to_string(),
                    vec![
                        "list".to_string(),
                        set_name.to_string(),
                        "-terse".to_string()
                    ]
                ),
                (
                    "ipset".to_string(),
                    vec!["destroy".to_string(), set_name.to_string()]
                )
            ]
        );
    }

    #[test]
    fn clears_and_recreates_remote_cache_directory() {
        let temp = TempDir::new().expect("tempdir");
        let cache = temp.path().join("remote");
        fs::create_dir_all(&cache).expect("mkdir");
        fs::write(cache.join("old.iplist"), "old").expect("write");

        SystemFlushBackend::default()
            .clear_caches(temp.path())
            .expect("root")
            .remote
            .expect("clear");

        assert!(cache.is_dir());
        assert_eq!(fs::read_dir(cache).expect("read dir").count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn cache_cleanup_rejects_a_symlinked_parent_without_deleting_outside_files() {
        let temp = TempDir::new().expect("tempdir");
        let outside = temp.path().join("outside");
        fs::create_dir_all(outside.join("remote")).expect("outside cache");
        fs::write(outside.join("remote/sentinel"), "preserve").expect("outside sentinel");
        let parent = temp.path().join("cache");
        std::os::unix::fs::symlink(&outside, &parent).expect("cache parent symlink");
        let backend = backend_with_outcome(Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: String::new(),
            stderr: String::new(),
        }));
        let error = backend
            .clear_caches(&parent)
            .expect_err("symlinked cache parent must fail closed");
        assert!(error.raw_os_error().is_some());
        assert_eq!(
            crate::limited_io::read_to_string_with_limit(&outside.join("remote/sentinel"), 1024)
                .expect("outside survived"),
            "preserve"
        );
        assert_eq!(backend.runner.calls.borrow().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn cache_cleanup_uses_the_pinned_parent_after_path_replacement() {
        let temp = TempDir::new().expect("tempdir");
        let parent = temp.path().join("cache");
        let outside = temp.path().join("outside");
        for directory in [&parent, &outside] {
            fs::create_dir_all(directory.join("remote")).expect("cache directory");
            fs::write(directory.join("remote/sentinel"), "preserve").expect("cache sentinel");
            fs::create_dir(directory.join("asn")).expect("ASN directory");
            fs::write(directory.join("asn/as64512.iplist"), "preserve").expect("prefixes");
            fs::write(directory.join("blocklist-normalize.fast-state"), "preserve")
                .expect("legacy cache");
        }
        let descriptor = crate::private_fs::open_directory(&parent).expect("pin parent");
        let moved = temp.path().join("moved-cache");
        fs::rename(&parent, &moved).expect("move pinned parent");
        std::os::unix::fs::symlink(&outside, &parent).expect("replace parent");
        let cleanup = super::clear_pinned_caches(&descriptor);
        cleanup.remote.expect("clear pinned cache");
        cleanup.asn.expect("clear pinned ASN cache");
        cleanup.legacy.expect("clear pinned legacy cache");
        for file in ["asn/as64512.iplist", "blocklist-normalize.fast-state"] {
            assert!(!moved.join(file).exists());
            assert!(outside.join(file).is_file());
        }
        assert!(!moved.join("remote/sentinel").exists());
        assert!(moved.join("remote").is_dir());
        assert_eq!(
            crate::limited_io::read_to_string_with_limit(&outside.join("remote/sentinel"), 1024)
                .expect("outside survived"),
            "preserve"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_cleanup_unlinks_a_final_symlink_without_following_its_target() {
        let temp = TempDir::new().expect("tempdir");
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).expect("outside directory");
        fs::write(outside.join("sentinel"), "preserve").expect("outside sentinel");
        let remote = temp.path().join("remote");
        let asn = temp.path().join("asn");
        std::os::unix::fs::symlink(&outside, &remote).expect("remote symlink");
        std::os::unix::fs::symlink(&outside, &asn).expect("ASN symlink");
        let cleanup = SystemFlushBackend::default()
            .clear_caches(temp.path())
            .expect("root");
        cleanup.remote.expect("unlink remote symlink");
        cleanup.asn.expect("unlink ASN symlink");
        assert!(!asn.is_symlink());
        assert!(!remote.is_symlink());
        assert!(remote.is_dir());
        fs::create_dir_all(&asn).expect("ASN directory");
        let nested_link = asn.join("old");
        std::os::unix::fs::symlink(&outside, &nested_link).expect("nested link");
        SystemFlushBackend::default()
            .clear_caches(temp.path())
            .expect("root")
            .asn
            .expect("clear nested link");
        assert!(!nested_link.is_symlink());
        assert_eq!(
            crate::limited_io::read_to_string_with_limit(&outside.join("sentinel"), 1024)
                .expect("outside survived"),
            "preserve"
        );
    }

    #[test]
    fn successful_ipset_cleanup_records_exact_command() {
        let backend = backend_with_outcome(Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: String::new(),
            stderr: String::new(),
        }));

        backend.destroy_ipset(&spec()).expect("success");

        assert_destroy_call(&backend, "kidobo");
    }

    #[test]
    fn missing_ipset_is_an_idempotent_success_and_records_exact_command() {
        let backend = backend_with_outcome(Ok(CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "The set with the given name does not exist".to_string(),
        }));

        backend.destroy_ipset(&spec()).expect("missing is success");

        assert_destroy_call(&backend, "kidobo");
    }

    #[test]
    fn unrelated_ipset_failure_preserves_status_stderr_and_command() {
        let backend = backend_with_outcome(Ok(CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "busy".to_string(),
        }));

        let error = backend.destroy_ipset(&spec()).expect_err("must fail");
        assert_eq!(
            error,
            "ipset destroy kidobo failed (status=Exited(1) stderr=busy)"
        );
        assert_destroy_call(&backend, "kidobo");
    }

    #[cfg(unix)]
    #[test]
    fn signaled_ipset_failure_preserves_status_and_command() {
        let backend = backend_with_outcome(Ok(CommandResult {
            status: ProcessStatus::Signaled(9),
            stdout: String::new(),
            stderr: "terminated".to_string(),
        }));

        let error = backend
            .destroy_ipset(&spec())
            .expect_err("signal must fail");
        assert_eq!(
            error,
            "ipset destroy kidobo failed (status=Signaled(9) stderr=terminated)"
        );
        assert_destroy_call(&backend, "kidobo");
    }

    #[test]
    fn runner_error_preserves_execution_diagnostic_and_command() {
        let error = CommandRunnerError::Spawn {
            command: "ipset destroy kidobo".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing binary"),
        };
        let backend = backend_with_outcome(Err(error));

        let error = backend
            .destroy_ipset(&spec())
            .expect_err("runner error must fail");
        assert_eq!(
            error,
            "ipset destroy kidobo execution failed (failed to spawn command `ipset destroy kidobo`: missing binary)"
        );
        assert_destroy_call(&backend, "kidobo");
    }
}
