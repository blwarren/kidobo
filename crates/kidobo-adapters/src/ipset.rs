//! Atomic ipset adapter.

use std::env;
use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use kidobo_core::AddressFamily;
use kidobo_core::config::IPSET_NAME_MAX_LEN;
use log::warn;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::command_common::{display_command, ensure_command_succeeded};
use crate::command_runner::{
    CommandExecutor, CommandResult, CommandRunnerError, ProcessStatus, SudoCommandRunner,
};
use crate::hash::hex_lower;

#[cfg(test)]
const RESTORE_SCRIPT_READ_LIMIT: usize = 8_388_608;

/// Kernel address family used when creating an ipset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpsetFamily {
    /// IPv4 `inet` family.
    Inet,
    /// IPv6 `inet6` family.
    Inet6,
}

impl From<AddressFamily> for IpsetFamily {
    fn from(family: AddressFamily) -> Self {
        match family {
            AddressFamily::Ipv4 => Self::Inet,
            AddressFamily::Ipv6 => Self::Inet6,
        }
    }
}

impl IpsetFamily {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Inet => "inet",
            Self::Inet6 => "inet6",
        }
    }
}

/// Complete compatibility-sensitive specification for one managed ipset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsetSetSpec {
    /// Kernel set name, constrained to the 31-character ipset limit.
    pub set_name: String,
    /// Kernel set type.
    pub set_type: String,
    /// IPv4 or IPv6 family.
    pub family: IpsetFamily,
    /// Initial hash table size.
    pub hashsize: u32,
    /// Maximum entry count.
    pub maxelem: u32,
    /// Entry timeout; zero disables expiry.
    pub timeout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IpsetSetInfo {
    set_type: String,
    family: IpsetFamily,
}

/// Failure while inspecting, preparing, or atomically replacing an ipset.
#[derive(Debug, Error)]
pub enum IpsetError {
    /// Bounded command execution failed.
    #[error("ipset command execution failed: {source}")]
    CommandExecution {
        /// Underlying command-runner failure.
        #[from]
        source: CommandRunnerError,
    },

    /// An ipset command returned an unsuccessful status.
    #[error("ipset command failed `{command}` with status {status:?}: {stderr}")]
    CommandFailed {
        /// Rendered command.
        command: String,
        /// Process termination state.
        status: ProcessStatus,
        /// Bounded standard error.
        stderr: String,
    },

    /// The complete restore program could not be written and synced.
    #[error("failed to write ipset restore script {path}: {source}")]
    WriteRestoreScript {
        /// Temporary restore script path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// A private restore program file could not be created exclusively.
    #[error("failed to create ipset restore script {path}: {source}")]
    CreateRestoreScript {
        /// Temporary restore script path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// Existing-set inspection output was incomplete or inconsistent.
    #[error("failed to inspect existing ipset `{set_name}`: {reason}")]
    MalformedInspection {
        /// Inspected set name.
        set_name: String,
        /// Strict parser diagnostic.
        reason: String,
    },

    /// An existing managed-name set has an incompatible type or family.
    #[error(
        "existing ipset `{set_name}` is incompatible: expected type `{expected_type}` family `{expected_family}`, found type `{actual_type}` family `{actual_family}`"
    )]
    IncompatibleSet {
        /// Existing managed set name.
        set_name: String,
        /// Configured set type.
        expected_type: String,
        /// Configured family label.
        expected_family: &'static str,
        /// Inspected set type.
        actual_type: String,
        /// Inspected family label.
        actual_family: &'static str,
    },
}

/// Command boundary used by atomic ipset operations.
pub trait IpsetCommandRunner {
    /// Runs one bounded ipset command.
    ///
    /// # Errors
    ///
    /// Returns [`CommandRunnerError`] when command execution fails.
    fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
        self.run_os(command, &args.iter().map(OsStr::new).collect::<Vec<_>>())
    }

    /// Runs one bounded ipset command without requiring Unicode arguments.
    ///
    /// # Errors
    ///
    /// Returns [`CommandRunnerError`] when command execution fails.
    fn run_os(&self, command: &str, args: &[&OsStr]) -> Result<CommandResult, CommandRunnerError>;
}

impl<E: CommandExecutor> IpsetCommandRunner for SudoCommandRunner<E> {
    fn run_os(&self, command: &str, args: &[&OsStr]) -> Result<CommandResult, CommandRunnerError> {
        SudoCommandRunner::run_os(self, command, args)
    }
}

/// Ensures a compatible managed set exists without changing its contents.
///
/// # Errors
///
/// Returns [`IpsetError`] when inspection or creation fails, inspection output is malformed, or an
/// existing set has an incompatible type or family.
pub fn ensure_ipset_exists(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
) -> Result<(), IpsetError> {
    if compatible_set_exists(runner, &spec.set_name, &spec.set_type, spec.family)? {
        return Ok(());
    }
    create_ipset(runner, spec)
}

fn compatible_set_exists(
    runner: &dyn IpsetCommandRunner,
    name: &str,
    set_type: &str,
    family: IpsetFamily,
) -> Result<bool, IpsetError> {
    let Some(info) = inspect_ipset(runner, name)? else {
        return Ok(false);
    };
    if info.set_type != set_type || info.family != family {
        return Err(IpsetError::IncompatibleSet {
            set_name: name.to_owned(),
            expected_type: set_type.to_owned(),
            expected_family: family.as_str(),
            actual_type: info.set_type,
            actual_family: info.family.as_str(),
        });
    }
    Ok(true)
}

fn inspect_ipset(
    runner: &dyn IpsetCommandRunner,
    set_name: &str,
) -> Result<Option<IpsetSetInfo>, IpsetError> {
    let terse_args = ["list", set_name, "-terse"];
    let terse_result = runner.run("ipset", &terse_args)?;
    let result = if terse_result.status.success() {
        terse_result
    } else if is_missing_set_result(&terse_result) {
        return Ok(None);
    } else if is_unsupported_terse_option_result(&terse_result) {
        let list_args = ["list", set_name];
        let result = runner.run("ipset", &list_args)?;
        if is_missing_set_result(&result) {
            return Ok(None);
        }
        ensure_command_succeeded(result, "ipset", &list_args, |command, status, stderr| {
            IpsetError::CommandFailed {
                command,
                status,
                stderr,
            }
        })?
    } else {
        return Err(IpsetError::CommandFailed {
            command: display_command("ipset", &terse_args),
            status: terse_result.status,
            stderr: terse_result.stderr,
        });
    };

    parse_ipset_info(&result.stdout, set_name)
        .map(Some)
        .map_err(|reason| IpsetError::MalformedInspection {
            set_name: set_name.to_string(),
            reason,
        })
}

pub(crate) fn destroy_managed_ipset(
    runner: &dyn IpsetCommandRunner,
    name: &str,
    set_type: &str,
    family: AddressFamily,
) -> Result<(), String> {
    if !compatible_set_exists(runner, name, set_type, family.into())
        .map_err(|err| err.to_string())?
    {
        return Ok(());
    }
    let args = ["destroy", name];
    let rendered = display_command("ipset", &args);
    match runner.run("ipset", &args) {
        Ok(result) if result.status.success() || is_missing_set_result(&result) => Ok(()),
        Ok(result) => Err(format!(
            "{rendered} failed (status={:?} stderr={})",
            result.status,
            stderr_detail(&result.stderr)
        )),
        Err(error) => Err(format!("{rendered} execution failed ({error})")),
    }
}

fn parse_ipset_info(stdout: &str, expected_name: &str) -> Result<IpsetSetInfo, String> {
    let field = |prefix: &str| {
        let mut values = stdout
            .lines()
            .take_while(|line| !line.starts_with("Members:"))
            .filter_map(|line| line.strip_prefix(prefix).map(str::trim));
        match (values.next(), values.next()) {
            (Some(value), None) if !value.is_empty() => Ok(value),
            _ => Err(format!("missing or ambiguous `{prefix}` field")),
        }
    };
    let name = field("Name:")?;
    if name != expected_name {
        return Err(format!("unexpected set name `{name}`"));
    }
    let set_type = field("Type:")?;
    let family = parse_ipset_header_family(field("Header:")?)?;
    Ok(IpsetSetInfo {
        set_type: set_type.to_string(),
        family,
    })
}

pub(crate) fn parse_ipset_header_family(header: &str) -> Result<IpsetFamily, String> {
    let mut tokens = header.split_whitespace();
    let family = tokens
        .find(|&token| token == "family")
        .and_then(|_| tokens.next())
        .ok_or_else(|| "missing family in `Header:` field".to_string())?;
    if tokens.any(|token| token == "family") {
        return Err("ambiguous family in `Header:` field".to_string());
    }
    match family {
        "inet" => Ok(IpsetFamily::Inet),
        "inet6" => Ok(IpsetFamily::Inet6),
        other => Err(format!("unsupported family `{other}`")),
    }
}

/// Creates a managed set idempotently from its full specification.
///
/// # Errors
///
/// Returns [`IpsetError`] when the ipset command cannot execute or exits unsuccessfully.
pub fn create_ipset(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
) -> Result<(), IpsetError> {
    create_set(runner, spec, &spec.set_name, true)
}

/// Only a successful exclusive create establishes ownership during a switch.
pub(crate) fn create_missing_for_switch(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
) -> Result<bool, IpsetError> {
    if compatible_set_exists(runner, &spec.set_name, &spec.set_type, spec.family)? {
        return Ok(false);
    }
    create_set(runner, spec, &spec.set_name, false)?;
    Ok(true)
}

fn create_set(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
    name: &str,
    allow_existing: bool,
) -> Result<(), IpsetError> {
    let hashsize = spec.hashsize.to_string();
    let maxelem = spec.maxelem.to_string();
    let timeout = spec.timeout.to_string();

    let mut args = vec![
        "create",
        name,
        &spec.set_type,
        "family",
        spec.family.as_str(),
        "hashsize",
        &hashsize,
        "maxelem",
        &maxelem,
        "timeout",
        &timeout,
    ];
    if allow_existing {
        args.push("-exist");
    }
    run_checked(runner, "ipset", &args)?;

    Ok(())
}

#[must_use]
fn generate_temp_set_name(base_set_name: &str) -> String {
    let suffix = random_hex_suffix(8);
    let max_base_len = IPSET_NAME_MAX_LEN.saturating_sub(suffix.len() + 1);
    let (base, _) = base_set_name.split_at(base_set_name.floor_char_boundary(max_base_len));
    let base = if base.is_empty() { "kidobo" } else { base };

    format!("{base}-{suffix}")
}

/// Atomically restores entries into a temporary set and swaps it with the managed set.
///
/// # Errors
///
/// Returns [`IpsetError`] when the restore script cannot be created or written, a required ipset
/// command fails, or the final swap cannot complete. Temporary-set destruction remains best effort.
pub fn atomic_replace_ipset_values<T: Ord + Display>(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
    entries: &[T],
) -> Result<(), IpsetError> {
    let name = generate_temp_set_name(&spec.set_name);
    create_set(runner, spec, &name, false)?;
    let temporary = TemporarySet { runner, name };
    execute_ipset_restore_with_entries(runner, spec, &temporary.name, entries)
}

struct TemporarySet<'a> {
    runner: &'a dyn IpsetCommandRunner,
    name: String,
}

impl Drop for TemporarySet<'_> {
    fn drop(&mut self) {
        best_effort_destroy_set(self.runner, &self.name);
    }
}

fn run_checked(
    runner: &dyn IpsetCommandRunner,
    command: &str,
    args: &[&str],
) -> Result<CommandResult, IpsetError> {
    let result = runner.run(command, args)?;
    ensure_command_succeeded(result, command, args, |rendered, status, stderr| {
        IpsetError::CommandFailed {
            command: rendered,
            status,
            stderr,
        }
    })
}

fn best_effort_destroy_set(runner: &dyn IpsetCommandRunner, set_name: &str) {
    let args = ["destroy", set_name];
    match runner.run("ipset", &args) {
        Ok(result) if result.status.success() || is_missing_set_result(&result) => {}
        Ok(result) => warn!(
            "best-effort {} failed with status {:?}: {}",
            display_command("ipset", &args),
            result.status,
            stderr_detail(&result.stderr)
        ),
        Err(err) => warn!(
            "best-effort {} execution failed: {err}",
            display_command("ipset", &args)
        ),
    }
}

fn stderr_detail(stderr: &str) -> &str {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        "no stderr"
    } else {
        trimmed
    }
}

fn execute_ipset_restore_with_entries<T: Ord + Display>(
    runner: &dyn IpsetCommandRunner,
    spec: &IpsetSetSpec,
    temp_set_name: &str,
    entries: &[T],
) -> Result<(), IpsetError> {
    let (file, path) = create_restore_script_file()?;
    let script = TempRestoreScript { path };
    let mut writer = BufWriter::new(file);
    write_restore_script(&mut writer, spec, temp_set_name, entries).map_err(|err| {
        IpsetError::WriteRestoreScript {
            path: script.path.clone(),
            source: err,
        }
    })?;
    writer
        .flush()
        .map_err(|err| IpsetError::WriteRestoreScript {
            path: script.path.clone(),
            source: err,
        })?;
    drop(writer);

    let args = [
        OsStr::new("restore"),
        OsStr::new("-file"),
        script.path.as_os_str(),
    ];
    let result = runner.run_os("ipset", &args)?;
    ensure_command_succeeded(result, "ipset", &args, |command, status, stderr| {
        IpsetError::CommandFailed {
            command,
            status,
            stderr,
        }
    })
    .map(|_| ())
}

struct TempRestoreScript {
    path: PathBuf,
}

impl Drop for TempRestoreScript {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.path) {
            warn!(
                "failed to remove temporary ipset restore script {}: {err}",
                self.path.display()
            );
        }
    }
}

fn write_restore_script<T: Ord + Display>(
    writer: &mut impl Write,
    spec: &IpsetSetSpec,
    temp_set_name: &str,
    entries: &[T],
) -> Result<(), std::io::Error> {
    write_restore_entry_lines(writer, temp_set_name, entries)?;

    writeln!(writer, "swap {temp_set_name} {}", spec.set_name)
}

fn write_restore_entry_lines<T: Ord + Display>(
    writer: &mut impl Write,
    temp_set_name: &str,
    entries: &[T],
) -> Result<(), std::io::Error> {
    let write_entry = |entry: &T| writeln!(writer, "add {temp_set_name} {entry}");
    if entries.is_sorted_by(|left, right| left < right) {
        return entries.iter().try_for_each(write_entry);
    }

    let mut sorted_entries = entries.iter().collect::<Vec<_>>();
    sorted_entries.sort_unstable();
    sorted_entries.dedup();
    sorted_entries.into_iter().try_for_each(write_entry)
}

pub(crate) fn is_missing_set_result(result: &CommandResult) -> bool {
    result.status.code() == Some(1)
        && result
            .stderr
            .to_ascii_lowercase()
            .contains("does not exist")
}

pub(crate) fn is_unsupported_terse_option_result(result: &CommandResult) -> bool {
    let stderr = result.stderr.to_ascii_lowercase();
    stderr.contains("terse")
        && (stderr.contains("unknown")
            || stderr.contains("unrecognized")
            || stderr.contains("invalid")
            || stderr.contains("syntax"))
}

fn restore_script_path() -> PathBuf {
    env::temp_dir().join(format!("kidobo-ipset-{}.restore", random_hex_suffix(12)))
}

fn create_restore_script_file() -> Result<(std::fs::File, PathBuf), IpsetError> {
    for _ in 0..16 {
        let path = restore_script_path();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        match options.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(err) => {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(IpsetError::CreateRestoreScript { path, source: err });
            }
        }
    }

    let path = restore_script_path();
    Err(IpsetError::CreateRestoreScript {
        path,
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create a unique temporary restore script path",
        ),
    })
}

fn random_hex_suffix(length: usize) -> String {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |value| value.as_nanos());

    let seed = format!("{}-{now_nanos}", process::id());
    let digest = Sha256::digest(seed.as_bytes());
    let mut hex = hex_lower(digest.as_ref());
    hex.truncate(length.min(hex.len()));
    hex
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::path::PathBuf;

    use super::{
        IpsetCommandRunner, IpsetError, IpsetFamily, IpsetSetSpec, RESTORE_SCRIPT_READ_LIMIT,
        atomic_replace_ipset_values, ensure_ipset_exists, generate_temp_set_name,
        is_unsupported_terse_option_result, write_restore_script,
    };
    use crate::command_runner::{CommandResult, CommandRunnerError, ProcessStatus};
    use crate::limited_io::read_to_string_with_limit;

    struct MockRunner {
        responses: RefCell<VecDeque<Result<CommandResult, CommandRunnerError>>>,
        invocations: RefCell<Vec<(String, Vec<String>)>>,
        restore_scripts: RefCell<Vec<String>>,
        restore_script_paths: RefCell<Vec<PathBuf>>,
    }

    impl MockRunner {
        fn new(responses: Vec<Result<CommandResult, CommandRunnerError>>) -> Self {
            Self {
                responses: RefCell::new(VecDeque::from(responses)),
                invocations: RefCell::new(Vec::new()),
                restore_scripts: RefCell::new(Vec::new()),
                restore_script_paths: RefCell::new(Vec::new()),
            }
        }

        fn invocations(&self) -> Vec<(String, Vec<String>)> {
            self.invocations.borrow().clone()
        }

        fn restore_scripts(&self) -> Vec<String> {
            self.restore_scripts.borrow().clone()
        }

        fn restore_script_paths(&self) -> Vec<PathBuf> {
            self.restore_script_paths.borrow().clone()
        }
    }

    impl IpsetCommandRunner for MockRunner {
        fn run_os(
            &self,
            command: &str,
            args: &[&std::ffi::OsStr],
        ) -> Result<CommandResult, CommandRunnerError> {
            self.invocations.borrow_mut().push((
                command.to_string(),
                args.iter()
                    .map(|value| value.to_str().expect("text fixture argument").to_string())
                    .collect(),
            ));

            if command == "ipset"
                && args.first() == Some(&std::ffi::OsStr::new("restore"))
                && args.len() == 3
            {
                let path = PathBuf::from(args[2]);
                let script = read_to_string_with_limit(&path, RESTORE_SCRIPT_READ_LIMIT)
                    .expect("restore script readable");
                self.restore_scripts.borrow_mut().push(script);
                self.restore_script_paths.borrow_mut().push(path);
            }

            self.responses
                .borrow_mut()
                .pop_front()
                .expect("queued response")
        }
    }

    fn ok(status: i32) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(status),
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    fn test_spec(family: IpsetFamily) -> IpsetSetSpec {
        IpsetSetSpec {
            set_name: "kidobo".to_string(),
            set_type: "hash:net".to_string(),
            family,
            hashsize: 65_536,
            maxelem: 500_000,
            timeout: 0,
        }
    }

    #[test]
    fn temp_set_name_is_capped_at_31_chars() {
        let name = generate_temp_set_name("kidobo-super-long-name-that-must-be-truncated");
        assert_eq!(name.len(), 31);
        assert!(name.starts_with("kidobo-super-long-name-"));
    }

    #[test]
    fn temp_set_name_uses_eight_lower_hex_suffix_chars() {
        let name = generate_temp_set_name("kidobo");
        let suffix = name.rsplit('-').next().expect("suffix");

        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn temp_set_name_falls_back_to_kidobo_for_empty_base() {
        let name = generate_temp_set_name("");

        assert!(name.starts_with("kidobo-"));
        assert!(name.len() <= 31);
    }

    #[test]
    fn temp_set_name_truncates_on_utf8_boundaries() {
        for (base, expected) in [
            ("kidobo-ääääääää", "kidobo-äääääää"),
            ("kidobo6-ääääääää", "kidobo6-äääääää"),
        ] {
            let name = generate_temp_set_name(base);
            let (prefix, suffix) = name.rsplit_once('-').expect("suffix delimiter");
            assert_eq!(prefix, expected);
            assert_eq!(suffix.len(), 8);
            assert!(name.len() <= 31);
        }
    }

    #[test]
    fn restore_script_is_deterministic_and_sorted() {
        let first = "10.0.0.0/24";
        let second = "203.0.113.0/24";
        for entries in [
            &[first, second][..],
            &[first, first, second],
            &[second, first, second],
        ] {
            let mut script = Vec::new();
            write_restore_script(
                &mut script,
                &test_spec(IpsetFamily::Inet),
                "kidobo-temp",
                entries,
            )
            .expect("write restore script");
            assert_eq!(
                String::from_utf8(script).expect("restore script is utf8"),
                "add kidobo-temp 10.0.0.0/24\nadd kidobo-temp 203.0.113.0/24\nswap kidobo-temp kidobo\n"
            );
        }
    }

    #[test]
    fn cleanup_preserves_unverified_sets_and_skips_absent_sets() {
        for stdout in [
            "Name: other\nType: hash:net\nHeader: family inet\n",
            "Name: kidobo\nType: hash:ip\nHeader: family inet\n",
            "Name: kidobo\nType: hash:net\nHeader: family inet6\n",
            "Name: kidobo\nType: hash:net\nHeader: family inet family inet6\n",
            "Name: kidobo\nName: other\nType: hash:net\nHeader: family inet\n",
            "Type: hash:net\nHeader: family inet\n",
            "",
        ] {
            let absent = stdout.is_empty();
            let runner = MockRunner::new(vec![Ok(CommandResult {
                status: ProcessStatus::Exited(i32::from(absent)),
                stdout: stdout.into(),
                stderr: if absent {
                    "The set with the given name does not exist".into()
                } else {
                    String::new()
                },
            })]);
            let result = super::destroy_managed_ipset(
                &runner,
                "kidobo",
                "hash:net",
                kidobo_core::AddressFamily::Ipv4,
            );
            assert_eq!(result.is_ok(), absent, "{stdout:?} {result:?}");
            assert_eq!(runner.invocations()[0].1, ["list", "kidobo", "-terse"]);
        }
    }

    #[test]
    fn ensure_existing_ipset_validates_type_and_family() {
        let runner = MockRunner::new(vec![Ok(CommandResult {
            status: ProcessStatus::Exited(0),
            stdout:
                "Name: kidobo\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 500000\n"
                    .to_string(),
            stderr: String::new(),
        })]);

        ensure_ipset_exists(&runner, &test_spec(IpsetFamily::Inet)).expect("compatible set");
        assert_eq!(runner.invocations().len(), 1);
    }

    #[test]
    fn ensure_existing_ipset_falls_back_when_terse_is_unsupported() {
        let runner = MockRunner::new(vec![
            Ok(CommandResult {
                status: ProcessStatus::Exited(2),
                stdout: String::new(),
                stderr: "Unknown argument: -terse".to_string(),
            }),
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: "Name: kidobo\nType: hash:net\nHeader: family inet hashsize 1024\n"
                    .to_string(),
                stderr: String::new(),
            }),
        ]);

        ensure_ipset_exists(&runner, &test_spec(IpsetFamily::Inet)).expect("compatible set");
        assert_eq!(runner.invocations().len(), 2);
    }

    #[test]
    fn terse_option_classifier_requires_option_and_failure_reason() {
        for stderr in [
            "unrecognized option '-terse'",
            "invalid option: terse",
            "syntax error near terse",
        ] {
            assert!(is_unsupported_terse_option_result(&CommandResult {
                status: ProcessStatus::Exited(2),
                stdout: String::new(),
                stderr: stderr.to_string(),
            }));
        }

        for stderr in ["permission denied while checking terse", "unknown command"] {
            assert!(!is_unsupported_terse_option_result(&CommandResult {
                status: ProcessStatus::Exited(2),
                stdout: String::new(),
                stderr: stderr.to_string(),
            }));
        }
    }

    #[test]
    fn ensure_existing_ipset_propagates_nonmissing_list_failure() {
        let runner = MockRunner::new(vec![Ok(CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "permission denied".to_string(),
        })]);

        let err = ensure_ipset_exists(&runner, &test_spec(IpsetFamily::Inet))
            .expect_err("nonmissing inspection failure");

        assert!(matches!(err, IpsetError::CommandFailed { .. }));
        assert_eq!(runner.invocations().len(), 1);
    }

    #[test]
    fn ensure_existing_ipset_rejects_wrong_type_or_family() {
        for stdout in [
            "Name: kidobo\nType: hash:ip\nHeader: family inet hashsize 1024\n",
            "Name: kidobo\nType: hash:net\nHeader: family inet6 hashsize 1024\n",
        ] {
            let runner = MockRunner::new(vec![Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: stdout.to_string(),
                stderr: String::new(),
            })]);

            let err = ensure_ipset_exists(&runner, &test_spec(IpsetFamily::Inet))
                .expect_err("incompatible set");
            assert!(matches!(err, IpsetError::IncompatibleSet { .. }));
            assert_eq!(runner.invocations().len(), 1);
        }
    }

    #[test]
    fn ensure_existing_ipset_rejects_malformed_inspection_output() {
        for fields in [
            "Header: hashsize 1024",
            "Type: hash:net\nHeader: hashsize 1024",
            "Type: hash:net\nHeader: family",
            "Type: hash:net\nHeader: family inet family",
            "Type: hash:net\nHeader: family inet family inet",
            "Type: hash:net\nHeader: family inet family inet6",
        ] {
            let runner = MockRunner::new(vec![Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: format!("Name: kidobo\n{fields}\n"),
                stderr: String::new(),
            })]);
            let err = ensure_ipset_exists(&runner, &test_spec(IpsetFamily::Inet))
                .expect_err("malformed inspection");
            assert!(
                matches!(err, IpsetError::MalformedInspection { .. }),
                "{fields}"
            );
            assert_eq!(runner.invocations().len(), 1);
        }
    }

    #[test]
    fn ensure_missing_ipset_creates_it() {
        let runner = MockRunner::new(vec![
            Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                stdout: String::new(),
                stderr: "The set with the given name does not exist".to_string(),
            }),
            Ok(ok(0)),
        ]);

        let spec = IpsetSetSpec {
            set_name: "kidobo-v6".to_string(),
            set_type: "hash:net".to_string(),
            family: IpsetFamily::Inet6,
            hashsize: 65_536,
            maxelem: 500_000,
            timeout: 90,
        };
        ensure_ipset_exists(&runner, &spec).expect("created");
        let invocations = runner.invocations();
        assert_eq!(
            invocations,
            vec![
                (
                    "ipset".to_string(),
                    vec![
                        "list".to_string(),
                        "kidobo-v6".to_string(),
                        "-terse".to_string()
                    ]
                ),
                (
                    "ipset".to_string(),
                    vec![
                        "create".to_string(),
                        "kidobo-v6".to_string(),
                        "hash:net".to_string(),
                        "family".to_string(),
                        "inet6".to_string(),
                        "hashsize".to_string(),
                        "65536".to_string(),
                        "maxelem".to_string(),
                        "500000".to_string(),
                        "timeout".to_string(),
                        "90".to_string(),
                        "-exist".to_string(),
                    ]
                ),
            ]
        );
    }

    #[test]
    fn atomic_replace_does_not_touch_a_colliding_temporary_set() {
        let runner = MockRunner::new(vec![
            Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                stdout: String::new(),
                stderr: "set already exists".to_string(),
            }),
            Ok(ok(0)),
            Ok(ok(0)),
        ]);

        let result =
            atomic_replace_ipset_values(&runner, &test_spec(IpsetFamily::Inet), &["10.0.0.0/24"]);
        assert!(matches!(result, Err(IpsetError::CommandFailed { .. })));
        let invocations = runner.invocations();
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1[0], "create");
        assert!(!invocations[0].1.iter().any(|arg| arg == "-exist"));
        assert_eq!(runner.restore_scripts(), Vec::<String>::new());
    }

    #[test]
    fn atomic_replace_runs_restore_swap_and_destroy_paths() {
        let runner = MockRunner::new(vec![
            Ok(ok(0)), // exclusive temporary set create
            Ok(ok(0)), // restore
            Ok(ok(0)), // final destroy
        ]);

        let spec = IpsetSetSpec {
            set_name: "kidobo".to_string(),
            set_type: "hash:net".to_string(),
            family: IpsetFamily::Inet,
            hashsize: 65536,
            maxelem: 500_000,
            timeout: 0,
        };

        atomic_replace_ipset_values(
            &runner,
            &spec,
            &["198.51.100.7/32".to_string(), "10.0.0.0/24".to_string()],
        )
        .expect("atomic replace");

        let invocations = runner.invocations();
        assert_eq!(invocations.len(), 3);
        assert_eq!(invocations[0].0, "ipset");
        assert_eq!(invocations[0].1[0], "create");
        let temp_name = &invocations[0].1[1];
        assert!(temp_name.starts_with("kidobo-"));
        assert_eq!(temp_name.len(), 15);
        assert_eq!(
            &invocations[0].1[2..],
            [
                "hash:net", "family", "inet", "hashsize", "65536", "maxelem", "500000", "timeout",
                "0"
            ]
        );
        assert_eq!(invocations[1].1[0], "restore");
        assert_eq!(invocations[1].1[1], "-file");
        assert_eq!(invocations[2].1, vec!["destroy", temp_name]);
        assert!(
            invocations
                .iter()
                .all(|(_, args)| args.first().map(String::as_str) != Some("add")),
            "atomic replace must use ipset restore script, not incremental ipset add commands"
        );

        let scripts = runner.restore_scripts();
        assert_eq!(scripts.len(), 1);
        assert_eq!(
            scripts[0],
            format!(
                "add {temp_name} 10.0.0.0/24\n\
                 add {temp_name} 198.51.100.7/32\n\
                 swap {temp_name} kidobo\n"
            )
        );
        assert!(
            runner
                .restore_script_paths()
                .iter()
                .all(|path| !path.exists())
        );
    }

    #[test]
    fn temporary_cleanup_failure_preserves_the_swap_result() {
        let failure = |message: &str| {
            Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                stdout: String::new(),
                stderr: message.to_owned(),
            })
        };
        for swapped in [true, false] {
            let runner = MockRunner::new(vec![
                Ok(ok(0)),
                if swapped {
                    Ok(ok(0))
                } else {
                    failure("swap failed")
                },
                failure("busy"),
            ]);
            let result = atomic_replace_ipset_values(
                &runner,
                &test_spec(IpsetFamily::Inet),
                &["192.0.2.0/24"],
            );
            if swapped {
                result.expect("cleanup is best effort");
            } else {
                assert!(
                    result
                        .expect_err("swap failed")
                        .to_string()
                        .contains("swap failed")
                );
            }
            let invocations = runner.invocations();
            assert_eq!(invocations[2].1, ["destroy", &invocations[0].1[1]]);
        }
    }

    #[test]
    fn atomic_replace_attempts_final_destroy_after_restore_failure() {
        let runner = MockRunner::new(vec![
            Ok(ok(0)), // exclusive temporary set create
            Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                stdout: String::new(),
                stderr: "restore failed".to_string(),
            }),
            Ok(ok(0)), // final destroy still attempted
        ]);

        let spec = IpsetSetSpec {
            set_name: "kidobo".to_string(),
            set_type: "hash:net".to_string(),
            family: IpsetFamily::Inet,
            hashsize: 65536,
            maxelem: 500_000,
            timeout: 0,
        };

        let err = atomic_replace_ipset_values(&runner, &spec, &["10.0.0.0/24".to_string()])
            .expect_err("must fail");
        assert!(matches!(err, IpsetError::CommandFailed { .. }));

        let invocations = runner.invocations();
        assert_eq!(invocations.len(), 3);
        assert_eq!(invocations[2].1[0], "destroy");
        assert!(
            runner
                .restore_script_paths()
                .iter()
                .all(|path| !path.exists())
        );
    }

    #[test]
    fn create_restore_script_file_uses_restrictive_permissions() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let (file, path) = super::create_restore_script_file().expect("create temp script");
            drop(file);

            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            fs::remove_file(path).expect("cleanup");
        }
    }
}
