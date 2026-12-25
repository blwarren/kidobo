//! Production iptables and nftables implementations of the sync enforcement port.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;

use kidobo_app::AppError;
use kidobo_app::paths::PathResolutionInput;
use kidobo_app::source::Notice;
use kidobo_app::sync::{EnforcementBackend, EnforcementPlan, ManagedSetSpec};
use kidobo_core::AddressFamily;
use kidobo_core::config::{FirewallAction, FirewallBackend, IPSET_NAME_MAX_LEN};
use kidobo_core::network::CanonicalCidr;

use crate::command_runner::{
    CommandResult, CommandRunnerError, SudoCommandRunner, SystemCommandExecutor,
};
use crate::ipset::{
    IpsetCommandRunner, IpsetSetSpec, atomic_replace_ipset_values, create_missing_for_switch,
    destroy_managed_ipset, ensure_ipset_exists,
};
use crate::iptables::{
    ChainAction, FirewallFamily, cleanup_firewall_wiring, ensure_firewall_artifacts_for_families,
    ensure_firewall_wiring_for_families, verify_activated_wiring,
};
use crate::{firewall_migration, nftables};

/// Firewall enforcement using injected command runners.
pub struct CommandEnforcementBackend<R> {
    runner: R,
    input: Option<PathResolutionInput>,
    ipv4: RefCell<Option<nftables::PreparedBatch>>,
    ipv6: RefCell<Option<nftables::PreparedBatch>>,
    switching: Cell<bool>,
}

impl<R> CommandEnforcementBackend<R> {
    #[must_use]
    /// Creates an enforcement backend around the supplied runner.
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            input: None,
            ipv4: RefCell::new(None),
            ipv6: RefCell::new(None),
            switching: Cell::new(false),
        }
    }

    /// Supplies the runtime context used for namespace-scoped backend transitions.
    #[must_use]
    pub fn with_input(mut self, input: &PathResolutionInput) -> Self {
        self.input = Some(input.clone());
        self
    }
}

impl<R: IpsetCommandRunner> CommandEnforcementBackend<R> {
    fn nft(&self, args: &[&OsStr]) -> Result<CommandResult, CommandRunnerError> {
        self.runner.run_os("nft", args)
    }
}

impl Default for CommandEnforcementBackend<SudoCommandRunner<SystemCommandExecutor>> {
    fn default() -> Self {
        Self::new(SudoCommandRunner::default())
    }
}

/// Production enforcement backend using noninteractive bounded sudo commands.
pub type SystemEnforcementBackend =
    CommandEnforcementBackend<SudoCommandRunner<SystemCommandExecutor>>;

impl<R> EnforcementBackend for CommandEnforcementBackend<R>
where
    R: IpsetCommandRunner + crate::iptables::FirewallCommandRunner,
{
    fn ensure_artifacts(&self, plan: &EnforcementPlan) -> Result<(), AppError> {
        if plan.backend == FirewallBackend::Nftables {
            return Ok(());
        }
        if let Some(input) = &self.input {
            let switching = firewall_migration::prepare(&self.runner, input, plan)
                .map_err(map_migration_error)?;
            self.switching.set(switching);
            if switching {
                // Do not create destination artifacts before source and capacity validation.
                return Ok(());
            }
        }
        ensure_ipset_exists(&self.runner, &to_ipset_spec(&plan.ipv4)).map_err(map_ipset_error)?;
        if plan.enable_ipv6 {
            ensure_ipset_exists(&self.runner, &to_ipset_spec(&plan.ipv6))
                .map_err(map_ipset_error)?;
        }
        ensure_firewall_artifacts_for_families(&self.runner, plan.enable_ipv6)
            .map_err(map_firewall_error)
    }

    fn preflight(
        &self,
        plan: &EnforcementPlan,
        ipv4: &[CanonicalCidr],
        ipv6: &[CanonicalCidr],
    ) -> Result<(), AppError> {
        if plan.backend != FirewallBackend::Nftables {
            if let Some(input) = &self.input
                && self.switching.get()
            {
                for spec in
                    std::iter::once(&plan.ipv4).chain(plan.enable_ipv6.then_some(&plan.ipv6))
                {
                    if create_missing_for_switch(&self.runner, &to_ipset_spec(spec))
                        .map_err(map_ipset_error)?
                    {
                        firewall_migration::record_created_set(&self.runner, input, spec)
                            .map_err(map_migration_error)?;
                    }
                }
                ensure_firewall_artifacts_for_families(&self.runner, plan.enable_ipv6)
                    .map_err(map_firewall_error)?;
            }
            return Ok(());
        }
        let input = self
            .input
            .as_ref()
            .ok_or_else(|| map_migration_error("missing nftables runtime context".to_owned()))?;
        let first = if plan.enable_ipv6 {
            Some(
                nftables::prepare(|args| self.nft(args), &plan.ipv6, plan.chain_action, ipv6)
                    .map_err(map_native_error)?,
            )
        } else {
            None
        };
        let second = nftables::prepare(|args| self.nft(args), &plan.ipv4, plan.chain_action, ipv4)
            .map_err(map_native_error)?;
        *self.ipv6.borrow_mut() = first;
        *self.ipv4.borrow_mut() = Some(second);
        let switching =
            firewall_migration::prepare(&self.runner, input, plan).map_err(map_migration_error)?;
        self.switching.set(switching);
        Ok(())
    }

    fn replace_set(
        &self,
        plan: &EnforcementPlan,
        spec: &ManagedSetSpec,
        entries: &[CanonicalCidr],
    ) -> Result<(), AppError> {
        if plan.backend == FirewallBackend::Nftables {
            let batch = match spec.family {
                AddressFamily::Ipv4 => self.ipv4.take(),
                AddressFamily::Ipv6 => self.ipv6.take(),
            }
            .ok_or_else(|| {
                map_migration_error("missing prepared nftables transaction".to_owned())
            })?;
            return batch.apply(|args| self.nft(args)).map_err(map_native_error);
        }
        atomic_replace_ipset_values(&self.runner, &to_ipset_spec(spec), entries)
            .map_err(map_ipset_error)
    }

    fn activate(&self, plan: &EnforcementPlan) -> Result<(), AppError> {
        if plan.backend == FirewallBackend::Iptables {
            ensure_firewall_wiring_for_families(
                &self.runner,
                &plan.ipv4.set_name,
                &plan.ipv6.set_name,
                plan.enable_ipv6,
                to_chain_action(plan.chain_action),
            )
            .map_err(map_firewall_error)?;
        }
        if let Some(input) = &self.input
            && self.switching.get()
        {
            for spec in std::iter::once(&plan.ipv4).chain(plan.enable_ipv6.then_some(&plan.ipv6)) {
                match plan.backend {
                    FirewallBackend::Nftables => {
                        nftables::verify(|args| self.nft(args), spec, plan.chain_action)
                            .map_err(map_native_error)?;
                    }
                    FirewallBackend::Iptables => {
                        let family = match spec.family {
                            AddressFamily::Ipv4 => FirewallFamily::Ipv4,
                            AddressFamily::Ipv6 => FirewallFamily::Ipv6,
                        };
                        verify_activated_wiring(
                            &self.runner,
                            family,
                            &spec.set_name,
                            to_chain_action(plan.chain_action),
                        )
                        .map_err(map_firewall_error)?;
                    }
                }
            }
            firewall_migration::finish_switch(&self.runner, input, plan).map_err(|err| {
                map_migration_error(format!("backend switch cleanup incomplete: {err}"))
            })?;
        }
        Ok(())
    }

    fn cleanup_disabled_ipv6(&self, plan: &EnforcementPlan) -> Vec<Notice> {
        if plan.backend == FirewallBackend::Nftables {
            return nftables::remove(|args| self.nft(args), AddressFamily::Ipv6)
                .err()
                .map(|error| {
                    Notice::warning(format!(
                        "disabled IPv6 firewall cleanup failed softly: {error}"
                    ))
                })
                .into_iter()
                .collect();
        }
        let mut notices = Vec::new();
        if let Some(input) = &self.input {
            match firewall_migration::cleanup_disabled_variants(&self.runner, input, plan) {
                Ok(true) => return notices,
                Ok(false) => {}
                Err(error) => {
                    return vec![Notice::warning(format!(
                        "disabled IPv6 firewall cleanup failed softly: {error}"
                    ))];
                }
            }
        } else if let Err(error) = cleanup_firewall_wiring(&self.runner, FirewallFamily::Ipv6) {
            notices.push(Notice::warning(format!(
                "disabled IPv6 firewall cleanup failed softly; retained the configured IPv6 set: {error}"
            )));
            return notices;
        }

        // Disabled IPv6 permits an overlong derived name, which cannot exist in ipset.
        if plan.ipv6.set_name.len() > IPSET_NAME_MAX_LEN {
            return notices;
        }

        if plan.ipv6.set_name == plan.ipv4.set_name {
            notices.push(Notice::warning(
                "disabled IPv6 ipset cleanup skipped because its name matches the IPv4 set",
            ));
            return notices;
        }

        let spec = &plan.ipv6;
        if let Err(error) =
            destroy_managed_ipset(&self.runner, &spec.set_name, &spec.set_type, spec.family)
        {
            notices.push(Notice::warning(format!(
                "disabled IPv6 ipset cleanup failed softly for {}: {error}",
                spec.set_name
            )));
        }
        notices
    }
}

fn to_ipset_spec(spec: &ManagedSetSpec) -> IpsetSetSpec {
    IpsetSetSpec {
        set_name: spec.set_name.clone(),
        set_type: spec.set_type.clone(),
        family: spec.family.into(),
        hashsize: spec.hashsize,
        maxelem: spec.maxelem,
        timeout: spec.timeout,
    }
}

fn to_chain_action(action: FirewallAction) -> ChainAction {
    match action {
        FirewallAction::Drop => ChainAction::Drop,
        FirewallAction::Reject => ChainAction::Reject,
    }
}

fn map_ipset_error(error: crate::ipset::IpsetError) -> AppError {
    AppError::Ipset {
        source: Box::new(error),
    }
}

fn map_firewall_error(error: crate::iptables::FirewallError) -> AppError {
    AppError::Firewall {
        source: Box::new(error),
    }
}

fn map_native_error(error: nftables::NftError) -> AppError {
    AppError::Firewall {
        source: Box::new(error),
    }
}

fn map_migration_error(error: String) -> AppError {
    AppError::Firewall {
        source: Box::new(std::io::Error::other(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use kidobo_app::sync::{EnforcementBackend, EnforcementPlan, ManagedSetSpec};
    use kidobo_core::AddressFamily;
    use kidobo_core::config::{FirewallAction, FirewallBackend};

    use super::CommandEnforcementBackend;
    use crate::command_runner::{CommandResult, CommandRunnerError, ProcessStatus};
    use crate::ipset::IpsetCommandRunner;
    use crate::iptables::FirewallCommandRunner;

    struct Runner(RefCell<Vec<(String, Vec<String>)>>);

    impl Runner {
        fn run(&self, command: &str, args: &[&str]) -> CommandResult {
            self.0.borrow_mut().push((
                command.to_string(),
                args.iter().map(|value| (*value).to_string()).collect(),
            ));
            let effective = if args.starts_with(&["-w", "5"]) {
                &args[2..]
            } else {
                args
            };
            if let ["list", name, "-terse"] = effective {
                CommandResult {
                    status: ProcessStatus::Exited(0),
                    stdout: format!("Name: {name}\nType: hash:net\nHeader: family inet6\n"),
                    stderr: String::new(),
                }
            } else if effective.starts_with(&["-D", "INPUT"]) {
                CommandResult {
                    status: ProcessStatus::Exited(1),
                    stdout: String::new(),
                    stderr: "Bad rule (does a matching rule exist in that chain?).".to_string(),
                }
            } else {
                CommandResult {
                    status: ProcessStatus::Exited(0),
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        }
    }

    impl IpsetCommandRunner for Runner {
        fn run_os(
            &self,
            command: &str,
            args: &[&std::ffi::OsStr],
        ) -> Result<CommandResult, CommandRunnerError> {
            let args = args
                .iter()
                .map(|arg| arg.to_str().expect("text fixture argument"))
                .collect::<Vec<_>>();
            let args = args.as_slice();
            Ok(self.run(command, args))
        }
    }

    impl FirewallCommandRunner for Runner {
        fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
            Ok(self.run(command, args))
        }
    }

    fn set(family: AddressFamily, name: &str) -> ManagedSetSpec {
        ManagedSetSpec {
            family,
            set_name: name.to_string(),
            set_type: "hash:net".to_string(),
            hashsize: 1024,
            maxelem: 100,
            timeout: 0,
        }
    }

    struct CleanupRunner {
        recording: Runner,
        result: RefCell<Option<Result<CommandResult, CommandRunnerError>>>,
        fail_firewall: bool,
    }

    impl IpsetCommandRunner for CleanupRunner {
        fn run_os(
            &self,
            command: &str,
            args: &[&std::ffi::OsStr],
        ) -> Result<CommandResult, CommandRunnerError> {
            let args = args
                .iter()
                .map(|arg| arg.to_str().expect("text fixture argument"))
                .collect::<Vec<_>>();
            let args = args.as_slice();
            let recorded = self.recording.run(command, args);
            if args.starts_with(&["list"]) {
                return Ok(recorded);
            }
            self.result
                .borrow_mut()
                .take()
                .expect("one ipset cleanup command")
        }
    }

    impl FirewallCommandRunner for CleanupRunner {
        fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
            let result = self.recording.run(command, args);
            if self.fail_firewall {
                Err(CommandRunnerError::Spawn {
                    command: command.to_string(),
                    source: std::io::Error::other("firewall unavailable"),
                })
            } else {
                Ok(result)
            }
        }
    }

    #[test]
    fn disabled_ipv6_cleanup_reports_unsuccessful_destroy_and_preserves_set_on_firewall_error() {
        let output = |status, stderr: &str| {
            Ok(CommandResult {
                status,
                stdout: String::new(),
                stderr: stderr.to_string(),
            })
        };
        for fail_firewall in [false, true] {
            let cases = [
                (output(ProcessStatus::Exited(0), ""), None),
                (
                    output(ProcessStatus::Exited(1), "The set does not exist"),
                    None,
                ),
                (
                    output(ProcessStatus::Exited(1), "Set is in use"),
                    Some("Set is in use"),
                ),
                (output(ProcessStatus::Exited(2), ""), Some("no stderr")),
                (
                    output(ProcessStatus::Exited(2), "does not exist"),
                    Some("does not exist"),
                ),
                #[cfg(unix)]
                (output(ProcessStatus::Signaled(9), ""), Some("no stderr")),
                (
                    Err(CommandRunnerError::Spawn {
                        command: "ipset".to_string(),
                        source: std::io::Error::other("unavailable"),
                    }),
                    Some("unavailable"),
                ),
            ];
            for (result, diagnostic) in cases {
                let status = result.as_ref().ok().map(|result| result.status);
                let backend = CommandEnforcementBackend::new(CleanupRunner {
                    recording: Runner(RefCell::new(Vec::new())),
                    result: RefCell::new(Some(result)),
                    fail_firewall,
                });
                let notices = backend.cleanup_disabled_ipv6(&EnforcementPlan {
                    backend: FirewallBackend::Iptables,
                    ipv4: set(AddressFamily::Ipv4, "kidobo"),
                    ipv6: set(AddressFamily::Ipv6, "kidobo-v6"),
                    enable_ipv6: false,
                    chain_action: FirewallAction::Drop,
                });
                if fail_firewall {
                    assert_eq!(notices.len(), 1);
                    assert!(
                        notices[0]
                            .message
                            .contains("retained the configured IPv6 set")
                    );
                    assert!(backend.runner.result.borrow().is_some());
                    continue;
                }
                assert_eq!(notices.len(), usize::from(diagnostic.is_some()));
                assert!(
                    notices
                        .iter()
                        .all(|notice| notice.level == kidobo_app::source::NoticeLevel::Warning)
                );
                if let Some(diagnostic) = diagnostic {
                    let notice = notices.last().expect("ipset warning");
                    assert!(
                        notice
                            .message
                            .contains("disabled IPv6 ipset cleanup failed softly for kidobo-v6")
                    );
                    assert!(notice.message.contains(diagnostic), "{}", notice.message);
                    if let Some(status) = status {
                        assert!(
                            notice.message.contains(&format!("{status:?}")),
                            "{}",
                            notice.message
                        );
                    }
                }
                let calls = backend.runner.recording.0.borrow();
                assert_eq!(
                    calls.last(),
                    Some(&(
                        "ipset".to_string(),
                        vec!["destroy".to_string(), "kidobo-v6".to_string()]
                    ))
                );
            }
        }
    }

    #[test]
    fn disabled_ipv6_cleanup_never_destroys_shared_ipv4_set_name() {
        let backend = CommandEnforcementBackend::new(Runner(RefCell::new(Vec::new())));
        let notices = backend.cleanup_disabled_ipv6(&EnforcementPlan {
            backend: FirewallBackend::Iptables,
            ipv4: set(AddressFamily::Ipv4, "shared"),
            ipv6: set(AddressFamily::Ipv6, "shared"),
            enable_ipv6: false,
            chain_action: FirewallAction::Drop,
        });

        assert!(
            notices
                .iter()
                .any(|notice| notice.message.contains("name matches"))
        );
        assert!(
            backend
                .runner
                .0
                .borrow()
                .iter()
                .all(|(command, _)| command != "ipset")
        );
    }

    #[test]
    fn disabled_ipv6_cleanup_destroys_only_possible_set_names() {
        for (name_length, explicit_v6, expected_v6) in [
            (28, None, Some(format!("{}-v6", "a".repeat(28)))),
            (29, None, None),
            (31, None, None),
            (31, Some("custom-v6"), Some("custom-v6".to_string())),
        ] {
            let name = "a".repeat(name_length);
            let extra =
                explicit_v6.map_or_else(String::new, |name| format!("set_name_v6 = '{name}'\n"));
            let config = kidobo_core::config::Config::from_toml_str(&format!(
                "[ipset]\nset_name = '{name}'\nenable_ipv6 = false\n{extra}"
            ))
            .expect("valid IPv4-only configuration");
            let backend = CommandEnforcementBackend::new(Runner(RefCell::new(Vec::new())));
            let notices = backend.cleanup_disabled_ipv6(&EnforcementPlan::from_config(&config));
            assert_eq!(notices, Vec::<kidobo_app::source::Notice>::new());
            let calls = backend.runner.0.borrow();
            assert!(calls.iter().any(|(command, args)| {
                command == "ip6tables" && args == &["-w", "5", "-F", "kidobo-input"]
            }));
            let ipset_calls = calls
                .iter()
                .filter(|(command, _)| command == "ipset")
                .map(|(_, args)| args.clone())
                .collect::<Vec<_>>();
            let expected = expected_v6.map_or_default(|name| {
                vec![
                    vec!["list".to_string(), name.clone(), "-terse".to_string()],
                    vec!["destroy".to_string(), name],
                ]
            });
            assert_eq!(ipset_calls, expected);
        }
    }
}
