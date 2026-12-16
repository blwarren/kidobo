//! Fail-closed iptables adapter.

use thiserror::Error;

use crate::command_common::{display_command, ensure_command_succeeded};
use crate::command_runner::{
    CommandExecutor, CommandResult, CommandRunnerError, ProcessStatus, SudoCommandRunner,
};

/// Stable Kidobo-owned enforcement chain name.
pub const KIDOBO_CHAIN_NAME: &str = "kidobo-input";
pub(crate) const KIDOBO_STAGING_CHAIN_NAME: &str = "kidobo-input-stage";
const XTABLES_LOCK_WAIT_SECS: &str = "5";
const REPLY_EXEMPTION_ARGS: &[&str] = &[
    "-m",
    "conntrack",
    "--ctstate",
    "RELATED,ESTABLISHED",
    "--ctdir",
    "REPLY",
    "-j",
    "RETURN",
];

/// Firewall verdict used by the Kidobo-owned chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainAction {
    /// Silently discard matching packets.
    Drop,
    /// Reject matching packets.
    Reject,
}

impl ChainAction {
    fn as_target(self) -> &'static str {
        match self {
            Self::Drop => "DROP",
            Self::Reject => "REJECT",
        }
    }
}

/// Firewall command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallFamily {
    /// IPv4 through `iptables`.
    Ipv4,
    /// IPv6 through `ip6tables`.
    Ipv6,
}

impl FirewallFamily {
    pub(crate) fn binary(self) -> &'static str {
        match self {
            Self::Ipv4 => "iptables",
            Self::Ipv6 => "ip6tables",
        }
    }
}

/// Failure while inspecting, activating, normalizing, or cleaning firewall wiring.
#[derive(Debug, Error)]
pub enum FirewallError {
    /// Bounded command execution failed.
    #[error("firewall command execution failed: {source}")]
    CommandExecution {
        /// Underlying command-runner failure.
        #[from]
        source: CommandRunnerError,
    },

    /// A firewall command returned an unsuccessful status.
    #[error("firewall command failed `{command}` with status {status:?}: {stderr}")]
    CommandFailed {
        /// Rendered command.
        command: String,
        /// Process termination state.
        status: ProcessStatus,
        /// Bounded standard error.
        stderr: String,
    },

    /// Final INPUT wiring violated the exact one-stable-jump invariant.
    #[error(
        "firewall INPUT wiring validation failed for {family:?}: stable={stable_positions:?}, staging={staging_positions:?}, staging_chain_present={staging_chain_present}"
    )]
    UnexpectedInputWiring {
        /// Affected firewall family.
        family: FirewallFamily,
        /// One-based INPUT positions jumping to the stable chain.
        stable_positions: Vec<usize>,
        /// One-based INPUT positions jumping to the transient staging chain.
        staging_positions: Vec<usize>,
        /// Whether the transient staging chain still exists.
        staging_chain_present: bool,
    },

    /// A rule outside Kidobo's supported wiring refers to a managed chain.
    #[error(
        "unsupported firewall reference for {family:?}: {rule:?}; remove or relocate the reference before changing Kidobo enforcement"
    )]
    UnsupportedManagedReference {
        /// Affected firewall family.
        family: FirewallFamily,
        /// Rule listing entry containing the foreign reference.
        rule: String,
    },

    /// A rule could not be parsed well enough to verify ownership.
    #[error("could not parse firewall rule listing for {family:?}: {rule:?}")]
    InvalidRuleListing {
        /// Affected firewall family.
        family: FirewallFamily,
        /// Unrecognized rule listing entry.
        rule: String,
    },
}

/// Command boundary used by fail-closed firewall operations.
pub trait FirewallCommandRunner {
    /// Runs one bounded iptables-family command.
    ///
    /// # Errors
    ///
    /// Returns [`CommandRunnerError`] when command execution fails.
    fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError>;
}

impl<E: CommandExecutor> FirewallCommandRunner for SudoCommandRunner<E> {
    fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
        SudoCommandRunner::run(self, command, args)
    }
}

/// Checks whether a named chain exists for one address family.
///
/// # Errors
///
/// Returns [`FirewallError`] when the inspection command cannot execute or fails for a reason
/// other than a missing chain.
pub fn chain_exists(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    chain_name: &str,
) -> Result<bool, FirewallError> {
    let binary = family.binary();
    let args = with_lock_wait(&["-S", chain_name]);
    let result = runner.run(binary, &args)?;
    if result.status.success() {
        return Ok(true);
    }

    if is_missing_chain_result(&result) {
        return Ok(false);
    }

    // Older iptables-nft versions use this diagnostic for both absent and genuinely
    // incompatible chains. Only a successful full listing can establish absence.
    if is_ambiguous_chain_result(&result, binary, chain_name) {
        let listing = run_checked(runner, binary, &["-S"])?;
        let declared = listing.stdout.lines().any(|line| {
            let mut fields = line.split_whitespace();
            matches!(fields.next(), Some("-N" | "-P")) && fields.next() == Some(chain_name)
        });
        if !declared {
            return Ok(false);
        }
    }

    Err(FirewallError::CommandFailed {
        command: display_command(binary, &args),
        status: result.status,
        stderr: result.stderr,
    })
}

/// Establishes and normalizes fail-closed wiring for one family.
///
/// # Errors
///
/// Returns [`FirewallError`] when the chain, set-match action, or position-one input jump cannot be
/// established or normalized.
pub fn ensure_firewall_wiring(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    set_name: &str,
    chain_action: ChainAction,
) -> Result<(), FirewallError> {
    verify_managed_references(runner, family)?;
    ensure_chain_exists(runner, family, KIDOBO_CHAIN_NAME)?;
    replace_chain_rule_fail_closed(runner, family, set_name, chain_action)?;
    normalize_input_jump_fail_closed(runner, family, KIDOBO_CHAIN_NAME)?;
    Ok(())
}

/// Establishes IPv4 and optionally IPv6 managed firewall wiring.
///
/// # Errors
///
/// Returns the first [`FirewallError`] encountered while wiring an enabled family.
pub fn ensure_firewall_wiring_for_families(
    runner: &dyn FirewallCommandRunner,
    set_name_v4: &str,
    set_name_v6: &str,
    enable_ipv6: bool,
    chain_action: ChainAction,
) -> Result<(), FirewallError> {
    ensure_firewall_wiring(runner, FirewallFamily::Ipv4, set_name_v4, chain_action)?;

    if enable_ipv6 {
        ensure_firewall_wiring(runner, FirewallFamily::Ipv6, set_name_v6, chain_action)?;
    }

    Ok(())
}

/// Ensures managed chains exist without activating new input jumps.
///
/// # Errors
///
/// Returns the first [`FirewallError`] encountered while preparing an enabled family.
pub fn ensure_firewall_artifacts_for_families(
    runner: &dyn FirewallCommandRunner,
    enable_ipv6: bool,
) -> Result<(), FirewallError> {
    verify_managed_references(runner, FirewallFamily::Ipv4)?;
    if enable_ipv6 {
        verify_managed_references(runner, FirewallFamily::Ipv6)?;
    }
    ensure_chain_exists(runner, FirewallFamily::Ipv4, KIDOBO_CHAIN_NAME)?;
    if enable_ipv6 {
        ensure_chain_exists(runner, FirewallFamily::Ipv6, KIDOBO_CHAIN_NAME)?;
    }
    Ok(())
}

/// Removes every managed input jump, then flushes and deletes the managed chain.
///
/// # Errors
///
/// Returns [`FirewallError`] when any required cleanup command fails for a reason other than an
/// already-missing rule or chain.
pub fn cleanup_firewall_wiring(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
) -> Result<(), FirewallError> {
    verify_managed_references(runner, family)?;
    let staging_jump_result =
        remove_all_input_jumps_for_chain(runner, family, KIDOBO_STAGING_CHAIN_NAME);
    let stable_jump_result = remove_all_input_jumps_for_chain(runner, family, KIDOBO_CHAIN_NAME);
    staging_jump_result?;
    stable_jump_result?;
    let staging_flush_result = run_checked_allow_missing_chain(
        runner,
        family.binary(),
        &["-F", KIDOBO_STAGING_CHAIN_NAME],
    );
    let staging_delete_result = run_checked_allow_missing_chain(
        runner,
        family.binary(),
        &["-X", KIDOBO_STAGING_CHAIN_NAME],
    );
    let stable_flush_result =
        run_checked_allow_missing_chain(runner, family.binary(), &["-F", KIDOBO_CHAIN_NAME]);
    let stable_delete_result =
        run_checked_allow_missing_chain(runner, family.binary(), &["-X", KIDOBO_CHAIN_NAME]);

    staging_flush_result?;
    staging_delete_result?;
    stable_flush_result?;
    stable_delete_result
}

fn ensure_chain_exists(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    chain_name: &str,
) -> Result<(), FirewallError> {
    if chain_exists(runner, family, chain_name)? {
        return Ok(());
    }

    run_checked(runner, family.binary(), &["-N", chain_name]).map(|_| ())
}

/// Repeatedly inspects and removes exact input jumps to a named chain until none remain.
///
/// # Errors
///
/// Returns [`FirewallError`] when inspection or deletion fails.
pub fn remove_all_input_jumps_for_chain(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    chain_name: &str,
) -> Result<(), FirewallError> {
    let binary = family.binary();

    loop {
        let input = run_checked(runner, binary, &["-S", "INPUT"])?;
        check_managed_references(family, &input.stdout)?;
        if exact_jump_positions(&input.stdout, chain_name).is_empty() {
            return Ok(());
        }

        let args = with_lock_wait(&["-D", "INPUT", "-j", chain_name]);
        let result = runner.run(binary, &args)?;
        if result.status.success() {
            continue;
        }

        return Err(FirewallError::CommandFailed {
            command: display_command(binary, &args),
            status: result.status,
            stderr: result.stderr,
        });
    }
}

fn normalize_input_jump_fail_closed(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    chain_name: &str,
) -> Result<(), FirewallError> {
    let binary = family.binary();
    let current = run_checked(runner, binary, &["-S"])?;
    check_managed_references(family, &current.stdout)?;
    if exact_jump_positions(&current.stdout, chain_name) == [1]
        && exact_jump_positions(&current.stdout, KIDOBO_STAGING_CHAIN_NAME).is_empty()
        && !staging_chain_present(&current.stdout)
    {
        return Ok(());
    }

    ensure_chain_exists(runner, family, KIDOBO_STAGING_CHAIN_NAME)?;
    replace_chain_jump_fail_closed(runner, family, KIDOBO_STAGING_CHAIN_NAME, chain_name)?;

    run_checked(
        runner,
        binary,
        &["-I", "INPUT", "1", "-j", KIDOBO_STAGING_CHAIN_NAME],
    )?;
    remove_all_input_jumps_for_chain(runner, family, chain_name)?;
    run_checked(runner, binary, &["-I", "INPUT", "1", "-j", chain_name])?;
    remove_all_input_jumps_for_chain(runner, family, KIDOBO_STAGING_CHAIN_NAME)?;
    run_checked_allow_missing_chain(runner, binary, &["-F", KIDOBO_STAGING_CHAIN_NAME])?;
    run_checked_allow_missing_chain(runner, binary, &["-X", KIDOBO_STAGING_CHAIN_NAME])?;

    let final_input = run_checked(runner, binary, &["-S"])?;
    check_managed_references(family, &final_input.stdout)?;
    let stable_positions = exact_jump_positions(&final_input.stdout, chain_name);
    let staging_positions = exact_jump_positions(&final_input.stdout, KIDOBO_STAGING_CHAIN_NAME);
    let staging_chain_present = staging_chain_present(&final_input.stdout);
    if stable_positions != [1] || !staging_positions.is_empty() || staging_chain_present {
        return Err(FirewallError::UnexpectedInputWiring {
            family,
            stable_positions,
            staging_positions,
            staging_chain_present,
        });
    }
    Ok(())
}

fn replace_chain_jump_fail_closed(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    chain_name: &str,
    target_chain: &str,
) -> Result<(), FirewallError> {
    let binary = family.binary();
    let current = run_checked(runner, binary, &["-S", chain_name])?;
    let old_rule_count = chain_rule_count(&current.stdout, chain_name);
    run_checked(runner, binary, &["-A", chain_name, "-j", target_chain])?;
    for _ in 0..old_rule_count {
        run_checked(runner, binary, &["-D", chain_name, "1"])?;
    }
    Ok(())
}

fn replace_chain_rule_fail_closed(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    set_name: &str,
    action: ChainAction,
) -> Result<(), FirewallError> {
    let binary = family.binary();
    let chain_name = KIDOBO_CHAIN_NAME;
    let current = run_checked(runner, binary, &["-S", chain_name])?;
    let rules = current
        .stdout
        .lines()
        .filter_map(|line| rule_body(line, chain_name))
        .collect::<Vec<_>>();
    let target = action.as_target();
    let block = ["-m", "set", "--match-set", set_name, "src", "-j", target];
    if rules.is_empty() {
        let append_exemption = [&["-A", chain_name][..], REPLY_EXEMPTION_ARGS].concat();
        run_checked(runner, binary, &append_exemption)?;
        let append_block = [&["-A", chain_name][..], &block].concat();
        return run_checked(runner, binary, &append_block).map(|_| ());
    }
    if let [exemption, existing_block] = rules.as_slice()
        && matches_reply_exemption(exemption)
        && let Some((existing_set, existing_action)) = managed_block_rule(family, existing_block)
    {
        if existing_set != set_name || existing_action != action {
            let args = [&["-R", chain_name, "2"][..], &block].concat();
            run_checked(runner, binary, &args)?;
        }
        return Ok(());
    }

    // Establish the new blocking rule first. Retain the new exemption at position one
    // throughout cleanup, including when a deletion fails.
    let append = [&["-A", chain_name][..], &block].concat();
    run_checked(runner, binary, &append)?;
    let insert = [&["-I", chain_name, "1"][..], REPLY_EXEMPTION_ARGS].concat();
    run_checked(runner, binary, &insert)?;

    // Removing from the tail keeps old terminal rules from exposing an old broad exemption.
    for position in (2..=rules.len() + 1).rev() {
        let position = position.to_string();
        run_checked(runner, binary, &["-D", chain_name, &position])?;
    }

    Ok(())
}

pub(crate) fn matches_reply_exemption(rule: &str) -> bool {
    matches!(
        rule,
        "-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN"
            | "-m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j RETURN"
    )
}

pub(crate) fn managed_block_rule(
    family: FirewallFamily,
    rule: &str,
) -> Option<(&str, ChainAction)> {
    let rule = rule.strip_prefix("-m set --match-set ")?;
    let (name, action) = rule.split_once(" src -j ")?;
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let reject = match family {
        FirewallFamily::Ipv4 => "REJECT --reject-with icmp-port-unreachable",
        FirewallFamily::Ipv6 => "REJECT --reject-with icmp6-port-unreachable",
    };
    match action {
        "DROP" => Some((name, ChainAction::Drop)),
        "REJECT" => Some((name, ChainAction::Reject)),
        _ if action == reject => Some((name, ChainAction::Reject)),
        _ => None,
    }
}

fn chain_rule_count(stdout: &str, chain_name: &str) -> usize {
    stdout
        .lines()
        .filter(|line| rule_body(line, chain_name).is_some())
        .count()
}

pub(crate) fn rule_body<'a>(line: &'a str, chain: &str) -> Option<&'a str> {
    let suffix = line.strip_prefix("-A ")?.strip_prefix(chain)?;
    if suffix.is_empty() {
        Some(suffix)
    } else {
        suffix.strip_prefix(' ')
    }
}

pub(crate) fn staging_chain_present(listing: &str) -> bool {
    listing.lines().any(|line| {
        line == "-N kidobo-input-stage" || rule_body(line, KIDOBO_STAGING_CHAIN_NAME).is_some()
    })
}

fn exact_jump_positions(stdout: &str, chain_name: &str) -> Vec<usize> {
    let expected = format!("-A INPUT -j {chain_name}");
    stdout
        .lines()
        .filter(|line| rule_body(line, "INPUT").is_some())
        .enumerate()
        .filter_map(|(idx, line)| (line.trim() == expected).then_some(idx + 1))
        .collect()
}

fn verify_managed_references(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
) -> Result<(), FirewallError> {
    let listing = run_checked(runner, family.binary(), &["-S"])?;
    check_managed_references(family, &listing.stdout)
}

pub(crate) fn check_managed_references(
    family: FirewallFamily,
    listing: &str,
) -> Result<(), FirewallError> {
    for rule in listing.lines().filter(|line| !line.is_empty()) {
        if rule.starts_with("-P ") || rule.starts_with("-N ") {
            continue;
        }
        let refers = rule
            .starts_with("-A ")
            .then(|| refers_to_managed_chain(rule))
            .flatten()
            .ok_or_else(|| FirewallError::InvalidRuleListing {
                family,
                rule: rule.to_string(),
            })?;
        if refers && !is_supported_managed_reference(rule) {
            return Err(FirewallError::UnsupportedManagedReference {
                family,
                rule: rule.to_string(),
            });
        }
    }
    Ok(())
}

pub(crate) fn verify_activated_wiring(
    runner: &dyn FirewallCommandRunner,
    family: FirewallFamily,
    set: &str,
    action: ChainAction,
) -> Result<(), FirewallError> {
    let listing = run_checked(runner, family.binary(), &["-S"])?;
    check_managed_references(family, &listing.stdout)?;
    let managed = listing
        .stdout
        .lines()
        .filter_map(|line| rule_body(line, KIDOBO_CHAIN_NAME))
        .collect::<Vec<_>>();
    if let [reply, block] = managed.as_slice()
        && matches_reply_exemption(reply)
        && managed_block_rule(family, block) == Some((set, action))
        && exact_jump_positions(&listing.stdout, KIDOBO_CHAIN_NAME) == [1]
        && !staging_chain_present(&listing.stdout)
    {
        return Ok(());
    }
    Err(FirewallError::InvalidRuleListing {
        family,
        rule: "could not verify new Kidobo input wiring for backend handoff".to_owned(),
    })
}

pub(crate) fn is_supported_managed_reference(rule: &str) -> bool {
    matches!(
        rule,
        "-A INPUT -j kidobo-input"
            | "-A INPUT -j kidobo-input-stage"
            | "-A kidobo-input-stage -j kidobo-input"
    )
}

pub(crate) fn refers_to_managed_chain(rule: &str) -> Option<bool> {
    let tokens = rule_tokens(rule)?;
    Some(tokens.windows(2).any(|pair| {
        matches!(
            pair,
            ["-j" | "--jump" | "-g" | "--goto", target]
            if matches!(target.trim_matches(['"', '\'']), KIDOBO_CHAIN_NAME | KIDOBO_STAGING_CHAIN_NAME)
        )
    }))
}

// Rule listings quote and escape arguments such as comments. Preserve those argument
// boundaries so text that looks like a jump inside an argument cannot be a target.
fn rule_tokens(rule: &str) -> Option<Vec<&str>> {
    let mut tokens = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in rule.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            start.get_or_insert(index);
            escaped = true;
        } else if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            }
        } else if matches!(character, '"' | '\'') {
            start.get_or_insert(index);
            quote = Some(character);
        } else if character.is_ascii_whitespace() {
            if let Some(offset) = start.take() {
                tokens.push(rule.get(offset..index)?);
            }
        } else {
            start.get_or_insert(index);
        }
    }
    if escaped || quote.is_some() {
        return None;
    }
    if let Some(offset) = start {
        tokens.push(rule.get(offset..)?);
    }
    Some(tokens)
}

fn with_lock_wait<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut waited = Vec::with_capacity(args.len() + 2);
    waited.push("-w");
    waited.push(XTABLES_LOCK_WAIT_SECS);
    waited.extend_from_slice(args);
    waited
}

fn run_checked(
    runner: &dyn FirewallCommandRunner,
    command: &str,
    args: &[&str],
) -> Result<CommandResult, FirewallError> {
    let waited_args = with_lock_wait(args);
    let result = runner.run(command, &waited_args)?;
    ensure_command_succeeded(result, command, &waited_args, |rendered, status, stderr| {
        FirewallError::CommandFailed {
            command: rendered,
            status,
            stderr,
        }
    })
}

fn run_checked_allow_missing_chain(
    runner: &dyn FirewallCommandRunner,
    command: &str,
    args: &[&str],
) -> Result<(), FirewallError> {
    let waited_args = with_lock_wait(args);
    let result = runner.run(command, &waited_args)?;
    if result.status.success() || is_missing_chain_result(&result) {
        return Ok(());
    }

    Err(FirewallError::CommandFailed {
        command: display_command(command, &waited_args),
        status: result.status,
        stderr: result.stderr,
    })
}

fn is_missing_chain_result(result: &CommandResult) -> bool {
    result.status.code() == Some(1)
        && result
            .stderr
            .to_ascii_lowercase()
            .contains("no chain/target/match by that name")
}

fn is_ambiguous_chain_result(result: &CommandResult, binary: &str, chain_name: &str) -> bool {
    let prefix = format!("{binary} v");
    let suffix = format!(
        "(nf_tables): chain `{chain_name}' in table `filter' is incompatible, use 'nft' tool."
    );
    result.status.code() == Some(1)
        && result
            .stderr
            .lines()
            .any(|line| line.starts_with(&prefix) && line.ends_with(&suffix))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};

    use super::{
        ChainAction, FirewallCommandRunner, FirewallError, FirewallFamily, KIDOBO_CHAIN_NAME,
        KIDOBO_STAGING_CHAIN_NAME, chain_exists, cleanup_firewall_wiring, ensure_firewall_wiring,
        ensure_firewall_wiring_for_families, remove_all_input_jumps_for_chain,
    };
    use crate::command_runner::{CommandResult, CommandRunnerError, ProcessStatus};

    struct MockRunner {
        responses: RefCell<VecDeque<Result<CommandResult, CommandRunnerError>>>,
        invocations: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new(responses: Vec<Result<CommandResult, CommandRunnerError>>) -> Self {
            Self {
                responses: RefCell::new(VecDeque::from(responses)),
                invocations: RefCell::new(Vec::new()),
            }
        }

        fn invocations(&self) -> Vec<(String, Vec<String>)> {
            self.invocations.borrow().clone()
        }
    }

    impl FirewallCommandRunner for MockRunner {
        fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
            self.invocations.borrow_mut().push((
                command.to_string(),
                args.iter().map(|value| (*value).to_string()).collect(),
            ));
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("queued response")
        }
    }

    #[derive(Default)]
    struct FirewallTable {
        chains: BTreeMap<String, Vec<String>>,
        input_rules: Vec<String>,
    }

    #[derive(Default)]
    enum UnrelatedInjection {
        #[default]
        Disabled,
        Armed,
        Done,
    }

    // Keep shared INPUT order and owned-chain targets as state so injected failures can detect a
    // fail-open window; an invocation-only fake cannot prove that enforcement remains reachable.
    #[derive(Default)]
    struct StatefulControl {
        tables: BTreeMap<String, FirewallTable>,
        invocations: Vec<(String, Vec<String>)>,
        unrelated_injection: UnrelatedInjection,
        fail_stage_activation: bool,
        fail_command: Option<usize>,
    }

    #[derive(Default)]
    struct StatefulRunner {
        control: RefCell<StatefulControl>,
    }

    impl StatefulRunner {
        fn with_existing_wiring(stable_jump_count: usize) -> Self {
            let runner = Self::default();
            let mut control = runner.control.borrow_mut();
            let table = control.tables.entry("iptables".to_string()).or_default();
            table.chains.insert(
                KIDOBO_CHAIN_NAME.to_string(),
                vec!["-m set --match-set old-set src -j DROP".to_string()],
            );
            table.input_rules.extend(std::iter::repeat_n(
                format!("-j {KIDOBO_CHAIN_NAME}"),
                stable_jump_count,
            ));
            drop(control);
            runner
        }

        fn invocations(&self) -> Vec<(String, Vec<String>)> {
            self.control.borrow().invocations.clone()
        }

        fn input_rules(&self, binary: &str) -> Vec<String> {
            self.control
                .borrow()
                .tables
                .get(binary)
                .map_or_else(Vec::new, |table| table.input_rules.clone())
        }

        fn chain_rules(&self, binary: &str, chain_name: &str) -> Vec<String> {
            self.control
                .borrow()
                .tables
                .get(binary)
                .and_then(|table| table.chains.get(chain_name))
                .cloned()
                .expect("expected chain to exist")
        }

        fn set_inject_unrelated_on_stable_delete(&self) {
            self.control.borrow_mut().unrelated_injection = UnrelatedInjection::Armed;
        }

        fn set_fail_stage_activation(&self) {
            self.with_residual_staging_chain();
            self.control.borrow_mut().fail_stage_activation = true;
        }

        fn with_residual_staging_chain(&self) {
            self.control
                .borrow_mut()
                .tables
                .entry("iptables".to_string())
                .or_default()
                .chains
                .insert(KIDOBO_STAGING_CHAIN_NAME.to_string(), Vec::new());
        }

        fn set_fail_command(&self, command_number: usize) {
            self.control.borrow_mut().fail_command = Some(command_number);
        }

        fn enforcement_active(&self, binary: &str) -> bool {
            let control = self.control.borrow();
            let Some(table) = control.tables.get(binary) else {
                return false;
            };
            let stable_ready = table.chains.get(KIDOBO_CHAIN_NAME).is_some_and(|rules| {
                matches!(
                    chain_verdict(rules, "NEW", "ORIGINAL", true),
                    Some("DROP" | "REJECT")
                )
            });
            let stable_active = table
                .input_rules
                .iter()
                .any(|rule| rule == &format!("-j {KIDOBO_CHAIN_NAME}"));
            let staging_active = table
                .input_rules
                .iter()
                .any(|rule| rule == &format!("-j {KIDOBO_STAGING_CHAIN_NAME}"))
                && table
                    .chains
                    .get(KIDOBO_STAGING_CHAIN_NAME)
                    .is_some_and(|rules| rules == &[format!("-j {KIDOBO_CHAIN_NAME}")]);
            stable_ready && (stable_active || staging_active)
        }
    }

    impl FirewallCommandRunner for StatefulRunner {
        fn run(&self, command: &str, args: &[&str]) -> Result<CommandResult, CommandRunnerError> {
            let mut control = self.control.borrow_mut();
            control.invocations.push((
                command.to_string(),
                args.iter().map(|value| (*value).to_string()).collect(),
            ));
            if control.fail_command == Some(control.invocations.len()) {
                return Ok(command_failure("injected command failure"));
            }
            let operation = args.get(2..).expect("xtables wait prefix");
            let activates_stage =
                operation == ["-I", "INPUT", "1", "-j", KIDOBO_STAGING_CHAIN_NAME];
            if activates_stage && control.fail_stage_activation {
                return Ok(command_failure("injected stage activation failure"));
            }

            let should_inject = matches!(control.unrelated_injection, UnrelatedInjection::Armed)
                && operation == ["-D", "INPUT", "-j", KIDOBO_CHAIN_NAME];
            if should_inject {
                control
                    .tables
                    .entry(command.to_string())
                    .or_default()
                    .input_rules
                    .insert(0, "-p tcp --dport 22 -j ACCEPT".to_string());
                control.unrelated_injection = UnrelatedInjection::Done;
            }

            Ok(apply_stateful_operation(&mut control, command, operation))
        }
    }

    fn chain_verdict<'a>(
        rules: &'a [String],
        state: &str,
        direction: &str,
        member: bool,
    ) -> Option<&'a str> {
        for rule in rules {
            let tokens = rule.split_whitespace().collect::<Vec<_>>();
            if let Some(states) = tokens.windows(2).find(|pair| pair[0] == "--ctstate")
                && !states[1].split(',').any(|candidate| candidate == state)
            {
                continue;
            }
            if let Some(expected) = tokens.windows(2).find(|pair| pair[0] == "--ctdir")
                && expected[1] != direction
            {
                continue;
            }
            if tokens.contains(&"--match-set") && !member {
                continue;
            }
            return tokens
                .windows(2)
                .find(|pair| pair[0] == "-j")
                .map(|pair| pair[1]);
        }
        None
    }

    fn apply_stateful_operation(
        control: &mut StatefulControl,
        command: &str,
        operation: &[&str],
    ) -> CommandResult {
        let table = control.tables.entry(command.to_string()).or_default();
        match operation {
            ["-S"] => {
                use std::fmt::Write as _;

                let mut listing = String::from("-P INPUT ACCEPT\n");
                listing.push_str(&render_rules("INPUT", &table.input_rules));
                for (chain, rules) in &table.chains {
                    writeln!(listing, "-N {chain}").expect("render chain declaration");
                    listing.push_str(&render_rules(chain, rules));
                }
                listed_rules(&listing)
            }
            ["-S", "INPUT"] => CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: render_rules("INPUT", &table.input_rules),
                stderr: String::new(),
            },
            ["-S", chain_name] => {
                table
                    .chains
                    .get(*chain_name)
                    .map_or_else(missing_chain, |rules| CommandResult {
                        status: ProcessStatus::Exited(0),
                        stdout: render_rules(chain_name, rules),
                        stderr: String::new(),
                    })
            }
            ["-N", chain_name] => {
                table.chains.entry((*chain_name).to_string()).or_default();
                ok(0)
            }
            ["-A", chain_name, rule @ ..] => {
                table
                    .chains
                    .entry((*chain_name).to_string())
                    .or_default()
                    .push(rule.join(" "));
                ok(0)
            }
            ["-I", "INPUT", "1", "-j", chain_name] => {
                table.input_rules.insert(0, format!("-j {chain_name}"));
                ok(0)
            }
            ["-I", chain_name, "1", rule @ ..] => {
                table
                    .chains
                    .get_mut(*chain_name)
                    .expect("insert into chain")
                    .insert(0, rule.join(" "));
                ok(0)
            }
            ["-R", chain_name, "2", rule @ ..] => {
                table.chains.get_mut(*chain_name).expect("replace in chain")[1] = rule.join(" ");
                ok(0)
            }
            ["-D", "INPUT", "-j", chain_name] => {
                if !table.chains.contains_key(*chain_name) {
                    return missing_target_chain(chain_name);
                }
                let expected = format!("-j {chain_name}");
                table
                    .input_rules
                    .iter()
                    .position(|rule| rule == &expected)
                    .map_or_else(missing_rule, |position| {
                        table.input_rules.remove(position);
                        ok(0)
                    })
            }
            ["-D", chain_name, position] => {
                let index = position.parse::<usize>().expect("valid rule position") - 1;
                table
                    .chains
                    .get_mut(*chain_name)
                    .filter(|rules| index < rules.len())
                    .map_or_else(missing_rule, |rules| {
                        rules.remove(index);
                        ok(0)
                    })
            }
            ["-F", chain_name] => {
                table
                    .chains
                    .get_mut(*chain_name)
                    .map_or_else(missing_chain, |rules| {
                        rules.clear();
                        ok(0)
                    })
            }
            ["-X", chain_name] => {
                if table.chains.get(*chain_name).is_some_and(Vec::is_empty) {
                    table.chains.remove(*chain_name);
                    ok(0)
                } else {
                    missing_chain()
                }
            }
            _ => command_failure("unexpected test command"),
        }
    }

    fn render_rules(chain_name: &str, rules: &[String]) -> String {
        use std::fmt::Write;

        let mut output = String::new();
        for rule in rules {
            let _write_result = writeln!(&mut output, "-A {chain_name} {rule}");
        }
        output
    }

    fn command_failure(stderr: &str) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(2),
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    fn missing_chain() -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "No chain/target/match by that name".to_string(),
        }
    }

    fn missing_rule() -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "Bad rule (does a matching rule exist in that chain?).".to_string(),
        }
    }

    fn missing_target_chain(chain_name: &str) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(2),
            stdout: String::new(),
            stderr: format!("iptables v1.8.10 (nf_tables): Chain '{chain_name}' does not exist"),
        }
    }

    fn ok(status: i32) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(status),
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    fn nft_incompatible_chain(binary: &str, chain_name: &str) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: format!(
                "{binary} v1.8.9 (nf_tables): chain `{chain_name}' in table `filter' is incompatible, use 'nft' tool.\n"
            ),
        }
    }

    fn listed_rules(stdout: &str) -> CommandResult {
        CommandResult {
            stdout: stdout.to_string(),
            ..ok(0)
        }
    }

    #[test]
    fn chain_exists_maps_missing_chain_to_false() {
        let runner = MockRunner::new(vec![Ok(CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "iptables: No chain/target/match by that name.".to_string(),
        })]);

        let exists =
            chain_exists(&runner, FirewallFamily::Ipv4, KIDOBO_CHAIN_NAME).expect("exists");
        assert!(!exists);
        assert_eq!(
            runner.invocations()[0].1,
            vec!["-w", "5", "-S", KIDOBO_CHAIN_NAME]
        );
    }

    #[test]
    fn chain_exists_disambiguates_nft_absence_by_exact_declaration_for_both_families() {
        for family in [FirewallFamily::Ipv4, FirewallFamily::Ipv6] {
            for chain_name in [KIDOBO_CHAIN_NAME, KIDOBO_STAGING_CHAIN_NAME] {
                let runner = MockRunner::new(vec![
                    Ok(nft_incompatible_chain(family.binary(), chain_name)),
                    Ok(listed_rules(&format!(
                        "-P INPUT ACCEPT\n\n-N {chain_name}-other\n-A INPUT -m comment --comment {chain_name} -j ACCEPT\n"
                    ))),
                ]);

                assert!(!chain_exists(&runner, family, chain_name).expect("confirmed absence"));
                assert_eq!(
                    runner.invocations(),
                    vec![
                        (
                            family.binary().to_string(),
                            vec!["-w".into(), "5".into(), "-S".into(), chain_name.into()]
                        ),
                        (
                            family.binary().to_string(),
                            vec!["-w".into(), "5".into(), "-S".into()]
                        ),
                    ]
                );
            }
        }
    }

    #[test]
    fn chain_exists_preserves_error_for_declared_incompatible_chain() {
        for family in [FirewallFamily::Ipv4, FirewallFamily::Ipv6] {
            let original = nft_incompatible_chain(family.binary(), KIDOBO_CHAIN_NAME);
            let runner = MockRunner::new(vec![
                Ok(original.clone()),
                Ok(listed_rules("-P INPUT ACCEPT\n-N kidobo-input\n")),
            ]);

            let error = chain_exists(&runner, family, KIDOBO_CHAIN_NAME)
                .expect_err("an existing incompatible chain is not absent");
            assert!(matches!(
                error,
                FirewallError::CommandFailed { stderr, .. } if stderr == original.stderr
            ));
            assert_eq!(runner.invocations().len(), 2);
        }
    }

    #[test]
    fn chain_exists_propagates_failed_or_timed_out_full_listing() {
        for inspection in [
            Ok(command_failure("filter table is incompatible")),
            Err(CommandRunnerError::Timeout {
                command: "iptables -w 5 -S".into(),
                timeout_ms: 30_000,
            }),
        ] {
            let runner = MockRunner::new(vec![
                Ok(nft_incompatible_chain("iptables", KIDOBO_CHAIN_NAME)),
                inspection,
            ]);

            let error = chain_exists(&runner, FirewallFamily::Ipv4, KIDOBO_CHAIN_NAME)
                .expect_err("unverified absence must fail");
            assert!(error.to_string().contains("iptables -w 5 -S"));
            assert_eq!(runner.invocations().len(), 2);
        }
    }

    #[test]
    fn chain_exists_does_not_reinterpret_other_failures() {
        let ambiguous = nft_incompatible_chain("iptables", KIDOBO_CHAIN_NAME);
        let failures = [
            CommandResult {
                status: ProcessStatus::Exited(2),
                ..ambiguous.clone()
            },
            CommandResult {
                stderr: ambiguous.stderr.replace("kidobo-input", "another-chain"),
                ..ambiguous.clone()
            },
            CommandResult {
                stderr: ambiguous.stderr.replace("`filter'", "`nat'"),
                ..ambiguous.clone()
            },
            CommandResult {
                stderr: ambiguous.stderr.replace("nf_tables", "legacy"),
                ..ambiguous.clone()
            },
            nft_incompatible_chain("ip6tables", KIDOBO_CHAIN_NAME),
            CommandResult {
                status: ProcessStatus::Exited(1),
                stderr: "Permission denied".into(),
                ..ok(0)
            },
        ];
        for failure in failures {
            let runner = MockRunner::new(vec![Ok(failure)]);
            chain_exists(&runner, FirewallFamily::Ipv4, KIDOBO_CHAIN_NAME)
                .expect_err("unrelated error must remain fatal");
            assert_eq!(runner.invocations().len(), 1);
        }
    }

    #[test]
    fn chain_creation_failure_after_confirmed_nft_absence_is_fatal() {
        let runner = MockRunner::new(vec![
            Ok(listed_rules("-P INPUT ACCEPT\n")),
            Ok(nft_incompatible_chain("ip6tables", KIDOBO_CHAIN_NAME)),
            Ok(listed_rules("-P INPUT ACCEPT\n")),
            Ok(command_failure("chain appeared concurrently")),
        ]);

        let error = ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv6,
            "kidobo-set-v6",
            ChainAction::Drop,
        )
        .expect_err("failed creation must stop activation");
        assert!(error.to_string().contains("chain appeared concurrently"));
        assert_eq!(runner.invocations().len(), 4);
        assert_eq!(
            runner.invocations()[3].1,
            vec!["-w", "5", "-N", KIDOBO_CHAIN_NAME]
        );
    }

    #[test]
    fn cleanup_does_not_ignore_ambiguous_nft_errors() {
        for family in [FirewallFamily::Ipv4, FirewallFamily::Ipv6] {
            let runner = MockRunner::new(vec![
                Ok(listed_rules("-P INPUT ACCEPT\n")),
                Ok(listed_rules("")),
                Ok(listed_rules("")),
                Ok(nft_incompatible_chain(
                    family.binary(),
                    KIDOBO_STAGING_CHAIN_NAME,
                )),
                Ok(missing_chain()),
                Ok(missing_chain()),
                Ok(missing_chain()),
            ]);

            let error = cleanup_firewall_wiring(&runner, family)
                .expect_err("cleanup cannot assume an incompatible chain is absent");
            assert!(error.to_string().contains("incompatible, use 'nft' tool"));
            assert_eq!(runner.invocations().len(), 7);
        }
    }

    #[test]
    fn firewall_family_selects_exact_binary() {
        assert_eq!(FirewallFamily::Ipv4.binary(), "iptables");
        assert_eq!(FirewallFamily::Ipv6.binary(), "ip6tables");
    }

    #[test]
    fn jump_cleanup_propagates_nonmissing_delete_failure() {
        let runner = MockRunner::new(vec![
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: format!("-A INPUT -j {KIDOBO_CHAIN_NAME}\n"),
                stderr: String::new(),
            }),
            Ok(CommandResult {
                status: ProcessStatus::Exited(1),
                stdout: String::new(),
                stderr: "permission denied".to_string(),
            }),
        ]);

        let err =
            remove_all_input_jumps_for_chain(&runner, FirewallFamily::Ipv4, KIDOBO_CHAIN_NAME)
                .expect_err("nonmissing delete failure");

        assert!(matches!(err, FirewallError::CommandFailed { .. }));
        assert_eq!(runner.invocations().len(), 2);
        assert_eq!(
            runner.invocations()[1].1,
            vec!["-w", "5", "-D", "INPUT", "-j", KIDOBO_CHAIN_NAME]
        );
    }

    #[test]
    fn stateful_policy_preserves_replies_and_blocks_client_initiated_traffic() {
        for family in [FirewallFamily::Ipv4, FirewallFamily::Ipv6] {
            for action in [ChainAction::Drop, ChainAction::Reject] {
                let runner = StatefulRunner::with_existing_wiring(1);
                if family == FirewallFamily::Ipv6 {
                    let mut control = runner.control.borrow_mut();
                    let table = control.tables.remove("iptables").expect("legacy table");
                    control.tables.insert("ip6tables".to_string(), table);
                }
                for _ in 0..2 {
                    ensure_firewall_wiring(&runner, family, "kidobo-set", action)
                        .expect("migrate and repeat sync");
                    let rules = runner.chain_rules(family.binary(), KIDOBO_CHAIN_NAME);
                    assert_eq!(rules.len(), 2);
                    for state in ["ESTABLISHED", "RELATED"] {
                        for member in [false, true] {
                            assert_eq!(
                                chain_verdict(&rules, state, "REPLY", member),
                                Some("RETURN")
                            );
                            assert_eq!(
                                chain_verdict(&rules, state, "ORIGINAL", member),
                                member.then_some(action.as_target())
                            );
                        }
                    }
                    for state in ["NEW", "INVALID", "UNTRACKED"] {
                        for direction in ["ORIGINAL", "REPLY"] {
                            assert_eq!(
                                chain_verdict(&rules, state, direction, true),
                                Some(action.as_target())
                            );
                            assert_eq!(chain_verdict(&rules, state, direction, false), None);
                        }
                    }
                    assert_eq!(
                        runner.input_rules(family.binary()),
                        [format!("-j {KIDOBO_CHAIN_NAME}")]
                    );
                    assert!(runner.enforcement_active(family.binary()));
                }
            }
        }
    }

    #[test]
    fn every_replacement_failure_preserves_reachable_blocking() {
        for modern in [false, true] {
            let prepare = || {
                let runner = StatefulRunner::with_existing_wiring(1);
                if modern {
                    ensure_firewall_wiring(
                        &runner,
                        FirewallFamily::Ipv4,
                        "kidobo-set",
                        ChainAction::Drop,
                    )
                    .expect("initial stateful wiring");
                }
                runner
            };
            let successful = prepare();
            let initial_commands = successful.invocations().len();
            ensure_firewall_wiring(
                &successful,
                FirewallFamily::Ipv4,
                "kidobo-set",
                ChainAction::Drop,
            )
            .expect("count replacement commands");
            let command_count = successful.invocations().len() - initial_commands;
            for command in 1..=command_count {
                let runner = prepare();
                runner.set_fail_command(runner.invocations().len() + command);
                ensure_firewall_wiring(
                    &runner,
                    FirewallFamily::Ipv4,
                    "kidobo-set",
                    ChainAction::Drop,
                )
                .expect_err("each command failure must surface");
                assert!(
                    runner.enforcement_active("iptables"),
                    "modern={modern}, failed command={command}"
                );
                if command <= 4 {
                    assert!(
                        runner
                            .invocations()
                            .iter()
                            .skip(initial_commands)
                            .all(|(_, args)| {
                                !args.iter().any(|arg| matches!(arg.as_str(), "-D" | "-I"))
                            })
                    );
                }
            }
        }
    }

    #[test]
    fn incomplete_first_install_never_activates_a_jump() {
        let successful = StatefulRunner::default();
        ensure_firewall_wiring(
            &successful,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect("initial installation");
        assert!(successful.enforcement_active("iptables"));
        let commands = successful.invocations();
        let first_jump = commands
            .iter()
            .position(|(_, args)| args.get(2..4).is_some_and(|args| args == ["-I", "INPUT"]))
            .expect("INPUT activation");
        assert!(
            commands[..first_jump]
                .iter()
                .any(|(_, args)| args.last().is_some_and(|arg| arg == "DROP"))
        );
        for command in 1..=first_jump {
            let runner = StatefulRunner::default();
            runner.set_fail_command(command);
            ensure_firewall_wiring(
                &runner,
                FirewallFamily::Ipv4,
                "kidobo-set",
                ChainAction::Drop,
            )
            .expect_err("initial preparation failure");
            assert_eq!(runner.invocations(), commands[..command]);
            assert!(
                runner.input_rules("iptables").is_empty(),
                "failed command {command}"
            );
        }
    }

    #[test]
    fn exemption_alone_does_not_count_as_active_blocking() {
        let runner = StatefulRunner::with_existing_wiring(1);
        runner
            .control
            .borrow_mut()
            .tables
            .get_mut("iptables")
            .expect("table")
            .chains
            .insert(
                KIDOBO_CHAIN_NAME.to_string(),
                vec![
                    "-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN"
                        .to_string(),
                ],
            );
        assert!(!runner.enforcement_active("iptables"));
    }

    #[test]
    fn ensures_chain_rule_before_input_jump_without_flushing() {
        let runner = StatefulRunner::default();

        ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect("wiring");

        let invocations = runner.invocations();
        assert_eq!(invocations[0].0, "iptables");
        assert_eq!(invocations[0].1, vec!["-w", "5", "-S"]);
        assert_eq!(invocations[1].1, vec!["-w", "5", "-S", KIDOBO_CHAIN_NAME]);
        assert_eq!(invocations[2].1, vec!["-w", "5", "-N", KIDOBO_CHAIN_NAME]);
        assert_eq!(invocations[3].1, vec!["-w", "5", "-S", KIDOBO_CHAIN_NAME]);
        assert_eq!(
            invocations[4].1,
            [
                "-w",
                "5",
                "-A",
                KIDOBO_CHAIN_NAME,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "--ctdir",
                "REPLY",
                "-j",
                "RETURN"
            ]
        );
        assert_eq!(
            invocations[5].1,
            vec![
                "-w",
                "5",
                "-A",
                KIDOBO_CHAIN_NAME,
                "-m",
                "set",
                "--match-set",
                "kidobo-set",
                "src",
                "-j",
                "DROP",
            ]
        );
        let first_input_insert = invocations
            .iter()
            .position(|(_, args)| args.get(2..4).is_some_and(|arg| arg == ["-I", "INPUT"]))
            .expect("INPUT insertion");
        assert!(first_input_insert > 5);
        assert_eq!(
            runner.input_rules("iptables"),
            [format!("-j {KIDOBO_CHAIN_NAME}")]
        );
        assert_eq!(
            runner.chain_rules("iptables", KIDOBO_CHAIN_NAME),
            [
                "-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN",
                "-m set --match-set kidobo-set src -j DROP"
            ]
        );
        let control = runner.control.borrow();
        let table = control.tables.get("iptables").expect("IPv4 table");
        assert!(!table.chains.contains_key(KIDOBO_STAGING_CHAIN_NAME));
        assert!(
            invocations
                .iter()
                .all(|(_, args)| args.as_slice() != ["-w", "5", "-F", KIDOBO_CHAIN_NAME])
        );
    }

    #[test]
    fn removes_old_input_jumps_only_after_reinserting() {
        let runner = StatefulRunner::with_existing_wiring(2);
        runner.set_inject_unrelated_on_stable_delete();

        ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect("wiring");

        assert_eq!(
            runner.input_rules("iptables"),
            [
                format!("-j {KIDOBO_CHAIN_NAME}"),
                "-p tcp --dport 22 -j ACCEPT".to_string()
            ]
        );
        assert!(runner.enforcement_active("iptables"));
    }

    #[test]
    fn input_jump_normalization_never_uses_numeric_deletion() {
        let runner = StatefulRunner::with_existing_wiring(2);

        ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect("wiring");

        let invocations = runner.invocations();
        assert!(invocations.iter().all(|(_, args)| {
            !(args.get(2).is_some_and(|arg| arg == "-D")
                && args.get(3).is_some_and(|arg| arg == "INPUT")
                && args.get(4).is_some_and(|arg| arg.parse::<usize>().is_ok()))
        }));
        assert!(invocations.iter().any(|(_, args)| {
            args.as_slice() == ["-w", "5", "-D", "INPUT", "-j", KIDOBO_CHAIN_NAME]
        }));
    }

    #[test]
    fn append_failure_leaves_old_chain_rule_and_input_jump_untouched() {
        let runner = MockRunner::new(vec![
            Ok(listed_rules("-P INPUT ACCEPT\n")),
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: "-N kidobo-input\n-A kidobo-input -j DROP\n".to_string(),
                stderr: String::new(),
            }), // chain exists
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: "-N kidobo-input\n-A kidobo-input -j DROP\n".to_string(),
                stderr: String::new(),
            }), // query rules
            Ok(CommandResult {
                status: ProcessStatus::Exited(2),
                stdout: String::new(),
                stderr: "append failed".to_string(),
            }), // append fails
        ]);

        let err = ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect_err("wiring must fail");

        assert!(matches!(err, FirewallError::CommandFailed { .. }));
        let invocations = runner.invocations();
        assert_eq!(invocations.len(), 4);
        assert!(
            invocations
                .iter()
                .all(|(_, args)| !args.contains(&"-D".to_string()))
        );
        assert!(
            invocations
                .iter()
                .all(|(_, args)| !args.contains(&"-I".to_string()))
        );
    }

    #[test]
    fn old_rule_delete_failure_leaves_new_rule_in_place() {
        let runner = MockRunner::new(vec![
            Ok(listed_rules("-P INPUT ACCEPT\n")),
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: "-A kidobo-input -j DROP\n".to_string(),
                stderr: String::new(),
            }), // chain exists
            Ok(CommandResult {
                status: ProcessStatus::Exited(0),
                stdout: "-A kidobo-input -j DROP\n".to_string(),
                stderr: String::new(),
            }), // query rules
            Ok(ok(0)), // append desired block
            Ok(ok(0)), // insert exemption
            Ok(CommandResult {
                status: ProcessStatus::Exited(2),
                stdout: String::new(),
                stderr: "delete failed".to_string(),
            }), // delete old fails
        ]);

        let err = ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect_err("wiring must fail");

        assert!(matches!(err, FirewallError::CommandFailed { .. }));
        let invocations = runner.invocations();
        assert_eq!(invocations.len(), 6);
        assert!(invocations[3].1.contains(&"-A".to_string()));
        assert!(invocations[4].1.contains(&"-I".to_string()));
        assert_eq!(
            invocations[5].1,
            vec!["-w", "5", "-D", KIDOBO_CHAIN_NAME, "2"]
        );
    }

    #[test]
    fn canonical_wiring_skips_rewrites_and_updates_only_a_changed_block_rule() {
        let runner = StatefulRunner::with_existing_wiring(1);
        let family = FirewallFamily::Ipv4;
        ensure_firewall_wiring(&runner, family, "canonical", ChainAction::Drop)
            .expect("initial sync");

        let before = runner.invocations().len();
        ensure_firewall_wiring(&runner, family, "canonical", ChainAction::Drop)
            .expect("repeat sync");
        assert!(
            runner.invocations()[before..]
                .iter()
                .all(|(_, args)| args[2] == "-S")
        );

        let before = runner.invocations().len();
        ensure_firewall_wiring(&runner, family, "new-set", ChainAction::Reject)
            .expect("change set and action");
        let invocations = runner.invocations();
        let mutations = invocations[before..]
            .iter()
            .filter(|(_, args)| args[2] != "-S")
            .collect::<Vec<_>>();
        assert_eq!(mutations.len(), 1);
        assert_eq!(
            &mutations[0].1[2..],
            [
                "-R",
                KIDOBO_CHAIN_NAME,
                "2",
                "-m",
                "set",
                "--match-set",
                "new-set",
                "src",
                "-j",
                "REJECT"
            ]
        );
    }

    #[test]
    fn interrupted_recovery_keeps_replies_and_blocking_during_each_old_rule_deletion() {
        for failed_deletion in [6, 7, 8] {
            let runner = StatefulRunner::with_existing_wiring(1);
            runner
                .control
                .borrow_mut()
                .tables
                .get_mut("iptables")
                .expect("table")
                .chains
                .insert(
                    KIDOBO_CHAIN_NAME.to_string(),
                    vec![
                        super::REPLY_EXEMPTION_ARGS.join(" "),
                        "-m set --match-set old-set src -j DROP".to_string(),
                        "-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN".to_string(),
                    ],
                );
            runner.set_fail_command(failed_deletion);
            ensure_firewall_wiring(&runner, FirewallFamily::Ipv4, "new-set", ChainAction::Drop)
                .expect_err("old rule deletion should fail");
            assert_eq!(runner.invocations()[failed_deletion - 1].1[2], "-D");
            let rules = runner.chain_rules("iptables", KIDOBO_CHAIN_NAME);
            assert_eq!(
                chain_verdict(&rules, "ESTABLISHED", "REPLY", true),
                Some("RETURN")
            );
            assert_eq!(
                chain_verdict(&rules, "ESTABLISHED", "ORIGINAL", true),
                Some("DROP")
            );
            ensure_firewall_wiring(&runner, FirewallFamily::Ipv4, "new-set", ChainAction::Drop)
                .expect("retry recovery");
            assert_eq!(runner.chain_rules("iptables", KIDOBO_CHAIN_NAME).len(), 2);
        }
    }

    #[test]
    fn unsupported_references_stop_sync_and_flush_before_mutating_the_family() {
        for rule in [
            "-A INPUT -s 192.0.2.0/24 -j kidobo-input",
            "-A INPUT -m comment --comment \"managed with operator options\" -j kidobo-input",
            "-A INPUT -g kidobo-input",
            "-A INPUT -j \"kidobo-input\"",
            "-A OUTPUT -j kidobo-input-stage",
        ] {
            let listing = format!("-P INPUT ACCEPT\n{rule}\n");
            for flush in [false, true] {
                let runner = MockRunner::new(vec![Ok(listed_rules(&listing))]);
                let error = if flush {
                    cleanup_firewall_wiring(&runner, FirewallFamily::Ipv4)
                } else {
                    super::ensure_firewall_artifacts_for_families(&runner, true)
                }
                .expect_err("preserve operator reference");
                assert!(
                    matches!(error, FirewallError::UnsupportedManagedReference { rule: observed, .. } if observed == rule)
                );
                assert_eq!(runner.invocations().len(), 1);
                assert_eq!(runner.invocations()[0].1, ["-w", "5", "-S"]);
            }
        }
    }

    #[test]
    fn supports_ipv6_parallel_wiring() {
        let runner = StatefulRunner::default();

        ensure_firewall_wiring_for_families(
            &runner,
            "kidobo-v4",
            "kidobo-v6",
            true,
            ChainAction::Drop,
        )
        .expect("wiring");

        let invocations = runner.invocations();
        assert!(invocations.iter().any(|(binary, _)| binary == "iptables"));
        assert!(invocations.iter().any(|(binary, _)| binary == "ip6tables"));
        assert!(runner.enforcement_active("iptables"));
        assert!(runner.enforcement_active("ip6tables"));
    }

    #[test]
    fn supports_reject_target_rule() {
        let runner = StatefulRunner::default();

        ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Reject,
        )
        .expect("wiring");

        assert_eq!(
            runner.chain_rules("iptables", KIDOBO_CHAIN_NAME),
            [
                "-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN",
                "-m set --match-set kidobo-set src -j REJECT"
            ]
        );
    }

    #[test]
    fn input_jump_insert_failure_does_not_delete_existing_jump() {
        let runner = StatefulRunner::with_existing_wiring(1);
        runner.set_fail_stage_activation();

        let err = ensure_firewall_wiring(
            &runner,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect_err("insert must fail");

        assert!(matches!(err, FirewallError::CommandFailed { .. }));
        assert_eq!(
            runner.input_rules("iptables"),
            [format!("-j {KIDOBO_CHAIN_NAME}")]
        );
        assert!(runner.enforcement_active("iptables"));
    }

    #[test]
    fn every_post_activation_failure_keeps_an_enforcement_path() {
        let prepare = || {
            let runner = StatefulRunner::with_existing_wiring(1);
            runner.with_residual_staging_chain();
            runner
        };
        let successful = prepare();
        ensure_firewall_wiring(
            &successful,
            FirewallFamily::Ipv4,
            "kidobo-set",
            ChainAction::Drop,
        )
        .expect("replacement with residual staging chain");
        assert!(successful.enforcement_active("iptables"));
        let commands = successful.invocations();
        let activation = commands
            .iter()
            .position(|(_, args)| {
                args.get(2..).is_some_and(|args| {
                    args == ["-I", "INPUT", "1", "-j", KIDOBO_STAGING_CHAIN_NAME]
                })
            })
            .expect("staging jump activation");
        let first_after_activation = activation + 2;
        assert!(first_after_activation <= commands.len());
        for command_number in first_after_activation..=commands.len() {
            let runner = prepare();
            runner.set_fail_command(command_number);

            let error = ensure_firewall_wiring(
                &runner,
                FirewallFamily::Ipv4,
                "kidobo-set",
                ChainAction::Drop,
            )
            .expect_err("injected failure must be reported");

            assert!(matches!(error, FirewallError::CommandFailed { .. }));
            assert_eq!(runner.invocations(), commands[..command_number]);
            assert!(
                runner.enforcement_active("iptables"),
                "lost enforcement after command {command_number}: {:?}",
                runner.input_rules("iptables")
            );
        }
    }

    #[test]
    fn cleanup_firewall_wiring_removes_jumps_and_deletes_chain() {
        let runner = StatefulRunner::with_existing_wiring(1);
        {
            let mut control = runner.control.borrow_mut();
            let mut table = control.tables.remove("iptables").expect("table");
            table.chains.insert(
                KIDOBO_STAGING_CHAIN_NAME.to_string(),
                vec![format!("-j {KIDOBO_CHAIN_NAME}")],
            );
            table
                .input_rules
                .insert(0, format!("-j {KIDOBO_STAGING_CHAIN_NAME}"));
            table
                .chains
                .insert("other".into(), vec!["-j ACCEPT".into()]);
            table.input_rules.push("-j other".into());
            control.tables.insert("ip6tables".to_string(), table);
        }

        cleanup_firewall_wiring(&runner, FirewallFamily::Ipv6).expect("cleanup");

        let control = runner.control.borrow();
        let table = control.tables.get("ip6tables").expect("IPv6 table");
        assert_eq!(table.input_rules, ["-j other"]);
        assert!(!table.chains.contains_key(KIDOBO_STAGING_CHAIN_NAME));
        assert!(!table.chains.contains_key(KIDOBO_CHAIN_NAME));
        assert_eq!(
            table.chains.get("other").expect("unrelated chain"),
            &["-j ACCEPT"]
        );
    }

    #[test]
    fn cleanup_firewall_wiring_treats_missing_chain_as_success() {
        let runner = StatefulRunner::default();

        cleanup_firewall_wiring(&runner, FirewallFamily::Ipv6).expect("cleanup");
        assert!(
            runner.invocations().iter().all(|(_, args)| {
                args.get(2..4) != Some(&["-D".to_string(), "INPUT".to_string()])
            })
        );
    }
}
