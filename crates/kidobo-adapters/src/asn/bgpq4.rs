//! IRR prefix collection via the packaged bgpq4 executable.
use super::AsnError;
use crate::command_runner::{
    CommandExecutor, CommandRequest, CommandRunnerError, ProcessStatus, SystemCommandExecutor,
};
use kidobo_app::ports::Cancellation;
use kidobo_core::AddressFamily;
use kidobo_core::network::{CanonicalCidr, parse_ip_cidr_token};
use std::time::Duration;
const DEFAULT_BGPQ4_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded `bgpq4` resolver that strictly validates each family-specific result.
#[derive(Debug, Clone, Copy)]
pub struct Bgpq4AsnPrefixResolver<E: CommandExecutor> {
    executor: E,
    timeout: Duration,
}

impl Bgpq4AsnPrefixResolver<SystemCommandExecutor> {
    #[must_use]
    /// Creates the system resolver with Kidobo's bounded default timeout.
    pub fn with_default_timeout() -> Self {
        Self {
            executor: SystemCommandExecutor,
            timeout: DEFAULT_BGPQ4_TIMEOUT,
        }
    }
}

impl<E: CommandExecutor> Bgpq4AsnPrefixResolver<E> {
    #[cfg(test)]
    /// Creates a resolver with an injected executor and timeout for safe adapter tests.
    pub fn new(executor: E, timeout: Duration) -> Self {
        Self { executor, timeout }
    }

    fn run_bgpq4(
        &self,
        asn: u32,
        family_flag: &str,
        requests: &mut u64,
    ) -> Result<Vec<CanonicalCidr>, AsnError> {
        let asn_token = format!("AS{asn}");
        let request = CommandRequest {
            program: "bgpq4".into(),
            args: vec![
                family_flag.into(),
                "-F".into(),
                "%n/%l\n".into(),
                asn_token.into(),
            ],
            timeout: self.timeout,
        };

        let command = crate::command_common::display_command(&request.program, &request.args);
        let result = self.executor.execute(&request);
        if !matches!(&result, Err(CommandRunnerError::Spawn { .. })) {
            *requests += 1;
        }
        let result = result.map_err(|err| AsnError::ResolveFailed {
            asn,
            reason: err.to_string(),
        })?;

        if result.status != ProcessStatus::Exited(0) {
            let stderr = result.stderr.trim();
            return Err(AsnError::ResolveFailed {
                asn,
                reason: if stderr.is_empty() {
                    format!("{command} exited with {:?}", result.status)
                } else {
                    format!("{command} failed: {stderr}")
                },
            });
        }

        let expected_family = match family_flag {
            "-4" => AddressFamily::Ipv4,
            "-6" => AddressFamily::Ipv6,
            _ => {
                return Err(AsnError::ResolveFailed {
                    asn,
                    reason: format!("unsupported bgpq4 family flag `{family_flag}`"),
                });
            }
        };
        parse_cidrs_from_bgpq4_output(&result.stdout, expected_family).map_err(|reason| {
            AsnError::ResolveFailed {
                asn,
                reason: format!("{command} returned invalid output: {reason}"),
            }
        })
    }
}

impl<E: CommandExecutor> Bgpq4AsnPrefixResolver<E> {
    #[cfg(test)]
    pub(super) fn resolve_prefixes(&self, asn: u32) -> Result<Vec<CanonicalCidr>, AsnError> {
        self.fetch(asn, &kidobo_app::ports::NoCancellation, &mut 0)
    }

    pub(super) fn fetch(
        &self,
        asn: u32,
        cancellation: &dyn Cancellation,
        requests: &mut u64,
    ) -> Result<Vec<CanonicalCidr>, AsnError> {
        let mut prefixes = self.run_bgpq4(asn, "-4", requests)?;
        if cancellation.is_cancelled() {
            return Err(AsnError::Interrupted);
        }
        prefixes.extend(self.run_bgpq4(asn, "-6", requests)?);
        prefixes.sort_unstable();
        prefixes.dedup();
        if prefixes.is_empty() {
            return Err(AsnError::ResolveFailed {
                asn,
                reason: "bgpq4 returned no IPv4 or IPv6 prefixes".to_string(),
            });
        }
        Ok(prefixes)
    }
}

fn parse_cidrs_from_bgpq4_output(
    contents: &str,
    expected_family: AddressFamily,
) -> Result<Vec<CanonicalCidr>, String> {
    let mut prefixes = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let prefix = parse_ip_cidr_token(trimmed)
            .ok_or_else(|| format!("line {} is not a CIDR: `{trimmed}`", index + 1))?;
        if super::is_default_route(prefix) {
            return Err(format!("line {} contains a default route", index + 1));
        }
        if prefix.family() != expected_family {
            return Err(format!(
                "line {} has the wrong address family: `{trimmed}`",
                index + 1
            ));
        }
        prefixes.push(prefix);
    }
    Ok(prefixes)
}
