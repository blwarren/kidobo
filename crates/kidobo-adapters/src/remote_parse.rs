//! Pure bounded parsing and rendering for remote feed cache payloads.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use kidobo_core::network::{CanonicalCidr, parse_ip_cidr_token};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RemoteFeedLimits {
    pub(crate) data_lines: usize,
    pub(crate) unique_cidrs: usize,
}

impl RemoteFeedLimits {
    pub(crate) fn from_maxelem(maxelem: u32) -> Self {
        let maxelem = usize::try_from(maxelem).unwrap_or(usize::MAX);
        let doubled = maxelem.saturating_mul(2);
        Self {
            data_lines: 16_384.max(doubled.min(1_000_000)),
            unique_cidrs: 4_096.max(doubled.min(1_000_000)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteParseError {
    NoValidNetworks,
    DataLines { observed: usize, limit: usize },
    UniqueCidrs { observed: usize, limit: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRemoteCidrs {
    pub(crate) networks: Vec<CanonicalCidr>,
    pub(crate) invalid_lines: usize,
}

fn remote_data_line(line: &str) -> Option<&str> {
    let line = line.trim_start_matches('\u{feff}').trim();
    (!line.is_empty() && !line.starts_with('#')).then_some(line)
}

fn remote_source_token(line: &str) -> Option<&str> {
    line.split_once(',')
        .map_or(line, |(first_column, _)| first_column)
        .split_whitespace()
        .next()
}

pub(crate) fn parse_remote_source_line(line: &str) -> Option<(CanonicalCidr, &str)> {
    let token = remote_source_token(remote_data_line(line)?)?;
    Some((parse_ip_cidr_token(token)?, token))
}

pub(crate) fn parse_remote_cidrs_bounded(
    raw: &[u8],
    limits: RemoteFeedLimits,
) -> Result<ParsedRemoteCidrs, RemoteParseError> {
    let text = String::from_utf8_lossy(raw);
    let mut networks = Vec::new();
    let mut sorted = true;
    // Only small maxelem settings can exhaust the unique budget before the line
    // budget. In that case count distinct entries as they arrive to preserve
    // which error wins when a later line also exceeds the line budget.
    let mut distinct = (limits.unique_cidrs < limits.data_lines).then(BTreeSet::new);
    let mut data_lines = 0_usize;
    let mut invalid_lines = 0_usize;

    for line in text.lines().filter_map(remote_data_line) {
        data_lines += 1;
        if data_lines > limits.data_lines {
            return Err(RemoteParseError::DataLines {
                observed: data_lines,
                limit: limits.data_lines,
            });
        }
        let Some(token) = remote_source_token(line) else {
            continue;
        };
        if let Some(cidr) = parse_ip_cidr_token(token) {
            if let Some(seen) = &mut distinct {
                seen.insert(cidr);
                if seen.len() > limits.unique_cidrs {
                    return Err(RemoteParseError::UniqueCidrs {
                        observed: seen.len(),
                        limit: limits.unique_cidrs,
                    });
                }
            } else {
                if let Some(&previous) = networks.last() {
                    if previous == cidr {
                        continue;
                    }
                    sorted &= previous < cidr;
                }
                networks.push(cidr);
            }
        } else {
            invalid_lines += 1;
        }
    }
    if let Some(seen) = distinct {
        networks = seen.into_iter().collect();
    } else if !sorted {
        networks.sort_unstable();
        networks.dedup();
    }
    if data_lines > 0 && networks.is_empty() {
        return Err(RemoteParseError::NoValidNetworks);
    }
    Ok(ParsedRemoteCidrs {
        networks,
        invalid_lines,
    })
}

pub(crate) fn parse_cached_iplist_bounded(
    iplist: &str,
    limits: RemoteFeedLimits,
) -> Result<Vec<CanonicalCidr>, RemoteParseError> {
    parse_remote_cidrs_bounded(iplist.as_bytes(), limits).map(|parsed| parsed.networks)
}

pub(crate) fn format_normalized_cidrs(cidrs: &[CanonicalCidr]) -> String {
    let mut normalized = String::new();
    for (index, cidr) in cidrs.iter().enumerate() {
        if index > 0 {
            normalized.push('\n');
        }
        let _write_result = write!(normalized, "{cidr}");
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_order_feeds_keep_canonical_order_and_invalid_counts() {
        let body = b"2001:db8::1\n192.0.2.2\ninvalid\n192.0.2.2/32\n192.0.2.1\n2001:db8::1\n";
        for maxelem in [100, 500_000] {
            let parsed = parse_remote_cidrs_bounded(body, RemoteFeedLimits::from_maxelem(maxelem))
                .expect("parse");
            assert_eq!(parsed.invalid_lines, 1);
            assert_eq!(
                format_normalized_cidrs(&parsed.networks),
                "192.0.2.1/32\n192.0.2.2/32\n2001:db8::1/128"
            );
        }
    }

    #[test]
    fn first_budget_violation_counts_duplicate_and_invalid_lines() {
        let body = b"192.0.2.1\n192.0.2.1\ninvalid\n192.0.2.2\n192.0.2.3";
        for (unique_cidrs, error) in [
            (
                1,
                RemoteParseError::UniqueCidrs {
                    observed: 2,
                    limit: 1,
                },
            ),
            (
                4,
                RemoteParseError::DataLines {
                    observed: 5,
                    limit: 4,
                },
            ),
        ] {
            assert_eq!(
                parse_remote_cidrs_bounded(
                    body,
                    RemoteFeedLimits {
                        data_lines: 4,
                        unique_cidrs
                    }
                ),
                Err(error)
            );
        }
    }
}
