//! Pure computation of the family-separated blocklists enforced by sync.

use crate::config::Ipv6Policy;
use crate::network::{
    CanonicalCidr, Ipv4Cidr, Ipv6Cidr, collapse_ipv6, six_to_four_prefix, split_by_family,
    split_enabled_families, subtract_safelist_ipv4, subtract_safelist_ipv6,
};

/// Minimal effective CIDRs remaining after family separation and safelist carving.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectiveBlocklists {
    /// Effective IPv4 networks.
    pub ipv4: Vec<Ipv4Cidr>,
    /// Effective IPv6 networks, empty when IPv6 enforcement is disabled.
    pub ipv6: Vec<Ipv6Cidr>,
}

#[must_use]
/// Computes the minimal, safelist-carved blocklists for enabled address families.
///
/// Mapping IPv4 bans and exemptions to RFC 3056 prefixes requires explicit opt-in.
pub fn compute_effective_blocklists(
    candidates: &[CanonicalCidr],
    safelist: &[CanonicalCidr],
    policy: Ipv6Policy,
) -> EffectiveBlocklists {
    BlocklistPolicy::new(candidates, safelist, policy).into_effective()
}

/// Tracks independently sourced IPv6 coverage until external safelist admission is complete.
pub struct BlocklistPolicy {
    ipv4: Vec<Ipv4Cidr>,
    direct_ipv6: Vec<Ipv6Cidr>,
    six_to_four: Vec<Ipv6Cidr>,
    map_6to4: bool,
}

impl BlocklistPolicy {
    /// Computes the operator-controlled baseline.
    #[must_use]
    pub fn new(
        candidates: &[CanonicalCidr],
        safelist: &[CanonicalCidr],
        policy: Ipv6Policy,
    ) -> Self {
        Self::from_networks(candidates.iter().copied(), safelist.iter().copied(), policy)
    }

    /// Consume owned batches before interval processing. The interval merge already
    /// handles unordered, overlapping and repeated networks within each family.
    #[must_use]
    pub fn from_networks(
        candidates: impl IntoIterator<Item = CanonicalCidr>,
        safelist: impl IntoIterator<Item = CanonicalCidr>,
        policy: Ipv6Policy,
    ) -> Self {
        let ipv6 = policy != Ipv6Policy::Disabled;
        let candidates = split_enabled_families(candidates, ipv6);
        let mut safe = split_enabled_families(safelist, ipv6);
        let ipv4 = subtract_safelist_ipv4(&candidates.ipv4, &safe.ipv4);
        drop(candidates.ipv4);
        let mut direct_ipv6 = Vec::new();
        let mut six_to_four = Vec::new();
        let map_6to4 = policy == Ipv6Policy::Map6to4;
        if map_6to4 {
            // The projected IPv4 result already incorporates every IPv4 exemption.
            six_to_four.extend(ipv4.iter().copied().map(six_to_four_prefix));
            if !six_to_four.is_empty() && !safe.ipv6.is_empty() {
                six_to_four = subtract_safelist_ipv6(&six_to_four, &safe.ipv6);
            }
        }
        if !candidates.ipv6.is_empty() {
            if map_6to4 {
                safe.ipv6
                    .extend(safe.ipv4.into_iter().map(six_to_four_prefix));
            }
            direct_ipv6 = subtract_safelist_ipv6(&candidates.ipv6, &safe.ipv6);
        }
        Self {
            ipv4,
            direct_ipv6,
            six_to_four,
            map_6to4,
        }
    }

    /// Applies a batch only if every previously nonempty family and the independently
    /// sourced IPv6 baseline retain coverage. Rejection leaves the prior policy intact.
    #[must_use]
    pub fn try_admit_safelist(&mut self, networks: &[CanonicalCidr]) -> bool {
        let mut safe = split_by_family(networks);
        let ipv4 = carve_if_needed(&self.ipv4, &safe.ipv4, subtract_safelist_ipv4);
        if ipv4.as_ref().is_some_and(Vec::is_empty) {
            return false;
        }
        if self.map_6to4 && (!self.direct_ipv6.is_empty() || !self.six_to_four.is_empty()) {
            safe.ipv6
                .extend(safe.ipv4.into_iter().map(six_to_four_prefix));
        }
        let direct = carve_if_needed(&self.direct_ipv6, &safe.ipv6, subtract_safelist_ipv6);
        if direct.as_ref().is_some_and(Vec::is_empty) {
            return false;
        }
        let projected = carve_if_needed(&self.six_to_four, &safe.ipv6, subtract_safelist_ipv6);
        if self.direct_ipv6.is_empty() && projected.as_ref().is_some_and(Vec::is_empty) {
            return false;
        }
        if let Some(ipv4) = ipv4 {
            self.ipv4 = ipv4;
        }
        if let Some(direct) = direct {
            self.direct_ipv6 = direct;
        }
        if let Some(projected) = projected {
            self.six_to_four = projected;
        }
        true
    }

    /// Combines admitted IPv6 coverage for capacity checks and firewall replacement.
    #[must_use]
    pub fn into_effective(self) -> EffectiveBlocklists {
        let mut ipv6 = self.six_to_four;
        if ipv6.is_empty() {
            ipv6 = self.direct_ipv6;
        } else if !self.direct_ipv6.is_empty() {
            ipv6.extend(self.direct_ipv6);
            ipv6 = collapse_ipv6(&ipv6);
        }
        EffectiveBlocklists {
            ipv4: self.ipv4,
            ipv6,
        }
    }
}

fn carve_if_needed<T>(
    candidates: &[T],
    safelist: &[T],
    subtract: fn(&[T], &[T]) -> Vec<T>,
) -> Option<Vec<T>> {
    (!candidates.is_empty() && !safelist.is_empty()).then(|| subtract(candidates, safelist))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv6Addr;

    use crate::network::{
        CanonicalCidr, IntervalU32, IntervalU128, Ipv4Cidr, Ipv6Cidr, cidr_overlaps,
    };

    use super::{EffectiveBlocklists, Ipv6Policy, compute_effective_blocklists};

    #[derive(Clone, Copy)]
    struct XorShift64 {
        state: u64,
    }

    impl XorShift64 {
        fn new(seed: u64) -> Self {
            assert_ne!(seed, 0, "seed must be non-zero");
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            let mut next = self.state;
            next ^= next << 13;
            next ^= next >> 7;
            next ^= next << 17;
            self.state = next;
            next
        }

        fn next_u32(&mut self) -> u32 {
            let bytes = self.next_u64().to_ne_bytes();
            u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        }

        fn next_u128(&mut self) -> u128 {
            (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64())
        }

        fn next_usize(&mut self, upper_exclusive: usize) -> usize {
            if upper_exclusive == 0 {
                return 0;
            }

            let upper = u64::try_from(upper_exclusive).expect("usize must fit into u64");
            let reduced = self.next_u64() % upper;
            usize::try_from(reduced).expect("reduced random value must fit into usize")
        }
    }

    fn random_ipv4_cidr(rng: &mut XorShift64, min_prefix: u8) -> Ipv4Cidr {
        let span = u64::from(32_u8.saturating_sub(min_prefix)) + 1;
        let delta = u8::try_from(rng.next_u64() % span).expect("prefix delta must fit u8");
        let prefix = min_prefix + delta;
        Ipv4Cidr::from_parts(rng.next_u32(), prefix)
    }

    fn random_ipv6_cidr(rng: &mut XorShift64, min_prefix: u8) -> Ipv6Cidr {
        let span = u64::from(128_u8.saturating_sub(min_prefix)) + 1;
        let delta = u8::try_from(rng.next_u64() % span).expect("prefix delta must fit u8");
        let prefix = min_prefix + delta;
        Ipv6Cidr::from_parts(rng.next_u128(), prefix)
    }

    fn random_canonical_cidrs(
        rng: &mut XorShift64,
        count: usize,
        min_v4_prefix: u8,
        min_v6_prefix: u8,
    ) -> Vec<CanonicalCidr> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if !out.is_empty() && rng.next_u64().is_multiple_of(4) {
                let idx = rng.next_usize(out.len());
                out.push(out[idx]);
                continue;
            }

            if (rng.next_u64() & 1) == 0 {
                out.push(CanonicalCidr::V4(random_ipv4_cidr(rng, min_v4_prefix)));
            } else {
                out.push(CanonicalCidr::V6(random_ipv6_cidr(rng, min_v6_prefix)));
            }
        }

        out
    }

    fn assert_disjoint_from_safelist(
        effective: &EffectiveBlocklists,
        safelist: &[CanonicalCidr],
        enable_ipv6: bool,
    ) {
        for safe in safelist {
            match safe {
                CanonicalCidr::V4(safe_v4) => {
                    for cidr in &effective.ipv4 {
                        assert!(
                            !cidr_overlaps(CanonicalCidr::V4(*cidr), CanonicalCidr::V4(*safe_v4)),
                            "effective IPv4 entry {cidr} overlaps safelist IPv4 entry {safe_v4}"
                        );
                    }
                }
                CanonicalCidr::V6(safe_v6) => {
                    if !enable_ipv6 {
                        continue;
                    }

                    for cidr in &effective.ipv6 {
                        assert!(
                            !cidr_overlaps(CanonicalCidr::V6(*cidr), CanonicalCidr::V6(*safe_v6)),
                            "effective IPv6 entry {cidr} overlaps safelist IPv6 entry {safe_v6}"
                        );
                    }
                }
            }
        }
    }

    fn expand_ipv4(cidrs: &[Ipv4Cidr]) -> BTreeSet<u32> {
        let mut expanded = BTreeSet::new();
        for cidr in cidrs {
            let interval = IntervalU32::from(*cidr);
            for ip in interval.start..=interval.end {
                expanded.insert(ip);
            }
        }
        expanded
    }

    fn expand_ipv6(cidrs: &[Ipv6Cidr]) -> BTreeSet<u128> {
        let mut expanded = BTreeSet::new();
        for cidr in cidrs {
            let interval = IntervalU128::from(*cidr);
            let mut ip = interval.start;
            loop {
                expanded.insert(ip);
                if ip == interval.end {
                    break;
                }
                ip += 1;
            }
        }
        expanded
    }

    fn assert_ipv4_coverage_exact(cidrs: &[Ipv4Cidr], expected_start: u32, expected_end: u32) {
        let mut intervals = cidrs
            .iter()
            .copied()
            .map(IntervalU32::from)
            .collect::<Vec<_>>();
        intervals.sort_unstable();

        let mut next_start = expected_start;
        for (idx, interval) in intervals.iter().enumerate() {
            assert_eq!(
                interval.start, next_start,
                "IPv4 coverage has a gap or overlap before interval {interval:?}"
            );
            assert!(
                interval.end <= expected_end,
                "IPv4 coverage extends beyond expected end: {interval:?}"
            );

            if interval.end == expected_end {
                assert_eq!(
                    idx + 1,
                    intervals.len(),
                    "IPv4 coverage has extra intervals after expected end"
                );
                return;
            }

            next_start = interval
                .end
                .checked_add(1)
                .expect("IPv4 interval end should not overflow before expected end");
        }

        panic!("IPv4 coverage ended before expected range {expected_start}..={expected_end}");
    }

    fn assert_ipv6_coverage_exact(cidrs: &[Ipv6Cidr], expected: &[(u128, u128)]) {
        let mut intervals = cidrs.iter().copied().map(IntervalU128::from);
        for &(start, end) in expected {
            let mut next = start;
            loop {
                let interval = intervals.next().expect("missing IPv6 coverage");
                assert_eq!(interval.start, next, "IPv6 gap or overlap");
                assert!(
                    interval.end <= end,
                    "coverage extends beyond expected range"
                );
                if interval.end == end {
                    break;
                }
                next = interval.end + 1;
            }
        }
        assert_eq!(intervals.next(), None, "unexpected trailing IPv6 coverage");
    }

    fn v6(cidr: &str) -> Ipv6Cidr {
        let Some(CanonicalCidr::V6(cidr)) = crate::network::parse_ip_cidr_strict(cidr) else {
            panic!("invalid test IPv6 prefix: {cidr}");
        };
        cidr
    }

    #[test]
    fn independent_families_keep_only_explicit_ipv6_bans_and_exemptions() {
        let host = CanonicalCidr::V4(Ipv4Cidr::from_parts(0xcb00_7107, 32));
        let mut baseline = super::BlocklistPolicy::new(
            &[host, CanonicalCidr::V6(v6("2002::/16"))],
            &[],
            Ipv6Policy::Independent,
        );
        let external = [
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0xc000_0207, 32)),
            CanonicalCidr::V6(v6("2002:8000::/17")),
        ];
        assert!(baseline.try_admit_safelist(&external));
        assert_eq!(baseline.into_effective().ipv6, [v6("2002::/17")]);
        assert_eq!(
            compute_effective_blocklists(&[host], &[], Ipv6Policy::Independent).ipv6,
            Vec::<Ipv6Cidr>::new()
        );
    }

    #[test]
    fn every_ipv4_prefix_covers_exactly_its_six_to_four_sites() {
        let host = u32::from_be_bytes([178, 128, 208, 77]);
        for prefix in 0..=32 {
            let ipv4 = Ipv4Cidr::from_parts(host, prefix);
            let interval = IntervalU32::from(ipv4);
            let mut first = [0; 16];
            let mut last = [0xff; 16];
            first[..2].copy_from_slice(&[0x20, 0x02]);
            last[..2].copy_from_slice(&[0x20, 0x02]);
            first[2..6].copy_from_slice(&interval.start.to_be_bytes());
            last[2..6].copy_from_slice(&interval.end.to_be_bytes());
            let effective =
                compute_effective_blocklists(&[CanonicalCidr::V4(ipv4)], &[], Ipv6Policy::Map6to4);
            assert_eq!(effective.ipv4, [ipv4]);
            assert_eq!(effective.ipv6.len(), 1, "IPv4 /{prefix}");
            assert_ipv6_coverage_exact(
                &effective.ipv6,
                &[(u128::from_be_bytes(first), u128::from_be_bytes(last))],
            );
        }
    }

    #[test]
    fn ipv4_exemption_overrides_independent_ipv6_ban_and_ipv6_exempts_only_its_range() {
        let host = Ipv4Cidr::from_parts(u32::from_be_bytes([178, 128, 208, 77]), 32);
        let site = v6("2002:b280:d04d::/48");
        let adjacent_sites = CanonicalCidr::V6(v6("2002:b280:d04c::/47"));
        let ipv4_safe = compute_effective_blocklists(
            &[adjacent_sites],
            &[CanonicalCidr::V4(host)],
            Ipv6Policy::Map6to4,
        );
        assert_eq!(ipv4_safe.ipv6, [v6("2002:b280:d04c::/48")]);
        let half_site_safe = CanonicalCidr::V6(v6("2002:b280:d04d:8000::/49"));
        let effective = compute_effective_blocklists(
            &[CanonicalCidr::V4(host), CanonicalCidr::V6(site)],
            &[half_site_safe],
            Ipv6Policy::Map6to4,
        );
        assert_eq!(effective.ipv4, [host]);
        assert_eq!(effective.ipv6, [v6("2002:b280:d04d::/49")]);
    }

    #[test]
    fn pipeline_collapses_and_carves_per_family() {
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 25)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0080, 25)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(
                0x2001_0db8_0000_0000_0000_0000_0000_0000,
                64,
            )),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 25)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(
                0x2001_0db8_0000_0000_0000_0000_0000_0000,
                65,
            )),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);

        assert_eq!(
            effective.ipv4,
            vec![Ipv4Cidr::from_parts(0x0a00_0080, 25)],
            "collapsed /24 should be carved by /25 safelist"
        );
        assert_eq!(
            effective.ipv6,
            vec![
                Ipv6Cidr::new(
                    "2001:db8:0:0:8000::"
                        .parse::<Ipv6Addr>()
                        .expect("valid ipv6"),
                    65
                )
                .expect("valid cidr"),
                v6("2002:a00:80::/41"),
            ],
            "v6 /64 should be carved by /65 safelist"
        );
    }

    #[test]
    fn ipv6_disable_drops_ipv6_output() {
        let candidates = vec![CanonicalCidr::V6(Ipv6Cidr::from_parts(
            0x2001_0db8_0000_0000_0000_0000_0000_0000,
            64,
        ))];

        let effective = compute_effective_blocklists(&candidates, &[], Ipv6Policy::Disabled);
        assert_eq!(effective.ipv6.len(), 0);
    }

    #[test]
    fn full_address_space_inputs_still_exclude_safelist_endpoints() {
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0, 0)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(0, 0)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0, 32)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(u32::MAX, 32)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(0, 128)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(u128::MAX, 128)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);

        assert_ipv4_coverage_exact(&effective.ipv4, 1, u32::MAX - 1);
        let first = IntervalU128::from(v6("2002::/48"));
        let last = IntervalU128::from(v6("2002:ffff:ffff::/48"));
        assert_ipv6_coverage_exact(
            &effective.ipv6,
            &[
                (1, first.start - 1),
                (first.end + 1, last.start - 1),
                (last.end + 1, u128::MAX - 1),
            ],
        );
        assert_disjoint_from_safelist(&effective, &safelist, true);
    }

    #[test]
    fn safelisting_only_the_last_host_leaves_one_network_per_prefix_length() {
        let candidates = [
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0, 0)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(0, 0)),
        ];
        let safelist = [
            CanonicalCidr::V4(Ipv4Cidr::from_parts(u32::MAX, 32)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(u128::MAX, 128)),
        ];
        let v4_only =
            compute_effective_blocklists(&candidates[..1], &safelist[..1], Ipv6Policy::Disabled);
        let v6_only =
            compute_effective_blocklists(&candidates[1..], &safelist[1..], Ipv6Policy::Map6to4);

        // Each network starts with (prefix - 1) one bits followed by zero bits.
        let expected_v4 = (1_u8..=32)
            .map(|prefix| (u32::MAX - (u32::MAX >> (prefix - 1)), prefix))
            .collect::<Vec<_>>();
        let expected_v6 = (1_u8..=128)
            .map(|prefix| (u128::MAX - (u128::MAX >> (prefix - 1)), prefix))
            .collect::<Vec<_>>();
        let actual_v4 = v4_only
            .ipv4
            .iter()
            .map(|cidr| (u32::from(cidr.network()), cidr.prefix()))
            .collect::<Vec<_>>();
        let actual_v6 = v6_only
            .ipv6
            .iter()
            .map(|cidr| (u128::from(cidr.network()), cidr.prefix()))
            .collect::<Vec<_>>();
        assert_eq!(actual_v4, expected_v4);
        assert_eq!(actual_v6, expected_v6);
    }

    #[test]
    fn safelist_covering_disjoint_candidate_slices_removes_all_overlaps() {
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 26)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0080, 26)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(
                0x2001_0db8_0000_0000_0000_0000_0000_0000,
                124,
            )),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(
                0x2001_0db8_0000_0000_0000_0000_0000_0010,
                124,
            )),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 24)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(
                0x2001_0db8_0000_0000_0000_0000_0000_0000,
                120,
            )),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);
        assert_eq!(effective.ipv4.len(), 0);
        assert_eq!(effective.ipv6.len(), 0);
    }

    #[test]
    fn subtraction_applies_all_safelist_entries_per_family() {
        let v6_base = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128;
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 24)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 120)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 25)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0080, 26)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 121)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 0x80, 122)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);

        assert_eq!(effective.ipv4, vec![Ipv4Cidr::from_parts(0x0a00_00c0, 26)]);
        assert_eq!(
            effective.ipv6,
            vec![
                Ipv6Cidr::from_parts(v6_base + 0xc0, 122),
                v6("2002:a00:c0::/42")
            ]
        );
    }

    #[test]
    fn subtraction_carves_each_candidate_interval_not_just_first_overlap() {
        let v6_base = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128;
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 25)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0100, 24)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 127)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 4, 126)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0100, 25)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 4, 127)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);

        assert_eq!(
            effective.ipv4,
            vec![
                Ipv4Cidr::from_parts(0x0a00_0000, 25),
                Ipv4Cidr::from_parts(0x0a00_0180, 25),
            ]
        );
        assert_eq!(
            effective.ipv6,
            vec![
                Ipv6Cidr::from_parts(v6_base, 127),
                Ipv6Cidr::from_parts(v6_base + 6, 127),
                v6("2002:a00:0::/41"),
                v6("2002:a00:180::/41"),
            ]
        );
    }

    #[test]
    fn subtraction_respects_safelist_supernets() {
        let v6_base = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128;
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0080, 25)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 0x80, 121)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 24)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 120)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);
        assert_eq!(effective.ipv4.len(), 0);
        assert_eq!(effective.ipv6.len(), 0);
    }

    #[test]
    fn subtraction_preserves_no_safelisted_endpoint_addresses() {
        let v6_base = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128;
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 31)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 127)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0001, 32)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 1, 128)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);

        assert_eq!(effective.ipv4, vec![Ipv4Cidr::from_parts(0x0a00_0000, 32)]);
        assert_eq!(
            effective.ipv6,
            vec![Ipv6Cidr::from_parts(v6_base, 128), v6("2002:a00::/48")]
        );
    }

    #[test]
    fn subtraction_handles_unsorted_safelist_ranges() {
        let v6_base = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128;
        let candidates = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 24)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 120)),
        ];
        let safelist = vec![
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0080, 25)),
            CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0000, 25)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base + 0x80, 121)),
            CanonicalCidr::V6(Ipv6Cidr::from_parts(v6_base, 121)),
        ];

        let effective = compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);
        assert_eq!(effective.ipv4.len(), 0);
        assert_eq!(effective.ipv6.len(), 0);
    }

    #[test]
    fn randomized_mixed_family_inputs_never_overlap_safelist() {
        let mut rng = XorShift64::new(0x5f37_59df_5eed_c0de);

        for _ in 0..600 {
            let candidate_count = 1 + rng.next_usize(24);
            let safelist_count = rng.next_usize(24);
            let candidates = random_canonical_cidrs(&mut rng, candidate_count, 0, 0);
            let safelist = random_canonical_cidrs(&mut rng, safelist_count, 0, 0);

            let effective =
                compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Map6to4);
            assert_disjoint_from_safelist(&effective, &safelist, true);

            let effective_ipv4_only =
                compute_effective_blocklists(&candidates, &safelist, Ipv6Policy::Disabled);
            assert_eq!(effective_ipv4_only.ipv6.len(), 0);
            assert_disjoint_from_safelist(&effective_ipv4_only, &safelist, false);
        }
    }

    #[test]
    fn randomized_ipv4_narrow_prefix_matches_bruteforce_model() {
        let mut rng = XorShift64::new(0x1234_5678_9abc_def0);

        for _ in 0..400 {
            let candidate_count = 1 + rng.next_usize(12);
            let safelist_count = rng.next_usize(12);
            let base = 0xcb00_7100;
            let mut candidates = vec![
                Ipv4Cidr::from_parts(base, 29),
                Ipv4Cidr::from_parts(base + 512, 32),
            ];
            let mut safelist = vec![
                Ipv4Cidr::from_parts(base + 1, 32),
                Ipv4Cidr::from_parts(base + 256, 32),
            ];

            for _ in 0..candidate_count {
                let cidr = random_ipv4_cidr(&mut rng, 29);
                candidates.push(Ipv4Cidr::from_parts(
                    base + (u32::from(cidr.network()) & 255),
                    cidr.prefix(),
                ));
            }
            for _ in 0..safelist_count {
                let cidr = random_ipv4_cidr(&mut rng, 29);
                safelist.push(Ipv4Cidr::from_parts(
                    base + (u32::from(cidr.network()) & 255),
                    cidr.prefix(),
                ));
            }

            let candidate_canonical = candidates
                .iter()
                .copied()
                .map(CanonicalCidr::V4)
                .collect::<Vec<_>>();
            let safelist_canonical = safelist
                .iter()
                .copied()
                .map(CanonicalCidr::V4)
                .collect::<Vec<_>>();

            let effective = compute_effective_blocklists(
                &candidate_canonical,
                &safelist_canonical,
                Ipv6Policy::Map6to4,
            );
            assert_disjoint_from_safelist(&effective, &safelist_canonical, true);

            let mut expected = expand_ipv4(&candidates);
            let candidate_addresses = expected.len();
            for safe_ip in expand_ipv4(&safelist) {
                expected.remove(&safe_ip);
            }
            assert!(expected.len() < candidate_addresses);
            assert!(expected.contains(&(base + 512)));
            let actual = expand_ipv4(&effective.ipv4);

            assert_eq!(
                actual, expected,
                "effective IPv4 set must equal candidate-safelist"
            );
        }
    }

    #[test]
    fn randomized_ipv6_narrow_prefix_matches_bruteforce_model() {
        let mut rng = XorShift64::new(0x0fed_cba9_8765_4321);

        for _ in 0..250 {
            let candidate_count = 1 + rng.next_usize(8);
            let safelist_count = rng.next_usize(8);
            let base = 0x2001_0db8_0000_0000_0000_0000_0000_0000;
            let mut candidates = vec![
                Ipv6Cidr::from_parts(base, 126),
                Ipv6Cidr::from_parts(base + 512, 128),
            ];
            let mut safelist = vec![
                Ipv6Cidr::from_parts(base + 1, 128),
                Ipv6Cidr::from_parts(base + 256, 128),
            ];

            for _ in 0..candidate_count {
                let cidr = random_ipv6_cidr(&mut rng, 126);
                candidates.push(Ipv6Cidr::from_parts(
                    base + (u128::from(cidr.network()) & 255),
                    cidr.prefix(),
                ));
            }
            for _ in 0..safelist_count {
                let cidr = random_ipv6_cidr(&mut rng, 126);
                safelist.push(Ipv6Cidr::from_parts(
                    base + (u128::from(cidr.network()) & 255),
                    cidr.prefix(),
                ));
            }

            let candidate_canonical = candidates
                .iter()
                .copied()
                .map(CanonicalCidr::V6)
                .collect::<Vec<_>>();
            let safelist_canonical = safelist
                .iter()
                .copied()
                .map(CanonicalCidr::V6)
                .collect::<Vec<_>>();

            let effective = compute_effective_blocklists(
                &candidate_canonical,
                &safelist_canonical,
                Ipv6Policy::Map6to4,
            );
            assert_disjoint_from_safelist(&effective, &safelist_canonical, true);

            let mut expected = expand_ipv6(&candidates);
            let candidate_addresses = expected.len();
            for safe_ip in expand_ipv6(&safelist) {
                expected.remove(&safe_ip);
            }
            assert!(expected.len() < candidate_addresses);
            assert!(expected.contains(&(base + 512)));
            let actual = expand_ipv6(&effective.ipv6);

            assert_eq!(
                actual, expected,
                "effective IPv6 set must equal candidate-safelist"
            );
        }
    }
}
