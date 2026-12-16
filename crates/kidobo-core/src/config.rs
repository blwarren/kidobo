//! In-memory TOML configuration parsing, defaults, and validation.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use toml_edit::de::from_str as parse_toml_str;

use crate::config_validation::{
    bounded_newtype, bounded_u32, non_empty, parse_chain_action, parse_cidr_field_strict,
    required_non_empty, validate_http_url, validate_ipset_set_name, validate_ipset_set_type,
};
use crate::network::CanonicalCidr;

/// Default kernel ipset type used for managed sets.
pub const DEFAULT_IPSET_TYPE: &str = "hash:net";
/// Maximum byte length of a managed ipset name.
pub const IPSET_NAME_MAX_LEN: usize = 31;
/// Default firewall action for matched addresses.
pub const DEFAULT_CHAIN_ACTION: FirewallAction = FirewallAction::Drop;
/// Default ipset hash table size.
pub const DEFAULT_HASHSIZE: u32 = 65_536;
/// Default and maximum supported number of entries per managed ipset.
pub const DEFAULT_MAXELEM: u32 = 500_000;
/// Default ipset entry timeout; zero means entries do not expire.
pub const DEFAULT_TIMEOUT: u32 = 0;
/// Maximum entry timeout accepted by ipset, in seconds.
pub const IPSET_TIMEOUT_SECS_MAX: u32 = 2_147_483;
/// Default timeout for a remote source request.
pub const DEFAULT_REMOTE_TIMEOUT_SECS: u32 = 30;
/// Default age after which an ASN cache is eligible for refresh.
pub const DEFAULT_ASN_CACHE_STALE_AFTER_SECS: u32 = 24 * 60 * 60;
/// Whether GitHub metadata networks are included by default.
pub const DEFAULT_INCLUDE_GITHUB_META: bool = true;
/// GitHub metadata categories included when no explicit category list is configured.
pub const DEFAULT_GITHUB_META_CATEGORIES: [&str; 4] = ["api", "git", "hooks", "packages"];
/// Default GitHub metadata API endpoint.
pub const DEFAULT_GITHUB_META_URL: &str = "https://api.github.com/meta";
/// Maximum accepted remote request timeout.
pub const REMOTE_TIMEOUT_SECS_MAX: u32 = 3600;
/// Maximum accepted ASN cache refresh interval.
pub const ASN_CACHE_STALE_AFTER_SECS_MAX: u32 = 7 * 24 * 60 * 60;
const LEGACY_REMOTE_CACHE_STALE_AFTER_SECS_MAX: u32 = 7 * 24 * 60 * 60;

/// Validated, non-zero, power-of-two ipset hash table size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HashsizePow2(NonZeroU32);

impl HashsizePow2 {
    #[must_use]
    /// Validates a raw hash size.
    ///
    /// Returns `None` for zero or a value that is not a power of two.
    pub fn new(value: u32) -> Option<Self> {
        let non_zero = NonZeroU32::new(value)?;
        if value.is_power_of_two() {
            Some(Self(non_zero))
        } else {
            None
        }
    }

    #[must_use]
    /// Returns the validated raw value.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<HashsizePow2> for u32 {
    fn from(value: HashsizePow2) -> Self {
        value.get()
    }
}

/// Validated, non-zero ipset capacity within Kidobo's supported limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MaxElem(NonZeroU32);

impl MaxElem {
    #[must_use]
    /// Validates a raw capacity.
    ///
    /// Returns `None` for zero or a value above [`DEFAULT_MAXELEM`].
    pub fn new(value: u32) -> Option<Self> {
        let non_zero = NonZeroU32::new(value)?;
        if value <= DEFAULT_MAXELEM {
            Some(Self(non_zero))
        } else {
            None
        }
    }

    #[must_use]
    /// Returns the validated raw value.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<MaxElem> for u32 {
    fn from(value: MaxElem) -> Self {
        value.get()
    }
}

/// Validated, non-zero remote request timeout in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RemoteTimeoutSecs(NonZeroU32);

impl RemoteTimeoutSecs {
    #[must_use]
    /// Validates a raw timeout.
    ///
    /// Returns `None` for zero or a value above [`REMOTE_TIMEOUT_SECS_MAX`].
    pub fn new(value: u32) -> Option<Self> {
        let non_zero = NonZeroU32::new(value)?;
        if value <= REMOTE_TIMEOUT_SECS_MAX {
            Some(Self(non_zero))
        } else {
            None
        }
    }

    #[must_use]
    /// Returns the validated timeout in seconds.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<RemoteTimeoutSecs> for u32 {
    fn from(value: RemoteTimeoutSecs) -> Self {
        value.get()
    }
}

/// Validated, non-zero ASN cache refresh interval in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AsnCacheStaleAfterSecs(NonZeroU32);

impl AsnCacheStaleAfterSecs {
    #[must_use]
    /// Validates a raw refresh interval.
    ///
    /// Returns `None` for zero or a value above [`ASN_CACHE_STALE_AFTER_SECS_MAX`].
    pub fn new(value: u32) -> Option<Self> {
        let non_zero = NonZeroU32::new(value)?;
        if value <= ASN_CACHE_STALE_AFTER_SECS_MAX {
            Some(Self(non_zero))
        } else {
            None
        }
    }

    #[must_use]
    /// Returns the validated refresh interval in seconds.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<AsnCacheStaleAfterSecs> for u32 {
    fn from(value: AsnCacheStaleAfterSecs) -> Self {
        value.get()
    }
}

/// Complete validated Kidobo configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Firewall backend and address policy.
    pub firewall: FirewallConfig,
    /// Managed ipset and firewall settings.
    pub ipset: IpsetConfig,
    /// Networks carved out of the effective blocklist.
    pub safe: SafeConfig,
    /// Remote blocklist source settings.
    pub remote: RemoteConfig,
    /// ASN source and cache settings.
    pub asn: AsnConfig,
}

/// Firewall implementation settings shared by the command workflows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    /// Firewall implementation used by Kidobo.
    pub backend: FirewallBackend,
    /// Extend IPv4 bans and exemptions to 6to4 prefixes when IPv6 is enabled.
    pub enable_6to4: bool,
}

/// Firewall implementation selected by configuration.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallBackend {
    /// Manage iptables-family chains and ipsets.
    #[default]
    Iptables,
    /// Manage nftables tables and native sets.
    Nftables,
}

/// Managed ipset and firewall settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsetConfig {
    /// IPv4 ipset name.
    pub set_name: String,
    /// IPv6 ipset name.
    pub set_name_v6: String,
    /// Whether IPv6 enforcement is enabled.
    pub enable_ipv6: bool,
    /// Firewall action applied to set matches.
    pub chain_action: FirewallAction,
    /// Nonempty kernel ipset type validated for allowed characters, not supported type names.
    /// `hash:net` is the supported managed type.
    pub set_type: String,
    /// Initial ipset hash table size.
    pub hashsize: HashsizePow2,
    /// Maximum number of entries in each managed set.
    pub maxelem: MaxElem,
    /// Kernel timeout assigned to entries; zero disables expiry.
    pub timeout: u32,
}

/// Firewall verdict applied to a matching address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallAction {
    /// Silently discard the packet.
    Drop,
    /// Reject the packet with the firewall's standard response.
    Reject,
}

/// Safelist and GitHub metadata configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeConfig {
    /// Explicit CIDRs that must be removed from effective blocklists.
    pub ips: Vec<CanonicalCidr>,
    /// Whether GitHub metadata CIDRs participate in safelisting.
    pub include_github_meta: bool,
    /// Configured GitHub metadata endpoint.
    pub github_meta_url: String,
    /// Category selection; `None` uses defaults and an empty list selects all categories.
    pub github_meta_categories: Option<Vec<String>>,
}

/// Remote blocklist configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
    /// Validated HTTP(S) feed URLs in configured order. Their spelling after trimming
    /// determines the cache key for each feed.
    pub urls: Vec<String>,
    /// Per-request timeout.
    pub timeout_secs: RemoteTimeoutSecs,
}

/// Source of prefixes for one autonomous system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AsnProvider {
    /// Originating prefixes observed by RIPE RIS.
    Ripe,
    /// Registered prefixes returned by bgpq4.
    Bgpq4,
}

impl std::fmt::Display for AsnProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ripe => "ripe",
            Self::Bgpq4 => "bgpq4",
        })
    }
}

/// Autonomous-system blocklist configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnConfig {
    /// Sorted, unique autonomous-system numbers to block.
    pub banned: Vec<u32>,
    /// Nonempty list of distinct prefix sources in priority order.
    pub providers: Vec<AsnProvider>,
    /// Age after which cached ASN prefixes should be refreshed.
    pub cache_stale_after_secs: AsnCacheStaleAfterSecs,
}

/// Interpreted GitHub metadata category selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubMetaCategoryMode {
    /// Use Kidobo's documented default category set.
    Default,
    /// Accept every network category returned by the endpoint.
    All,
    /// Accept only the listed category names.
    Explicit(Vec<String>),
}

impl SafeConfig {
    #[must_use]
    /// Resolves the compatibility-sensitive optional category representation.
    pub fn github_meta_category_mode(&self) -> GithubMetaCategoryMode {
        match &self.github_meta_categories {
            None => GithubMetaCategoryMode::Default,
            Some(values) if values.is_empty() => GithubMetaCategoryMode::All,
            Some(values) => GithubMetaCategoryMode::Explicit(values.clone()),
        }
    }
}

/// Error produced while parsing or validating configuration text.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The input is not valid TOML or does not match the expected schema.
    #[error("failed to parse TOML config: {reason}")]
    Parse {
        /// Parser diagnostic suitable for operator-facing error context.
        reason: String,
    },

    /// The required `[ipset]` table is absent.
    #[error("missing required config section `[ipset]`")]
    MissingIpsetSection,

    /// A known field violates its semantic constraints.
    #[error("invalid config value for `{field}`: {reason}")]
    InvalidField {
        /// Stable configuration field path.
        field: &'static str,
        /// Human-readable validation failure.
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    firewall: Option<FirewallConfig>,
    ipset: Option<RawIpsetConfig>,
    safe: Option<RawSafeConfig>,
    remote: Option<RawRemoteConfig>,
    asn: Option<RawAsnConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIpsetConfig {
    set_name: Option<String>,
    set_name_v6: Option<String>,
    enable_ipv6: Option<bool>,
    chain_action: Option<String>,
    set_type: Option<String>,
    hashsize: Option<i64>,
    maxelem: Option<i64>,
    timeout: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawSafeConfig {
    ips: Option<Vec<String>>,
    include_github_meta: Option<bool>,
    github_meta_url: Option<String>,
    github_meta_categories: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRemoteConfig {
    urls: Option<Vec<String>>,
    timeout_secs: Option<i64>,
    cache_stale_after_secs: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawAsnConfig {
    banned: Option<Vec<i64>>,
    providers: Option<Vec<AsnProvider>>,
    cache_stale_after_secs: Option<i64>,
}

/// How IPv6 networks participate in blocklist computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Policy {
    /// Skip all IPv6 enforcement.
    Disabled,
    /// Only explicit IPv6 entries affect IPv6 coverage.
    Independent,
    /// Also map IPv4 bans and exemptions into the 6to4 range.
    Map6to4,
}

impl Config {
    /// Resolves the configured mapping preference against IPv6 availability.
    #[must_use]
    pub fn ipv6_policy(&self) -> Ipv6Policy {
        if !self.ipset.enable_ipv6 {
            Ipv6Policy::Disabled
        } else if self.firewall.enable_6to4 {
            Ipv6Policy::Map6to4
        } else {
            Ipv6Policy::Independent
        }
    }

    /// Parses and validates configuration from in-memory TOML.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the TOML is malformed, a required section or field is
    /// missing, or any configured value violates its domain constraints.
    pub fn from_toml_str(contents: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = parse_toml_str(contents).map_err(|err| ConfigError::Parse {
            reason: err.to_string(),
        })?;

        Self::from_raw(raw)
    }

    fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let raw_ipset = raw.ipset.ok_or(ConfigError::MissingIpsetSection)?;
        let ipset = parse_ipset(raw_ipset)?;
        let safe = parse_safe(raw.safe.unwrap_or_default())?;
        let remote = parse_remote(raw.remote.unwrap_or_default())?;
        let asn = parse_asn(raw.asn.unwrap_or_default())?;

        Ok(Self {
            firewall: raw.firewall.unwrap_or_default(),
            ipset,
            safe,
            remote,
            asn,
        })
    }
}

fn parse_ipset(raw: RawIpsetConfig) -> Result<IpsetConfig, ConfigError> {
    let set_name = required_non_empty(raw.set_name, "ipset.set_name")?;
    validate_ipset_set_name(&set_name, "ipset.set_name")?;

    let enable_ipv6 = raw.enable_ipv6.unwrap_or(true);
    let set_name_v6 = if let Some(value) = raw.set_name_v6 {
        let parsed = non_empty(&value, "ipset.set_name_v6")?;
        validate_ipset_set_name(parsed, "ipset.set_name_v6")?;
        parsed.to_owned()
    } else {
        let derived = format!("{set_name}-v6");
        if enable_ipv6 {
            validate_ipset_set_name(&derived, "ipset.set_name_v6")?;
        }
        derived
    };
    if set_name_v6 == set_name {
        return Err(ConfigError::InvalidField {
            field: "ipset.set_name_v6",
            reason: "must differ from ipset.set_name".to_string(),
        });
    }

    let chain_action = parse_chain_action(raw.chain_action)?;
    let set_type = match raw.set_type {
        Some(value) => {
            let parsed = non_empty(&value, "ipset.set_type")?;
            validate_ipset_set_type(parsed)?;
            parsed.to_owned()
        }
        None => DEFAULT_IPSET_TYPE.to_string(),
    };

    let hashsize = bounded_u32(
        raw.hashsize.unwrap_or(i64::from(DEFAULT_HASHSIZE)),
        "ipset.hashsize",
        1,
        u32::MAX,
    )?;
    let hashsize = HashsizePow2::new(hashsize).ok_or_else(|| ConfigError::InvalidField {
        field: "ipset.hashsize",
        reason: "must be a power-of-two positive integer".to_string(),
    })?;

    let maxelem = bounded_newtype(
        raw.maxelem.unwrap_or(i64::from(DEFAULT_MAXELEM)),
        "ipset.maxelem",
        DEFAULT_MAXELEM,
        MaxElem::new,
    )?;

    let timeout = bounded_u32(
        raw.timeout.unwrap_or(i64::from(DEFAULT_TIMEOUT)),
        "ipset.timeout",
        0,
        IPSET_TIMEOUT_SECS_MAX,
    )?;

    Ok(IpsetConfig {
        set_name,
        set_name_v6,
        enable_ipv6,
        chain_action,
        set_type,
        hashsize,
        maxelem,
        timeout,
    })
}

fn parse_safe(raw: RawSafeConfig) -> Result<SafeConfig, ConfigError> {
    let mut ips = Vec::new();
    if let Some(values) = raw.ips {
        for value in values {
            let parsed = parse_cidr_field_strict(non_empty(&value, "safe.ips")?, "safe.ips")?;
            ips.push(parsed);
        }
    }

    let include_github_meta = raw
        .include_github_meta
        .unwrap_or(DEFAULT_INCLUDE_GITHUB_META);

    let github_meta_url = match raw.github_meta_url {
        Some(value) => {
            let parsed = non_empty(&value, "safe.github_meta_url")?;
            validate_http_url(parsed, "safe.github_meta_url")?;
            parsed.to_owned()
        }
        None => DEFAULT_GITHUB_META_URL.to_string(),
    };

    let github_meta_categories = match raw.github_meta_categories {
        None => None,
        Some(values) => {
            let mut normalized = Vec::with_capacity(values.len());
            for value in values {
                normalized.push(non_empty(&value, "safe.github_meta_categories")?.to_owned());
            }
            Some(normalized)
        }
    };

    Ok(SafeConfig {
        ips,
        include_github_meta,
        github_meta_url,
        github_meta_categories,
    })
}

fn parse_remote(raw: RawRemoteConfig) -> Result<RemoteConfig, ConfigError> {
    let mut urls = Vec::new();
    if let Some(values) = raw.urls {
        for value in values {
            let parsed = non_empty(&value, "remote.urls")?;
            validate_http_url(parsed, "remote.urls")?;
            urls.push(parsed.to_owned());
        }
    }

    let timeout_secs = bounded_newtype(
        raw.timeout_secs
            .unwrap_or(i64::from(DEFAULT_REMOTE_TIMEOUT_SECS)),
        "remote.timeout_secs",
        REMOTE_TIMEOUT_SECS_MAX,
        RemoteTimeoutSecs::new,
    )?;

    // This overlap-analysis setting was removed from the runtime model, but is
    // still validated when present so existing operator configs remain valid.
    if let Some(value) = raw.cache_stale_after_secs {
        bounded_u32(
            value,
            "remote.cache_stale_after_secs",
            1,
            LEGACY_REMOTE_CACHE_STALE_AFTER_SECS_MAX,
        )?;
    }

    Ok(RemoteConfig { urls, timeout_secs })
}

fn parse_asn(raw: RawAsnConfig) -> Result<AsnConfig, ConfigError> {
    let mut banned = Vec::new();
    if let Some(values) = raw.banned {
        for value in values {
            let parsed = bounded_u32(value, "asn.banned", 1, u32::MAX)?;
            banned.push(parsed);
        }
    }
    banned.sort_unstable();
    banned.dedup();

    let providers = raw
        .providers
        .unwrap_or_else(|| vec![AsnProvider::Ripe, AsnProvider::Bgpq4]);
    if providers.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "asn.providers",
            reason: "must contain at least one provider".to_string(),
        });
    }
    for (index, provider) in providers.iter().enumerate() {
        if providers.iter().take(index).any(|seen| seen == provider) {
            return Err(ConfigError::InvalidField {
                field: "asn.providers",
                reason: format!("duplicate provider `{provider}`"),
            });
        }
    }

    let cache_stale_after_secs = bounded_newtype(
        raw.cache_stale_after_secs
            .unwrap_or(i64::from(DEFAULT_ASN_CACHE_STALE_AFTER_SECS)),
        "asn.cache_stale_after_secs",
        ASN_CACHE_STALE_AFTER_SECS_MAX,
        AsnCacheStaleAfterSecs::new,
    )?;

    Ok(AsnConfig {
        banned,
        providers,
        cache_stale_after_secs,
    })
}

#[cfg(test)]
mod tests {
    use crate::network::{CanonicalCidr, Ipv4Cidr};

    use super::{
        AsnCacheStaleAfterSecs, AsnProvider, Config, ConfigError, FirewallAction, FirewallBackend,
        GithubMetaCategoryMode, HashsizePow2, MaxElem, RemoteTimeoutSecs,
    };
    use crate::config_validation::validate_ipset_set_name;

    #[test]
    fn validated_numeric_types_convert_without_losing_values() {
        assert_eq!(
            u32::from(HashsizePow2::new(8_192).expect("valid hashsize")),
            8_192
        );
        assert_eq!(
            u32::from(MaxElem::new(123_456).expect("valid maxelem")),
            123_456
        );
        assert_eq!(
            u32::from(RemoteTimeoutSecs::new(45).expect("valid timeout")),
            45
        );
        assert_eq!(
            u32::from(AsnCacheStaleAfterSecs::new(9_000).expect("valid ASN cache age")),
            9_000
        );
    }

    #[test]
    fn parses_minimal_config_and_applies_defaults() {
        let config = Config::from_toml_str("[ipset]\nset_name = 'kidobo'\n").expect("parse");

        assert_eq!(config.firewall.backend, FirewallBackend::Iptables);
        assert_eq!(config.ipset.set_name, "kidobo");
        assert_eq!(config.ipset.set_name_v6, "kidobo-v6");
        assert!(config.ipset.enable_ipv6);
        assert!(!config.firewall.enable_6to4);
        assert_eq!(config.ipset.chain_action, FirewallAction::Drop);
        assert_eq!(config.ipset.set_type, "hash:net");
        assert_eq!(config.ipset.hashsize.get(), 65_536);
        assert_eq!(config.ipset.maxelem.get(), 500_000);
        assert_eq!(config.ipset.timeout, 0);
        assert_eq!(config.safe.ips.len(), 0);
        assert!(config.safe.include_github_meta);
        assert_eq!(config.safe.github_meta_url, "https://api.github.com/meta");
        assert_eq!(
            config.safe.github_meta_category_mode(),
            GithubMetaCategoryMode::Default
        );
        assert_eq!(config.remote.urls, Vec::<String>::new());
        assert_eq!(config.remote.timeout_secs.get(), 30);
        assert_eq!(config.asn.banned.len(), 0);
        assert_eq!(
            config.asn.providers,
            [AsnProvider::Ripe, AsnProvider::Bgpq4]
        );
        assert_eq!(config.asn.cache_stale_after_secs.get(), 86_400);
    }

    #[test]
    fn firewall_backend_is_explicit_and_rejects_unknown_values() {
        let config = Config::from_toml_str(
            "[firewall]\nbackend = 'nftables'\n[ipset]\nset_name = 'existing'\nmaxelem = 25\n",
        )
        .expect("native config");
        assert_eq!(config.firewall.backend, FirewallBackend::Nftables);
        assert_eq!(config.ipset.maxelem.get(), 25);
        for value in ["auto", "nft"] {
            let unknown =
                format!("[firewall]\nbackend = '{value}'\n[ipset]\nset_name = 'kidobo'\n");
            Config::from_toml_str(&unknown).expect_err("unknown firewall backend");
        }
    }

    #[test]
    fn text_fields_trim_surrounding_whitespace() {
        let config = Config::from_toml_str(
            "[ipset]\n\
             set_name = '  kidobo  '\n\
             set_name_v6 = '  custom-v6  '\n\
             set_type = '  hash:net  '\n\
             chain_action = '  rEjEcT  '\n\
             [safe]\n\
             ips = ['\t\u{2003}10.0.0.1\u{2003}\t']\n\
             github_meta_url = '  https://example.com/meta  '\n\
             github_meta_categories = ['  api  ', '  hooks  ']\n\
             [remote]\n\
             urls = ['  https://example.com/list.txt  ']\n",
        )
        .expect("parse trimmed text");

        assert_eq!(config.ipset.set_name, "kidobo");
        assert_eq!(config.ipset.set_name_v6, "custom-v6");
        assert_eq!(config.ipset.set_type, "hash:net");
        assert_eq!(config.ipset.chain_action, FirewallAction::Reject);
        assert_eq!(
            config.safe.ips,
            vec![CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0001, 32))]
        );
        assert_eq!(config.safe.github_meta_url, "https://example.com/meta");
        assert_eq!(
            config.safe.github_meta_categories,
            Some(vec!["api".to_string(), "hooks".to_string()])
        );
        assert_eq!(config.remote.urls, ["https://example.com/list.txt"]);
    }

    #[test]
    fn text_fields_reject_empty_or_whitespace_only_values() {
        for (field, is_list) in [
            ("ipset.set_name", false),
            ("ipset.set_name_v6", false),
            ("ipset.set_type", false),
            ("ipset.chain_action", false),
            ("safe.ips", true),
            ("safe.github_meta_url", false),
            ("safe.github_meta_categories", true),
            ("remote.urls", true),
        ] {
            for value in ["", " \t\u{2003} "] {
                let mut contents = String::new();
                if field != "ipset.set_name" {
                    contents.push_str("ipset.set_name = 'kidobo'\n");
                }
                let assignment = if is_list {
                    format!("{field} = ['{value}']\n")
                } else {
                    format!("{field} = '{value}'\n")
                };
                contents.push_str(&assignment);

                let error = Config::from_toml_str(&contents).expect_err("empty text must fail");
                assert_eq!(
                    error,
                    ConfigError::InvalidField {
                        field,
                        reason: "value must not be empty".to_string(),
                    },
                    "unexpected error for {field}={value:?}"
                );
            }
        }
    }

    #[test]
    fn set_name_v6_must_not_match_set_name() {
        let err = Config::from_toml_str("[ipset]\nset_name = 'kidobo'\nset_name_v6 = 'kidobo'\n")
            .expect_err("must fail");

        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name_v6",
                reason: "must differ from ipset.set_name".to_string(),
            }
        );
    }

    #[test]
    fn set_names_reject_option_prefixes_for_both_families() {
        for field in ["ipset.set_name", "ipset.set_name_v6"] {
            for name in ["-", "-q", "-exist", "--help", " -q "] {
                for enabled in [false, true] {
                    let other = if field == "ipset.set_name" {
                        "ipset.set_name_v6 = 'custom-v6'"
                    } else {
                        "ipset.set_name = 'kidobo'"
                    };
                    let error = Config::from_toml_str(&format!(
                        "{field} = '{name}'\n{other}\nipset.enable_ipv6 = {enabled}\n"
                    ))
                    .expect_err("set names must not become command options");
                    assert_eq!(
                        error,
                        ConfigError::InvalidField {
                            field,
                            reason: "must not start with '-'".to_string(),
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn set_names_preserve_allowed_punctuation() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name = '.kidobo_v4-set'\nset_name_v6 = '_kidobo.v6-set'\n",
        )
        .expect("leading dots and underscores and internal hyphens remain valid");
        assert_eq!(config.ipset.set_name, ".kidobo_v4-set");
        assert_eq!(config.ipset.set_name_v6, "_kidobo.v6-set");
    }

    #[test]
    fn ipset_timeout_matches_kernel_limits() {
        for seconds in [0, 2_147_483] {
            let config = Config::from_toml_str(&format!(
                "[ipset]\nset_name = 'kidobo'\ntimeout = {seconds}\n"
            ))
            .expect("supported timeout");
            assert_eq!(config.ipset.timeout, seconds);
        }
        for seconds in [2_147_484_i64, 2_592_000, -1, 4_294_967_296] {
            let error = Config::from_toml_str(&format!(
                "[ipset]\nset_name = 'kidobo'\ntimeout = {seconds}\n"
            ))
            .expect_err("unsupported timeout");
            assert_eq!(
                error,
                ConfigError::InvalidField {
                    field: "ipset.timeout",
                    reason: "must be between 0 and 2147483".to_string(),
                }
            );
        }
    }

    #[test]
    fn set_name_v6_must_not_match_set_name_when_ipv6_disabled() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name = 'kidobo'\nset_name_v6 = 'kidobo'\nenable_ipv6 = false\n",
        )
        .expect_err("must fail");

        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name_v6",
                reason: "must differ from ipset.set_name".to_string(),
            }
        );
    }

    #[test]
    fn enable_ipv6_false_does_not_require_valid_derived_v6_set_name() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name='kidobo-name-that-is-thirty-one'\nenable_ipv6=false\n",
        )
        .expect("parse");

        assert_eq!(config.ipset.set_name, "kidobo-name-that-is-thirty-one");
        assert!(!config.ipset.enable_ipv6);
    }

    #[test]
    fn enabled_ipv6_requires_valid_derived_v6_set_name() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo-name-that-is-thirty-one'\n")
            .expect_err("must fail");

        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name_v6",
                reason: "must be 31 characters or fewer".to_string(),
            }
        );
    }

    #[test]
    fn chain_action_accepts_drop_or_reject_case_insensitively() {
        let drop_config =
            Config::from_toml_str("[ipset]\nset_name='kidobo'\nchain_action='drop'\n")
                .expect("parse");
        assert_eq!(drop_config.ipset.chain_action, FirewallAction::Drop);

        let reject_config =
            Config::from_toml_str("[ipset]\nset_name='kidobo'\nchain_action='REJECT'\n")
                .expect("parse");
        assert_eq!(reject_config.ipset.chain_action, FirewallAction::Reject);
    }

    #[test]
    fn chain_action_rejects_invalid_values() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo'\nchain_action='ACCEPT'\n")
            .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.chain_action",
                reason: "must be DROP or REJECT".to_string(),
            }
        );
    }

    #[test]
    fn safe_empty_categories_means_all() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[safe]\ngithub_meta_categories=[]\n",
        )
        .expect("parse");

        assert_eq!(
            config.safe.github_meta_category_mode(),
            GithubMetaCategoryMode::All
        );
    }

    #[test]
    fn safe_ips_reject_invalid_cidr_tokens() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo'\n[safe]\nips=['not-an-ip']\n")
            .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "safe.ips",
                reason: "invalid IP/CIDR token `not-an-ip`".to_string(),
            }
        );
    }

    #[test]
    fn safe_explicit_categories_are_preserved() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[safe]\ngithub_meta_categories=['api','hooks']\n",
        )
        .expect("parse");

        assert_eq!(
            config.safe.github_meta_category_mode(),
            GithubMetaCategoryMode::Explicit(vec!["api".to_string(), "hooks".to_string()])
        );
    }

    #[test]
    fn safe_github_meta_url_must_be_http_or_https() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[safe]\ngithub_meta_url='ftp://example.com/meta'\n",
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "safe.github_meta_url",
                reason: "must be a valid http:// or https:// URL with a host".to_string(),
            }
        );
    }

    #[test]
    fn safe_github_meta_url_must_be_structurally_valid() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[safe]\ngithub_meta_url='https://'\n",
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "safe.github_meta_url",
                reason: "must be a valid http:// or https:// URL with a host".to_string(),
            }
        );
    }

    #[test]
    fn asn_banned_values_are_deduped_and_sorted() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[asn]\nbanned=[64513,64512,64513]\n",
        )
        .expect("parse");
        assert_eq!(config.asn.banned, vec![64512, 64513]);
    }

    #[test]
    fn asn_rejects_invalid_values() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo'\n[asn]\nbanned=[0]\n")
            .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "asn.banned",
                reason: format!("must be between {} and {}", 1, u32::MAX),
            }
        );
    }

    #[test]
    fn asn_providers_preserve_priority_and_validate_each_entry() {
        let parse = |providers: &str| {
            Config::from_toml_str(&format!(
                "[ipset]\nset_name='kidobo'\n[asn]\nproviders={providers}\n"
            ))
        };
        for (input, expected) in [
            (
                "['bgpq4', 'ripe']",
                vec![AsnProvider::Bgpq4, AsnProvider::Ripe],
            ),
            ("['ripe']", vec![AsnProvider::Ripe]),
            ("['bgpq4']", vec![AsnProvider::Bgpq4]),
        ] {
            assert_eq!(
                parse(input).expect("valid providers").asn.providers,
                expected
            );
        }
        for input in [
            "[]",
            "['ripe', 'ripe']",
            "['bgpq4', 'ripe', 'bgpq4']",
            "['unknown']",
            "'ripe'",
        ] {
            assert!(parse(input).is_err(), "providers={input}");
        }
    }

    #[test]
    fn asn_cache_stale_after_secs_must_be_within_allowed_range() {
        let config = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[asn]\ncache_stale_after_secs=604800\n",
        )
        .expect("accept maximum ASN cache age");
        assert_eq!(config.asn.cache_stale_after_secs.get(), 604_800);

        for value in [0, 604_801] {
            let error = Config::from_toml_str(&format!(
                "[ipset]\nset_name='kidobo'\n[asn]\ncache_stale_after_secs={value}\n"
            ))
            .expect_err("reject out-of-range ASN cache age");
            assert_eq!(
                error,
                ConfigError::InvalidField {
                    field: "asn.cache_stale_after_secs",
                    reason: "must be between 1 and 604800".to_string(),
                },
                "cache_stale_after_secs={value}"
            );
        }
    }

    #[test]
    fn missing_ipset_section_fails() {
        let err = Config::from_toml_str("[safe]\nips=[]\n").expect_err("must fail");
        assert_eq!(err, ConfigError::MissingIpsetSection);
    }

    #[test]
    fn missing_set_name_fails() {
        let err = Config::from_toml_str("[ipset]\n").expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name",
                reason: "value is required".to_string(),
            }
        );
    }

    #[test]
    fn hashsize_distinguishes_out_of_range_from_non_power_of_two() {
        for (value, reason) in [
            (0, "must be between 1 and 4294967295"),
            (4_294_967_297_i64, "must be between 1 and 4294967295"),
            (100, "must be a power-of-two positive integer"),
        ] {
            let error =
                Config::from_toml_str(&format!("[ipset]\nset_name='kidobo'\nhashsize={value}\n"))
                    .expect_err("reject invalid hash size");
            assert_eq!(
                error,
                ConfigError::InvalidField {
                    field: "ipset.hashsize",
                    reason: reason.to_string(),
                },
                "hashsize={value}"
            );
        }
    }

    #[test]
    fn maxelem_must_be_in_allowed_range() {
        for value in [-1, 0, 500_001, 4_294_967_297_i64] {
            let error =
                Config::from_toml_str(&format!("[ipset]\nset_name='kidobo'\nmaxelem={value}\n"))
                    .expect_err("reject out-of-range capacity");
            assert_eq!(
                error,
                ConfigError::InvalidField {
                    field: "ipset.maxelem",
                    reason: "must be between 1 and 500000".to_string(),
                },
                "maxelem={value}"
            );
        }
    }

    #[test]
    fn set_name_rejects_whitespace_and_overlength_values() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo bad'\n").expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name",
                reason: "must contain only [A-Za-z0-9_.-]".to_string(),
            }
        );

        let err =
            Config::from_toml_str("[ipset]\nset_name='kidobo-name-that-is-way-too-long-12345'\n")
                .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_name",
                reason: "must be 31 characters or fewer".to_string(),
            }
        );
    }

    #[test]
    fn set_name_accepts_exactly_31_characters() {
        validate_ipset_set_name(&"a".repeat(31), "ipset.set_name").expect("31-character set name");
        assert!(validate_ipset_set_name(&"a".repeat(32), "ipset.set_name").is_err());
    }

    #[test]
    fn set_type_accepts_explicit_supported_punctuation() {
        let config = Config::from_toml_str("[ipset]\nset_name='kidobo'\nset_type='hash:net'\n")
            .expect("valid set type");

        assert_eq!(config.ipset.set_type, "hash:net");
    }

    #[test]
    fn set_type_rejects_whitespace_and_control_characters() {
        let err = Config::from_toml_str("[ipset]\nset_name='kidobo'\nset_type='hash: net'\n")
            .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_type",
                reason: "must contain only [A-Za-z0-9:,_-.]".to_string(),
            }
        );

        let err = Config::from_toml_str("[ipset]\nset_name='kidobo'\nset_type='hash:net\\nadd'\n")
            .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "ipset.set_type",
                reason: "must contain only [A-Za-z0-9:,_-.]".to_string(),
            }
        );
    }

    #[test]
    fn remote_urls_must_be_http_or_https() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[remote]\nurls=['file:///tmp/list.txt']\n",
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "remote.urls",
                reason: "must be a valid http:// or https:// URL with a host".to_string(),
            }
        );
    }

    #[test]
    fn remote_urls_must_be_structurally_valid() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[remote]\nurls=['https:// example.com/list.txt']\n",
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "remote.urls",
                reason: "must be a valid http:// or https:// URL with a host".to_string(),
            }
        );
    }

    #[test]
    fn remote_timeout_secs_must_be_within_allowed_range() {
        let config =
            Config::from_toml_str("[ipset]\nset_name='kidobo'\n[remote]\ntimeout_secs=3600\n")
                .expect("accept maximum remote timeout");
        assert_eq!(config.remote.timeout_secs.get(), 3_600);

        for value in [0, 3_601] {
            let error = Config::from_toml_str(&format!(
                "[ipset]\nset_name='kidobo'\n[remote]\ntimeout_secs={value}\n"
            ))
            .expect_err("reject out-of-range remote timeout");
            assert_eq!(
                error,
                ConfigError::InvalidField {
                    field: "remote.timeout_secs",
                    reason: "must be between 1 and 3600".to_string(),
                },
                "timeout_secs={value}"
            );
        }
    }

    #[test]
    fn legacy_remote_cache_stale_after_secs_is_accepted() {
        Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[remote]\ncache_stale_after_secs=7200\n",
        )
        .expect("parse");
    }

    #[test]
    fn remote_cache_stale_after_secs_must_be_within_allowed_range() {
        let err = Config::from_toml_str(
            "[ipset]\nset_name='kidobo'\n[remote]\ncache_stale_after_secs=0\n",
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ConfigError::InvalidField {
                field: "remote.cache_stale_after_secs",
                reason: "must be between 1 and 604800".to_string(),
            }
        );
    }

    #[test]
    fn parse_errors_are_mapped() {
        let err = Config::from_toml_str("not toml").expect_err("must fail");
        match err {
            ConfigError::Parse { .. } => {}
            _ => panic!("expected parse error"),
        }
    }

    #[test]
    fn parser_rejects_unknown_root_and_nested_keys() {
        for contents in [
            "[ipset]\nset_name='kidobo'\nunknown=true\n",
            "[ipset]\nset_name='kidobo'\n[remote]\ntimeout_second=30\n",
            "[ipset]\nset_name='kidobo'\n[safe]\ninclude_github=true\n",
            "[ipset]\nset_name='kidobo'\n[extra]\nvalue=true\n",
            "ipset = { set_name = 'kidobo', typo = true }\n",
            "ipset.set_name='kidobo'\nasn.stale_seconds=30\n",
        ] {
            assert!(
                matches!(
                    Config::from_toml_str(contents),
                    Err(ConfigError::Parse { .. })
                ),
                "unexpectedly accepted {contents:?}"
            );
        }
    }

    #[test]
    fn parser_accepts_comments_blank_lines_and_trailing_commas() {
        let config = Config::from_toml_str(
            "# leading comment\n\
             [ipset]\n\
             set_name = 'kidobo'\n\
             \n\
             [safe]\n\
             # comment inside table\n\
             ips = [\n\
               '10.0.0.1',\n\
             ]\n\
             \n\
             [remote]\n\
             urls = [\n\
               'https://example.com/list.txt',\n\
             ]\n\
             \n\
             [asn]\n\
             banned = [\n\
               64512,\n\
             ]\n",
        )
        .expect("parse");

        assert_eq!(config.ipset.set_name, "kidobo");
        assert_eq!(
            config.safe.ips,
            vec![CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0001, 32))]
        );
        assert_eq!(
            config.remote.urls,
            vec!["https://example.com/list.txt".to_string()]
        );
        assert_eq!(config.asn.banned, vec![64512]);
    }

    #[test]
    fn parser_accepts_dotted_keys_for_nested_sections() {
        let config = Config::from_toml_str(
            "ipset.set_name = 'kidobo'\n\
             ipset.enable_ipv6 = false\n\
             safe.ips = ['10.0.0.1']\n\
             safe.github_meta_url = 'https://example.com/meta'\n\
             remote.urls = ['https://example.com/list.txt']\n\
             remote.timeout_secs = 45\n\
             asn.banned = [64512]\n\
             asn.cache_stale_after_secs = 7200\n",
        )
        .expect("parse");

        assert_eq!(config.ipset.set_name, "kidobo");
        assert!(!config.ipset.enable_ipv6);
        assert_eq!(
            config.safe.ips,
            vec![CanonicalCidr::V4(Ipv4Cidr::from_parts(0x0a00_0001, 32))]
        );
        assert_eq!(config.safe.github_meta_url, "https://example.com/meta");
        assert_eq!(
            config.remote.urls,
            vec!["https://example.com/list.txt".to_string()]
        );
        assert_eq!(config.remote.timeout_secs.get(), 45);
        assert_eq!(config.asn.banned, vec![64512]);
        assert_eq!(config.asn.cache_stale_after_secs.get(), 7200);
    }

    #[test]
    fn parser_accepts_inline_tables_for_sections() {
        let config = Config::from_toml_str(
            "ipset = { set_name = 'kidobo', enable_ipv6 = false }\n\
             safe = { include_github_meta = false, github_meta_url = 'https://example.com/meta' }\n\
             remote = { urls = ['https://example.com/list.txt'], timeout_secs = 45 }\n\
             asn = { banned = [64513, 64512], cache_stale_after_secs = 7200 }\n",
        )
        .expect("parse");

        assert_eq!(config.ipset.set_name, "kidobo");
        assert!(!config.ipset.enable_ipv6);
        assert!(!config.safe.include_github_meta);
        assert_eq!(config.safe.github_meta_url, "https://example.com/meta");
        assert_eq!(
            config.remote.urls,
            vec!["https://example.com/list.txt".to_string()]
        );
        assert_eq!(config.remote.timeout_secs.get(), 45);
        assert_eq!(config.asn.banned, vec![64512, 64513]);
        assert_eq!(config.asn.cache_stale_after_secs.get(), 7200);
    }

    #[test]
    fn parser_rejects_duplicate_keys() {
        let err = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             set_name = 'kidobo-duplicate'\n",
        )
        .expect_err("must fail");

        match err {
            ConfigError::Parse { .. } => {}
            _ => panic!("expected parse error for duplicate key"),
        }
    }

    #[test]
    fn parser_rejects_duplicate_tables() {
        let err = Config::from_toml_str(
            "[ipset]\n\
             set_name = 'kidobo'\n\
             [ipset]\n\
             enable_ipv6 = false\n",
        )
        .expect_err("must fail");

        match err {
            ConfigError::Parse { .. } => {}
            _ => panic!("expected parse error for duplicate table"),
        }
    }
}
