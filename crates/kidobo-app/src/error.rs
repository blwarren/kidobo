//! Typed workflow failures shared with the CLI composition layer.

use std::path::PathBuf;

use kidobo_core::config::ConfigError;
use thiserror::Error;

/// Failure returned by an application workflow or port.
#[derive(Debug, Error)]
pub enum AppError {
    /// Required private cache storage could not be prepared.
    #[error("could not secure remote cache directory {path}: {source}")]
    StoragePreparation {
        /// Selected remote cache directory.
        path: PathBuf,
        /// Filesystem failure preventing private access.
        #[source]
        source: std::io::Error,
    },
    /// Temporary ban state could not be read, validated, or persisted.
    #[error("temporary ban state failed for {path}: {reason}")]
    TemporaryBans {
        /// Operator-managed state path.
        path: PathBuf,
        /// Persistence or validation diagnostic.
        reason: String,
    },
    /// Temporary ban state is visible, but its directory synchronization was not confirmed.
    #[error(
        "could not confirm durability of temporary ban state {path}: {source}; rerun the command"
    )]
    TemporaryBanDurability {
        /// Operator-managed state path.
        path: PathBuf,
        /// Directory synchronization failure.
        #[source]
        source: std::io::Error,
    },
    /// Wall-clock time could not be represented as a supported Unix timestamp.
    #[error("could not determine temporary ban time: {reason}")]
    Clock {
        /// Clock diagnostic.
        reason: String,
    },
    /// A two-store source mutation confirmed only its first atomic write.
    #[error(
        "ban update partially completed: updated {completed}; could not confirm update to {pending}: {source}; rerun the command"
    )]
    PartialBanUpdate {
        /// State path whose update completed.
        completed: PathBuf,
        /// State path whose update failed.
        pending: PathBuf,
        /// Underlying failure of the pending update.
        #[source]
        source: Box<AppError>,
    },
    /// The caller cancelled work at a safe workflow boundary.
    #[error("operation interrupted by SIGINT")]
    Interrupted,
    /// A read-only preview source exceeds the representation limits required by normal sync.
    #[error("preview source budget exceeded for `{provider}`: {reason}")]
    PreviewSourceBudget {
        /// Stable provider identifier whose read-only result was rejected.
        provider: &'static str,
        /// Limit diagnostic, without implying a cache write was attempted.
        reason: String,
    },
    /// A worker could not start, so the source batch is incomplete.
    #[error("could not start a source worker for `{provider}`: {source}")]
    SourceWorker {
        /// Source whose worker could not be started.
        provider: &'static str,
        /// Operating-system thread creation error.
        #[source]
        source: std::io::Error,
    },
    /// A fresh source could not be staged and no admissible cache was available.
    #[error("cache staging failed for `{provider}` without a usable fallback: {source}")]
    CacheStaging {
        /// Source provider identifier.
        provider: &'static str,
        /// Persistence diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Compatibility-sensitive runtime paths could not be resolved.
    #[error("path resolution failed: {source}")]
    PathResolution {
        /// Path validation diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A workflow requiring configuration found no file.
    #[error("config file does not exist: {path}")]
    MissingConfigFile {
        /// Expected configuration path.
        path: PathBuf,
    },

    /// The configuration file could not be read.
    #[error("failed to read config file {path}: {source}")]
    ConfigRead {
        /// Configuration path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// An atomic configuration update could not be completed.
    #[error("failed to write config file {path}: {source}")]
    ConfigWrite {
        /// Configuration path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// The visible configuration update could not be confirmed durable.
    #[error(
        "could not confirm durability of config file {path}: {source}. The saved configuration is visible and a scheduled sync may apply it. Retry the edit before applying."
    )]
    ConfigDurability {
        /// Configuration path.
        path: PathBuf,
        /// Parent-directory synchronization failure.
        #[source]
        source: std::io::Error,
    },

    /// The configuration changed after a human reviewed the proposed update.
    #[error("configuration changed after the preview; rerun the command")]
    ConfigurationChanged,

    /// A requested source or safelist edit cannot be applied.
    #[error("configuration edit failed: {reason}")]
    ConfigurationEdit {
        /// Operator-facing explanation, without embedding sensitive source URLs.
        reason: String,
    },

    /// A normalized source URL already exists in the saved configuration.
    #[error(
        "configuration edit failed: source is already configured; use kidobo sources list to inspect it"
    )]
    SourceAlreadyConfigured,

    /// A proposed exemption expansion was not explicitly approved.
    #[error("this change expands the safelist exemption; confirm it interactively or use --yes")]
    ConfirmationRequired,

    /// Configuration text was malformed or violated domain constraints.
    #[error("config parse/validation failed: {source}")]
    ConfigParse {
        /// Underlying parser or validation failure.
        #[from]
        source: ConfigError,
    },

    /// The process lock could not be opened securely or acquired without blocking.
    #[error("lock operation failed: {source}")]
    Lock {
        /// Lock adapter diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// The local blocklist could not be read.
    #[error("failed to read blocklist file {path}: {source}")]
    BlocklistRead {
        /// Blocklist path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// A non-comment local blocklist line is invalid.
    #[error("invalid blocklist entry in {path} at line {line}: {content}")]
    BlocklistParseLine {
        /// Blocklist path.
        path: PathBuf,
        /// One-based invalid line number.
        line: usize,
        /// Original invalid contents.
        content: String,
    },

    /// An atomic local blocklist update could not be completed.
    #[error("failed to write blocklist file {path}: {source}")]
    BlocklistWrite {
        /// Blocklist path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// The visible blocklist state could not be confirmed durable.
    #[error(
        "could not confirm durability of blocklist file {path}: {source}. Retry before applying."
    )]
    BlocklistDurability {
        /// Blocklist path.
        path: PathBuf,
        /// Parent-directory synchronization failure.
        #[source]
        source: std::io::Error,
    },

    /// One direct blocklist target was invalid.
    #[error("failed to parse blocklist target {input}")]
    BlocklistTargetParse {
        /// Original target text.
        input: String,
    },

    /// A blocklist target file could not be read within its bound.
    #[error("failed to read blocklist targets file {path}: {source}")]
    BlocklistTargetFileRead {
        /// Target file path.
        path: PathBuf,
        /// Read diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// A mutation was rejected because at least one target was invalid.
    #[error("blocklist update failed for {count} invalid {noun}", noun = if *count == 1 { "target" } else { "targets" })]
    BlocklistInvalidTargets {
        /// Number of invalid targets.
        count: usize,
    },

    /// The blocklist changed between a preview and its guarded application.
    #[error("blocklist changed while preparing the update; rerun the command")]
    BlocklistChanged,

    /// ASN parsing, resolution, caching, or persistence failed.
    #[error("ASN operation failed: {source}")]
    Asn {
        /// ASN adapter diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// One or more required flush cleanup operations failed.
    #[error("flush cleanup incomplete ({failures} {noun}): {details}", noun = if *failures == 1 { "failure" } else { "failures" })]
    FlushIncomplete {
        /// Number of incomplete operations.
        failures: usize,
        /// Combined cleanup diagnostics.
        details: String,
    },

    /// Effective entries exceed a family's configured ipset capacity.
    #[error(
        "effective entry count exceeds ipset maxelem for {family} set `{set_name}`: entries={entries} maxelem={maxelem}"
    )]
    IpsetCapacityExceeded {
        /// Operator-visible address-family label.
        family: &'static str,
        /// Affected managed set name.
        set_name: String,
        /// Computed effective entry count.
        entries: usize,
        /// Configured maximum entry count.
        maxelem: u32,
    },

    /// Lookup input contained invalid targets.
    #[error("lookup failed for {count} invalid {noun}", noun = if *count == 1 { "target" } else { "targets" })]
    LookupInvalidTargets {
        /// Number of invalid targets.
        count: usize,
    },

    /// A lookup target file could not be read within its bound.
    #[error("failed to read lookup targets file {path}: {source}")]
    LookupTargetFileRead {
        /// Target file path.
        path: PathBuf,
        /// Read diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// Offline lookup sources could not be loaded safely.
    #[error("lookup source loading failed: {source}")]
    LookupSourceLoad {
        /// Source loading diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Firewall preparation, activation, inspection, or cleanup failed.
    #[error("firewall operation failed: {source}")]
    Firewall {
        /// Firewall adapter diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Managed ipset preparation, replacement, or cleanup failed.
    #[error("ipset operation failed: {source}")]
    Ipset {
        /// Ipset adapter diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Initialization filesystem work failed.
    #[error("initialization I/O failed for {path}: {source}")]
    InitIo {
        /// Affected path.
        path: PathBuf,
        /// Filesystem diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// Live systemd initialization command failed.
    #[error("systemd setup failed during init for `{command}`: {reason}")]
    InitSystemd {
        /// Command name and arguments.
        command: String,
        /// Execution diagnostic.
        reason: String,
    },

    /// No trusted installed executable candidate was available.
    #[error("kidobo binary not found at a trusted installed path; expected one of: {candidates}")]
    InitBinaryPathUnavailable {
        /// Operator-facing candidate path list.
        candidates: String,
    },

    /// A registered synchronization source failed according to its policy.
    #[error("source provider `{provider}` failed: {source}")]
    Source {
        /// Stable provider identifier.
        provider: &'static str,
        /// Provider diagnostic.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Aggregate remote source material exceeded its deterministic admission budget.
    #[error("remote source aggregate exceeds admission budget: entries={entries} limit={limit}")]
    SourceAggregateBudgetExceeded {
        /// Number of distinct canonical CIDRs observed when the limit was exceeded.
        entries: usize,
        /// Maximum permitted aggregate distinct CIDRs.
        limit: usize,
    },

    /// A semantically accepted staged cache generation could not be selected before enforcement.
    #[error("cache promotion failed for source provider `{provider}`: {source}")]
    CachePromotion {
        /// Stable source provider identifier.
        provider: &'static str,
        /// Cache manifest diagnostic.
        #[source]
        source: std::io::Error,
    },

    /// A source registry contains duplicate stable provider IDs.
    #[error("source provider ID is registered more than once: {provider}")]
    DuplicateSourceProvider {
        /// Duplicated provider identifier.
        provider: &'static str,
    },
}

#[cfg(test)]
mod tests {
    use super::AppError;

    #[test]
    fn counted_errors_use_singular_only_for_one() {
        for (count, target, failure) in [
            (0, "targets", "failures"),
            (1, "target", "failure"),
            (2, "targets", "failures"),
        ] {
            assert_eq!(
                AppError::BlocklistInvalidTargets { count }.to_string(),
                format!("blocklist update failed for {count} invalid {target}")
            );
            assert_eq!(
                AppError::LookupInvalidTargets { count }.to_string(),
                format!("lookup failed for {count} invalid {target}")
            );
            assert_eq!(
                AppError::FlushIncomplete {
                    failures: count,
                    details: "cleanup failed".to_string()
                }
                .to_string(),
                format!("flush cleanup incomplete ({count} {failure}): cleanup failed")
            );
        }
    }
}
