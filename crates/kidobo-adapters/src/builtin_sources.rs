//! Shared identity, policy, and evaluation order for sync and preview sources.

use kidobo_app::source::{FailurePolicy, SourceRole, SyncSourceDescriptor};

#[derive(Clone, Copy)]
pub(crate) enum BuiltinSource {
    Local,
    Temporary,
    Remote,
    Safelist,
    Github,
    Asn,
}

impl BuiltinSource {
    pub(crate) const ORDERED: [Self; 6] = [
        Self::Local,
        Self::Temporary,
        Self::Remote,
        Self::Safelist,
        Self::Github,
        Self::Asn,
    ];

    pub(crate) const fn descriptor(self) -> SyncSourceDescriptor {
        match self {
            Self::Local => SyncSourceDescriptor {
                id: "local-blocklist",
                role: SourceRole::Candidate,
                failure_policy: FailurePolicy::Required,
            },
            Self::Temporary => SyncSourceDescriptor {
                id: "temporary-blocklist",
                role: SourceRole::Candidate,
                failure_policy: FailurePolicy::Required,
            },
            Self::Remote => SyncSourceDescriptor {
                id: "remote-feeds",
                role: SourceRole::Candidate,
                failure_policy: FailurePolicy::BestEffort,
            },
            Self::Safelist => SyncSourceDescriptor {
                id: "config-safelist",
                role: SourceRole::Safelist,
                failure_policy: FailurePolicy::Required,
            },
            Self::Github => SyncSourceDescriptor {
                id: "github-metadata",
                role: SourceRole::ExternalSafelist,
                failure_policy: FailurePolicy::BestEffort,
            },
            Self::Asn => SyncSourceDescriptor {
                id: "asn-bans",
                role: SourceRole::Candidate,
                failure_policy: FailurePolicy::Required,
            },
        }
    }
}
