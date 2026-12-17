//! Production ASN operations used by blocklist application use cases.

use kidobo_app::source::Notice;
use kidobo_core::network::CanonicalCidr;
use std::path::Path;

use kidobo_app::AppError;
use kidobo_app::blocklist::{
    AsnCacheRemover, AsnConfigEditor, AsnConfigUpdate, AsnPrefixLoader, AsnPrefixRequest,
};

use crate::asn::{Providers, ResolutionMode, Session, delete_asn_cache_file};
use crate::config_edit::update_asn_bans;

/// File operations shared by ban and unban.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAsnOperations;

/// Online resolver for a locked ban request.
pub struct BanAsnResolver(pub &'static str);

impl AsnPrefixLoader for BanAsnResolver {
    fn load_prefixes(
        &self,
        request: &AsnPrefixRequest<'_>,
        accept: &mut dyn FnMut(Vec<CanonicalCidr>),
    ) -> Result<Vec<Notice>, AppError> {
        let resolver = Providers::new(request.config, request.env, self.0);
        let mut notices = Vec::new();
        let snapshot_warning = Session::new(
            request.cache_dir,
            request.config,
            request.cancellation,
            ResolutionMode::Persist(&resolver),
        )
        .run(request.asns.iter().copied(), |asn, loaded| {
            notices.extend(loaded.notices);
            if let Some(reason) = loaded.stale_reason {
                notices.push(Notice::warning(format!(
                    "ASN cache stale fallback used for AS{asn} ({reason})"
                )));
            }
            accept(loaded.prefixes);
        })?;
        notices.extend(snapshot_warning);
        Ok(notices)
    }
}

impl AsnConfigEditor for SystemAsnOperations {
    fn update_config(
        &self,
        config_path: &Path,
        add: &[u32],
        remove: &[u32],
    ) -> Result<AsnConfigUpdate, AppError> {
        let update = update_asn_bans(config_path, add, remove)?;
        Ok(AsnConfigUpdate {
            added: update.added,
            removed: update.removed,
        })
    }
}

impl AsnCacheRemover for SystemAsnOperations {
    fn delete_cache(&self, asn: u32, cache_dir: &Path) -> Result<bool, AppError> {
        delete_asn_cache_file(asn, cache_dir).map_err(map_asn_error)
    }
}

fn map_asn_error(error: crate::asn::AsnError) -> AppError {
    AppError::Asn {
        source: Box::new(error),
    }
}
