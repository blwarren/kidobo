use kidobo_adapters::config::FileConfigRepository;
use kidobo_adapters::lookup_sources::build_offline_lookup_registry;
use kidobo_adapters::path::{SystemPathResolver, path_resolution_input_from_process};
use kidobo_adapters::target_file::LookupTargetFileReader;
use kidobo_adapters::temporary_bans::{FileTemporaryBanRepository, SystemClock};
use kidobo_app::lookup::{
    self, LookupDependencies, LookupInput, LookupRequest, LookupSourceEntry, LookupSummary,
};

use crate::error::KidoboError;

pub(super) fn execute_offline(
    input: LookupInput,
    emit: impl FnMut(&str, &[&LookupSourceEntry]) -> Result<(), KidoboError>,
) -> Result<LookupSummary, KidoboError> {
    let request = LookupRequest {
        paths: path_resolution_input_from_process(None),
        input,
    };
    let sources = build_offline_lookup_registry()?;
    lookup::execute(
        &request,
        &LookupDependencies {
            cancellation: &super::interrupt::SigintCancellation,
            paths: &SystemPathResolver,
            configs: &FileConfigRepository,
            target_files: &LookupTargetFileReader,
            sources: &sources,
            clock: &SystemClock,
            temporary_bans: &FileTemporaryBanRepository,
        },
        emit,
    )
}
