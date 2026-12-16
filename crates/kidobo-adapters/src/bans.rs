//! Bounded read-only storage access for the saved-ban inventory.

use kidobo_app::AppError;
use kidobo_app::bans::{LocalBanSelection, SavedBanReader, SavedBanSources};
use kidobo_app::paths::ResolvedPaths;
use kidobo_app::temporary_bans::TemporaryBanReader;

use crate::blocklist_file::{load_blocklist_networks, validate_blocklist_networks};
use crate::temporary_bans::FileTemporaryBanRepository;

/// Reads only operator-managed local and temporary files, without normalization or cache access.
#[derive(Debug, Default, Clone, Copy)]
pub struct FileSavedBanReader;

impl SavedBanReader for FileSavedBanReader {
    fn read(
        &self,
        paths: &ResolvedPaths,
        selection: LocalBanSelection,
    ) -> Result<SavedBanSources, AppError> {
        let local = match selection {
            LocalBanSelection::Include => load_blocklist_networks(&paths.blocklist_file)?,
            LocalBanSelection::ValidateOnly => {
                validate_blocklist_networks(&paths.blocklist_file)?;
                Vec::new()
            }
        };
        let temporary = FileTemporaryBanRepository.load(&paths.temporary_bans_file())?;
        Ok(SavedBanSources { local, temporary })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use kidobo_core::network::parse_ip_cidr_strict;

    use super::*;
    use crate::limited_io::read_to_string_with_limit;

    fn paths(root: &Path) -> ResolvedPaths {
        ResolvedPaths {
            root_override: Some(root.to_path_buf()),
            config_dir: root.join("config"),
            config_file: root.join("config/config.toml"),
            data_dir: root.join("data"),
            blocklist_file: root.join("data/blocklist.txt"),
            cache_dir: root.join("cache"),
            remote_cache_dir: root.join("cache/remote"),
            lock_file: root.join("cache/sync.lock"),
        }
    }

    #[test]
    fn missing_saved_files_are_empty_without_creating_any_state() {
        let root = tempfile::tempdir().expect("root");
        assert_eq!(
            FileSavedBanReader
                .read(&paths(root.path()), LocalBanSelection::Include)
                .expect("missing files"),
            SavedBanSources::default()
        );
        assert_eq!(fs::read_dir(root.path()).expect("directory").count(), 0);
    }

    #[test]
    fn reads_saved_and_expired_records_without_normalizing_or_pruning() {
        let root = tempfile::tempdir().expect("root");
        let paths = paths(root.path());
        fs::create_dir_all(&paths.data_dir).expect("data directory");
        let local = "# preserve header\r\n203.0.113.7\r\n203.0.113.7/32\n";
        let temporary = "version = 1\n[[ips]]\ncidr = '2001:db8::1'\nexpires_at = 1\n[[asns]]\nasn = 64496\nexpires_at = 2\n";
        fs::write(&paths.blocklist_file, local).expect("local source");
        fs::write(paths.temporary_bans_file(), temporary).expect("temporary source");
        let local_modified = fs::metadata(&paths.blocklist_file)
            .expect("local metadata")
            .modified()
            .expect("mtime");
        let loaded = FileSavedBanReader
            .read(&paths, LocalBanSelection::Include)
            .expect("saved sources");
        assert_eq!(
            loaded.local,
            vec![parse_ip_cidr_strict("203.0.113.7").expect("ip"); 2]
        );
        assert_eq!(
            loaded
                .temporary
                .ips
                .get(&parse_ip_cidr_strict("2001:db8::1").expect("ip")),
            Some(&1)
        );
        assert_eq!(loaded.temporary.asns.get(&64496), Some(&2));
        let filtered = FileSavedBanReader
            .read(&paths, LocalBanSelection::ValidateOnly)
            .expect("filtered inventory");
        assert_eq!(
            filtered.local,
            Vec::<kidobo_core::network::CanonicalCidr>::new()
        );
        assert_eq!(filtered.temporary, loaded.temporary);
        assert_eq!(
            read_to_string_with_limit(&paths.blocklist_file, 1024).expect("local file"),
            local
        );
        assert_eq!(
            read_to_string_with_limit(&paths.temporary_bans_file(), 1024).expect("temporary file"),
            temporary
        );
        assert_eq!(
            fs::metadata(&paths.blocklist_file)
                .expect("local metadata")
                .modified()
                .expect("mtime"),
            local_modified
        );
        assert_eq!(
            fs::read_dir(&paths.data_dir)
                .expect("data directory")
                .count(),
            2
        );
        assert!(!paths.cache_dir.exists());
    }

    #[test]
    fn malformed_or_unreadable_sources_are_reported_instead_of_hidden() {
        let root = tempfile::tempdir().expect("root");
        let paths = paths(root.path());
        fs::create_dir_all(&paths.data_dir).expect("data directory");
        fs::write(&paths.blocklist_file, "not a network\n").expect("malformed local source");
        assert!(matches!(
            FileSavedBanReader.read(&paths, LocalBanSelection::Include),
            Err(AppError::BlocklistParseLine { line: 1, .. })
        ));
        fs::write(&paths.blocklist_file, "192.0.2.1\ninvalid\n").expect("late invalid entry");
        assert!(matches!(
            FileSavedBanReader.read(&paths, LocalBanSelection::ValidateOnly),
            Err(AppError::BlocklistParseLine { line: 2, .. })
        ));
        fs::remove_file(&paths.blocklist_file).expect("remove local source");
        fs::create_dir(&paths.blocklist_file).expect("nonfile local source");
        assert!(matches!(
            FileSavedBanReader.read(&paths, LocalBanSelection::Include),
            Err(AppError::BlocklistRead { .. })
        ));
        fs::remove_dir(&paths.blocklist_file).expect("remove nonfile");
        fs::write(paths.temporary_bans_file(), "version = 2\n").expect("malformed temporary state");
        assert!(matches!(
            FileSavedBanReader.read(&paths, LocalBanSelection::Include),
            Err(AppError::TemporaryBans { .. })
        ));
    }
}
