//! Private generation-atomic cache storage shared by remote-source adapters.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use log::warn;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash::hex_lower;
use crate::limited_io::{
    AtomicWriteError, read_bytes_with_limit, sync_directory, write_bytes_atomic,
    write_bytes_atomic_with_publication,
};

const CACHE_SCHEMA_VERSION: u8 = 2;
const MANIFEST_FILE_NAME: &str = "current.json";
const MANIFEST_READ_LIMIT: usize = 16 * 1024;
const GENERATIONS_DIRECTORY: &str = "generations";
static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationManifest {
    version: u8,
    current: String,
    previous: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GenerationCandidate {
    pub(crate) id: String,
    pub(crate) directory: PathBuf,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GenerationFile<'a> {
    pub(crate) name: &'static str,
    pub(crate) contents: &'a [u8],
}

impl<'a> GenerationFile<'a> {
    pub(crate) fn bounded(
        name: &'static str,
        contents: &'a [u8],
        read_limit: usize,
    ) -> io::Result<Self> {
        if contents.len() > read_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cache member {name} exceeds {read_limit} byte limit"),
            ));
        }
        Ok(Self { name, contents })
    }
}

pub(crate) fn serialize_metadata<T: Serialize>(
    metadata: &mut T,
    read_limit: usize,
    clear_validators: impl FnOnce(&mut T),
) -> Result<Vec<u8>, serde_json::Error> {
    let bytes = serde_json::to_vec_pretty(metadata)?;
    if bytes.len() <= read_limit {
        return Ok(bytes);
    }
    // The response is still usable without validators. The next refresh can
    // fetch it unconditionally.
    clear_validators(metadata);
    serde_json::to_vec_pretty(metadata)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GenerationFileLimit {
    pub(crate) name: &'static str,
    pub(crate) read_limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitStage {
    Staged,
    Published,
    ManifestCommitted,
}

/// Fresh generation or deferred repair admitted before its promotion.
///
/// Dropping an unselected generation removes a newly published directory when possible. A
/// content-addressed directory that already existed is left untouched because another selected
/// manifest may still reference it. A repair retains staging data until promotion and removes only
/// that staging directory when abandoned. A published manifest retains its generation even when
/// the final directory synchronization fails.
#[derive(Debug)]
pub(crate) struct StagedGeneration {
    store_root: PathBuf,
    generation_id: String,
    previous: Option<String>,
    remove_on_drop: bool,
    repair: Option<GenerationRepair>,
}

#[derive(Debug)]
struct GenerationRepair {
    staging_directory: PathBuf,
    files: Vec<GenerationFileLimit>,
}

impl GenerationRepair {
    fn publish(&self, generations_root: &Path, generation_id: &str) -> io::Result<()> {
        let destination = generations_root.join(generation_id);
        if destination.try_exists()? {
            for member in &self.files {
                let contents = read_bytes_with_limit(
                    &self.staging_directory.join(member.name),
                    member.read_limit,
                )?;
                let target = destination.join(member.name);
                if read_bytes_with_limit(&target, member.read_limit)
                    .ok()
                    .as_deref()
                    != Some(contents.as_slice())
                {
                    write_bytes_atomic(&target, &contents)?;
                }
            }
            sync_directory(&destination)?;
        } else {
            fs::rename(&self.staging_directory, &destination)?;
            sync_directory(generations_root)?;
        }
        if generation_contents_match(
            &GenerationCandidate {
                id: generation_id.to_owned(),
                directory: destination,
            },
            &self.files,
        ) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "repaired cache generation failed verification",
            ))
        }
    }
}

impl StagedGeneration {
    pub(crate) fn promote(mut self) -> io::Result<String> {
        self.promote_with_hook(|_| Ok(()))?;
        Ok(self.generation_id.clone())
    }

    fn promote_with_hook<F>(&mut self, mut hook: F) -> io::Result<()>
    where
        F: FnMut(CommitStage) -> io::Result<()>,
    {
        if let Some(repair) = &self.repair {
            repair.publish(
                &self.store_root.join(GENERATIONS_DIRECTORY),
                &self.generation_id,
            )?;
        }
        let manifest = GenerationManifest {
            version: CACHE_SCHEMA_VERSION,
            current: self.generation_id.clone(),
            previous: self.previous.clone(),
        };
        let selected = generation_candidates(&self.store_root);
        if selected
            .first()
            .is_some_and(|candidate| candidate.id == manifest.current)
            && selected.get(1).map(|candidate| &candidate.id) == manifest.previous.as_ref()
        {
            self.remove_on_drop = false;
            // An earlier rename can be visible even if its directory sync failed.
            sync_directory(&self.store_root)?;
            return Ok(());
        }
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        match write_bytes_atomic_with_publication(
            &self.store_root.join(MANIFEST_FILE_NAME),
            &manifest_bytes,
        ) {
            Ok(()) => {}
            Err(AtomicWriteError::BeforePublication(error)) => return Err(error),
            Err(AtomicWriteError::AfterPublication(error)) => {
                self.remove_on_drop = false;
                return Err(error);
            }
        }
        self.remove_on_drop = false;
        hook(CommitStage::ManifestCommitted)?;
        prune_generations(&self.store_root, &manifest);
        Ok(())
    }
}

impl Drop for StagedGeneration {
    fn drop(&mut self) {
        if let Some(repair) = &self.repair {
            let _remove_result = fs::remove_dir_all(&repair.staging_directory);
        }
        if self.remove_on_drop {
            let directory = self
                .store_root
                .join(GENERATIONS_DIRECTORY)
                .join(&self.generation_id);
            let _remove_result = fs::remove_dir_all(directory);
        }
    }
}

pub(crate) fn generation_candidates(store_root: &Path) -> Vec<GenerationCandidate> {
    let manifest_path = store_root.join(MANIFEST_FILE_NAME);
    let bytes = match read_bytes_with_limit(&manifest_path, MANIFEST_READ_LIMIT) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            warn!(
                "failed to read cache generation manifest {}: {error}",
                manifest_path.display()
            );
            return Vec::new();
        }
    };
    let manifest = match serde_json::from_slice::<GenerationManifest>(&bytes) {
        Ok(manifest) if manifest.version == CACHE_SCHEMA_VERSION => manifest,
        Ok(manifest) => {
            warn!(
                "unsupported cache generation manifest version {} at {}",
                manifest.version,
                manifest_path.display()
            );
            return Vec::new();
        }
        Err(error) => {
            warn!(
                "failed to parse cache generation manifest {}: {error}",
                manifest_path.display()
            );
            return Vec::new();
        }
    };

    if !is_generation_id(&manifest.current)
        || manifest
            .previous
            .as_deref()
            .is_some_and(|previous| !is_generation_id(previous) || previous == manifest.current)
    {
        warn!(
            "cache generation manifest contains invalid generation IDs at {}",
            manifest_path.display()
        );
        return Vec::new();
    }

    [Some(manifest.current), manifest.previous]
        .into_iter()
        .flatten()
        .map(|id| GenerationCandidate {
            directory: store_root.join(GENERATIONS_DIRECTORY).join(&id),
            id,
        })
        .collect()
}

/// Confirms the selected manifest's durability before pruning or online reuse.
pub(crate) fn prepare_online_generations(store_root: &Path, cache_root: &Path) -> io::Result<()> {
    let manifest_path = store_root.join(MANIFEST_FILE_NAME);
    let candidates = generation_candidates(store_root);
    if candidates.is_empty() {
        match fs::symlink_metadata(&manifest_path) {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                warn!(
                    "cannot inspect cache manifest {}; preserving generations: {error}",
                    manifest_path.display()
                );
                return Ok(());
            }
        }
        let generations_root = store_root.join(GENERATIONS_DIRECTORY);
        let Ok(entries) = fs::read_dir(&generations_root) else {
            return Ok(());
        };
        sync_directory(&generations_root)?;
        sync_directory(store_root)?;
        sync_store_ancestors(store_root, cache_root)?;
        for entry in entries.flatten() {
            let metadata = match fs::metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    warn!(
                        "cannot inspect cache generation {}; preserving it: {error}",
                        entry.path().display()
                    );
                    continue;
                }
            };
            if metadata.is_dir() {
                let _remove_result = fs::remove_dir_all(entry.path());
            }
        }
        let _sync_result = sync_directory(&generations_root);
        return Ok(());
    }

    let Some(current) = candidates.first() else {
        return Ok(());
    };
    for candidate in &candidates {
        sync_directory_if_present(&candidate.directory)?;
    }
    sync_directory_if_present(&store_root.join(GENERATIONS_DIRECTORY))?;
    sync_directory(store_root)?;
    sync_store_ancestors(store_root, cache_root)?;
    let manifest = GenerationManifest {
        version: CACHE_SCHEMA_VERSION,
        current: current.id.clone(),
        previous: candidates.get(1).map(|candidate| candidate.id.clone()),
    };
    prune_generations(store_root, &manifest);
    Ok(())
}

fn sync_directory_if_present(path: &Path) -> io::Result<()> {
    match sync_directory(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

// The manifest sync covers the store itself. Persist the entries that lead to
// the store, including the remote-cache root when it was just created.
fn sync_store_ancestors(store_root: &Path, cache_root: &Path) -> io::Result<()> {
    let containing_directory = cache_root.parent().unwrap_or(cache_root);
    for directory in store_root
        .ancestors()
        .skip(1)
        .take_while(|directory| directory.starts_with(containing_directory))
    {
        let directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        sync_directory(directory)?;
    }
    Ok(())
}

fn generation_contents_match(
    candidate: &GenerationCandidate,
    files: &[GenerationFileLimit],
) -> bool {
    read_verified_generation(candidate, files).is_some()
}

/// Reads bounded members in specification order and verifies their content ID.
pub(crate) fn read_verified_generation(
    candidate: &GenerationCandidate,
    files: &[GenerationFileLimit],
) -> Option<Vec<Vec<u8>>> {
    let mut contents = Vec::with_capacity(files.len());
    for generation_file in files {
        let path = candidate.directory.join(generation_file.name);
        let bytes = match read_bytes_with_limit(&path, generation_file.read_limit) {
            Ok(bytes) => bytes,
            Err(error) => {
                warn!(
                    "failed to read cache generation member {}: {error}",
                    path.display()
                );
                return None;
            }
        };
        contents.push(bytes);
    }
    let mut sorted_members = files.iter().zip(&contents).collect::<Vec<_>>();
    sorted_members.sort_unstable_by_key(|(file, _)| file.name);

    let actual_id = generation_id_from_parts(
        sorted_members
            .into_iter()
            .map(|(file, contents)| (file.name, contents.as_slice())),
    );
    if actual_id != candidate.id {
        warn!(
            "cache generation content ID mismatch for {}: ignoring generation",
            candidate.directory.display()
        );
        return None;
    }
    Some(contents)
}

#[cfg(test)]
pub(crate) fn commit_generation(
    store_root: &Path,
    files: &[GenerationFile<'_>],
    previous: Option<&str>,
) -> io::Result<String> {
    commit_generation_with_hook(store_root, files, previous, |_| Ok(()))
}

pub(crate) fn stage_generation(
    store_root: &Path,
    cache_root: &Path,
    files: &[GenerationFile<'_>],
    previous: Option<&str>,
) -> io::Result<StagedGeneration> {
    stage_generation_with_hook(store_root, cache_root, files, previous, |_| Ok(()))
}

#[cfg(test)]
fn commit_generation_with_hook<F>(
    store_root: &Path,
    files: &[GenerationFile<'_>],
    previous: Option<&str>,
    mut hook: F,
) -> io::Result<String>
where
    F: FnMut(CommitStage) -> io::Result<()>,
{
    let mut staged =
        stage_generation_with_hook(store_root, store_root, files, previous, &mut hook)?;
    staged.promote_with_hook(&mut hook)?;
    Ok(staged.generation_id.clone())
}

fn stage_generation_with_hook<F>(
    store_root: &Path,
    cache_root: &Path,
    files: &[GenerationFile<'_>],
    previous: Option<&str>,
    mut hook: F,
) -> io::Result<StagedGeneration>
where
    F: FnMut(CommitStage) -> io::Result<()>,
{
    if files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache generation contains no files",
        ));
    }
    let mut ordered_files = files.to_vec();
    ordered_files.sort_unstable_by_key(|file| file.name);
    if ordered_files.windows(2).any(|pair| {
        pair.first()
            .zip(pair.get(1))
            .is_some_and(|(left, right)| left.name == right.name)
    }) || ordered_files
        .iter()
        .any(|file| !is_safe_file_name(file.name))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache generation file names must be unique safe basenames",
        ));
    }

    let generation_id = generation_id(&ordered_files);
    let generations_root = store_root.join(GENERATIONS_DIRECTORY);
    fs::create_dir_all(&generations_root)?;
    let staging_directory = create_staging_directory(&generations_root)?;
    let write_result = (|| {
        for generation_file in &ordered_files {
            let path = staging_directory.join(generation_file.name);
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            file.write_all(generation_file.contents)?;
            file.sync_all()?;
        }
        sync_directory(&staging_directory)?;
        hook(CommitStage::Staged)?;

        let generation_directory = generations_root.join(&generation_id);
        let files = ordered_files
            .iter()
            .map(|file| GenerationFileLimit {
                name: file.name,
                read_limit: file.contents.len(),
            })
            .collect::<Vec<_>>();
        let selected = generation_candidates(store_root);
        let exists = generation_directory.try_exists()?;
        let remove_on_drop =
            !exists && manifest_excludes_generation(store_root, &selected, &generation_id);
        let repair = if remove_on_drop {
            fs::rename(&staging_directory, &generation_directory)?;
            None
        } else if exists
            && generation_contents_match(
                &GenerationCandidate {
                    id: generation_id.clone(),
                    directory: generation_directory.clone(),
                },
                &files,
            )
        {
            sync_directory(&generation_directory)?;
            fs::remove_dir_all(&staging_directory)?;
            None
        } else {
            Some(GenerationRepair {
                staging_directory: staging_directory.clone(),
                files,
            })
        };
        sync_directory(&generations_root)?;
        sync_store_ancestors(store_root, cache_root)?;
        let previous = if previous == Some(generation_id.as_str()) {
            selected.get(1).map(|candidate| candidate.id.as_str())
        } else {
            previous
        };
        let previous = previous
            .filter(|candidate| is_generation_id(candidate) && *candidate != generation_id)
            .map(str::to_owned);
        let staged = StagedGeneration {
            store_root: store_root.to_path_buf(),
            generation_id: generation_id.clone(),
            previous,
            remove_on_drop,
            repair,
        };
        hook(CommitStage::Published)?;
        Ok(staged)
    })();

    if write_result.is_err() {
        let _cleanup_result = fs::remove_dir_all(&staging_directory);
    }
    write_result
}

fn manifest_excludes_generation(
    store_root: &Path,
    selected: &[GenerationCandidate],
    id: &str,
) -> bool {
    if selected.is_empty() {
        // An unreadable manifest may already select the missing directory.
        let manifest = fs::symlink_metadata(store_root.join(MANIFEST_FILE_NAME));
        matches!(manifest, Err(error) if error.kind() == io::ErrorKind::NotFound)
    } else {
        !selected.iter().any(|candidate| candidate.id == id)
    }
}

fn create_staging_directory(generations_root: &Path) -> io::Result<PathBuf> {
    for _ in 0..32 {
        let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = generations_root.join(format!(".staging-{}-{counter}", process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create a unique cache generation staging directory",
    ))
}

fn generation_id(files: &[GenerationFile<'_>]) -> String {
    generation_id_from_parts(files.iter().map(|file| (file.name, file.contents)))
}

fn generation_id_from_parts<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut hasher = Sha256::new();
    for (name, contents) in files {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(contents.len().to_le_bytes());
        hasher.update(contents);
    }
    hex_lower(&hasher.finalize())
}

fn prune_generations(store_root: &Path, manifest: &GenerationManifest) {
    let generations_root = store_root.join(GENERATIONS_DIRECTORY);
    let Ok(entries) = fs::read_dir(&generations_root) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let keep = name == manifest.current || manifest.previous.as_deref() == Some(name.as_ref());
        if keep {
            continue;
        }
        let metadata = match fs::metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                warn!(
                    "cannot inspect cache generation {}; preserving it: {error}",
                    entry.path().display()
                );
                continue;
            }
        };
        if metadata.is_dir() {
            let _remove_result = fs::remove_dir_all(entry.path());
        }
    }
    let _sync_result = sync_directory(&generations_root);
}

fn is_generation_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_safe_file_name(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use std::io;

    use tempfile::TempDir;

    use crate::limited_io::read_bytes_with_limit;

    use super::{
        CommitStage, GENERATIONS_DIRECTORY, GenerationFile, GenerationFileLimit, commit_generation,
        commit_generation_with_hook, generation_candidates, generation_contents_match,
        prepare_online_generations, read_verified_generation, stage_generation,
    };

    fn commit(store: &std::path::Path, value: &[u8], previous: Option<&str>) -> String {
        commit_generation(
            store,
            &[GenerationFile {
                name: "payload",
                contents: value,
            }],
            previous,
        )
        .expect("commit")
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_preserves_generations_when_manifest_cannot_be_inspected() {
        let temp = TempDir::new().expect("tempdir");
        let id = commit(temp.path(), b"selected", None);
        let manifest = temp.path().join(super::MANIFEST_FILE_NAME);
        std::fs::remove_file(&manifest).expect("remove manifest");
        std::os::unix::fs::symlink(super::MANIFEST_FILE_NAME, &manifest).expect("manifest loop");

        prepare_online_generations(temp.path(), temp.path()).expect("prepare generations");

        let payload = temp
            .path()
            .join(GENERATIONS_DIRECTORY)
            .join(id)
            .join("payload");
        assert_eq!(
            read_bytes_with_limit(&payload, 64).expect("preserved payload"),
            b"selected"
        );
        assert_eq!(
            std::fs::read_link(&manifest).expect("preserved manifest"),
            std::path::Path::new(super::MANIFEST_FILE_NAME)
        );
    }

    #[cfg(unix)]
    #[test]
    fn staging_cannot_expose_a_repair_when_the_manifest_is_unreadable() {
        let temp = TempDir::new().expect("tempdir");
        commit(temp.path(), b"selected", None);
        let selected = generation_candidates(temp.path());
        let directory = &selected[0].directory;
        std::fs::remove_dir_all(directory).expect("remove selected directory");
        let manifest = temp.path().join(super::MANIFEST_FILE_NAME);
        let saved_manifest = temp.path().join("saved-manifest");
        std::fs::rename(&manifest, &saved_manifest).expect("save manifest");
        std::os::unix::fs::symlink(super::MANIFEST_FILE_NAME, &manifest).expect("manifest loop");

        let stage = stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"selected",
            }],
            None,
        )
        .expect("stage");
        std::fs::rename(saved_manifest, manifest).expect("restore readable manifest");
        assert_eq!(generation_candidates(temp.path()), selected);
        assert!(!directory.try_exists().expect("inspect selected directory"));
        stage.promote().expect("promote repaired selection");
        assert_eq!(
            read_bytes_with_limit(&directory.join("payload"), 64).expect("read payload"),
            b"selected"
        );
    }

    #[test]
    fn unchanged_refresh_preserves_previous_and_rotation_back_to_previous() {
        let temp = TempDir::new().expect("tempdir");
        let first = commit(temp.path(), b"first", None);
        let second = commit(temp.path(), b"second", Some(&first));
        commit(temp.path(), b"second", Some(&second));
        let candidates = generation_candidates(temp.path());
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| &candidate.id)
                .collect::<Vec<_>>(),
            [&second, &first]
        );
        assert!(candidates[1].directory.join("payload").exists());
        commit(temp.path(), b"first", Some(&second));
        let candidates = generation_candidates(temp.path());
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| &candidate.id)
                .collect::<Vec<_>>(),
            [&first, &second]
        );
    }

    #[test]
    fn identical_response_repairs_only_after_admission() {
        for missing in [false, true] {
            let temp = TempDir::new().expect("tempdir");
            let previous = commit(temp.path(), b"previous", None);
            let current = commit(temp.path(), b"current", Some(&previous));
            let candidates = generation_candidates(temp.path());
            let payload = candidates[0].directory.join("payload");
            if missing {
                std::fs::remove_file(&payload).expect("remove");
            } else {
                std::fs::write(&payload, b"corrupt").expect("corrupt");
            }
            let files = [GenerationFile {
                name: "payload",
                contents: b"current",
            }];
            let stage =
                stage_generation(temp.path(), temp.path(), &files, Some(&previous)).expect("stage");
            assert_ne!(
                read_bytes_with_limit(&payload, 64).ok().as_deref(),
                Some(b"current".as_slice())
            );
            drop(stage);
            assert_ne!(
                read_bytes_with_limit(&payload, 64).ok().as_deref(),
                Some(b"current".as_slice())
            );
            assert_eq!(
                read_bytes_with_limit(&candidates[1].directory.join("payload"), 64)
                    .expect("previous"),
                b"previous"
            );
            stage_generation(temp.path(), temp.path(), &files, Some(&previous))
                .expect("stage")
                .promote()
                .expect("repair");
            assert_eq!(
                read_bytes_with_limit(&payload, 64).expect("repaired"),
                b"current"
            );
            assert_eq!(generation_candidates(temp.path())[0].id, current);
            assert_eq!(generation_candidates(temp.path())[1].id, previous);
            assert_eq!(
                std::fs::read_dir(temp.path().join(GENERATIONS_DIRECTORY))
                    .expect("generations")
                    .count(),
                2
            );
        }
    }

    #[test]
    fn missing_selected_directories_are_restored_only_during_promotion() {
        for (missing_index, contents) in [(0, b"current".as_slice()), (1, b"previous".as_slice())] {
            let temp = TempDir::new().expect("tempdir");
            let previous = commit(temp.path(), b"previous", None);
            commit(temp.path(), b"current", Some(&previous));
            let selected = generation_candidates(temp.path());
            let missing = &selected[missing_index];
            let fallback = &selected[1 - missing_index];
            let generations = temp.path().join(GENERATIONS_DIRECTORY);
            std::fs::remove_dir_all(&missing.directory).expect("remove selected directory");
            let files = [GenerationFile {
                name: "payload",
                contents,
            }];
            let limits = [GenerationFileLimit {
                name: "payload",
                read_limit: 64,
            }];
            let stage = || {
                stage_generation(temp.path(), temp.path(), &files, Some(&fallback.id))
                    .expect("stage")
            };

            let abandoned = stage();
            assert!(
                !missing
                    .directory
                    .try_exists()
                    .expect("inspect staged repair")
            );
            assert!(generation_contents_match(fallback, &limits));
            drop(abandoned);
            assert_eq!(
                std::fs::read_dir(&generations)
                    .expect("cache contents")
                    .count(),
                1
            );

            let staged = stage();
            let error = crate::limited_io::directory_sync_test::fail_once_at(
                &generations,
                io::Error::from_raw_os_error(nix::libc::EIO),
                || staged.promote(),
            )
            .expect_err("restoring the directory requires syncing its parent");
            assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
            assert_eq!(generation_candidates(temp.path()), selected);
            assert!(generation_contents_match(missing, &limits));
            assert!(generation_contents_match(fallback, &limits));

            assert_eq!(stage().promote().expect("retry promotion"), missing.id);
            assert_eq!(
                generation_candidates(temp.path()),
                [missing.clone(), fallback.clone()]
            );
            assert_eq!(
                std::fs::read_dir(&generations)
                    .expect("cache contents")
                    .count(),
                2
            );
        }
    }

    #[test]
    fn repair_failure_preserves_previous_and_removes_staging() {
        let temp = TempDir::new().expect("tempdir");
        let previous = commit(temp.path(), b"previous", None);
        commit(temp.path(), b"current", Some(&previous));
        let candidates = generation_candidates(temp.path());
        let payload = candidates[0].directory.join("payload");
        std::fs::remove_file(&payload).expect("remove");
        std::fs::create_dir(&payload).expect("block atomic replacement");
        stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"current",
            }],
            Some(&previous),
        )
        .expect("stage")
        .promote()
        .expect_err("repair must fail while the payload path is a directory");
        assert_eq!(generation_candidates(temp.path()), candidates);
        assert_eq!(
            read_bytes_with_limit(&candidates[1].directory.join("payload"), 64).expect("previous"),
            b"previous"
        );
        assert_eq!(
            std::fs::read_dir(temp.path().join(GENERATIONS_DIRECTORY))
                .expect("generations")
                .count(),
            2
        );
    }

    #[test]
    fn failures_before_manifest_commit_keep_the_previous_generation_selected() {
        // A published directory is still intentionally invisible until the manifest commit, so
        // both pre-publish and post-publish failures must select the preceding generation.
        for failure_stage in [CommitStage::Staged, CommitStage::Published] {
            let temp = TempDir::new().expect("tempdir");
            let old = commit(temp.path(), b"old", None);
            let result = commit_generation_with_hook(
                temp.path(),
                &[GenerationFile {
                    name: "payload",
                    contents: b"new",
                }],
                Some(&old),
                |stage| {
                    if stage == failure_stage {
                        Err(io::Error::other("injected commit failure"))
                    } else {
                        Ok(())
                    }
                },
            );

            let error = result.expect_err("injected failure must abort before manifest commit");
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(error.to_string(), "injected commit failure");
            let candidates = generation_candidates(temp.path());
            assert_eq!(candidates[0].id, old);
            assert_eq!(
                read_bytes_with_limit(&candidates[0].directory.join("payload"), 16)
                    .expect("read payload"),
                b"old"
            );
            assert_eq!(
                std::fs::read_dir(temp.path().join(GENERATIONS_DIRECTORY))
                    .expect("generations")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn manifest_rename_failure_preserves_previous_and_removes_unselected_generation() {
        let temp = TempDir::new().expect("tempdir");
        let old = commit(temp.path(), b"old", None);
        let selected = generation_candidates(temp.path());
        let staged = stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"new",
            }],
            Some(&old),
        )
        .expect("stage new generation");
        let store = temp.path().to_path_buf();
        let error = crate::limited_io::publication_test::interleave(
            move || {
                let manifest_staging = std::fs::read_dir(&store)
                    .expect("store directory")
                    .map(|entry| entry.expect("store entry").path())
                    .find(|path| {
                        path.file_name()
                            .expect("file name")
                            .to_string_lossy()
                            .starts_with(".current.json.kidobo-tmp-")
                    })
                    .expect("manifest staging file");
                std::fs::remove_file(manifest_staging).expect("inject rename failure");
            },
            || staged.promote(),
        )
        .expect_err("manifest rename must fail");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(generation_candidates(temp.path()), selected);
        assert_eq!(
            read_bytes_with_limit(&selected[0].directory.join("payload"), 16)
                .expect("previous payload"),
            b"old"
        );
        assert_eq!(
            std::fs::read_dir(temp.path().join(GENERATIONS_DIRECTORY))
                .expect("generations")
                .count(),
            1
        );
    }

    fn assert_manifest_sync_failure_retains_generation(with_previous: bool) {
        let temp = TempDir::new().expect("tempdir");
        let older = with_previous.then(|| commit(temp.path(), b"older", None));
        let old = older
            .as_deref()
            .map(|previous| commit(temp.path(), b"old", Some(previous)));
        let staged = stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"new",
            }],
            old.as_deref(),
        )
        .expect("stage new generation");
        let error = crate::limited_io::directory_sync_test::fail_once_at(
            temp.path(),
            io::Error::from_raw_os_error(nix::libc::EIO),
            || staged.promote(),
        )
        .expect_err("manifest directory synchronization must fail");

        assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
        let selected = generation_candidates(temp.path());
        assert_eq!(selected.len(), if with_previous { 2 } else { 1 });
        assert_eq!(
            read_bytes_with_limit(&selected[0].directory.join("payload"), 16)
                .expect("new selected payload must survive"),
            b"new"
        );
        if let Some(old) = old {
            assert_eq!(selected[1].id, old);
            assert_eq!(
                read_bytes_with_limit(&selected[1].directory.join("payload"), 16)
                    .expect("previous payload must survive"),
                b"old"
            );
        }
        if let Some(older) = older {
            let older_payload = temp
                .path()
                .join(GENERATIONS_DIRECTORY)
                .join(older)
                .join("payload");
            assert_eq!(
                read_bytes_with_limit(&older_payload, 16).expect("failed promotion must not prune"),
                b"older"
            );
        }

        let retry = stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"new",
            }],
            Some(&selected[0].id),
        )
        .expect("stage identical generation");
        let error = crate::limited_io::directory_sync_test::fail_once_at(
            temp.path(),
            io::Error::from_raw_os_error(nix::libc::EIO),
            || retry.promote(),
        )
        .expect_err("a visible manifest still requires directory synchronization");
        assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
        assert_eq!(generation_candidates(temp.path()), selected);

        let retried = commit(temp.path(), b"new", Some(&selected[0].id));
        assert_eq!(retried, selected[0].id);
        assert_eq!(generation_candidates(temp.path()), selected);
        assert_eq!(
            read_bytes_with_limit(&selected[0].directory.join("payload"), 16)
                .expect("retried payload remains readable"),
            b"new"
        );
    }

    #[test]
    fn new_store_ancestry_and_retry_generation_entry_must_be_synced() {
        use crate::limited_io::directory_sync_test::fail_once_at;

        let temp = TempDir::new().expect("tempdir");
        let cache_root = temp.path().join("remote-cache");
        let parent = cache_root.join("v2/remote");
        let store = parent.join("source");
        let generations = store.join(GENERATIONS_DIRECTORY);
        let files = [GenerationFile {
            name: "payload",
            contents: b"new",
        }];

        for directory in [&parent, &generations] {
            let error = fail_once_at(
                directory,
                io::Error::from_raw_os_error(nix::libc::EIO),
                || stage_generation(&store, &cache_root, &files, None),
            )
            .expect_err("new and reused generation entries require durable parent links");
            assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
            assert_eq!(generation_candidates(&store), Vec::new());
        }

        let id = stage_generation(&store, &cache_root, &files, None)
            .expect("durable generation after retry")
            .promote()
            .expect("durable selection");
        assert_eq!(generation_candidates(&store)[0].id, id);
    }

    #[test]
    fn initial_manifest_sync_failure_preserves_selected_generation() {
        assert_manifest_sync_failure_retains_generation(false);
    }

    #[test]
    fn replacement_manifest_sync_failure_preserves_selected_generations_without_pruning() {
        assert_manifest_sync_failure_retains_generation(true);
    }

    #[test]
    fn manifest_commit_retains_new_current_and_old_previous() {
        let temp = TempDir::new().expect("tempdir");
        let old = commit(temp.path(), b"old", None);
        let result = commit_generation_with_hook(
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"new",
            }],
            Some(&old),
            |stage| {
                if stage == CommitStage::ManifestCommitted {
                    Err(io::Error::other("injected post-manifest failure"))
                } else {
                    Ok(())
                }
            },
        );

        let error = result.expect_err("injected failure must be reported after manifest commit");
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "injected post-manifest failure");
        let candidates = generation_candidates(temp.path());
        assert_eq!(candidates.len(), 2);
        assert_ne!(candidates[0].id, old);
        assert_eq!(
            read_bytes_with_limit(&candidates[0].directory.join("payload"), 16)
                .expect("read current"),
            b"new"
        );
        assert_eq!(candidates[1].id, old);
        assert_eq!(
            read_bytes_with_limit(&candidates[1].directory.join("payload"), 16)
                .expect("read previous"),
            b"old"
        );
    }

    #[test]
    fn generation_contents_must_match_the_manifest_id() {
        let temp = TempDir::new().expect("tempdir");
        commit_generation(
            temp.path(),
            &[
                GenerationFile {
                    name: "payload",
                    contents: b"original",
                },
                GenerationFile {
                    name: "metadata",
                    contents: b"{}",
                },
            ],
            None,
        )
        .expect("commit generation");
        let candidate = generation_candidates(temp.path())
            .into_iter()
            .next()
            .expect("candidate");
        let mut files = [
            GenerationFileLimit {
                name: "payload",
                read_limit: 8,
            },
            GenerationFileLimit {
                name: "metadata",
                read_limit: 2,
            },
        ];
        assert!(generation_contents_match(&candidate, &files));
        assert_eq!(
            read_verified_generation(&candidate, &files),
            Some(vec![b"original".to_vec(), b"{}".to_vec()])
        );
        files[0].read_limit = 7;
        assert!(read_verified_generation(&candidate, &files).is_none());
        files[0].read_limit = 8;

        std::fs::write(candidate.directory.join("payload"), b"modified").expect("corrupt");

        assert!(!generation_contents_match(&candidate, &files));
    }

    #[test]
    fn unsupported_manifest_version_cannot_select_an_existing_generation() {
        let temp = TempDir::new().expect("tempdir");
        let store = temp.path();
        let current = commit(store, b"original", None);
        let manifest = store.join(super::MANIFEST_FILE_NAME);
        let original =
            read_bytes_with_limit(&manifest, super::MANIFEST_READ_LIMIT).expect("manifest");
        let mut unsupported: super::GenerationManifest =
            serde_json::from_slice(&original).expect("valid manifest");
        unsupported.version += 1;
        std::fs::write(
            &manifest,
            serde_json::to_vec_pretty(&unsupported).expect("serialize"),
        )
        .expect("unsupported version");
        assert_eq!(generation_candidates(store), []);

        std::fs::write(&manifest, original).expect("restore supported version");
        assert_eq!(generation_candidates(store)[0].id, current);
    }

    #[test]
    fn malformed_previous_id_invalidates_the_manifest() {
        let temp = TempDir::new().expect("tempdir");
        let current = commit(temp.path(), b"original", None);
        std::fs::write(
            temp.path().join("current.json"),
            format!("{{\"version\":2,\"current\":\"{current}\",\"previous\":\"../legacy\"}}"),
        )
        .expect("write malformed manifest");

        assert_eq!(generation_candidates(temp.path()).len(), 0);
    }

    #[test]
    fn online_cleanup_confirms_manifest_absence_before_removing_orphans() {
        use crate::limited_io::directory_sync_test::fail_once_at;

        let temp = TempDir::new().expect("tempdir");
        let cache_root = temp.path().join("remote");
        let store = cache_root.join("v2/remote/url");
        let orphan = store.join(GENERATIONS_DIRECTORY).join(".abandoned");
        std::fs::create_dir_all(&orphan).expect("orphan state");
        for directory in [&store, &cache_root] {
            let error = fail_once_at(
                directory,
                io::Error::from_raw_os_error(nix::libc::EIO),
                || prepare_online_generations(&store, &cache_root),
            )
            .expect_err("manifest absence must be durable before pruning");
            assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
            assert!(orphan.exists());
        }

        prepare_online_generations(&store, &cache_root).expect("durable absent manifest");
        assert!(!orphan.exists());
    }

    #[test]
    fn online_cleanup_removes_unselected_crash_generation() {
        let temp = TempDir::new().expect("tempdir");
        let selected = commit(temp.path(), b"selected", None);
        let staged = stage_generation(
            temp.path(),
            temp.path(),
            &[GenerationFile {
                name: "payload",
                contents: b"unselected",
            }],
            Some(&selected),
        )
        .expect("stage generation");
        std::mem::forget(staged);

        prepare_online_generations(temp.path(), temp.path()).expect("prepare generations");

        let directories = std::fs::read_dir(temp.path().join(GENERATIONS_DIRECTORY))
            .expect("read generations")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(directories, [std::ffi::OsString::from(selected)]);
    }
}
