//! Cached source file parsing helpers.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::hash::sha256_hex;
use crate::http_cache::RemoteCacheMetadata;
use crate::limited_io::read_to_string_with_limit;
use kidobo_core::network::{CanonicalCidr, parse_ip_cidr_token};

/// Maximum accepted cached source text size.
pub const SOURCE_FILE_READ_LIMIT: usize = 16 * 1024 * 1024;
/// Maximum accepted legacy remote metadata sidecar size.
pub const REMOTE_META_READ_LIMIT: usize = 256 * 1024;

/// Failure while enumerating legacy cached remote sources.
#[derive(Debug, thiserror::Error)]
pub enum RemoteCacheFilesError {
    /// The cache directory could not be opened.
    #[error("{0}")]
    ReadDir(#[source] io::Error),
    /// One cache directory entry could not be read.
    #[error("{0}")]
    ReadDirEntry(#[source] io::Error),
}

/// Collects regular `.iplist` files from a remote-cache directory.
///
/// # Errors
///
/// Returns [`RemoteCacheFilesError`] when the directory or any directory entry cannot be read.
pub fn collect_remote_cache_files(
    remote_cache_dir: &Path,
) -> Result<Vec<PathBuf>, RemoteCacheFilesError> {
    let mut files = Vec::new();
    let dir_iter = fs::read_dir(remote_cache_dir).map_err(RemoteCacheFilesError::ReadDir)?;

    for entry in dir_iter {
        let entry = entry.map_err(RemoteCacheFilesError::ReadDirEntry)?;
        let path = entry.path();
        if path.extension() != Some(OsStr::new("iplist")) {
            continue;
        }
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(RemoteCacheFilesError::ReadDirEntry(error)),
        };
        if metadata.is_file() {
            files.push(path);
        }
    }

    Ok(files)
}

/// Reads a bounded cached iplist and validates its metadata hash when available.
///
/// # Errors
///
/// Returns an I/O error when the payload cannot be read within its bound or its recorded hash
/// does not match.
pub fn read_remote_cache_iplist_text(
    iplist_path: &Path,
    read_limit: usize,
    meta_read_limit: usize,
) -> io::Result<String> {
    read_validated_remote_cache(iplist_path, read_limit, meta_read_limit)
        .map(|(contents, _)| contents)
}

#[must_use]
/// Parses the first token of a non-comment source line as a canonical CIDR.
pub fn parse_cidr_source_line(line: &str) -> Option<(CanonicalCidr, &str)> {
    let token = line.split_whitespace().next()?.trim();
    if token.is_empty() {
        return None;
    }

    let cidr = parse_ip_cidr_token(token)?;
    Some((cidr, token))
}

#[must_use]
/// Returns the metadata URL for a legacy iplist, or a stable filename-based label.
pub fn resolve_remote_source_label(iplist_path: &Path, meta_read_limit: usize) -> String {
    let metadata = read_legacy_metadata(iplist_path, meta_read_limit);
    remote_source_label(iplist_path, metadata.as_deref())
}

pub(crate) fn read_labeled_remote_cache(
    iplist_path: &Path,
    read_limit: usize,
    meta_read_limit: usize,
) -> io::Result<(String, String)> {
    let (contents, metadata) =
        read_validated_remote_cache(iplist_path, read_limit, meta_read_limit)?;
    let label = remote_source_label(iplist_path, metadata.as_deref());
    Ok((label, contents))
}

fn read_validated_remote_cache(
    iplist_path: &Path,
    read_limit: usize,
    meta_read_limit: usize,
) -> io::Result<(String, Option<String>)> {
    let contents = read_to_string_with_limit(iplist_path, read_limit)?;
    let metadata = read_legacy_metadata(iplist_path, meta_read_limit);
    if let Some(record) = metadata
        .as_deref()
        .and_then(|text| serde_json::from_str::<RemoteCacheMetadata>(text).ok())
        && sha256_hex(contents.as_bytes()) != record.sha256_iplist
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "remote cache iplist hash mismatch for {}",
                iplist_path.display()
            ),
        ));
    }
    Ok((contents, metadata))
}

fn read_legacy_metadata(iplist_path: &Path, limit: usize) -> Option<String> {
    let stem = iplist_path.file_stem()?.to_str()?;
    let path = iplist_path.with_file_name(format!("{stem}.meta.json"));
    read_to_string_with_limit(&path, limit).ok()
}

fn remote_source_label(iplist_path: &Path, metadata: Option<&str>) -> String {
    #[derive(Deserialize)]
    struct UrlOnly {
        url: String,
    }

    if let Some(metadata) = metadata.and_then(|text| serde_json::from_str::<UrlOnly>(text).ok()) {
        let url = metadata.url.trim();
        if !url.is_empty() {
            return url.to_string();
        }
    }
    let file_name = iplist_path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("unknown.iplist");
    format!("remote:{file_name}")
}
