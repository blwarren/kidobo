//! Formatting-preserving configuration mutation adapter.

use std::collections::BTreeSet;
use std::path::Path;

use toml_edit::{Array, DocumentMut, Item, Table, Value, value};

use crate::config::CONFIG_READ_LIMIT;
use crate::config_management::{append_value, retain_array_values};
use crate::limited_io::{
    AtomicWriteError, parent_directory, read_to_string_with_limit, sync_directory,
    write_private_string_atomic_with_limit,
};
use kidobo_app::AppError;
use kidobo_core::config::{ConfigError, DEFAULT_ASN_CACHE_STALE_AFTER_SECS};

/// Exact changes made to the normalized configured ASN set.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AsnBanUpdateResult {
    /// ASNs newly added.
    pub added: Vec<u32>,
    /// ASNs that were present and removed.
    pub removed: Vec<u32>,
}

/// Atomically adds and removes ASNs while preserving unrelated TOML content.
///
/// # Errors
///
/// Returns an error when configuration cannot be read, parsed, validated, or atomically written.
pub fn update_asn_bans(
    config_path: &Path,
    add: &[u32],
    remove: &[u32],
) -> Result<AsnBanUpdateResult, AppError> {
    let mut doc = load_config_document(config_path)?;
    let table = doc.as_table_mut();
    let asn_value = table.entry("asn").or_insert(Item::Table(Table::new()));
    let asn_table = asn_value
        .as_table_like_mut()
        .ok_or_else(|| AppError::ConfigParse {
            source: ConfigError::InvalidField {
                field: "asn",
                reason: "must be a TOML table".to_string(),
            },
        })?;
    let existing = asn_table
        .get("banned")
        .map(parse_asn_list_from_toml)
        .transpose()?
        .unwrap_or_default();

    let mut before = BTreeSet::new();
    before.extend(existing);
    let mut after = before.clone();
    for asn in add {
        after.insert(*asn);
    }
    for asn in remove {
        after.remove(asn);
    }

    let added = after.difference(&before).copied().collect::<Vec<_>>();
    let removed = before.difference(&after).copied().collect::<Vec<_>>();
    let durability_error = |source| AppError::ConfigDurability {
        path: config_path.to_path_buf(),
        source,
    };
    if added.is_empty() && removed.is_empty() {
        sync_directory(parent_directory(config_path)).map_err(durability_error)?;
        return Ok(AsnBanUpdateResult::default());
    }
    let values = asn_table.entry("banned").or_insert(value(Array::new()));
    if let Some(values) = values.as_array_mut() {
        retain_array_values(values, |value| {
            value
                .as_integer()
                .and_then(|asn| u32::try_from(asn).ok())
                .is_some_and(|asn| after.contains(&asn))
        });
        for asn in &added {
            append_value(values, Value::from(i64::from(*asn)));
        }
    }
    if !asn_table.contains_key("cache_stale_after_secs") {
        asn_table.insert(
            "cache_stale_after_secs",
            value(i64::from(DEFAULT_ASN_CACHE_STALE_AFTER_SECS)),
        );
    }

    let rendered = doc.to_string();
    write_private_string_atomic_with_limit(config_path, &rendered, CONFIG_READ_LIMIT).map_err(
        |error| match error {
            AtomicWriteError::BeforePublication(source) => AppError::ConfigWrite {
                path: config_path.to_path_buf(),
                source,
            },
            AtomicWriteError::AfterPublication(source) => durability_error(source),
        },
    )?;
    Ok(AsnBanUpdateResult { added, removed })
}

fn load_config_document(path: &Path) -> Result<DocumentMut, AppError> {
    let contents =
        read_to_string_with_limit(path, CONFIG_READ_LIMIT).map_err(|err| AppError::ConfigRead {
            path: path.to_path_buf(),
            source: err,
        })?;
    contents
        .parse::<DocumentMut>()
        .map_err(|err| AppError::ConfigParse {
            source: ConfigError::Parse {
                reason: err.to_string(),
            },
        })
}

fn parse_asn_list_from_toml(value: &Item) -> Result<Vec<u32>, AppError> {
    let array = value.as_array().ok_or_else(|| AppError::ConfigParse {
        source: ConfigError::InvalidField {
            field: "asn.banned",
            reason: "must be an array".to_string(),
        },
    })?;
    let mut parsed = Vec::new();
    for raw in array {
        let Some(num) = raw.as_integer() else {
            return Err(AppError::ConfigParse {
                source: ConfigError::InvalidField {
                    field: "asn.banned",
                    reason: "must contain positive integers".to_string(),
                },
            });
        };
        if num <= 0 || num > i64::from(u32::MAX) {
            return Err(AppError::ConfigParse {
                source: ConfigError::InvalidField {
                    field: "asn.banned",
                    reason: "must contain positive integers".to_string(),
                },
            });
        }
        let parsed_asn = u32::try_from(num).map_err(|_| AppError::ConfigParse {
            source: ConfigError::InvalidField {
                field: "asn.banned",
                reason: "must contain positive integers".to_string(),
            },
        })?;
        parsed.push(parsed_asn);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::update_asn_bans;
    use crate::limited_io::read_to_string_with_limit;
    use kidobo_app::AppError;

    #[cfg(unix)]
    #[test]
    fn asn_retry_confirms_a_visible_add_or_removal_without_rewriting() {
        use std::os::unix::fs::MetadataExt;

        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("config.toml");
        std::fs::write(&path, "[ipset]\nset_name = 'kidobo'\n").expect("initial config");
        let asns = [64512];
        for (add, remove) in [(&asns[..], &[][..]), (&[][..], &asns[..])] {
            let attempt = || update_asn_bans(&path, add, remove);
            let fail_sync = || {
                let error = crate::limited_io::directory_sync_test::fail_once_at(
                    temp.path(),
                    std::io::Error::from_raw_os_error(nix::libc::EIO),
                    attempt,
                )
                .expect_err("directory synchronization must be confirmed");
                assert!(
                    matches!(error, AppError::ConfigDurability { path: failed_path, source }
                    if failed_path == path && source.raw_os_error() == Some(nix::libc::EIO))
                );
            };
            fail_sync();
            assert_eq!(
                crate::config::load_config_from_file(&path)
                    .expect("visible config")
                    .asn
                    .banned,
                add
            );
            let published = path.metadata().expect("published config");
            let contents = read_to_string_with_limit(&path, super::CONFIG_READ_LIMIT)
                .expect("published bytes");
            fail_sync();
            assert_eq!(
                attempt().expect("durable retry"),
                super::AsnBanUpdateResult::default()
            );
            let confirmed = path.metadata().expect("confirmed config");
            assert_eq!(confirmed.ino(), published.ino());
            assert_eq!(confirmed.mode(), published.mode());
            assert_eq!(confirmed.mode() & 0o7777, 0o600);
            assert_eq!(
                read_to_string_with_limit(&path, super::CONFIG_READ_LIMIT)
                    .expect("confirmed bytes"),
                contents
            );
        }
    }

    #[test]
    fn asn_table_representations_preserve_unrelated_settings() {
        for (asn, inline) in [
            (
                "asn = { banned = [64512, 64512], cache_stale_after_secs = 123 }\n",
                true,
            ),
            (
                "[asn]\nbanned = [64512, 64512]\ncache_stale_after_secs = 123\n",
                false,
            ),
            ("asn = { cache_stale_after_secs = 123 }\n", true),
        ] {
            let temp = TempDir::new().expect("tempdir");
            let path = temp.path().join("config.toml");
            let unrelated = "\n# preserve this\n[ipset]\nset_name = 'custom'\n";
            std::fs::write(&path, format!("# top\n{asn}{unrelated}")).expect("fixture");
            let added = update_asn_bans(&path, &[64513, 64513], &[]).expect("add");
            assert_eq!(added.added, vec![64513]);
            assert_eq!(added.removed.len(), 0);
            let duplicate = update_asn_bans(&path, &[64513], &[64514]).expect("no-op");
            assert_eq!(duplicate, super::AsnBanUpdateResult::default());
            let removed = update_asn_bans(&path, &[], &[64512, 64513]).expect("remove");
            assert_eq!(
                removed.removed,
                if asn.contains("64512") {
                    vec![64512, 64513]
                } else {
                    vec![64513]
                }
            );
            assert_eq!(removed.added.len(), 0);
            let rendered = read_to_string_with_limit(&path, 65536).expect("read");
            assert!(rendered.starts_with("# top\n"));
            assert!(rendered.ends_with(unrelated));
            let doc = rendered.parse::<toml_edit::DocumentMut>().expect("TOML");
            assert_eq!(doc["asn"].is_inline_table(), inline);
            let config = crate::config::load_config_from_file(&path).expect("config");
            assert_eq!(config.asn.banned, Vec::<u32>::new());
            assert_eq!(doc["asn"]["cache_stale_after_secs"].as_integer(), Some(123));
        }
    }

    #[test]
    fn asn_noops_preserve_original_file() {
        #[cfg(unix)]
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        for (original, add) in [
            ("# none configured\n", &[][..]),
            (
                "asn = { banned = [64513, 64_512, 64513] } # inline\n",
                &[64512][..],
            ),
            (
                "[asn]\nbanned = [\n    64513, # keep\n    64512,\n]\n",
                &[64513][..],
            ),
        ] {
            let temp = TempDir::new().expect("tempdir");
            let path = temp.path().join("config.toml");
            std::fs::write(&path, original).expect("fixture");
            #[cfg(unix)]
            let before = {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
                    .expect("set shared mode");
                std::fs::metadata(&path).expect("original metadata")
            };
            assert_eq!(
                update_asn_bans(&path, add, &[64514]).expect("no-op"),
                super::AsnBanUpdateResult::default()
            );
            assert_eq!(
                read_to_string_with_limit(&path, 65536).expect("read"),
                original
            );
            #[cfg(unix)]
            {
                let after = std::fs::metadata(&path).expect("result metadata");
                assert_eq!(after.ino(), before.ino());
                assert_eq!(after.mode(), before.mode());
            }
        }
    }

    #[test]
    fn asn_edits_keep_retained_element_comments() {
        for (before, after) in [("[asn]\nbanned = ", "\n"), ("asn = { banned = ", " }\n")] {
            let temp = TempDir::new().expect("tempdir");
            let path = temp.path().join("config.toml");
            std::fs::write(
                &path,
                format!("{before}[\n  # retained ASN\n  64_512, # comment after retained comma\n  64513,\n  # another retained ASN\n  64514, # final retained ASN\n]{after}"),
            )
            .expect("fixture");
            let result = update_asn_bans(&path, &[64515], &[64513]).expect("edit");
            assert_eq!(result.added, [64515]);
            assert_eq!(result.removed, [64513]);
            let rendered = read_to_string_with_limit(&path, 65536).expect("read");
            assert!(rendered.starts_with(before), "{rendered}");
            for fragment in [
                "# retained ASN\n  64_512, # comment after retained comma\n",
                "# another retained ASN\n  64514, # final retained ASN\n",
            ] {
                assert!(rendered.contains(fragment), "{rendered}");
            }
            let config = kidobo_core::config::Config::from_toml_str(&format!(
                "{rendered}\n[ipset]\nset_name = 'kidobo'\n"
            ))
            .expect("valid TOML");
            assert_eq!(config.asn.banned, [64512, 64514, 64515]);
        }
    }

    #[test]
    fn removing_asns_preserves_only_comments_for_retained_values() {
        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("config.toml");
        let original = "[ipset]\nset_name='kidobo'\n[asn]\nbanned = [ # array header\n  # before first\n  64_512, # description for first\n  # before middle\n  64513, # description for middle\n  # before duplicate\n  64512, # description for duplicate\n  # before last\n  64514 # description for last\n  # array footer\n]\ncache_stale_after_secs=60\n";
        let values = [
            (64512, "64_512", "first"),
            (64513, "64513", "middle"),
            (64514, "64514", "last"),
        ];
        for (removed, _, removed_name) in values {
            std::fs::write(&path, original).expect("ASN configuration");
            assert_eq!(
                update_asn_bans(&path, &[], &[removed])
                    .expect("remove")
                    .removed,
                [removed]
            );
            let candidate = read_to_string_with_limit(&path, 65536).expect("read");
            let config =
                kidobo_core::config::Config::from_toml_str(&candidate).expect("valid candidate");
            assert_eq!(
                config.asn.banned,
                values
                    .iter()
                    .map(|(asn, _, _)| *asn)
                    .filter(|asn| *asn != removed)
                    .collect::<Vec<_>>()
            );
            assert!(
                !candidate.contains(&format!("# before {removed_name}")),
                "{candidate}"
            );
            assert!(
                !candidate.contains(&format!("# description for {removed_name}")),
                "{candidate}"
            );
            for (asn, value, name) in values {
                if asn != removed {
                    let delimiter = if name == "last" { "" } else { "," };
                    assert!(
                        candidate.contains(&format!(
                            "# before {name}\n  {value}{delimiter} # description for {name}"
                        )),
                        "{candidate}"
                    );
                }
            }
            assert_eq!(
                candidate.contains("# before duplicate\n  64512, # description for duplicate"),
                removed != 64512,
                "{candidate}"
            );
            assert!(candidate.contains("[ # array header\n"), "{candidate}");
            assert!(candidate.contains("# array footer\n]"), "{candidate}");
        }
        std::fs::write(&path, original).expect("ASN configuration");
        assert_eq!(
            update_asn_bans(&path, &[], &[64515])
                .expect("no-op")
                .removed,
            [] as [u32; 0]
        );
        assert_eq!(
            read_to_string_with_limit(&path, 65536).expect("read"),
            original
        );
    }

    #[test]
    fn inline_asn_creates_banned_and_default_cache_setting() {
        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("config.toml");
        std::fs::write(&path, "asn = {}\n[ipset]\nset_name='kidobo'\n").expect("fixture");
        update_asn_bans(&path, &[64512], &[]).expect("update");
        let rendered = read_to_string_with_limit(&path, 65536).expect("read");
        let doc = rendered.parse::<toml_edit::DocumentMut>().expect("TOML");
        assert!(doc["asn"].is_inline_table());
        assert_eq!(
            doc["asn"]["cache_stale_after_secs"].as_integer(),
            Some(86400)
        );
        assert_eq!(
            crate::config::load_config_from_file(&path)
                .expect("config")
                .asn
                .banned,
            vec![64512]
        );
    }

    #[test]
    fn invalid_asn_representations_preserve_original_file() {
        for asn in [
            "asn = 42",
            "asn = { banned = 'bad' }",
            "asn = { banned = [0] }",
            "asn = { banned = [4294967296] }",
            "[asn]\nbanned = [-1]",
        ] {
            let temp = TempDir::new().expect("tempdir");
            let path = temp.path().join("config.toml");
            std::fs::write(&path, asn).expect("fixture");
            let error =
                update_asn_bans(&path, &[64512], &[]).expect_err("invalid ASN representation");
            assert!(matches!(error,
                AppError::ConfigParse { source: kidobo_core::config::ConfigError::InvalidField { field, .. } }
                if field == if asn == "asn = 42" { "asn" } else { "asn.banned" }
            ));
            assert_eq!(read_to_string_with_limit(&path, 65536).expect("read"), asn);
        }
    }

    #[test]
    fn asn_edits_enforce_serialized_byte_limit() {
        for (before, after, add, remove, expected) in [
            (
                "[ipset]\nset_name = 'kidobo'\n[asn]\nbanned = [64512]\ncache_stale_after_secs = 86400\n",
                "[ipset]\nset_name = 'kidobo'\n[asn]\nbanned = [64512, 64513]\ncache_stale_after_secs = 86400\n",
                vec![64513],
                vec![],
                vec![64512, 64513],
            ),
            (
                "[ipset]\nset_name = 'kidobo'\n[asn]\nbanned = [64512]\n",
                "[ipset]\nset_name = 'kidobo'\n[asn]\nbanned = []\ncache_stale_after_secs = 86400\n",
                vec![],
                vec![64512],
                vec![],
            ),
        ] {
            for size in [65535, 65536, 65537] {
                let temp = TempDir::new().expect("tempdir");
                let path = temp.path().join("config.toml");
                let header = format!("#é{}\n", "x".repeat(size - after.len() - 4));
                let original = format!("{header}{before}");
                std::fs::write(&path, &original).expect("fixture");
                let result = update_asn_bans(&path, &add, &remove);
                if size > 65536 {
                    let error = result.expect_err("oversized config must not be persisted");
                    assert!(
                        matches!(&error, AppError::ConfigWrite { path: failed_path, source } if failed_path == &path && source.kind() == std::io::ErrorKind::InvalidData)
                    );
                    assert_eq!(
                        std::error::Error::source(&error)
                            .expect("I/O cause")
                            .downcast_ref::<std::io::Error>()
                            .expect("typed I/O cause")
                            .kind(),
                        std::io::ErrorKind::InvalidData
                    );
                    assert_eq!(
                        read_to_string_with_limit(&path, 65536).expect("read"),
                        original
                    );
                } else {
                    result.expect("within bound");
                    assert_eq!(
                        read_to_string_with_limit(&path, 65536).expect("read"),
                        format!("{header}{after}")
                    );
                    let config =
                        crate::config::load_config_from_file(&path).expect("readable config");
                    assert_eq!(config.asn.banned, expected);
                }
            }
        }
    }

    #[test]
    fn update_asn_bans_adds_and_removes_values() {
        let temp = TempDir::new().expect("tempdir");
        let config_path = temp.path().join("config.toml");
        std::fs::write(
            &config_path,
            "[ipset]\nset_name='kidobo'\n[asn]\nbanned=[64512]\n",
        )
        .expect("write");

        let added = update_asn_bans(&config_path, &[64513, 64514], &[]).expect("add");
        assert_eq!(added.added, vec![64513, 64514]);
        assert_eq!(added.removed.len(), 0);

        let removed = update_asn_bans(&config_path, &[], &[64512, 64514]).expect("remove");
        assert_eq!(removed.removed, vec![64512, 64514]);
        assert_eq!(
            crate::config::load_config_from_file(&config_path)
                .expect("persisted config")
                .asn
                .banned,
            vec![64513]
        );
    }

    #[test]
    fn update_asn_bans_preserves_comments_and_unrelated_formatting() {
        let temp = TempDir::new().expect("tempdir");
        let config_path = temp.path().join("config.toml");
        std::fs::write(
            &config_path,
            "# top comment\n[ipset]\nset_name = 'kidobo'\n\n# keep this comment\n[remote]\nurls = [\"https://example.com/list.txt\"]\n",
        )
        .expect("write");

        let result = update_asn_bans(&config_path, &[64513], &[]).expect("update");
        assert_eq!(result.added, vec![64513]);

        let rendered = read_to_string_with_limit(&config_path, 64 * 1024).expect("read");
        assert!(rendered.contains("# top comment"));
        assert!(rendered.contains("# keep this comment"));
        assert!(rendered.contains("[remote]"));
        assert!(rendered.contains("urls = [\"https://example.com/list.txt\"]"));
        assert!(rendered.contains("[asn]"));
        assert!(rendered.contains("banned = [64513]"));
    }
}
