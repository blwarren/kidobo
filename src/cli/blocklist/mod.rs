use std::fmt;
use std::path::Path;

use log::warn;

use crate::cli::CliIo;
use crate::cli::mutation::SourceChange;
use crate::cli::presentation::format_utc;
use crate::error::KidoboError;
use kidobo_adapters::blocklist_file::FileBlocklistRepository;
use kidobo_adapters::blocklist_operations::{BanAsnResolver, SystemAsnOperations};
use kidobo_adapters::config::FileConfigRepository;
use kidobo_adapters::lock::FileLockManager;
use kidobo_adapters::path::{SystemPathResolver, path_resolution_input_from_process};
use kidobo_adapters::temporary_bans::{FileTemporaryBanRepository, SystemClock};
use kidobo_app::AppError;
use kidobo_app::blocklist::BanDuration;
use kidobo_app::blocklist::{
    self, AsnBanDependencies, AsnBanOutcome, AsnBanRequest, AsnUnbanDependencies, AsnUnbanOutcome,
    AsnUnbanRequest, BanChange, BanDependencies, BanOutcome, BanRequest, BlocklistInput,
    UnbanApplyDependencies, UnbanDecision, UnbanPreparationDependencies, UnbanRequest,
};

pub fn run_ban_command(
    target: Option<&str>,
    file: Option<&Path>,
    asn: Option<&[String]>,
    duration: Option<BanDuration>,
    io: &mut CliIo<'_>,
) -> Result<SourceChange, KidoboError> {
    let paths = path_resolution_input_from_process(None);
    if let Some(tokens) = asn {
        let outcome = blocklist::execute_ban_asn(
            &AsnBanRequest {
                paths,
                tokens: tokens.to_vec(),
                duration,
            },
            &asn_ban_dependencies(),
        )?;
        let changed = if duration.is_some() {
            changes_saved(&outcome.temporary_changes)
        } else {
            !outcome.added.is_empty() || outcome.removed_duplicate_entries > 0
        };
        return Ok(SourceChange {
            changed,
            output: render_asn_ban(&outcome, duration, io),
        });
    }

    let input = command_input(target, file)?;
    let outcome = blocklist::execute_ban(
        &BanRequest {
            paths,
            input,
            duration,
        },
        &ban_dependencies(),
    )?;
    let (changes, notices) = match outcome {
        BanOutcome::Applied(changes) => (changes, Vec::new()),
        BanOutcome::TemporaryApplied { changes, notices } => (changes, notices),
        BanOutcome::InvalidTargets(targets) => {
            return report_invalid_targets(&targets, io);
        }
        BanOutcome::EmptyFile => {
            return Ok(SourceChange {
                changed: false,
                output: output(io, format_args!("no blocklist targets loaded from file")),
            });
        }
    };
    for notice in notices {
        warn!("{}", notice.message);
    }
    Ok(SourceChange {
        changed: changes_saved(&changes),
        output: render_ban_changes(&changes, duration, io),
    })
}

pub fn run_unban_command(
    target: Option<&str>,
    file: Option<&Path>,
    asn: Option<&[String]>,
    yes: bool,
    io: &mut CliIo<'_>,
) -> Result<SourceChange, KidoboError> {
    let paths = path_resolution_input_from_process(None);
    if let Some(tokens) = asn {
        let outcome = blocklist::execute_unban_asn(
            &AsnUnbanRequest {
                paths,
                tokens: tokens.to_vec(),
            },
            &asn_unban_dependencies(),
        )?;
        return Ok(SourceChange {
            changed: !outcome.removed.is_empty(),
            output: render_asn_unban(&outcome, io),
        });
    }

    let input = command_input(target, file)?;
    let file_mode = matches!(input, BlocklistInput::File(_));
    let request = UnbanRequest { paths, input };
    let preparation = blocklist::prepare_unban(&request, &unban_preparation_dependencies())?;
    let preview = match preparation {
        blocklist::UnbanPreparation::Ready(preview) => preview,
        blocklist::UnbanPreparation::InvalidTargets(targets) => {
            return report_invalid_targets(&targets, io);
        }
        blocklist::UnbanPreparation::EmptyFile => {
            return Ok(SourceChange {
                changed: false,
                output: output(io, format_args!("no blocklist targets loaded from file")),
            });
        }
    };
    let (remove_partial, preview_output) = if preview.partial_entries.is_empty() {
        (false, Ok(()))
    } else if yes || !io.interactive() {
        (
            yes,
            render_partial_matches(&preview, file_mode, io).and_then(|()| {
                let message = if yes {
                    "auto-approving removal of partial matches"
                } else {
                    "Keeping partial matches; use --yes to approve their removal."
                };
                output(io, format_args!("{message}"))
            }),
        )
    } else {
        render_partial_matches(&preview, file_mode, io)?;
        (confirm_partial_matches(io)?, Ok(()))
    };
    let outcome = blocklist::apply_unban(
        &request,
        &preview,
        &UnbanDecision { remove_partial },
        &unban_apply_dependencies(),
    )?;
    Ok(SourceChange {
        changed: outcome.total_removed() != 0,
        output: preview_output.and_then(|()| render_unban_outcome(&outcome, file_mode, io)),
    })
}

fn render_asn_ban(
    outcome: &AsnBanOutcome,
    duration: Option<BanDuration>,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    for notice in &outcome.notices {
        warn!("{}", notice.message);
    }
    if duration.is_some() {
        return render_ban_changes(&outcome.temporary_changes, duration, io);
    }
    if !outcome.added.is_empty() {
        output(
            io,
            format_args!(
                "Added {} ASN {}: {}",
                outcome.added.len(),
                if outcome.added.len() == 1 {
                    "ban"
                } else {
                    "bans"
                },
                format_asn_list(&outcome.added)
            ),
        )?;
    }
    if !outcome.already_present.is_empty() {
        output(
            io,
            format_args!(
                "Already permanently banned: {}",
                format_asn_list(&outcome.already_present)
            ),
        )?;
    }
    if outcome.removed_duplicate_entries > 0 {
        output(
            io,
            format_args!(
                "Removed {} local {} matching ASN prefixes.",
                outcome.removed_duplicate_entries,
                if outcome.removed_duplicate_entries == 1 {
                    "entry"
                } else {
                    "entries"
                }
            ),
        )?;
    }
    Ok(())
}

fn render_asn_unban(outcome: &AsnUnbanOutcome, io: &mut CliIo<'_>) -> Result<(), KidoboError> {
    for notice in &outcome.notices {
        warn!("{}", notice.message);
    }
    if outcome.removed.is_empty() {
        output(io, format_args!("No saved ASN bans matched the request."))?;
    } else {
        output(
            io,
            format_args!(
                "Removed {} ASN {}: {}",
                outcome.removed.len(),
                if outcome.removed.len() == 1 {
                    "ban"
                } else {
                    "bans"
                },
                format_asn_list(&outcome.removed)
            ),
        )?;
    }
    if outcome.deleted_cache_files > 0 {
        output(
            io,
            format_args!(
                "Deleted {} ASN cache {}.",
                outcome.deleted_cache_files,
                if outcome.deleted_cache_files == 1 {
                    "file"
                } else {
                    "files"
                }
            ),
        )?;
    }
    Ok(())
}

fn render_unban_outcome(
    outcome: &blocklist::UnbanOutcome,
    file_mode: bool,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    if outcome.total_removed() == 0 {
        if file_mode {
            let action = if outcome.had_partial_matches {
                "were removed for"
            } else {
                "matched"
            };
            output(
                io,
                format_args!("no blocklist entries {action} {}", outcome.target_label),
            )?;
        } else {
            output(
                io,
                format_args!("no blocklist entries match {}", outcome.target_label),
            )?;
        }
        return Ok(());
    }
    output(
        io,
        format_args!(
            "removed {} blocklist {} for {}",
            outcome.total_removed(),
            if outcome.total_removed() == 1 {
                "entry"
            } else {
                "entries"
            },
            outcome.target_label
        ),
    )?;
    Ok(())
}

fn ban_dependencies() -> BanDependencies<'static> {
    BanDependencies {
        cancellation: &crate::cli::interrupt::SigintCancellation,
        paths: &SystemPathResolver,
        configs: &FileConfigRepository,
        locks: &FileLockManager,
        repository: &FileBlocklistRepository,
        temporary_bans: &FileTemporaryBanRepository,
        clock: &SystemClock,
    }
}

fn unban_preparation_dependencies() -> UnbanPreparationDependencies<'static> {
    UnbanPreparationDependencies {
        cancellation: &crate::cli::interrupt::SigintCancellation,
        paths: &SystemPathResolver,
        configs: &FileConfigRepository,
        repository: &FileBlocklistRepository,
        temporary_bans: &FileTemporaryBanRepository,
    }
}

fn unban_apply_dependencies() -> UnbanApplyDependencies<'static> {
    UnbanApplyDependencies {
        cancellation: &crate::cli::interrupt::SigintCancellation,
        paths: &SystemPathResolver,
        configs: &FileConfigRepository,
        locks: &FileLockManager,
        repository: &FileBlocklistRepository,
        temporary_bans: &FileTemporaryBanRepository,
    }
}

fn asn_ban_dependencies() -> AsnBanDependencies<'static> {
    AsnBanDependencies {
        cancellation: &crate::cli::interrupt::SigintCancellation,
        paths: &SystemPathResolver,
        configs: &FileConfigRepository,
        locks: &FileLockManager,
        repository: &FileBlocklistRepository,
        temporary_bans: &FileTemporaryBanRepository,
        clock: &SystemClock,
        prefix_loader: &BanAsnResolver(concat!("kidobo/", env!("CARGO_PKG_VERSION"))),
        config_editor: &SystemAsnOperations,
    }
}

fn asn_unban_dependencies() -> AsnUnbanDependencies<'static> {
    AsnUnbanDependencies {
        cancellation: &crate::cli::interrupt::SigintCancellation,
        paths: &SystemPathResolver,
        configs: &FileConfigRepository,
        locks: &FileLockManager,
        temporary_bans: &FileTemporaryBanRepository,
        config_editor: &SystemAsnOperations,
        cache_remover: &SystemAsnOperations,
    }
}

fn command_input(target: Option<&str>, file: Option<&Path>) -> Result<BlocklistInput, AppError> {
    match (target, file) {
        (Some(target), None) => Ok(BlocklistInput::Single(target.to_string())),
        (None, Some(path)) => Ok(BlocklistInput::File(path.to_path_buf())),
        _ => Err(AppError::BlocklistTargetParse {
            input: String::new(),
        }),
    }
}

fn render_ban_changes(
    changes: &[BanChange],
    duration: Option<BanDuration>,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    for change in changes {
        match change {
            BanChange::TemporaryAdded { target, expires_at } => output(
                io,
                format_args!(
                    "added temporary ban {target} (expires {})",
                    format_utc(*expires_at)
                ),
            )?,
            BanChange::TemporaryRescheduled { target, expires_at } => output(
                io,
                format_args!(
                    "rescheduled temporary ban {target} (expires {})",
                    format_utc(*expires_at)
                ),
            )?,
            BanChange::AlreadyPermanent(target) => {
                output(io, format_args!("already permanently banned: {target}"))?;
            }
            BanChange::AlreadyPresent(target) => {
                if duration.is_some() {
                    output(io, format_args!("duplicate temporary ban target: {target}"))?;
                } else {
                    output(io, format_args!("blocklist already contains {target}"))?;
                }
            }
            BanChange::Added(target) => output(io, format_args!("added blocklist entry {target}"))?,
        }
    }
    Ok(())
}

fn report_invalid_targets(
    targets: &[String],
    io: &mut CliIo<'_>,
) -> Result<SourceChange, KidoboError> {
    for target in targets {
        writeln!(
            io.stderr,
            "invalid target: {}",
            crate::cli::presentation::escape(target)
        )?;
    }
    Err(AppError::BlocklistInvalidTargets {
        count: targets.len(),
    }
    .into())
}

fn render_partial_matches(
    preview: &blocklist::UnbanPreview,
    file_mode: bool,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    if file_mode {
        output(
            io,
            format_args!("file targets also match the following blocklist entries:"),
        )?;
    } else {
        output(
            io,
            format_args!(
                "{} also matches the following blocklist entries:",
                preview.target_label
            ),
        )?;
    }
    for entry in &preview.partial_entries {
        output(io, format_args!("  - {entry}"))?;
    }
    Ok(())
}

fn confirm_partial_matches(io: &mut CliIo<'_>) -> Result<bool, KidoboError> {
    write!(io.stdout, "Remove these entries as well? [y/N]: ")?;
    io.stdout
        .flush()
        .map_err(|error| KidoboError::BlocklistPrompt { source: error })?;
    let response = io.input.read_response()?;
    Ok(matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn output(io: &mut CliIo<'_>, arguments: fmt::Arguments<'_>) -> Result<(), KidoboError> {
    io.presentation()
        .paragraph(io.stdout, &arguments.to_string())?;
    Ok(())
}

fn changes_saved(changes: &[BanChange]) -> bool {
    changes.iter().any(|change| {
        matches!(
            change,
            BanChange::Added(_)
                | BanChange::TemporaryAdded { .. }
                | BanChange::TemporaryRescheduled { .. }
        )
    })
}

fn format_asn_list(asns: &[u32]) -> String {
    asns.iter()
        .map(|asn| format!("AS{asn}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::{self, Write};

    use super::output;
    use crate::cli::{CliIo, PromptInput};
    use crate::error::KidoboError;

    struct UnusedInput;

    impl PromptInput for UnusedInput {
        fn read_response(&mut self) -> Result<String, KidoboError> {
            panic!("rendering must not read input");
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(32))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn output_retains_the_writers_os_error() {
        let error = output(
            &mut CliIo {
                input: &mut UnusedInput,
                stdout: &mut FailingWriter,
                stderr: &mut Vec::new(),
                stdout_is_terminal: false,
                stdin_is_terminal: false,
                stderr_is_terminal: false,
                terminal_width: 80,
                term_dumb: false,
                under_systemd: false,
                no_color: true,
            },
            format_args!("added blocklist entry 203.0.113.7/32"),
        )
        .expect_err("write failure");
        let source = error
            .source()
            .expect("write cause")
            .downcast_ref::<io::Error>()
            .expect("typed write cause");
        assert_eq!(source.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(source.raw_os_error(), Some(32));
        assert_eq!(error.exit_code(), 1);
        assert_eq!(error.to_string(), format!("CLI I/O failed: {source}"));
    }
}
