use clap::CommandFactory;
use log::warn;

use crate::cli::CliIo;
use crate::cli::args::{Command, LookupFormat};
use crate::cli::blocklist::{BlocklistCommandInput, run_ban_command, run_unban_command};
use crate::cli::doctor::run_doctor_command;
use crate::cli::flush::{run_flush_command, run_flush_preflight};
use crate::cli::init::run_init_command;
use crate::cli::presentation::{escape, redact_urls};
use crate::cli::sync::run_sync_command;
use crate::error::KidoboError;
use kidobo_app::lookup::{Ipv4Cidr, LookupInput, LookupSourceEntry, LookupSummary};

pub fn dispatch_with(command: Command, io: &mut CliIo<'_>) -> Result<(), KidoboError> {
    match command {
        Command::Completions { shell } => write_completions(shell, io.stdout),
        Command::Setup => super::setup::run(io),
        Command::Sources { action } => {
            super::configuration::sources(action.unwrap_or(super::args::SourceAction::List), io)
        }
        Command::Allow { action } => {
            super::configuration::allow(action.unwrap_or(super::args::AllowAction::List), io)
        }
        Command::Config { action } => {
            super::configuration::config(action.unwrap_or(super::args::ConfigAction::Show), io)
        }
        Command::Status { format } => super::inspection::status(format, io),
        Command::Check { ip, format } => super::inspection::check(ip, format, io),
        Command::Bans {
            temporary,
            permanent,
            asn,
            limit,
            all,
        } => super::bans::run(
            if temporary {
                kidobo_app::bans::BanLifetimeFilter::Temporary
            } else if permanent {
                kidobo_app::bans::BanLifetimeFilter::Permanent
            } else {
                kidobo_app::bans::BanLifetimeFilter::All
            },
            asn,
            if all { None } else { Some(limit.get()) },
            io,
        ),
        Command::Init => run_init_command(io),
        Command::Doctor { format } => run_doctor_command(format, io),
        Command::Sync {
            timer,
            dry_run,
            allow_network,
        } => {
            if dry_run {
                super::preview::run(allow_network, io)
            } else {
                run_sync_command(timer, io)
            }
        }
        Command::Flush {
            preflight: true, ..
        } => run_flush_preflight(),
        Command::Flush {
            cache_only, yes, ..
        } => run_flush_command(cache_only, yes, io),
        Command::Lookup { ip, file, format } => {
            let input = match (ip, file) {
                (Some(target), None) => LookupInput::Single(target),
                (None, Some(path)) => LookupInput::File(path),
                _ => {
                    return Err(KidoboError::Usage {
                        message: "provide exactly one IP/CIDR or --file".to_owned(),
                    });
                }
            };
            run_lookup_command(input, format, io)
        }
        Command::Ban {
            target,
            file,
            asn,
            duration,
            application,
        } => {
            let input = BlocklistCommandInput::from_args(target, file, asn)?;
            let change = run_ban_command(input, duration, io)?;
            super::mutation::finish_change(application.mode(), change, io, &mut |io| {
                run_sync_command(false, io)
            })
        }
        Command::Unban {
            target,
            file,
            asn,
            yes,
            application,
        } => {
            let input = BlocklistCommandInput::from_args(target, file, asn)?;
            let change = run_unban_command(input, yes, io)?;
            super::mutation::finish_change(application.mode(), change, io, &mut |io| {
                run_sync_command(false, io)
            })
        }
    }
}

fn write_completions(
    shell: super::args::CompletionShell,
    output: &mut dyn std::io::Write,
) -> Result<(), KidoboError> {
    // The generator panics on writer errors. Static command metadata bounds this intermediate
    // script; only the final write reaches fallible terminal or pipe output.
    let mut script = Vec::new();
    clap_complete::generate(
        shell.generator(),
        &mut super::args::Cli::command(),
        "kidobo",
        &mut script,
    );
    output.write_all(&script)?;
    Ok(())
}

fn run_lookup_command(
    input: LookupInput,
    format: LookupFormat,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    let mut renderer = LookupRenderer {
        format,
        view: io.presentation(),
        unmatched_targets: Vec::new(),
        output: io.stdout,
    };
    let outcome = super::lookup::execute_offline(input, |target, matches, mapped_range| {
        renderer.emit(target, matches, mapped_range)
    })?;

    for notice in &outcome.notices {
        warn!("{}", notice.message);
    }

    renderer.finish(&outcome)?;

    for invalid in &outcome.invalid_targets {
        writeln!(io.stderr, "invalid target: {}", escape(invalid))?;
    }

    if !outcome.invalid_targets.is_empty() {
        return Err(kidobo_app::AppError::LookupInvalidTargets {
            count: outcome.invalid_targets.len(),
        }
        .into());
    }

    Ok(())
}

struct LookupRenderer<'a> {
    format: LookupFormat,
    view: crate::cli::presentation::Presentation,
    unmatched_targets: Vec<String>,
    output: &'a mut dyn std::io::Write,
}

impl LookupRenderer<'_> {
    fn emit(
        &mut self,
        target: &str,
        matches: &[&LookupSourceEntry],
        mapped_range: Option<Ipv4Cidr>,
    ) -> Result<(), KidoboError> {
        match self.format {
            LookupFormat::Human => {
                let status = if matches.is_empty() {
                    "NO MATCH"
                } else {
                    "MATCH"
                };
                self.view
                    .paragraph(self.output, &format!("Target: {target}"))?;
                self.view
                    .paragraph(self.output, &format!("Status: {status}"))?;
                super::lookup::render_six_to_four_range(self.view, self.output, mapped_range)?;
                for source in matches {
                    self.view.key_values(
                        self.output,
                        &[
                            ("Source", &source.source_label),
                            ("Matched Entry", &source.source_line),
                        ],
                    )?;
                }
                writeln!(self.output)?;
            }
            LookupFormat::Tsv => {
                let target = escape(target);
                // Matches are sorted by raw source label. Redact once per group,
                // then escape only the fields which need encoding.
                for group in matches.chunk_by(|a, b| a.source_label == b.source_label) {
                    let Some(first) = group.first() else { continue };
                    let redacted = redact_urls(&first.source_label);
                    let label = escape(&redacted);
                    for source in group {
                        writeln!(
                            self.output,
                            "{target}\t{label}\t{}",
                            escape(&source.source_line)
                        )?;
                    }
                }
                if matches.is_empty() {
                    self.unmatched_targets.push(target.into_owned());
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, summary: &LookupSummary) -> Result<(), KidoboError> {
        let total_count = summary.total_count;
        let matched_count = summary.matched_count;
        match self.format {
            LookupFormat::Human if summary.file_mode => {
                let unmatched_count = total_count.saturating_sub(matched_count);
                self.view.paragraph(
                    self.output,
                    &format!(
                        "{total_count} {}: {matched_count} matched, {unmatched_count} unmatched.",
                        if total_count == 1 {
                            "target"
                        } else {
                            "targets"
                        }
                    ),
                )?;
            }
            LookupFormat::Tsv if summary.file_mode => {
                for target in &self.unmatched_targets {
                    writeln!(self.output, "{target}\tNO_MATCH")?;
                }
                writeln!(
                    self.output,
                    "summary: total_ips={total_count} matched_ips={matched_count} matched_pct={}%",
                    percent(matched_count, total_count)
                )?;
            }
            LookupFormat::Human | LookupFormat::Tsv => {}
        }
        Ok(())
    }
}

fn percent(numerator: usize, denominator: usize) -> usize {
    if denominator == 0 {
        return 0;
    }
    numerator.saturating_mul(100) / denominator
}

#[cfg(test)]
mod tests {
    #[test]
    fn human_lookup_totals_use_one_line_only_for_file_input() {
        for (total, matched, expected) in [
            (0, 0, "0 targets: 0 matched, 0 unmatched.\n"),
            (1, 1, "1 target: 1 matched, 0 unmatched.\n"),
            (2, 1, "2 targets: 1 matched, 1 unmatched.\n"),
        ] {
            for file_mode in [false, true] {
                let mut output = Vec::new();
                let mut renderer = super::LookupRenderer {
                    format: super::LookupFormat::Human,
                    view: crate::cli::presentation::Presentation::new(80, false),
                    unmatched_targets: Vec::new(),
                    output: &mut output,
                };
                renderer
                    .finish(&super::LookupSummary {
                        total_count: total,
                        matched_count: matched,
                        invalid_targets: Vec::new(),
                        file_mode,
                        notices: Vec::new(),
                    })
                    .expect("lookup summary");
                assert_eq!(
                    String::from_utf8(output).expect("UTF-8 output"),
                    if file_mode { expected } else { "" }
                );
            }
        }
    }

    #[test]
    fn completion_write_errors_keep_the_cli_exit_and_os_cause() {
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(28))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for shell in [
            crate::cli::args::CompletionShell::Bash,
            crate::cli::args::CompletionShell::Zsh,
            crate::cli::args::CompletionShell::Fish,
        ] {
            let error = super::write_completions(shell, &mut FailingWriter)
                .expect_err("failed output is not a panic");
            assert_eq!(error.exit_code(), 1);
            match error {
                crate::error::KidoboError::CliIo { source } => {
                    assert_eq!(source.raw_os_error(), Some(28));
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }

    #[test]
    fn tsv_groups_preserve_redaction_and_label_boundaries() {
        let entry = |label: &str, line: &str| kidobo_app::lookup::LookupSourceEntry {
            source_label: label.into(),
            source_line: line.into(),
            cidr: kidobo_core::network::parse_ip_cidr_token("203.0.113.7").expect("cidr"),
        };
        let label = "https://user:private@example.org/list?token=secret";
        let first = entry(label, "first");
        let second = entry(label, "second\tline");
        let other = entry("local\nfile", "last");
        let mut output = Vec::new();
        let mut renderer = super::LookupRenderer {
            format: super::LookupFormat::Tsv,
            view: crate::cli::presentation::Presentation::new(120, false),
            unmatched_targets: Vec::new(),
            output: &mut output,
        };
        renderer
            .emit("target", &[&first, &second, &other], None)
            .expect("output");
        let output = String::from_utf8(output).expect("UTF-8");
        let redacted = super::redact_urls(label);
        assert!(!output.contains("private") && !output.contains("secret"));
        assert_eq!(
            output,
            format!(
                "target\t{redacted}\tfirst\ntarget\t{redacted}\tsecond\\tline\ntarget\tlocal\\nfile\tlast\n"
            )
        );
    }

    #[test]
    fn renderers_encode_each_field_once_and_preserve_writer_errors() {
        use kidobo_app::lookup::LookupSourceEntry;
        struct BrokenWriter;
        impl std::io::Write for BrokenWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let source = LookupSourceEntry {
            source_label: std::sync::Arc::from("label東京\t\u{1b}\\"),
            source_line: "203.0.113.7\r\u{85}\\".to_string(),
            cidr: kidobo_core::network::parse_ip_cidr_token("203.0.113.7").expect("cidr"),
        };
        for format in [super::LookupFormat::Human, super::LookupFormat::Tsv] {
            let mut output = Vec::new();
            let mut renderer = super::LookupRenderer {
                format,
                view: crate::cli::presentation::Presentation::new(120, false),
                unmatched_targets: Vec::new(),
                output: &mut output,
            };
            renderer
                .emit("\t203.0.113.7\n", &[&source], None)
                .expect("render");
            let stdout = String::from_utf8(output).expect("UTF-8");
            assert!(stdout.contains(r"\t203.0.113.7\n"));
            assert!(stdout.contains(r"label東京\t\x1B\\"));
            assert!(stdout.contains(r"203.0.113.7\r\u{85}\\"));
            assert!(!stdout.contains('\u{1b}'));

            let mut broken = BrokenWriter;
            let mut renderer = super::LookupRenderer {
                format,
                view: crate::cli::presentation::Presentation::new(120, false),
                unmatched_targets: Vec::new(),
                output: &mut broken,
            };
            match renderer
                .emit("203.0.113.7", &[&source], None)
                .expect_err("writer fails")
            {
                crate::error::KidoboError::CliIo { source } => {
                    assert_eq!(source.kind(), std::io::ErrorKind::BrokenPipe);
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }
}
