use std::collections::HashSet;
use std::net::IpAddr;

use crate::cli::CliIo;
use crate::cli::args::ReportFormat;
use crate::cli::presentation::{Presentation, Status, redact_urls};
use crate::error::KidoboError;
use kidobo_adapters::config::FileConfigRepository;
use kidobo_adapters::inspection::{SystemLiveProbe, SystemSavedBanCountReader};
use kidobo_adapters::path::{SystemPathResolver, path_resolution_input_from_process};
use kidobo_adapters::temporary_bans::SystemClock;
use kidobo_app::inspection::{
    self, CheckDependencies, CheckRequest, CheckVerdict, FamilyInspection, OfflineMatch,
    StatusDependencies, Verification,
};
use kidobo_app::lookup::{Ipv4Cidr, LookupInput};

pub fn status(format: ReportFormat, io: &mut CliIo<'_>) -> Result<(), KidoboError> {
    let paths = path_resolution_input_from_process(None);
    let mut report = inspection::status(
        &paths,
        &StatusDependencies {
            cancellation: &super::interrupt::SigintCancellation,
            paths: &SystemPathResolver,
            configs: &FileConfigRepository,
            saved_counts: &SystemSavedBanCountReader,
            clock: &SystemClock,
            live_probe: &SystemLiveProbe::default().with_input(&paths),
        },
    )?;
    report.configuration_detail = redact_urls(&report.configuration_detail);
    redact_family(&mut report.ipv4);
    redact_family(&mut report.ipv6);
    report.timer.detail = redact_urls(&report.timer.detail);
    for notice in report
        .notices
        .iter_mut()
        .chain(&mut report.saved_bans.notices)
    {
        *notice = redact_urls(notice);
    }
    if format == ReportFormat::Json {
        let mut output = serde_json::to_vec_pretty(&report)?;
        output.push(b'\n');
        io.stdout.write_all(&output)?;
        return Ok(());
    }
    let view = io.presentation();
    view.heading(io.stdout, &format!("Kidobo {}", env!("CARGO_PKG_VERSION")))?;
    if report.initialized == Some(false) {
        view.paragraph(io.stdout, "Welcome. Create your configuration to begin.")?;
        view.next(io.stdout, "sudo kidobo setup")?;
    }
    view.status(
        io.stdout,
        status_label(report.configuration),
        "Configuration",
        &report.configuration_detail,
    )?;
    render_family(view, io.stdout, &report.ipv4)?;
    render_family(view, io.stdout, &report.ipv6)?;
    let mut shown = HashSet::from([
        report.configuration_detail.as_str(),
        report.timer.detail.as_str(),
    ]);
    for family in [&report.ipv4, &report.ipv6] {
        if family.enforcement != Verification::Verified {
            for evidence in std::iter::once(&family.detail).chain(&family.evidence) {
                if shown.insert(evidence.as_str()) {
                    view.paragraph(io.stdout, evidence)?;
                }
            }
        }
    }
    if report.initialized != Some(false)
        && (report.ipv4.enforcement == Verification::Unknown
            || report.ipv6.enforcement == Verification::Unknown)
    {
        view.next(io.stdout, "sudo kidobo status; kidobo doctor")?;
    }
    let counts = &report.saved_bans;
    view.key_values(
        io.stdout,
        &[
            ("Configured feeds", &count(report.configured_feeds)),
            ("Local IP/CIDR bans", &count(counts.permanent_ip_cidrs)),
            ("Permanent ASN bans", &count(counts.permanent_asns)),
            (
                "Temporary IP/CIDRs",
                &format!(
                    "{} saved, {} active",
                    count(counts.temporary_ip_cidrs),
                    count(counts.active_temporary_ip_cidrs)
                ),
            ),
            (
                "Temporary ASNs",
                &format!(
                    "{} saved, {} active",
                    count(counts.temporary_asns),
                    count(counts.active_temporary_asns)
                ),
            ),
            ("Sync timer", &report.timer.detail),
            ("Last successful sync", "Not recorded"),
        ],
    )?;
    for notice in report.notices.iter().chain(&counts.notices) {
        if shown.insert(notice.as_str()) {
            view.paragraph(io.stdout, notice)?;
        }
    }
    Ok(())
}

fn count(value: Option<usize>) -> String {
    value.map_or_else(|| "Unknown".to_string(), |value| value.to_string())
}

fn status_label(value: Verification) -> Status {
    match value {
        Verification::Verified => Status::Pass,
        Verification::Absent => Status::Warn,
        Verification::Unknown => Status::Unknown,
    }
}

fn render_family(
    view: Presentation,
    output: &mut dyn std::io::Write,
    family: &FamilyInspection,
) -> Result<(), KidoboError> {
    let enabled =
        family.configured_enabled.map_or(
            "Unknown",
            |enabled| if enabled { "enabled" } else { "disabled" },
        );
    view.status(
        output,
        status_label(family.enforcement),
        &format!("{} managed enforcement", family.family.to_uppercase()),
        &format!(
            "Kernel entries: {}. Configuration: {enabled}.",
            count(family.entries)
        ),
    )?;
    Ok(())
}

fn redact_family(family: &mut FamilyInspection) {
    family.detail = redact_urls(&family.detail);
    for evidence in &mut family.evidence {
        *evidence = redact_urls(evidence);
    }
}

pub fn check(ip: IpAddr, format: ReportFormat, io: &mut CliIo<'_>) -> Result<(), KidoboError> {
    let request = CheckRequest {
        paths: path_resolution_input_from_process(None),
        target: ip,
    };
    let mut report = inspection::check(
        &request,
        &CheckDependencies {
            cancellation: &super::interrupt::SigintCancellation,
            paths: &SystemPathResolver,
            configs: &FileConfigRepository,
            live_probe: &SystemLiveProbe::default().with_input(&request.paths),
        },
    )?;
    let mut mapped_range = None;
    match offline_evidence(ip) {
        Ok(evidence) => {
            report.offline_matches = evidence.matches;
            report.offline_notices = evidence.notices;
            mapped_range = evidence.mapped_range;
        }
        Err(error) => {
            if matches!(
                error,
                KidoboError::Interrupted
                    | KidoboError::Application {
                        source: kidobo_app::AppError::Interrupted
                    }
            ) {
                return Err(error);
            }
            report
                .offline_notices
                .push(format!("Offline evidence unavailable: {error}"));
        }
    }
    redact_family(&mut report.family);
    for entry in &mut report.offline_matches {
        entry.source = redact_urls(&entry.source);
        entry.entry = redact_urls(&entry.entry);
    }
    for notice in report.notices.iter_mut().chain(&mut report.offline_notices) {
        *notice = redact_urls(notice);
    }
    if format == ReportFormat::Json {
        serde_json::to_writer_pretty(&mut *io.stdout, &report)?;
        writeln!(io.stdout)?;
    } else {
        render_check(&report, mapped_range, io)?;
    }
    if report.verdict == CheckVerdict::Unknown {
        Err(KidoboError::CheckUnknown)
    } else {
        Ok(())
    }
}

fn render_check(
    report: &inspection::CheckReport,
    mapped_range: Option<Ipv4Cidr>,
    io: &mut CliIo<'_>,
) -> Result<(), KidoboError> {
    let view = io.presentation();
    let (label, result) = match report.verdict {
        CheckVerdict::Blocked => ("BLOCKED BY KIDOBO", Status::Pass),
        CheckVerdict::NotBlocked => ("NOT BLOCKED BY KIDOBO", Status::Pass),
        CheckVerdict::Unknown => ("UNKNOWN", Status::Unknown),
    };
    view.status(io.stdout, result, label, &report.target)?;
    if report.verdict == CheckVerdict::Blocked {
        view.paragraph(
            io.stdout,
            "Incoming traffic from this address is blocked except tracked replies to server-initiated traffic, which follow the remaining host firewall rules.",
        )?;
    }
    let family = &report.family;
    let entries = family.entries.map_or_else(
        || {
            if family.set_state == Verification::Absent {
                "set absent".to_string()
            } else {
                "entries unknown".to_string()
            }
        },
        |entries| {
            format!(
                "{entries} {}",
                if entries == 1 { "entry" } else { "entries" }
            )
        },
    );
    view.paragraph(
        io.stdout,
        &format!(
            "{}: {}; {entries}.",
            if family.family == "ipv4" {
                "IPv4"
            } else {
                "IPv6"
            },
            family.set_name.as_deref().unwrap_or("set unknown")
        ),
    )?;
    let mut shown = HashSet::new();
    if report.verdict == CheckVerdict::Unknown {
        for notice in std::iter::once(&family.detail).chain(&family.evidence) {
            if shown.insert(notice.as_str()) {
                view.paragraph(io.stdout, notice)?;
            }
        }
    }
    for notice in &report.notices {
        if shown.insert(notice.as_str()) {
            view.paragraph(io.stdout, notice)?;
        }
    }
    view.heading(io.stdout, "Source matches")?;
    super::lookup::render_six_to_four_range(view, io.stdout, mapped_range)?;
    let rows = report
        .offline_matches
        .iter()
        .map(|entry| vec![entry.source.clone(), entry.entry.clone()])
        .collect::<Vec<_>>();
    if rows.is_empty() {
        view.paragraph(io.stdout, "No source matches.")?;
    } else {
        view.table(io.stdout, &["Source", "Matched entry"], &rows)?;
    }
    for notice in &report.offline_notices {
        if shown.insert(notice.as_str()) {
            view.paragraph(io.stdout, notice)?;
        }
    }
    if report.verdict == CheckVerdict::Unknown && report.notices.is_empty() {
        view.next(
            io.stdout,
            &format!("sudo kidobo check {}; kidobo doctor", report.target),
        )?;
    }
    Ok(())
}

struct OfflineEvidence {
    matches: Vec<OfflineMatch>,
    notices: Vec<String>,
    mapped_range: Option<Ipv4Cidr>,
}

fn offline_evidence(ip: IpAddr) -> Result<OfflineEvidence, KidoboError> {
    let mut mapped_range = None;
    let mut matches = Vec::new();
    let outcome = super::lookup::execute_offline(
        LookupInput::Single(ip.to_string()),
        |_, entries, range| {
            mapped_range = range;
            matches.extend(entries.iter().map(|entry| OfflineMatch {
                source: entry.source_label.to_string(),
                entry: entry.source_line.clone(),
            }));
            Ok(())
        },
    )?;
    Ok(OfflineEvidence {
        matches,
        mapped_range,
        notices: outcome
            .notices
            .into_iter()
            .map(|notice| notice.message)
            .collect(),
    })
}
