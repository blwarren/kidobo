//! Native nftables enforcement and read-only inspection.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;

use kidobo_app::AppError;
use kidobo_app::inspection::{FamilyInspection, Membership, Verification};
use kidobo_app::ports::Cancellation;
use kidobo_app::sync::ManagedSetSpec;
use kidobo_core::AddressFamily;
use kidobo_core::config::FirewallAction;
use kidobo_core::network::CanonicalCidr;
use kidobo_core::url_redaction::redact_urls;
use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::sys::stat::{Mode, fchmod};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

use crate::command_runner::{CommandResult, CommandRunnerError, ProcessStatus};

const TABLE: &str = "kidobo";
const INPUT: &str = "INPUT";
const CHAIN: &str = "kidobo_input";
const JUMP_TAG: &str = "kidobo:managed-input:v1";
const REFRESH_PREFIX: &str = "kidobo_refresh_";
pub(crate) const SET_NAME: &str = "blocked_sources";

type Run<'a> = dyn Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError> + 'a;

#[derive(Debug, Error)]
pub(crate) enum NftError {
    #[error(transparent)]
    Command(#[from] CommandRunnerError),
    #[error("nft {operation} failed with status {status:?}: {diagnostic}")]
    Failed {
        operation: &'static str,
        status: ProcessStatus,
        diagnostic: String,
    },
    #[error("cannot prepare native nftables batch: {0}")]
    Batch(#[source] io::Error),
    #[error("cannot verify nftables {family} {TABLE}: {reason}")]
    Inspection {
        family: &'static str,
        reason: &'static str,
    },
}

fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ip",
        AddressFamily::Ipv6 => "ip6",
    }
}

fn data_type(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4_addr",
        AddressFamily::Ipv6 => "ipv6_addr",
    }
}

fn command(run: &Run<'_>, args: &[&str]) -> Result<CommandResult, NftError> {
    let args = args.iter().map(OsStr::new).collect::<Vec<_>>();
    Ok(run(&args)?)
}

fn checked(result: CommandResult, operation: &'static str) -> Result<CommandResult, NftError> {
    if result.status.success() {
        Ok(result)
    } else {
        Err(NftError::Failed {
            operation,
            status: result.status,
            diagnostic: result.stderr.trim().to_owned(),
        })
    }
}

fn inspect_error(family: AddressFamily, reason: &'static str) -> NftError {
    NftError::Inspection {
        family: family_name(family),
        reason,
    }
}

#[derive(Debug)]
pub(crate) struct PreparedBatch {
    file: File,
}

impl PreparedBatch {
    pub(crate) fn apply(
        self,
        run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    ) -> Result<(), NftError> {
        let path = format!("/proc/{}/fd/{}", std::process::id(), self.file.as_raw_fd());
        let result = command(&run, &["--file", &path])?;
        checked(result, "batch application")?;
        Ok(())
    }
}

pub(crate) fn prepare(
    run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    spec: &ManagedSetSpec,
    action: FirewallAction,
    entries: &[CanonicalCidr],
) -> Result<PreparedBatch, NftError> {
    let table = owned_table(&run, spec.family)?;
    let update = match &table {
        Some(table)
            if table.timeout == spec.timeout
                && table.action == action
                && let Some(marker) = table.marker.as_deref() =>
        {
            verify_active_handle(&run, spec.family, table.handle)?;
            TableUpdate::Refill(marker)
        }
        _ => TableUpdate::Rebuild(table.as_ref()),
    };
    build_batch(spec, action, entries, update).map_err(NftError::Batch)
}

#[derive(Clone, Copy)]
enum TableUpdate<'a> {
    Rebuild(Option<&'a OwnedTable>),
    Refill(&'a str),
}

fn build_batch(
    spec: &ManagedSetSpec,
    action: FirewallAction,
    entries: &[CanonicalCidr],
    update: TableUpdate<'_>,
) -> io::Result<PreparedBatch> {
    // Seal the prepared input before passing its fd path to the privileged nft process.
    let file = File::from(memfd_create(
        "kidobo-nft",
        MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
    )?);
    fchmod(&file, Mode::S_IRUSR | Mode::S_IWUSR)?;
    let mut writer = BufWriter::new(&file);
    write_batch(&mut writer, spec, action, entries, update)?;
    writer.flush()?;
    drop(writer);
    fcntl(
        &file,
        FcntlArg::F_ADD_SEALS(
            SealFlag::F_SEAL_WRITE
                | SealFlag::F_SEAL_GROW
                | SealFlag::F_SEAL_SHRINK
                | SealFlag::F_SEAL_SEAL,
        ),
    )?;
    Ok(PreparedBatch { file })
}

fn write_batch(
    writer: &mut impl Write,
    spec: &ManagedSetSpec,
    action: FirewallAction,
    entries: &[CanonicalCidr],
    update: TableUpdate<'_>,
) -> io::Result<()> {
    let family = family_name(spec.family);
    if entries.len() > usize::try_from(spec.maxelem).unwrap_or(usize::MAX)
        || entries.iter().any(|entry| entry.family() != spec.family)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "entries exceed capacity or cross address families",
        ));
    }
    let previous = match update {
        TableUpdate::Rebuild(table) => table.and_then(|table| table.marker.as_deref()),
        TableUpdate::Refill(marker) => Some(marker),
    };
    let mut random = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let marker = format!("{REFRESH_PREFIX}{:032x}", u128::from_be_bytes(random));
    if let Some(previous) = previous {
        if marker == previous {
            return Err(io::Error::other("duplicate nftables refresh marker"));
        }
        // Strict deletion makes the batch single-use even while table and set handles survive.
        writeln!(writer, "delete chain {family} {TABLE} {previous}")?;
    }
    if let TableUpdate::Rebuild(table) = update {
        if let Some(table) = table {
            writeln!(writer, "delete table {family} handle {}", table.handle)?;
            // Evict nft 1.1.6's cached intervals after the handle-only delete.
            writeln!(writer, "create table {family} {TABLE}")?;
            writeln!(writer, "delete table {family} {TABLE}")?;
        }
        writeln!(writer, "create table {family} {TABLE}")?;
    }
    writeln!(writer, "create chain {family} {TABLE} {marker}")?;
    let refill = matches!(update, TableUpdate::Refill(_));
    if refill {
        writeln!(writer, "flush set {family} {TABLE} {SET_NAME}")?;
        if entries.is_empty() {
            return Ok(());
        }
    }
    // Inline members avoid nft 1.1.6 dumping the other family's interval set on refill.
    let datatype = data_type(spec.family);
    write!(
        writer,
        "add set {family} {TABLE} {SET_NAME} {{ type {datatype}; flags interval"
    )?;
    if spec.timeout != 0 {
        write!(writer, ",timeout; timeout {}s", spec.timeout)?;
    }
    if !entries.is_empty() {
        write!(writer, "; elements = ")?;
        write_elements(writer, entries)?;
    }
    writeln!(writer, "; }}")?;
    if refill {
        return Ok(());
    }
    writeln!(
        writer,
        "add chain {family} {TABLE} {INPUT} {{ type filter hook input priority -1; policy accept; }}"
    )?;
    writeln!(writer, "add chain {family} {TABLE} {CHAIN}")?;
    writeln!(
        writer,
        "add rule {family} {TABLE} {INPUT} jump {CHAIN} comment \"{JUMP_TAG}\""
    )?;
    writeln!(
        writer,
        "add rule {family} {TABLE} {CHAIN} ct state established,related ct direction reply return"
    )?;
    let verdict = match action {
        FirewallAction::Drop => "drop",
        FirewallAction::Reject => "reject",
    };
    writeln!(
        writer,
        "add rule {family} {TABLE} {CHAIN} {family} saddr @{SET_NAME} counter {verdict}"
    )
}

fn write_elements(writer: &mut impl Write, entries: &[CanonicalCidr]) -> io::Result<()> {
    write!(writer, "{{ ")?;
    for (index, entry) in entries.iter().enumerate() {
        if index != 0 {
            write!(writer, ", ")?;
        }
        match entry {
            CanonicalCidr::V4(cidr) if cidr.prefix() == 32 => write!(writer, "{}", cidr.network())?,
            _ => write!(writer, "{entry}")?,
        }
    }
    write!(writer, " }}")
}

#[derive(Debug, PartialEq, Eq)]
struct OwnedTable {
    handle: u64,
    set_handle: u64,
    marker: Option<String>,
    timeout: u32,
    action: FirewallAction,
}

fn json_objects(input: &str, family: AddressFamily) -> Result<Vec<Value>, NftError> {
    #[derive(Deserialize)]
    struct Ruleset {
        nftables: Vec<Value>,
    }
    serde_json::from_str::<Ruleset>(input)
        .map(|ruleset| ruleset.nftables)
        .map_err(|_| inspect_error(family, "invalid JSON ruleset envelope"))
}

fn missing_object(result: &CommandResult) -> bool {
    result.status.code() == Some(1)
        && result.stderr.lines().any(|line| {
            matches!(
                line.trim(),
                "Error: Could not process rule: No such file or directory"
                    | "Error: No such file or directory"
            )
        })
}

fn owned_table(run: &Run<'_>, family: AddressFamily) -> Result<Option<OwnedTable>, NftError> {
    let name = family_name(family);
    let result = command(run, &["-j", "-t", "-s", "-a", "list", "table", name, TABLE])?;
    if result.status.code() == Some(1) {
        let listing = checked(command(run, &["-j", "list", "tables", name])?, "table list")?;
        let objects = json_objects(&listing.stdout, family)?;
        if objects.iter().all(|object| {
            object.get("metainfo").is_some()
                || object.get("table").is_some_and(|table| {
                    table["family"] == name
                        && table["name"].as_str().is_some_and(|table| table != TABLE)
                })
        }) {
            return Ok(None);
        }
    }
    let result = checked(result, "table inspection")?;
    let table = parse_owned_table(&json_objects(&result.stdout, family)?, family)
        .ok_or_else(|| inspect_error(family, "the table is not recognized as Kidobo-owned"))?;
    Ok(Some(table))
}

fn active_owned_table(
    run: &Run<'_>,
    family: AddressFamily,
) -> Result<Option<OwnedTable>, NftError> {
    let Some(table) = owned_table(run, family)? else {
        return Ok(None);
    };
    verify_active_handle(run, family, table.handle)?;
    Ok(Some(table))
}

fn verify_active_handle(run: &Run<'_>, family: AddressFamily, handle: u64) -> Result<(), NftError> {
    // Older nft JSON printers omit table flags, including the dormant flag.
    let name = family_name(family);
    let listing = checked(
        command(run, &["-t", "-s", "-a", "list", "table", name, TABLE])?,
        "table flags inspection",
    )?;
    let header = format!("table {name} {TABLE} {{ # handle {handle}");
    let mut lines = listing
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    if lines.next() != Some(header.as_str())
        || lines.next().is_none_or(|line| line.starts_with("flags "))
    {
        return Err(inspect_error(
            family,
            "table activation or identity could not be verified",
        ));
    }
    Ok(())
}

fn parse_owned_table(objects: &[Value], family: AddressFamily) -> Option<OwnedTable> {
    let name = family_name(family);
    let mut handle = None;
    let mut input = false;
    let mut chain = false;
    let mut marker = None;
    let mut set = None;
    let mut jump = false;
    let mut reply = false;
    let mut action = None;
    for object in objects {
        let fields = object.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        let (kind, value) = fields.iter().next()?;
        if kind == "metainfo" {
            continue;
        }
        if value["family"] != name {
            return None;
        }
        if kind == "table" {
            if handle.is_some()
                || value["name"] != TABLE
                || value
                    .get("flags")
                    .is_some_and(|flags| flags.as_array().is_none_or(|flags| !flags.is_empty()))
            {
                return None;
            }
            handle = Some(value["handle"].as_u64()?);
            continue;
        }
        if value["table"] != TABLE {
            return None;
        }
        match kind.as_str() {
            "chain"
                if !input
                    && value["name"] == INPUT
                    && value["type"] == "filter"
                    && value["hook"] == "input"
                    && value["prio"] == -1
                    && value["policy"] == "accept"
                    && value.get("dev").is_none() =>
            {
                input = true;
            }
            "chain"
                if !chain
                    && value["name"] == CHAIN
                    && value.get("hook").is_none()
                    && value.get("type").is_none()
                    && value.get("policy").is_none()
                    && value.get("prio").is_none() =>
            {
                chain = true;
            }
            "chain" if marker.is_none() => {
                let name = value["name"].as_str()?;
                if !is_refresh_marker(name)
                    || !value
                        .as_object()?
                        .keys()
                        .all(|key| matches!(key.as_str(), "family" | "table" | "name" | "handle"))
                {
                    return None;
                }
                marker = Some(name.to_owned());
            }
            "set" if set.is_none() => set = Some(parse_set(value, family)?),
            "rule"
                if !jump
                    && value["chain"] == INPUT
                    && value["comment"] == JUMP_TAG
                    && value["expr"] == json!([{"jump":{"target": CHAIN}}]) =>
            {
                jump = true;
            }
            "rule" if !reply && value["chain"] == CHAIN && reply_rule(&value["expr"]) => {
                reply = true;
            }
            "rule" if reply && action.is_none() && value["chain"] == CHAIN => {
                action = Some(block_action(&value["expr"], family)?);
            }
            _ => return None,
        }
    }
    let (set_handle, timeout) = set?;
    if input && chain && jump && reply {
        Some(OwnedTable {
            handle: handle?,
            set_handle,
            marker,
            timeout,
            action: action?,
        })
    } else {
        None
    }
}

fn is_refresh_marker(name: &str) -> bool {
    name.strip_prefix(REFRESH_PREFIX).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn parse_set(value: &Value, family: AddressFamily) -> Option<(u64, u32)> {
    let timeout = match value.get("timeout") {
        Some(timeout) => u32::try_from(timeout.as_u64()?).ok()?,
        None => 0,
    };
    let flags = value["flags"].as_array()?;
    if value["name"] == SET_NAME
        && value["type"] == data_type(family)
        && flags.contains(&json!("interval"))
        && (timeout == 0 && flags.len() == 1
            || timeout > 0 && flags.len() == 2 && flags.contains(&json!("timeout")))
    {
        Some((value["handle"].as_u64()?, timeout))
    } else {
        None
    }
}

fn reply_rule(expr: &Value) -> bool {
    let Some([state, direction, result]) = expr.as_array().map(Vec::as_slice) else {
        return false;
    };
    let direction = &direction["match"];
    let state = &state["match"];
    direction["op"] == "=="
        && direction["left"] == json!({"ct":{"key":"direction"}})
        && (direction["right"] == "reply" || direction["right"] == 1)
        && state_matches_replies(state)
        && result == &json!({"return":null})
}

fn reply_states(value: &Value) -> bool {
    let values = value.get("set").unwrap_or(value);
    values.as_array().is_some_and(|values| {
        values.len() == 2
            && values.contains(&json!("established"))
            && values.contains(&json!("related"))
    }) || values == 6
}

fn state_matches_replies(value: &Value) -> bool {
    let expression = json!({"ct":{"key":"state"}});
    if value["op"] == "in" || value["op"] == "==" {
        value["left"] == expression
            && (value["op"] == "in" || value["right"] != 6)
            && reply_states(&value["right"])
    } else if value["op"] == "!=" && value["right"] == 0 {
        let bitmask = value["left"]
            .get("&")
            .and_then(Value::as_array)
            .map(Vec::as_slice);
        matches!(bitmask, Some([left, right]) if left == &expression && reply_states(right))
    } else {
        false
    }
}

fn block_action(expr: &Value, family: AddressFamily) -> Option<FirewallAction> {
    let [matches, counter, verdict] = expr.as_array()?.as_slice() else {
        return None;
    };
    let matches = &matches["match"];
    if (matches["op"] != "==" && matches["op"] != "in")
        || matches["left"] != json!({"payload":{"protocol":family_name(family),"field":"saddr"}})
        || !(matches["right"] == format!("@{SET_NAME}")
            || matches["right"] == json!({"set":SET_NAME}))
        || counter
            .as_object()
            .is_none_or(|fields| fields.len() != 1 || !fields.contains_key("counter"))
    {
        return None;
    }
    if verdict == &json!({"drop":null}) {
        Some(FirewallAction::Drop)
    } else if default_reject(verdict, family) {
        Some(FirewallAction::Reject)
    } else {
        None
    }
}

fn default_reject(verdict: &Value, family: AddressFamily) -> bool {
    let Some(fields) = verdict.as_object().filter(|fields| fields.len() == 1) else {
        return false;
    };
    let Some(reject) = fields.get("reject") else {
        return false;
    };
    let (protocol, code) = match family {
        AddressFamily::Ipv4 => ("icmp", 3),
        AddressFamily::Ipv6 => ("icmpv6", 4),
    };
    reject.is_null()
        || reject.as_object().is_some_and(|reject| {
            reject.keys().all(|key| key == "type" || key == "expr")
                && reject
                    .get("type")
                    .is_none_or(|specifier| specifier == protocol)
                && reject
                    .get("expr")
                    .is_none_or(|value| value == "port-unreachable" || value == code)
        })
}

pub(crate) fn verify(
    run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    spec: &ManagedSetSpec,
    action: FirewallAction,
) -> Result<(), NftError> {
    if active_owned_table(&run, spec.family)?
        .is_some_and(|table| table.timeout == spec.timeout && table.action == action)
    {
        Ok(())
    } else {
        Err(inspect_error(
            spec.family,
            "active rules do not match desired enforcement",
        ))
    }
}

pub(crate) fn remove(
    run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    family: AddressFamily,
) -> Result<(), NftError> {
    if let Some(table) = owned_table(&run, family)? {
        let handle = table.handle.to_string();
        checked(
            command(
                &run,
                &["delete", "table", family_name(family), "handle", &handle],
            )?,
            "owned table removal",
        )?;
    }
    Ok(())
}

pub(crate) fn legacy_compat_present(
    run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    family: AddressFamily,
) -> Result<bool, NftError> {
    let name = family_name(family);
    let objects = checked(
        command(&run, &["-j", "list", "chains", name])?,
        "compatibility chain list",
    )
    .and_then(|result| json_objects(&result.stdout, family))?;
    let mut found = false;
    for object in objects {
        if object.get("metainfo").is_some() {
            continue;
        }
        let Some(chain) = object.get("chain").or_else(|| object.get("table")) else {
            return Err(inspect_error(family, "invalid compatibility chain listing"));
        };
        if chain["family"] != name || chain["name"].as_str().is_none() {
            return Err(inspect_error(
                family,
                "invalid compatibility chain identity",
            ));
        }
        if chain["table"] == "filter"
            && (chain["name"] == "kidobo-input" || chain["name"] == "kidobo-input-stage")
        {
            found = true;
        }
    }
    Ok(found)
}

pub(crate) fn inspect(
    run: impl Fn(&[&OsStr]) -> Result<CommandResult, CommandRunnerError>,
    spec: &ManagedSetSpec,
    action: FirewallAction,
    target: Option<IpAddr>,
    cancellation: &dyn Cancellation,
) -> Result<FamilyInspection, AppError> {
    let mut inspection = FamilyInspection::unknown(
        spec.family,
        Some(SET_NAME),
        "Unable to verify native nftables state",
    );
    match inspect_inner(&run, spec, action, target, cancellation)? {
        Ok(Some(observation)) => {
            inspection.wiring = Verification::Verified;
            inspection.set_state = Verification::Verified;
            inspection.enforcement = Verification::Verified;
            match observation {
                Observation::Membership(Ok(membership)) => inspection.membership = Some(membership),
                Observation::Membership(Err(detail)) => {
                    inspection.membership = Some(Membership::Unknown);
                    inspection.detail = detail;
                    return Ok(inspection);
                }
                Observation::Count(entries) => inspection.entries = entries,
            }
            inspection.stable = true;
            "Verified native nftables input wiring and managed set"
                .clone_into(&mut inspection.detail);
        }
        Ok(None) => {
            inspection.wiring = Verification::Absent;
            inspection.set_state = Verification::Absent;
            inspection.enforcement = Verification::Absent;
            inspection.stable = true;
            "Kidobo's native nftables table is absent".clone_into(&mut inspection.detail);
        }
        Err(error) => {
            inspection.membership = target.map(|_| Membership::Unknown);
            inspection.detail = error.to_string();
        }
    }
    Ok(inspection)
}

enum Observation {
    Membership(Result<Membership, String>),
    Count(Option<usize>),
}

fn inspect_inner(
    run: &Run<'_>,
    spec: &ManagedSetSpec,
    action: FirewallAction,
    target: Option<IpAddr>,
    cancellation: &dyn Cancellation,
) -> Result<Result<Option<Observation>, NftError>, AppError> {
    cancellation.check()?;
    let before = match active_owned_table(run, spec.family) {
        Ok(table) => table,
        Err(error) => return Ok(Err(error)),
    };
    cancellation.check()?;
    let observed = before.as_ref().map(|table| {
        if let Some(target) = target {
            Observation::Membership(probe_membership(run, spec.family, target))
        } else {
            Observation::Count(probe_count(run, spec.family, table.set_handle))
        }
    });
    cancellation.check()?;
    let after = match active_owned_table(run, spec.family) {
        Ok(table) => table,
        Err(error) => return Ok(Err(error)),
    };
    cancellation.check()?;
    if before == after
        && before.is_none_or(|table| table.timeout == spec.timeout && table.action == action)
    {
        Ok(Ok(observed))
    } else {
        Ok(Err(inspect_error(
            spec.family,
            "native firewall policy changed during inspection or differs from configuration",
        )))
    }
}

fn probe_membership(
    run: &Run<'_>,
    family: AddressFamily,
    target: IpAddr,
) -> Result<Membership, String> {
    let address = target.to_string();
    let query = [
        "get",
        "element",
        family_name(family),
        TABLE,
        SET_NAME,
        "{",
        &address,
        "}",
    ];
    let result = run(&query.map(OsStr::new)).map_err(|error| match error {
        CommandRunnerError::Timeout { timeout_ms, .. } => format!(
            "Native nftables membership lookup timed out after {:?}",
            std::time::Duration::from_millis(timeout_ms)
        ),
        error => format!("Native nftables membership lookup failed: {error}"),
    })?;
    // A successful targeted kernel lookup establishes membership. Older nft versions print
    // the containing interval in text even with --json. The caller verifies table and set
    // identity both before and after this query.
    if result.status.success() {
        Ok(Membership::Present)
    } else if missing_object(&result) {
        Ok(Membership::Absent)
    } else {
        let stderr = redact_urls(result.stderr.trim());
        let reason = stderr.lines().next().unwrap_or("no diagnostic on stderr");
        let reason: String = reason.chars().take(256).collect();
        Err(format!(
            "Native nftables membership lookup failed ({:?}): {reason}",
            result.status
        ))
    }
}

fn probe_count(run: &Run<'_>, family: AddressFamily, handle: u64) -> Option<usize> {
    let name = family_name(family);
    let output = checked(
        command(run, &["-j", "-a", "list", "set", name, TABLE, SET_NAME]).ok()?,
        "set count",
    )
    .ok()?;
    let objects = json_objects(&output.stdout, family).ok()?;
    let set = objects
        .iter()
        .filter_map(|object| object.get("set"))
        .find(|set| {
            set["family"] == name
                && set["table"] == TABLE
                && set["name"] == SET_NAME
                && set["handle"] == handle
        })?;
    match set.get("elem") {
        None => Some(0),
        Some(Value::Array(elements)) => Some(elements.len()),
        Some(element) if element.is_object() || element.is_string() => Some(1),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use kidobo_app::ports::NoCancellation;
    use kidobo_core::network::{Ipv6Cidr, parse_ip_cidr_token};

    use super::*;
    use crate::limited_io::read_to_string_with_limit;

    fn spec(family: AddressFamily) -> ManagedSetSpec {
        ManagedSetSpec {
            family,
            set_name: "old-set".to_owned(),
            set_type: "hash:net".to_owned(),
            hashsize: 1024,
            maxelem: 500_000,
            timeout: 0,
        }
    }

    fn snapshot(family: AddressFamily) -> Vec<Value> {
        let name = family_name(family);
        vec![
            json!({"metainfo":{"json_schema_version":1}}),
            json!({"table":{"family":name,"name":TABLE,"handle":17}}),
            json!({"set":{"family":name,"table":TABLE,"name":SET_NAME,"type":data_type(family),"flags":["interval"],"handle":18}}),
            json!({"chain":{"family":name,"table":TABLE,"name":INPUT,"type":"filter","hook":"input","prio":-1,"policy":"accept","handle":19}}),
            json!({"rule":{"family":name,"table":TABLE,"chain":INPUT,"expr":[{"jump":{"target":CHAIN}}],"comment":JUMP_TAG,"handle":20}}),
            json!({"chain":{"family":name,"table":TABLE,"name":CHAIN,"handle":21}}),
            json!({"rule":{"family":name,"table":TABLE,"chain":CHAIN,"expr":[
                {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["related","established"]}},
                {"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},
                {"return":null}
            ],"handle":22}}),
            json!({"rule":{"family":name,"table":TABLE,"chain":CHAIN,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":name,"field":"saddr"}},"right":format!("@{SET_NAME}")}},
                {"counter":null},{"drop":null}
            ],"handle":23}}),
        ]
    }

    fn success(objects: Vec<Value>) -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: json!({"nftables":Value::Array(objects)}).to_string(),
            stderr: String::new(),
        }
    }

    fn missing() -> CommandResult {
        CommandResult {
            status: ProcessStatus::Exited(1),
            stderr: "Error: Could not process rule: No such file or directory\n".to_owned(),
            stdout: String::new(),
        }
    }

    fn active_text(family: AddressFamily) -> CommandResult {
        let family = family_name(family);
        CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: format!(
                "table {family} {TABLE} {{ # handle 17\n\tchain {INPUT} {{\n\t}}\n}}\n"
            ),
            stderr: String::new(),
        }
    }

    #[test]
    fn applies_one_transaction_with_the_installed_handle() {
        for (family, name, datatype, prefix) in [
            (AddressFamily::Ipv4, "ip", "ipv4_addr", "192.0.2.26/31"),
            (AddressFamily::Ipv6, "ip6", "ipv6_addr", "2001:db8::26/127"),
        ] {
            let inspect = |args: &[&OsStr]| {
                assert_eq!(args[0], "-j");
                Ok(success(snapshot(family)))
            };
            let mut config = spec(family);
            config.timeout = 7200;
            let entries = [parse_ip_cidr_token(prefix).expect("CIDR")];
            let batch =
                prepare(inspect, &config, FirewallAction::Reject, &entries).expect("prepare batch");
            let calls = RefCell::new(Vec::new());
            batch
                .apply(|args| {
                    assert_eq!(args.len(), 2);
                    assert_eq!(args[0], "--file");
                    let input = read_to_string_with_limit(std::path::Path::new(args[1]), 16 * 1024)
                        .expect("read private batch");
                    calls.borrow_mut().push(input);
                    Ok(success(Vec::new()))
                })
                .expect("apply batch");
            let [transaction]: [String; 1] =
                calls.into_inner().try_into().expect("one batch invocation");
            let marker = transaction
                .lines()
                .find_map(|line| line.strip_prefix(&format!("create chain {name} kidobo ")))
                .expect("new refresh marker");
            assert!(is_refresh_marker(marker));
            assert_eq!(
                transaction,
                format!(
                    "delete table {name} handle 17\n\
                     create table {name} kidobo\n\
                     delete table {name} kidobo\n\
                     create table {name} kidobo\n\
                     create chain {name} kidobo {marker}\n\
                     add set {name} kidobo blocked_sources {{ type {datatype}; flags interval,timeout; timeout 7200s; elements = {{ {prefix} }}; }}\n\
                     add chain {name} kidobo INPUT {{ type filter hook input priority -1; policy accept; }}\n\
                     add chain {name} kidobo kidobo_input\n\
                     add rule {name} kidobo INPUT jump kidobo_input comment \"kidobo:managed-input:v1\"\n\
                     add rule {name} kidobo kidobo_input ct state established,related ct direction reply return\n\
                     add rule {name} kidobo kidobo_input {name} saddr @blocked_sources counter reject\n"
                )
            );
        }
    }

    #[test]
    fn omitted_table_requires_successful_listing_and_empty_set_still_blocks_via_its_wiring() {
        for (family, name) in [(AddressFamily::Ipv4, "ip"), (AddressFamily::Ipv6, "ip6")] {
            let replies = RefCell::new(VecDeque::from([
                missing(),
                success(vec![json!({"table":{"family":name,"name":"host_filter"}})]),
                success(Vec::new()),
            ]));
            let run = |args: &[&OsStr]| {
                if args.first() == Some(&OsStr::new("--file")) {
                    let path = std::path::Path::new(args.last().expect("path"));
                    let batch = read_to_string_with_limit(path, 16 * 1024).expect("read batch");
                    let table_commands: Vec<_> = batch
                        .lines()
                        .filter(|line| line.contains(" table "))
                        .collect();
                    assert_eq!(table_commands, [format!("create table {name} kidobo")]);
                    assert_eq!(batch.lines().next(), table_commands.first().copied());
                    assert!(!batch.contains("add element"));
                    assert!(!batch.contains("elements ="));
                    assert!(batch.contains("interval"));
                    assert!(batch.contains(&format!("{name} saddr @blocked_sources counter drop")));
                }
                Ok(replies.borrow_mut().pop_front().expect("scripted result"))
            };
            prepare(run, &spec(family), FirewallAction::Drop, &[])
                .expect("prepare empty set")
                .apply(run)
                .expect("apply empty set");
            assert!(replies.into_inner().is_empty());
        }
    }

    const OLD_MARKER: &str = "kidobo_refresh_0123456789abcdef0123456789abcdef";

    fn marked_snapshot(family: AddressFamily, marker: &str) -> Vec<Value> {
        let mut objects = snapshot(family);
        objects.push(json!({"chain":{
            "family":family_name(family),"table":TABLE,"name":marker,"handle":24
        }}));
        objects
    }

    #[test]
    fn empty_refresh_preserves_enforcement_and_structural_changes_consume_both_guards() {
        let family = AddressFamily::Ipv4;
        for (action, timeout, rebuild) in [
            (FirewallAction::Drop, 0, false),
            (FirewallAction::Reject, 0, true),
            (FirewallAction::Drop, 20, true),
        ] {
            let mut settings = spec(family);
            settings.timeout = timeout;
            let run = |args: &[&OsStr]| {
                if args[0] == "-j" {
                    return Ok(success(marked_snapshot(family, OLD_MARKER)));
                }
                if args[0] == "-t" {
                    return Ok(active_text(family));
                }
                assert_eq!(args[0], "--file");
                let batch = read_to_string_with_limit(std::path::Path::new(args[1]), 16 * 1024)
                    .expect("read transaction");
                let mut lines = batch.lines();
                assert_eq!(
                    lines.next(),
                    Some(format!("delete chain ip kidobo {OLD_MARKER}").as_str())
                );
                if rebuild {
                    assert_eq!(lines.next(), Some("delete table ip handle 17"));
                    assert!(batch.contains("create table ip kidobo"));
                } else {
                    let new_marker = lines
                        .next()
                        .unwrap()
                        .strip_prefix("create chain ip kidobo ")
                        .unwrap();
                    assert!(is_refresh_marker(new_marker));
                    assert_ne!(new_marker, OLD_MARKER);
                    assert_eq!(
                        lines.collect::<Vec<_>>(),
                        ["flush set ip kidobo blocked_sources"]
                    );
                }
                Ok(success(Vec::new()))
            };
            prepare(run, &settings, action, &[])
                .expect("prepare transaction")
                .apply(run)
                .expect("apply transaction");
        }
    }

    #[test]
    fn extra_objects_or_hooked_markers_never_identify_owned_tables() {
        let family = AddressFamily::Ipv4;
        let mut hooked = marked_snapshot(family, OLD_MARKER);
        hooked.last_mut().unwrap()["chain"]["hook"] = json!("output");
        let mut nonempty = marked_snapshot(family, OLD_MARKER);
        nonempty.push(json!({"rule":{"family":"ip","table":TABLE,"chain":OLD_MARKER,"expr":[]}}));
        let mut duplicate = marked_snapshot(family, OLD_MARKER);
        duplicate.push(duplicate.last().unwrap().clone());
        for objects in [
            hooked,
            nonempty,
            duplicate,
            marked_snapshot(family, "kidobo_refresh_abc"),
        ] {
            assert!(parse_owned_table(&objects, family).is_none());
        }
    }

    #[test]
    fn rejected_apply_reports_nft_diagnostic() {
        let family = AddressFamily::Ipv4;
        let batch = prepare(
            |_| Ok(success(snapshot(family))),
            &spec(family),
            FirewallAction::Drop,
            &[],
        )
        .expect("prepare batch");
        let error = batch
            .apply(|_| {
                Ok(CommandResult {
                    status: ProcessStatus::Exited(1),
                    stdout: String::new(),
                    stderr: "interval batch rejected".to_owned(),
                })
            })
            .expect_err("failed application");
        assert!(error.to_string().contains("interval batch rejected"));
    }

    fn assert_collision_preserved(family: AddressFamily, objects: &[Value]) {
        let run = |args: &[&OsStr]| {
            assert_eq!(args.first(), Some(&OsStr::new("-j")), "{objects:?}");
            Ok(success(objects.to_vec()))
        };
        assert!(matches!(
            remove(run, family),
            Err(NftError::Inspection { .. })
        ));
        assert!(matches!(
            prepare(run, &spec(family), FirewallAction::Drop, &[]),
            Err(NftError::Inspection { .. })
        ));
    }

    #[test]
    fn collision_prevents_cleanup_or_replacement() {
        let family = AddressFamily::Ipv4;
        let mut collision = snapshot(family);
        for (index, field) in [(4, "comment"), (3, "policy"), (6, "expr")] {
            let original = collision.clone();
            if let Some(entry) = collision[index]
                .get_mut(if index == 3 { "chain" } else { "rule" })
                .and_then(Value::as_object_mut)
            {
                assert!(entry.remove(field).is_some());
            }
            assert_collision_preserved(family, &collision);
            collision = original;
        }
        collision.push(json!({"chain":{"family":"ip","table":TABLE,"name":"unrelated"}}));
        assert!(parse_owned_table(&collision, family).is_none());
    }

    #[test]
    fn incomplete_or_incompatible_tables_prevent_cleanup_or_replacement() {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let mut dormant = snapshot(family);
            dormant[1]["table"]["flags"] = json!(["dormant"]);
            assert_collision_preserved(family, &dormant);

            let mut no_input_jump = snapshot(family);
            no_input_jump.remove(4);
            assert_collision_preserved(family, &no_input_jump);

            let mut wrong_set_type = snapshot(family);
            wrong_set_type[2]["set"]["type"] = json!("mark");
            assert_collision_preserved(family, &wrong_set_type);
        }
    }

    #[test]
    fn only_established_and_related_replies_can_return_from_an_owned_table() {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            for states in [
                json!(["established"]),
                json!(["related", "new"]),
                json!(["established", "new"]),
                json!(["established", "related", "new"]),
                json!(4),
            ] {
                let mut table = snapshot(family);
                table[6]["rule"]["expr"][0]["match"]["right"] = states;
                assert_collision_preserved(family, &table);
            }
            let mut table = snapshot(family);
            table[6]["rule"]["expr"][1]["match"]["right"] = json!("original");
            assert_collision_preserved(family, &table);

            let mut table = snapshot(family);
            table[6]["rule"]["expr"][2] = json!({"accept":null});
            assert_collision_preserved(family, &table);

            let mut table = snapshot(family);
            table[6]["rule"]["expr"][0]["match"]["right"] = json!(6);
            table[6]["rule"]["expr"][1]["match"]["right"] = json!(1);
            parse_owned_table(&table, family).expect("numeric state mask and reply direction");
            table[6]["rule"]["expr"][0]["match"]["op"] = json!("==");
            assert_collision_preserved(family, &table);

            let mut table = snapshot(family);
            table[6]["rule"]["expr"][0]["match"] = json!({
                "op":"!=", "left":{"&":[{"ct":{"key":"state"}},6]}, "right":0
            });
            parse_owned_table(&table, family).expect("nonzero established/related mask");
            table[6]["rule"]["expr"][0]["match"]["right"] = json!(4);
            assert_collision_preserved(family, &table);
        }
    }

    #[test]
    fn removal_targets_only_the_verified_handle() {
        let family = AddressFamily::Ipv6;
        let deletions = std::cell::Cell::new(0);
        let run = |args: &[&OsStr]| {
            if args.first() == Some(&OsStr::new("-j")) {
                return Ok(success(snapshot(family)));
            }
            let expected = ["delete", "table", "ip6", "handle", "17"].map(OsStr::new);
            assert_eq!(args, expected.as_slice());
            deletions.set(deletions.get() + 1);
            Ok(success(Vec::new()))
        };
        remove(run, family).expect("scoped removal");
        assert_eq!(deletions.get(), 1);
    }

    #[test]
    fn native_verification_requires_both_the_configured_action_and_timeout() {
        let family = AddressFamily::Ipv6;
        let run = |args: &[&OsStr]| match args[0].to_str() {
            Some("-j") => Ok(success(snapshot(family))),
            Some("-t") => Ok(active_text(family)),
            _ => panic!("unexpected command {args:?}"),
        };
        let mut desired = spec(family);
        verify(run, &desired, FirewallAction::Drop).expect("matching active policy");
        verify(run, &desired, FirewallAction::Reject).expect_err("wrong action");
        desired.timeout = 60;
        verify(run, &desired, FirewallAction::Drop).expect_err("wrong timeout");
    }

    #[test]
    fn native_verification_rejects_dormant_tables_with_old_json_schema() {
        let family = AddressFamily::Ipv4;
        let mut text = active_text(family);
        text.stdout = text
            .stdout
            .replacen("chain INPUT", "flags dormant;\n\tchain INPUT", 1);
        let replies = RefCell::new(VecDeque::from([success(snapshot(family)), text]));
        let result = verify(
            |_| Ok(replies.borrow_mut().pop_front().expect("scripted result")),
            &spec(family),
            FirewallAction::Drop,
        );
        assert!(result.is_err());
    }

    #[test]
    fn compat_discovery_ignores_fresh_native_and_unrelated_artifacts() {
        let family = AddressFamily::Ipv4;
        let metainfo = json!({"metainfo":{"json_schema_version":1}});
        let native = json!({"chain":{"family":"ip","table":TABLE,"name":CHAIN}});
        let other = json!({"chain":{"family":"ip","table":"filter","name":"INPUT"}});
        let stable = json!({"chain":{"family":"ip","table":"filter","name":"kidobo-input"}});
        let compat = json!({"chain":{"family":"ip","table":"filter","name":"kidobo-input-stage"}});
        for (listing, expected) in [
            (vec![metainfo.clone()], false),
            (vec![metainfo.clone(), native, other], false),
            (vec![metainfo.clone(), stable], true),
            (vec![metainfo, compat], true),
        ] {
            let run = |args: &[&OsStr]| {
                assert_eq!(args, ["-j", "list", "chains", "ip"].map(OsStr::new));
                Ok(success(listing.clone()))
            };
            assert_eq!(
                legacy_compat_present(run, family).expect("read chains"),
                expected
            );
        }
    }

    #[test]
    fn recognizes_documented_json_lookup_and_reject_forms() {
        let family = AddressFamily::Ipv6;
        let mut rules = snapshot(family);
        rules[7]["rule"]["expr"][0]["match"]["op"] = json!("in");
        rules[7]["rule"]["expr"][2] = json!({"reject":{"type":"icmpv6","expr":"port-unreachable"}});
        assert_eq!(
            parse_owned_table(&rules, family)
                .expect("verified policy")
                .action,
            FirewallAction::Reject
        );
        rules[7]["rule"]["expr"][2] = json!({"reject":{"type":"tcp reset"}});
        assert!(parse_owned_table(&rules, family).is_none());
    }

    #[test]
    fn membership_queries_only_the_target_and_rechecks_wiring() {
        let family = AddressFamily::Ipv4;
        let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 17));
        let member = CommandResult {
            status: ProcessStatus::Exited(0),
            stdout: "table ip kidobo {\n\tset blocked_sources {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 192.0.2.0/24 }\n\t}\n}\n".to_owned(),
            stderr: String::new(),
        };
        let denied = CommandResult {
            status: ProcessStatus::Exited(1),
            stdout: String::new(),
            stderr: "Error: Could not process rule: Operation not permitted".to_owned(),
        };
        let unexpected = CommandResult {
            status: ProcessStatus::Exited(2),
            ..missing()
        };
        for (query, expected, failure_detail) in [
            (member, Membership::Present, None),
            (missing(), Membership::Absent, None),
            (denied, Membership::Unknown, Some("Operation not permitted")),
            (unexpected, Membership::Unknown, Some("2")),
        ] {
            let replies = RefCell::new(VecDeque::from([
                success(snapshot(family)),
                active_text(family),
                query,
                success(snapshot(family)),
                active_text(family),
            ]));
            let run = |args: &[&OsStr]| {
                if args.first() == Some(&OsStr::new("get")) {
                    assert_eq!(
                        args,
                        [
                            "get",
                            "element",
                            "ip",
                            TABLE,
                            SET_NAME,
                            "{",
                            "192.0.2.17",
                            "}"
                        ]
                        .map(OsStr::new)
                    );
                }
                Ok(replies.borrow_mut().pop_front().expect("scripted result"))
            };
            let observed = inspect(
                run,
                &spec(family),
                FirewallAction::Drop,
                Some(target),
                &NoCancellation,
            )
            .expect("inspect");
            assert_eq!(observed.membership, Some(expected));
            assert_eq!(observed.stable, expected != Membership::Unknown);
            assert_eq!(observed.wiring, Verification::Verified);
            assert_eq!(observed.set_state, Verification::Verified);
            assert_eq!(observed.enforcement, Verification::Verified);
            if let Some(detail) = failure_detail {
                assert!(
                    observed.detail.contains("membership"),
                    "{}",
                    observed.detail
                );
                assert!(observed.detail.contains(detail), "{}", observed.detail);
            }
            assert!(replies.borrow().is_empty());
        }
    }

    #[test]
    fn membership_timeout_reports_the_deadline_while_wiring_probes_stay_short() {
        use std::time::Duration;

        use kidobo_app::inspection::LiveProbe;
        use kidobo_core::config::FirewallBackend;

        use crate::command_runner::{CommandExecutor, CommandRequest};
        use crate::inspection::SystemLiveProbe;

        struct TimedOutLookup;
        impl CommandExecutor for TimedOutLookup {
            fn execute(
                &self,
                request: &CommandRequest,
            ) -> Result<CommandResult, CommandRunnerError> {
                assert_eq!(request.program, "nft");
                match request.args.first().and_then(|arg| arg.to_str()) {
                    Some("get") => {
                        assert_eq!(request.timeout, Duration::from_secs(30));
                        Err(CommandRunnerError::Timeout {
                            command: "nft get element".to_owned(),
                            timeout_ms: u64::try_from(request.timeout.as_millis())
                                .expect("deadline"),
                        })
                    }
                    Some("-j") => {
                        assert_eq!(request.timeout, Duration::from_secs(2));
                        Ok(success(snapshot(AddressFamily::Ipv4)))
                    }
                    Some("-t") => {
                        assert_eq!(request.timeout, Duration::from_secs(2));
                        Ok(active_text(AddressFamily::Ipv4))
                    }
                    _ => panic!("unexpected request {request:?}"),
                }
            }
        }

        let observed = SystemLiveProbe::new(TimedOutLookup)
            .inspect_family(
                FirewallBackend::Nftables,
                &spec(AddressFamily::Ipv4),
                FirewallAction::Drop,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                &NoCancellation,
            )
            .expect("inspect");
        assert_eq!(observed.membership, Some(Membership::Unknown));
        assert_eq!(observed.wiring, Verification::Verified);
        assert_eq!(observed.set_state, Verification::Verified);
        assert_eq!(observed.enforcement, Verification::Verified);
        assert!(!observed.stable);
        for evidence in ["membership", "timed out"] {
            assert!(observed.detail.contains(evidence), "{}", observed.detail);
        }
        assert!(
            observed.detail.contains("30s") || observed.detail.contains("30 seconds"),
            "{}",
            observed.detail
        );
    }

    #[test]
    fn membership_is_unknown_when_set_changes_during_query() {
        let family = AddressFamily::Ipv6;
        let target = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mut changed = snapshot(family);
        changed[2]["set"]["handle"] = json!(99);
        let failed = CommandResult {
            status: ProcessStatus::Exited(2),
            ..missing()
        };
        for query in [success(vec![]), missing(), failed] {
            let replies = RefCell::new(VecDeque::from([
                success(snapshot(family)),
                active_text(family),
                query,
                success(changed.clone()),
                active_text(family),
            ]));
            let observed = inspect(
                |_| Ok(replies.borrow_mut().pop_front().expect("scripted result")),
                &spec(family),
                FirewallAction::Drop,
                Some(target),
                &NoCancellation,
            )
            .expect("inspect");
            assert_eq!(observed.membership, Some(Membership::Unknown));
            assert_eq!(observed.enforcement, Verification::Unknown);
            assert!(observed.detail.contains("changed"), "{}", observed.detail);
            assert!(!observed.stable);
            assert!(replies.borrow().is_empty());
        }
    }

    #[test]
    fn refill_during_membership_probe_invalidates_the_result_even_with_stable_handles() {
        let family = AddressFamily::Ipv4;
        let replies = RefCell::new(VecDeque::from([
            success(marked_snapshot(family, OLD_MARKER)),
            active_text(family),
            success(vec![]),
            success(marked_snapshot(
                family,
                "kidobo_refresh_11111111111111111111111111111111",
            )),
            active_text(family),
        ]));
        let observed = inspect(
            |_| Ok(replies.borrow_mut().pop_front().unwrap()),
            &spec(family),
            FirewallAction::Drop,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &NoCancellation,
        )
        .expect("inspect");
        assert!(!observed.stable);
        assert_eq!(observed.membership, Some(Membership::Unknown));
    }

    #[test]
    fn populated_refill_renews_the_timed_set_with_inline_ipv4_members() {
        let mut settings = spec(AddressFamily::Ipv4);
        settings.timeout = 7200;
        let entries = ["192.0.2.7/32", "192.0.2.26/31"].map(|s| parse_ip_cidr_token(s).unwrap());
        let mut batch = Vec::new();
        write_batch(
            &mut batch,
            &settings,
            FirewallAction::Drop,
            &entries,
            TableUpdate::Refill(OLD_MARKER),
        )
        .unwrap();
        let batch = String::from_utf8(batch).unwrap();
        let mut lines = batch.lines();
        assert_eq!(
            lines.next(),
            Some(format!("delete chain ip kidobo {OLD_MARKER}").as_str())
        );
        let marker = lines
            .next()
            .unwrap()
            .strip_prefix("create chain ip kidobo ")
            .unwrap();
        assert!(is_refresh_marker(marker));
        assert_ne!(marker, OLD_MARKER);
        assert_eq!(
            lines.collect::<Vec<_>>(),
            [
                "flush set ip kidobo blocked_sources",
                "add set ip kidobo blocked_sources { type ipv4_addr; flags interval,timeout; timeout 7200s; elements = { 192.0.2.7, 192.0.2.26/31 }; }",
            ]
        );
    }

    #[test]
    fn max_size_rebuild_and_refill_emit_every_prefix_and_reject_foreign_families() {
        let family = AddressFamily::Ipv6;
        let settings = spec(family);
        let base = u128::from("2001:db8::".parse::<Ipv6Addr>().expect("base"));
        let entries = (0..u128::from(settings.maxelem))
            .map(|offset| {
                CanonicalCidr::V6(
                    Ipv6Cidr::new(Ipv6Addr::from(base + 2 * offset), 128).expect("CIDR"),
                )
            })
            .collect::<Vec<_>>();
        let wrong_family = [parse_ip_cidr_token("192.0.2.0/24").expect("foreign CIDR")];
        for update in [TableUpdate::Rebuild(None), TableUpdate::Refill(OLD_MARKER)] {
            let mut contents = Vec::new();
            write_batch(
                &mut contents,
                &settings,
                FirewallAction::Drop,
                &entries,
                update,
            )
            .expect("maximum supported batch");
            let contents = String::from_utf8(contents).expect("UTF-8");
            let mut lists = contents
                .lines()
                .filter_map(|line| line.split_once("elements = { "));
            let (_, list) = lists.next().expect("set membership");
            let list = list.strip_suffix(" }; }").expect("end of element list");
            assert!(list.split(", ").eq(entries.iter().map(ToString::to_string)));
            assert!(lists.next().is_none());
            assert_eq!(
                write_batch(
                    &mut io::sink(),
                    &settings,
                    FirewallAction::Drop,
                    &wrong_family,
                    update,
                )
                .expect_err("foreign CIDR")
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
