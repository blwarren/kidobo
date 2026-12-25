"""Confirm workspace library survivors against Kidobo's application tests."""

import json
import os
import re
import signal
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import FrameType

LIBRARIES = ("kidobo-adapters", "kidobo-app", "kidobo-core")
APPLICATION = ("kidobo", *LIBRARIES)
CARGO = ["cargo", "mutants", "-vV"]
CATEGORIES = {
    "CaughtMutant": "caught",
    "MissedMutant": "missed",
    "Timeout": "timeout",
    "Unviable": "unviable",
}
Identity = tuple[str, str]  # package and full location-qualified --list name


def _run(
    args: list[str], *, preview: bool = False
) -> subprocess.CompletedProcess[bytes]:
    command = ["cargo", "mutants", "--list", "--json"] if preview else CARGO
    # Let cargo-mutants handle interruption and clean up its workers before
    # returning control to the caller that removes the detached worktree.
    with subprocess.Popen(
        [*command, *args], stdout=subprocess.PIPE if preview else None
    ) as child:
        try:
            stdout, _ = child.communicate()
        except KeyboardInterrupt:
            child.send_signal(signal.SIGINT)
            try:
                child.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            raise
    if child.returncode < 0:
        raise SystemExit(128 - child.returncode)
    if child.returncode in (129, 130, 143):
        raise SystemExit(child.returncode)
    if child.returncode not in ((0,) if preview else (0, 2, 3)):
        raise ValueError(f"cargo-mutants exited with status {child.returncode}")
    return subprocess.CompletedProcess(child.args, child.returncode, stdout)


def _identity(mutant: dict[str, str]) -> Identity:
    package, name = mutant["package"], mutant["name"]
    if (
        not isinstance(package, str)
        or not isinstance(name, str)
        or not package
        or not name
    ):
        raise ValueError("invalid mutation identity")
    return package, name


def _inventory(mutants: list[dict[str, str]]) -> dict[Identity, str]:
    if not isinstance(mutants, list):
        raise TypeError("invalid mutation inventory")
    inventory = {_identity(m): m["genre"] for m in mutants}
    if len(inventory) != len(mutants):
        raise ValueError("duplicate mutation in selection")
    return inventory


def _status(counts: Counter[str]) -> int:
    if counts["timeout"]:
        return 3
    return 2 if counts["missed"] else 0


def _read_pass(
    directory: Path, code: int, selection: dict[Identity, str] | None = None
) -> tuple[dict[Identity, str], dict[Identity, str]]:
    inventory = _inventory(json.loads((directory / "mutants.json").read_bytes()))
    if selection is not None and inventory != selection:
        raise ValueError("confirmation selection changed after preview")
    if not inventory and code == 0:
        return inventory, {}

    report = json.loads((directory / "outcomes.json").read_bytes())
    if not report["end_time"] or report["total_mutants"] != len(inventory):
        raise ValueError(f"incomplete evaluation in {directory}")
    baseline, *outcomes = report["outcomes"]
    if baseline["scenario"] != "Baseline" or baseline["summary"] != "Success":
        raise ValueError(f"unsuccessful baseline in {directory}")

    results = {}
    for outcome in outcomes:
        identity = _identity(outcome["scenario"]["Mutant"])
        category = CATEGORIES[outcome["summary"]]
        if category == "caught":
            # Cargo reports target-selection errors as test failures (exit 101).
            log = directory / outcome["log_path"]
            contents = log.read_bytes()
            if not re.search(rb"(?m)^running [1-9]\d* tests?\b", contents) or (
                b"Text file busy" in contents
            ):
                raise ValueError(f"unreliable test failure in {log}")
        if selection is not None and category in ("caught", "missed"):
            test = outcome["phase_results"][-1]
            packages = {
                arg.removeprefix("--package=").split("@")[0]
                for arg in test["argv"]
                if arg.startswith("--package=")
            }
            if test["phase"] != "Test" or packages != set(APPLICATION):
                raise ValueError(
                    f"unexpected confirmation test scope for {identity[1]}"
                )
        results[identity] = category

    counts = Counter(results.values())
    if (
        len(results) != len(outcomes)
        or results.keys() != inventory.keys()
        or any(report[k] != counts[k] for k in CATEGORIES.values())
        or code != _status(counts)
    ):
        raise ValueError(f"inconsistent outcomes or exit status in {directory}")
    return inventory, results


def _confirmation_args(wanted: set[Identity]) -> list[str]:
    args = [f"--package={p}" for p in LIBRARIES]
    args.extend(f"--test-package={p}" for p in APPLICATION)
    for _, name in sorted(wanted):
        literal = re.sub(r"([\\.^$*+?{}\[\]|()])", r"\\\1", name)
        args.extend(["--re", f"^{literal}$"])
    return args


def _workspace() -> int:
    directory = Path(os.environ.get("CARGO_MUTANTS_OUTPUT", ".")) / "mutants.out"
    manifest = directory / "mutants.json"
    previous = manifest.stat() if manifest.exists() else None
    first = _run(["--workspace"])
    # An argument error can also exit 2, before cargo-mutants rotates its output.
    if previous and os.path.samestat(previous, manifest.stat()):
        raise ValueError("cargo-mutants left the previous report in place")
    inventory, results = _read_pass(directory, first.returncode)
    wanted = {
        key
        for key, result in results.items()
        if key[0] in LIBRARIES and result == "missed"
    }
    extras: set[Identity] = set()
    if wanted:
        args = _confirmation_args(wanted)
        preview = _inventory(json.loads(_run(args, preview=True).stdout))
        extras = preview.keys() - wanted
        # cargo-mutants 27.1.0 also selects struct field deletions despite --re.
        # Allow only known first-pass instances and never count them a second time.
        if (
            wanted - preview.keys()
            or any(inventory.get(key) != genre for key, genre in preview.items())
            or any(
                key[0] not in LIBRARIES or preview[key] != "StructField"
                for key in extras
            )
        ):
            raise ValueError("confirmation preview does not match library survivors")

        output = directory / "confirmation"
        output.mkdir()
        print(
            f"Confirming {len(wanted)} library survivors ({len(extras)} incidental selections)",
            flush=True,
        )
        second = _run([*args, "--output", str(output)])
        _, confirmed = _read_pass(output / "mutants.out", second.returncode, preview)
        results.update({key: confirmed[key] for key in wanted})

    counts = Counter(results.values())
    summary = {
        "total_mutants": len(results),
        **{key: counts[key] for key in CATEGORIES.values()},
        "confirmation_requested": len(wanted),
        "incidental_selections": sorted(name for _, name in extras),
    }
    survivors = sorted(
        name for (_, name), result in results.items() if result == "missed"
    )
    (directory / "confirmed-missed.txt").write_text(
        "".join(f"{name}\n" for name in survivors), encoding="utf-8"
    )
    pending = directory / "summary.json.tmp"
    pending.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    pending.replace(directory / "summary.json")
    print(
        f"Workspace results in {directory}: "
        + ", ".join(f"{counts[key]} {key}" for key in CATEGORIES.values())
    )
    return _status(counts)


def _interrupt(_signum: int, _frame: FrameType | None) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    if sys.argv[1:] != ["--workspace"]:
        os.execvp("cargo", [*CARGO, *sys.argv[1:]])
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _interrupt)
    try:
        sys.exit(_workspace())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        sys.exit(f"Incomplete mutation evaluation: {error}")
