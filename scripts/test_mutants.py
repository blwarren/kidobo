"""Exercise workspace confirmation using a private PATH with only fake Cargo."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("mutants.py").resolve()
LIBRARY = {
    "name": "src/a.rs:1:2: replace && with || in A<T>::f(x) [a+b]?",
    "package": "kidobo-adapters",
    "genre": "BinaryOperator",
}
FIELD = {
    "name": "src/b.rs:3:4: delete field items from struct S expression in f",
    "package": "kidobo-core",
    "genre": "StructField",
}
ROOT = {
    "name": "src/main.rs:5:6: replace main",
    "package": "kidobo",
    "genre": "FnValue",
}
HARNESS = {
    **ROOT,
    "package": "kidobo-e2e",
    "name": "tools/distro-e2e/src/main.rs:1:1: replace main",
}


@pytest.fixture
def output(tmp_path: Path) -> Path:
    """Install an executable that replays selected Cargo reports and records argv."""
    cargo = tmp_path / "cargo"
    cargo.write_text(
        f"#!{sys.executable}\n"
        + r"""
import json, os, signal, sys
from pathlib import Path

args = sys.argv[1:]
with open("calls", "a") as calls:
    print(json.dumps([args, os.environ["CARGO_MUTANTS_JOBS"]]), file=calls)
if args[0] != "mutants":
    sys.exit(90)
if "--list" in args:
    print(Path("preview").read_text())
    sys.exit(0)
if "--output" in args:
    destination = Path(args[args.index("--output")+1])
    source = Path("second")
elif args == ["mutants", "-vV", "--workspace"]:
    destination = Path(os.environ["CARGO_MUTANTS_OUTPUT"])
    source = Path("first")
else:
    sys.exit(37)
if source.read_text() == "interrupt":
    os.kill(os.getpid(), signal.SIGTERM)
if source.read_text() == "stop-parent":
    signal.alarm(5)
    def finish(signum, frame):
        Path("stopped").touch()
        sys.exit(130)
    signal.signal(signal.SIGINT, finish)
    os.kill(os.getppid(), signal.SIGTERM)
    signal.pause()
if source.read_text() == "usage-error":
    sys.exit(2)
files, status = json.loads(source.read_text())
directory = destination / "mutants.out"
directory.mkdir(parents=True)
for name, text in files.items():
    (directory / name).write_text(text)
sys.exit(status)
""",
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    return tmp_path / "output with spaces" / "mutants.out"


def _run(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, SCRIPT, *args],
        check=False,
        cwd=tmp_path,
        env={
            "PATH": str(tmp_path),
            "CARGO_MUTANTS_JOBS": "7",
            "CARGO_MUTANTS_OUTPUT": str(tmp_path / "output with spaces"),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )


def _pass(
    path: Path,
    code: int,
    *rows: tuple[dict[str, str], str],
    failure: str = "",
) -> None:
    inventory = [mutant for mutant, _ in rows]
    argv = ["cargo", "test", "--tests"]
    if path.name == "second":
        argv.extend(
            f"--package={pkg}@0.1.0"
            for pkg in ("kidobo", "kidobo-core", "kidobo-app", "kidobo-adapters")
        )
    if failure == "scope":
        argv.pop()
    baseline = {
        "scenario": "Baseline",
        "summary": "Failure" if failure == "baseline" else "Success",
    }
    outcomes = [
        {
            "scenario": {"Mutant": mutant},
            "summary": summary,
            "log_path": "test.log",
            "phase_results": [{"phase": "Test", "argv": argv}],
        }
        for mutant, summary in rows
    ]
    summaries = [summary for _, summary in rows]
    report = {
        "end_time": None if failure == "unfinished" else "2026-12-22T12:53:57Z",
        "total_mutants": len(inventory),
        "caught": summaries.count("CaughtMutant"),
        "missed": summaries.count("MissedMutant"),
        "timeout": summaries.count("Timeout"),
        "unviable": summaries.count("Unviable"),
        "outcomes": [baseline, *outcomes],
    }
    if failure == "missing":
        outcomes[0]["scenario"] = {"Mutant": ROOT}
    files = {
        "mutants.json": json.dumps(inventory),
        "outcomes.json": "{" if failure == "malformed" else json.dumps(report),
        "test.log": {
            "target": "error: no library targets found in package",
            "busy": "running 1 test\nText file busy\n",
        }.get(failure, "running 1 test\ntest example ... FAILED\n"),
    }
    path.write_text(json.dumps([files, code]), encoding="utf-8")


def test_workspace_preserves_both_passes_and_counts_each_mutation_once(
    tmp_path: Path, output: Path
) -> None:
    _pass(
        tmp_path / "first",
        2,
        (LIBRARY, "MissedMutant"),
        (FIELD, "CaughtMutant"),
        (ROOT, "MissedMutant"),
        (HARNESS, "Unviable"),
    )
    (tmp_path / "preview").write_text(json.dumps([FIELD, LIBRARY]))
    _pass(tmp_path / "second", 2, (FIELD, "MissedMutant"), (LIBRARY, "CaughtMutant"))
    result = _run(tmp_path, "--workspace")
    assert result.returncode == 2, result.stderr
    assert json.loads((output / "summary.json").read_text()) == {
        "total_mutants": 4,
        "caught": 2,
        "missed": 1,
        "timeout": 0,
        "unviable": 1,
        "confirmation_requested": 1,
        "incidental_selections": [FIELD["name"]],
    }
    assert (output / "confirmed-missed.txt").read_text() == ROOT["name"] + "\n"
    assert json.loads((output / "outcomes.json").read_text())["missed"] == 2
    assert (
        json.loads((output / "confirmation/mutants.out/outcomes.json").read_text())[
            "missed"
        ]
        == 1
    )
    calls = [json.loads(line) for line in (tmp_path / "calls").read_text().splitlines()]
    assert all(jobs == "7" for _, jobs in calls)
    first, preview, confirm = [args for args, _ in calls]
    assert first == ["mutants", "-vV", "--workspace"]
    assert preview[:3] == ["mutants", "--list", "--json"]
    assert preview[3:] == confirm[2:-2]
    assert {arg for arg in confirm if arg.startswith("--test-package=")} == {
        "--test-package=kidobo",
        "--test-package=kidobo-core",
        "--test-package=kidobo-app",
        "--test-package=kidobo-adapters",
    }
    assert confirm.count("--re") == 1
    assert (
        confirm[confirm.index("--re") + 1]
        == r"^src/a\.rs:1:2: replace && with \|\| in A<T>::f\(x\) \[a\+b\]\?$"
    )


@pytest.mark.parametrize(
    ("summary", "code"), [("CaughtMutant", 0), ("MissedMutant", 2), ("Timeout", 3)]
)
def test_confirmation_controls_final_exit(
    tmp_path: Path, output: Path, summary: str, code: int
) -> None:
    _pass(tmp_path / "first", 2, (LIBRARY, "MissedMutant"))
    (tmp_path / "preview").write_text(json.dumps([LIBRARY]))
    _pass(tmp_path / "second", code, (LIBRARY, summary))
    result = _run(tmp_path, "--workspace")
    assert result.returncode == code, result.stderr
    assert (output / "confirmed-missed.txt").read_text().splitlines() == (
        [LIBRARY["name"]] if code == 2 else []
    )


def test_no_library_survivors_keeps_timeout_priority(
    tmp_path: Path, output: Path
) -> None:
    _pass(tmp_path / "first", 3, (HARNESS, "Timeout"), (ROOT, "MissedMutant"))
    assert _run(tmp_path, "--workspace").returncode == 3
    assert (output / "confirmed-missed.txt").read_text() == ROOT["name"] + "\n"
    assert not (output / "confirmation").exists()


@pytest.mark.parametrize(
    "failure",
    [
        "baseline",
        "busy",
        "malformed",
        "missing",
        "scope",
        "target",
        "unfinished",
        "changed",
        "unexpected",
        "omitted",
        "interrupt",
        "exit",
    ],
)
def test_incomplete_confirmation_cannot_mark_the_commit_complete(
    tmp_path: Path, output: Path, failure: str
) -> None:
    _pass(tmp_path / "first", 2, (LIBRARY, "MissedMutant"))
    preview = {"unexpected": [LIBRARY, ROOT], "omitted": []}.get(failure, [LIBRARY])
    (tmp_path / "preview").write_text(json.dumps(preview))
    second = tmp_path / "second"
    if failure == "interrupt":
        second.write_text("interrupt")
    else:
        _pass(
            second,
            2 if failure == "exit" else 0,
            (ROOT if failure == "changed" else LIBRARY, "CaughtMutant"),
            failure=failure,
        )
    result = _run(tmp_path, "--workspace")
    assert result.returncode == (143 if failure == "interrupt" else 1), result.stderr
    assert (output / "outcomes.json").exists()
    assert not (output / "summary.json").exists()
    if failure in ("omitted", "unexpected"):
        assert not (output / "confirmation").exists()


def test_interruption_waits_for_confirmation_cleanup(
    tmp_path: Path, output: Path
) -> None:
    _pass(tmp_path / "first", 2, (LIBRARY, "MissedMutant"))
    (tmp_path / "preview").write_text(json.dumps([LIBRARY]))
    (tmp_path / "second").write_text("stop-parent")
    result = _run(tmp_path, "--workspace")
    assert result.returncode == 130, result.stderr
    assert (tmp_path / "stopped").exists()
    assert not (output / "summary.json").exists()


def test_failed_launch_cannot_reuse_a_previous_report(
    tmp_path: Path, output: Path
) -> None:
    _pass(tmp_path / "first", 2, (ROOT, "MissedMutant"))
    assert _run(tmp_path, "--workspace").returncode == 2
    previous = (output / "summary.json").read_bytes()
    (tmp_path / "first").write_text("usage-error")
    assert _run(tmp_path, "--workspace").returncode == 1
    assert (output / "summary.json").read_bytes() == previous


def test_other_invocations_preserve_arguments_and_status(
    tmp_path: Path, output: Path
) -> None:
    args = ["--workspace", "--shard", "1/4", "--re", "spaces and | symbols"]
    assert _run(tmp_path, *args).returncode == 37
    assert json.loads((tmp_path / "calls").read_text()) == [
        ["mutants", "-vV", *args],
        "7",
    ]
    assert not output.exists()
