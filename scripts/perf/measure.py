"""Measure Linux CLI invocations and compare paired, independently verified samples."""

import math
import os
import random
import re
import select
import signal
import statistics
import subprocess
import time
from pathlib import Path

STAGES = (
    "resolve_paths",
    "load_config",
    "acquire_lock",
    "ensure_ipset_artifacts",
    "load_sources",
    "compute_effective_blocklists",
    "promote_source_caches",
    "apply_ipv6_ipset",
    "apply_ipv4_ipset",
    "ensure_firewall_wiring",
    "sync_pipeline_complete",
)


def stages(log: str) -> dict[str, int]:
    """Require one complete dual-stack timer sequence."""
    entries = re.findall(
        r"sync timer: stage=(\w+) stage_ms=(\d+) total_ms=\d+(?=\s|$)", log
    )
    if tuple(name for name, _ in entries) != STAGES:
        raise ValueError(f"missing or unordered timer stages: {entries}")
    return {name: int(ms) for name, ms in entries}


def measure(
    args: list[str], env: dict[str, str], stdout: Path, stderr: Path, timeout: int = 240
) -> dict[str, float]:
    """Time a fresh command. Linux max RSS includes the largest waited child."""
    stats = stdout.with_suffix(".usage")
    with stdout.open("wb") as out, stderr.open("wb") as err:
        start = time.monotonic_ns()
        with subprocess.Popen(
            ["/usr/bin/time", "-o", str(stats), "-f", "%U %S %M", *args],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,
        ) as child:
            # Popen.wait(timeout) polls with exponential backoff on older Python.
            fd = os.pidfd_open(child.pid)
            try:
                if not select.select([fd], [], [], timeout)[0]:
                    os.killpg(child.pid, signal.SIGKILL)
                    raise TimeoutError(f"timed out: {args}")
                status = child.wait()
                elapsed = (time.monotonic_ns() - start) / 1e9
            finally:
                os.close(fd)
    if status:
        raise RuntimeError(f"{args} exited {status}: {stderr.read_text()[-2000:]}")
    user, system, rss = map(float, stats.read_text().split())
    return {"elapsed_s": elapsed, "cpu_s": user + system, "rss_kib": rss}


def interval(changes: list[float]) -> tuple[float, float]:
    """Return a reproducible paired bootstrap interval for the median percentage change."""
    rng = random.Random(418)
    samples = sorted(
        statistics.median(rng.choices(changes, k=len(changes))) for _ in range(5000)
    )
    return samples[124], samples[4874]


def compare(samples: list[dict], output: Path) -> bool:
    """Validate matching runs and write the command-level comparison report."""
    groups: dict[str, dict[str, dict[int, dict]]] = {}
    if not samples:
        raise ValueError("no measurements")
    for sample in samples:
        name, build, index = (
            sample.get("case"),
            sample.get("build"),
            sample.get("round"),
        )
        if (
            not isinstance(name, str)
            or not name
            or build not in ("baseline", "candidate")
            or type(index) is not int
            or type(sample.get("sync")) is not bool
            or not sample.get("signature")
        ):
            raise ValueError(f"invalid sample in {name}")
        durations = sample.get("stages_ms")
        if sample["sync"] and (
            not isinstance(durations, dict)
            or durations.keys() != set(STAGES)
            or any(type(ms) is not int or ms < 0 for ms in durations.values())
        ):
            raise ValueError(f"invalid stages_ms in {name}")
        for key in ("elapsed_s", "cpu_s", "rss_kib"):
            value = sample.get(key)
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not math.isfinite(value)
                or value < 0
                or (value == 0 and key != "cpu_s")
            ):
                raise ValueError(f"invalid {key} in {name}")
        runs = groups.setdefault(name, {"baseline": {}, "candidate": {}})[build]
        if index in runs:
            raise ValueError(f"duplicate {name} {build} {index}")
        runs[index] = sample
    lines = [
        "# Paired CLI benchmarks",
        "",
        (
            "Times and command peak RSS are medians. RSS includes the largest waited child. "
            "Changes use paired elapsed times with 95% bootstrap intervals."
        ),
        "",
        "| Case | Pairs | Base s | New s | Change | 95% interval | Base MiB | New MiB | CPU s (base/new) | Decision |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    passed = True
    timings = []
    for name, runs in sorted(groups.items()):
        base, new = runs["baseline"], runs["candidate"]
        count = len(base)
        if (
            count not in (10, 30)
            or base.keys() != new.keys()
            or set(base) != set(range(1, count + 1))
        ):
            raise ValueError(f"incomplete pairs for {name}")
        sync = base[1]["sync"]
        changes = []
        for i, old in base.items():
            if (
                old["signature"] != new[i]["signature"]
                or old["sync"] != sync
                or new[i]["sync"] != sync
            ):
                raise ValueError(f"workload or output mismatch for {name} pair {i}")
            changes.append(100 * (new[i]["elapsed_s"] / old["elapsed_s"] - 1))
        # A ratio of 1.03 otherwise becomes 3.0000000000000027%, over the limit.
        low, high = (round(bound, 12) for bound in interval(changes))
        limit = 3 if sync else 5
        decision = "hold" if low > limit else "inconclusive" if high > limit else "pass"
        passed &= decision == "pass"

        def median(key: str, group: dict[int, dict]) -> float:
            return statistics.median(row[key] for row in group.values())

        lines.append(
            f"| {name} | {count} | {median('elapsed_s', base):.5f} | {median('elapsed_s', new):.5f} | "
            f"{statistics.median(changes):+.2f}% | {low:+.2f} to {high:+.2f}% | "
            f"{median('rss_kib', base) / 1024:.2f} | {median('rss_kib', new) / 1024:.2f} | "
            f"{median('cpu_s', base):.3f}/{median('cpu_s', new):.3f} | {decision} |"
        )
        ranges = []
        for group in (base, new):
            values = [r["elapsed_s"] for r in group.values()]
            ranges.append(f"{min(values):.5f}–{max(values):.5f}")
        timings.append(f"- {name} ran in {' and '.join(ranges)} seconds.")
        if sync:
            for stage in STAGES:
                ms = [
                    statistics.median(r["stages_ms"][stage] for r in group.values())
                    for group in (base, new)
                ]
                timings.append(f"  - `{stage}` median {ms[0]} to {ms[1]} ms")
    (output / "report.md").write_text(
        "\n".join(lines + ["", "## Ranges and stages", "", *timings]) + "\n"
    )
    return passed
