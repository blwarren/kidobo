"""Paired benchmark decisions and sync evidence."""

import math
from pathlib import Path

import pytest
from measure import compare, stages

TIMER = """\
sync timer: stage=resolve_paths stage_ms=0 total_ms=0
sync timer: stage=load_config stage_ms=1 total_ms=1
sync timer: stage=acquire_lock stage_ms=0 total_ms=1
sync timer: stage=ensure_ipset_artifacts stage_ms=2 total_ms=3
sync timer: stage=load_sources stage_ms=30 total_ms=33
sync timer: stage=compute_effective_blocklists stage_ms=9 total_ms=42
sync timer: stage=promote_source_caches stage_ms=0 total_ms=42
sync timer: stage=apply_ipv6_ipset stage_ms=4 total_ms=46
sync timer: stage=apply_ipv4_ipset stage_ms=12 total_ms=58
sync timer: stage=ensure_firewall_wiring stage_ms=1 total_ms=59
sync timer: stage=sync_pipeline_complete stage_ms=0 total_ms=59
"""


def _pairs(*, sync: bool = True, elapsed: float = 1, count: int = 10) -> list[dict]:
    return [
        {
            "case": "sync" if sync else "lookup",
            "build": build,
            "round": index,
            "signature": f"workload-{index}",
            "sync": sync,
            "stages_ms": stages(TIMER) if sync else {},
            "elapsed_s": 1.0 if build == "baseline" else elapsed,
            "cpu_s": 0.0,
            "rss_kib": 4096 if build == "baseline" else 1024,
        }
        for index in range(1, count + 1)
        for build in ("baseline", "candidate")
    ]


@pytest.mark.parametrize(
    ("sync", "elapsed", "decision"),
    [
        (True, 1.03, "pass"),
        (True, 1.04, "hold"),
        (False, 1.05, "pass"),
        (False, 1.06, "hold"),
    ],
)
def test_elapsed_limit_despite_lower_rss(
    tmp_path: Path, sync: bool, elapsed: float, decision: str
) -> None:
    assert compare(_pairs(sync=sync, elapsed=elapsed), tmp_path) == (decision == "pass")
    report = (tmp_path / "report.md").read_text()
    assert f"| {decision} |" in report
    assert "| 4.00 | 1.00 |" in report


def test_noisy_sync_blocks_a_passing_lookup(tmp_path: Path) -> None:
    rows = _pairs(count=30)
    for candidate in rows[1::4]:
        candidate["elapsed_s"] = 1.10
    assert not compare(rows + _pairs(sync=False, count=30), tmp_path)
    report = (tmp_path / "report.md").read_text()
    assert "| inconclusive |" in report and "| pass |" in report
    assert "+0.00 to +10.00%" in report


def test_paired_change_and_stage_medians(tmp_path: Path) -> None:
    rows = _pairs(elapsed=1.02)
    for row in rows[:10]:
        row["elapsed_s"] = 2.0
    for candidate in rows[1::2]:
        candidate["stages_ms"]["load_sources"] = 5
    assert compare(list(reversed(rows)), tmp_path)
    report = (tmp_path / "report.md").read_text()
    # Half of the pairs are unchanged, half take 2% longer.
    assert "| +1.00% |" in report
    assert "load_sources" in report and "median 30.0 to 5.0 ms" in report


@pytest.mark.parametrize("defect", ["missing", "duplicate", "reordered", "malformed"])
def test_timer_requires_complete_ordered_stages(defect: str) -> None:
    lines = TIMER.splitlines()
    if defect == "missing":
        lines.pop()
    elif defect == "duplicate":
        lines.append(lines[-1])
    elif defect == "reordered":
        lines[7], lines[8] = lines[8], lines[7]
    else:
        lines[0] += "bad"
    with pytest.raises(ValueError, match="timer stages"):
        stages("\n".join(lines))


def test_missing_duplicate_and_skipped_pairs(tmp_path: Path) -> None:
    rows = _pairs()
    for incomplete in ([], rows[:-1], rows[:-2], rows + [rows[0]]):
        with pytest.raises(ValueError):
            compare(incomplete, tmp_path)
    rows[-1]["round"] = rows[-2]["round"] = 11
    with pytest.raises(ValueError, match="incomplete pairs"):
        compare(rows, tmp_path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("signature", "different output"),
        ("sync", False),
        ("build", "unknown"),
        ("round", True),
        ("elapsed_s", 0),
        ("elapsed_s", math.nan),
        ("elapsed_s", True),
        ("cpu_s", -1),
        ("cpu_s", None),
        ("rss_kib", math.inf),
        ("stages_ms", {}),
        ("stages_ms", {**stages(TIMER), "load_sources": -1}),
    ],
)
def test_rejects_unmatched_or_invalid_sample(
    tmp_path: Path, field: str, value: object
) -> None:
    rows = _pairs()
    rows[1][field] = value
    with pytest.raises(ValueError):
        compare(rows, tmp_path)
    assert not (tmp_path / "report.md").exists()
