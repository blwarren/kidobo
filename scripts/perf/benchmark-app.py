#!/usr/bin/env python3
"""Compare two Kidobo release binaries against isolated, repeatable CLI workloads."""

import argparse
import hashlib
import http.server
import ipaddress
import json
import os
import platform
import random
import re
import shutil
import tempfile
import threading
import time
import tomllib
from collections.abc import Generator
from contextlib import contextmanager, nullcontext
from pathlib import Path

from fixture import setup_firewall
from measure import compare, measure, stages

# Each case names its dataset and exact CLI arguments. All source edits use private copies.
CASES = {
    "small": ("small", "lookup 192.0.2.1"),
    "miss": ("v4", "lookup 192.0.2.1 --format tsv"),
    "hit": ("v4", "lookup 10.0.0.2 --format tsv"),
    "broad": ("medium", "lookup 10.0.0.0/8 --format tsv"),
    "file": ("medium", "lookup --file targets --format tsv"),
    "multi-feed": ("overlap", "lookup 192.0.2.1 --format tsv"),
    "human": ("rows", "lookup --file hundred"),
    "tsv": ("rows", "lookup --file hundred --format tsv"),
    "two-million": ("rows", "lookup --file thousands --format tsv"),
    "ipv4": ("v4", "sync --dry-run"),
    "ipv6": ("v6", "sync --dry-run"),
    "dual": ("dual", "sync --dry-run"),
    "disabled": ("disabled", "sync --dry-run"),
    "mapped": ("mapped", "sync --dry-run"),
    "single": ("single", "sync --dry-run"),
    "disjoint": ("disjoint", "sync --dry-run"),
    "overlap": ("overlap", "sync --dry-run"),
    "unsorted": ("unsorted", "sync --dry-run"),
    "iptables": ("iptables", "sync --timer"),
    "nftables": ("nftables", "sync --timer"),
    "existing": ("v4", "ban 10.0.0.2 --no-apply"),
    "new": ("v4", "ban 192.0.2.1 --no-apply"),
    "bulk": ("v4", "ban --file targets --no-apply"),
    "temporary": ("v4", "ban 192.0.2.1 --for 1h --no-apply"),
    "exact": ("v4", "unban 10.0.0.2 --no-apply"),
    "partial": ("v4", "unban 10.0.0.0/8 --no-apply"),
    "unrelated": ("v4", "unban 192.0.2.1 --no-apply"),
    "remove": ("v4", "unban --file targets --no-apply"),
    "list": ("v4", "bans"),
    "all": ("medium", "bans --all"),
    "asn": ("v4", "bans --asn"),
    "short": ("v4", "bans --temporary"),
    "permanent": ("v4", "bans --permanent"),
    "frozen": ("frozen", "sync --dry-run"),
}


def digest(path: Path) -> str:
    """Hash data without retaining large outputs."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def addresses(count: int, *, ipv6: bool = False) -> bytes:
    """Generate sparse host routes, matching the original memory review."""
    start = ipaddress.ip_address("2001:db8::" if ipv6 else "10.0.0.0")
    return "".join(
        f"{start + 2 * i}/{start.max_prefixlen}\n" for i in range(count)
    ).encode()


def seed(root: Path, dataset: str, frozen: Path | None) -> None:
    """Create immutable dataset inputs without importing any remote URL settings."""
    for subdir in ("config", "data", "cache/remote"):
        (root / subdir).mkdir(parents=True)
    (root / "cache/sync.lock").touch()
    local = root / "data/blocklist.txt"
    feeds: list[bytes] = []
    safe: list[str] = []
    if dataset == "frozen":
        if frozen is None:
            raise ValueError("frozen case requires --frozen")
        config = frozen / "config.toml"
        if not config.exists():
            config = frozen / "config/config.toml"
        safe = tomllib.loads(config.read_text()).get("safe", {}).get("ips", [])
        shutil.copyfile(frozen / "data/blocklist.txt", local)
        feeds = [
            p.read_bytes() for p in sorted((frozen / "cache/remote").glob("*.iplist"))
        ]
        if not feeds:
            raise ValueError("no frozen iplist files")
    elif dataset in ("overlap", "single", "disjoint", "unsorted"):
        local.touch()
        raw = addresses(500_000)
        if dataset == "unsorted":
            lines = raw.splitlines(keepends=True)
            random.Random(1).shuffle(lines)
            feeds = [b"".join(lines)]
        elif dataset == "disjoint":
            lines = raw.splitlines(keepends=True)
            feeds = [
                b"".join(lines[i : i + 100_000]) for i in range(0, len(lines), 100_000)
            ]
        else:
            feeds = [raw] * (5 if dataset == "overlap" else 1)
    else:
        count = {"small": 512, "rows": 1000, "medium": 50_000}.get(dataset, 500_000)
        if dataset in ("dual", "iptables", "nftables"):
            local.write_bytes(addresses(250_000) + addresses(40_000, ipv6=True))
        else:
            local.write_bytes(addresses(count, ipv6=dataset in ("v6", "disabled")))
    urls = []
    for index, body in enumerate(feeds):
        url = f"https://feed.example/list-{index}"
        key = hashlib.sha256(url.encode()).hexdigest()[:16]
        (root / f"cache/remote/{key}.iplist").write_bytes(body)
        urls.append(url)
    configuration(root, dataset, urls, safe)


def configuration(root: Path, dataset: str, urls: list[str], safe: list[str]) -> None:
    """Write only the configuration keys needed by a case."""
    backend = "nftables" if dataset == "nftables" else "iptables"
    (root / "config/config.toml").write_text(
        f"[firewall]\nbackend='{backend}'\nenable_6to4={json.dumps(dataset == 'mapped')}\n"
        f"[ipset]\nset_name='bench'\nenable_ipv6={json.dumps(dataset != 'disabled')}\n"
        f"[safe]\ninclude_github_meta=false\nips={json.dumps(safe)}\n[remote]\nurls={json.dumps(urls)}\n"
    )


@contextmanager
def serve() -> Generator[tuple[str, list[int]], None, None]:
    """Serve reproducible initial and conditional feed responses on loopback."""
    body = addresses(50_000)
    statuses: list[int] = []

    class Feed(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status = 304 if self.headers.get("If-None-Match") == '"v1"' else 200
            statuses.append(status)
            self.send_response_only(status)
            self.send_header("ETag", '"v1"')
            self.end_headers()
            if status == 200:
                self.wfile.write(body)

    with http.server.HTTPServer(("127.0.0.1", 0), Feed) as server:
        worker = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}
        )
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/feed", statuses
        finally:
            server.shutdown()
            worker.join()


def signature(root: Path, name: str, out: Path, err: Path) -> str:
    """Compare output and persisted effects, allowing volatile times and refresh markers."""
    if name in ("nftables", "iptables"):
        state = root / "firewall"
        files = (
            ("attempted-ip", "attempted-ip6")
            if name == "nftables"
            else ("set-bench", "set-bench-v6")
        )
        parts = [re.findall(r"sync (?:source counts|completed): .*", err.read_text())]
        if len(parts[0]) != 2:
            raise ValueError("missing sync counts")
        for file in files:
            raw = (state / file).read_bytes()
            raw = re.sub(rb"kidobo_refresh_[0-9a-f]{32}", b"marker", raw)
            raw = re.sub(rb"(?m)^(create|add|swap) (\S+)-[0-9a-f]{8} ", rb"\1 \2 ", raw)
            parts.append([hashlib.sha256(raw).hexdigest()])
        return json.dumps(parts)
    if err.stat().st_size:
        raise ValueError(err.read_text()[-1000:])
    if name == "temporary":
        (record,) = tomllib.loads((root / "data/temporary-bans.toml").read_text())[
            "ips"
        ]
        if not 3590 <= record.pop("expires_at") - time.time() <= 3601:
            raise ValueError("wrong temporary deadline")
        return json.dumps(record) + re.sub(r"expires [^)]+", "expires", out.read_text())
    if CASES[name][1] == "sync --dry-run":
        text = out.read_text()
        if "unavailable" in text.lower() or "no usable" in text.lower():
            raise ValueError(text)
        return re.sub(r"completed in [0-9.]+s", "completed", text)
    return digest(out) + digest(root / "data/blocklist.txt")


def run_case(name: str, args: argparse.Namespace) -> list[dict]:
    """Alternate isolated processes and restore editable inputs outside the measurement."""
    dataset, command = CASES[name]
    sync = "--timer" in command
    samples = []
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        template = work / "seed"
        seed(template, dataset, args.frozen)
        inputs = {
            str(p.relative_to(template)): digest(p)
            for p in template.rglob("*")
            if p.is_file()
        }
        for label, count in (
            ("hundred", 100),
            ("thousands", 2000),
            ("targets", 10_000),
        ):
            start = ipaddress.ip_address("192.0.2.0")
            (work / label).write_text(
                "".join(
                    f"{start + i}/0\n"
                    if label != "targets"
                    else f"{ipaddress.ip_address('10.0.0.0') + i}\n"
                    for i in range(count)
                )
            )
            inputs[label] = digest(work / label)
        (args.output / f"{name}-inputs.json").write_text(
            json.dumps(inputs, sort_keys=True)
        )
        builds = ["baseline", "candidate"]
        with serve() if sync else nullcontext(("", [])) as (url, statuses):
            for build in builds:
                root = work / build
                shutil.copytree(template, root)
                if sync:
                    configuration(root, dataset, [url], [])
                    setup_firewall(root)
            for index in range(args.rounds + 1):
                for build in builds if index % 2 else reversed(builds):
                    root = work / build
                    if command.startswith(("ban ", "unban ")):
                        shutil.copyfile(
                            template / "data/blocklist.txt", root / "data/blocklist.txt"
                        )
                        (root / "data/temporary-bans.toml").unlink(missing_ok=True)
                    env = {
                        "KIDOBO_ROOT": str(root),
                        "TMPDIR": str(root),
                        "KIDOBO_TEST_SANDBOX": "1",
                        "KIDOBO_TEST_FIREWALL_FAULT": "",
                        "PATH": str(root / "bin"),
                        "NO_PROXY": "*",
                        "TERM": "dumb",
                        "KIDOBO_LOG_FORMAT": "journal",
                        "LANG": "C.UTF-8",
                    }
                    argv = [
                        str(work / word)
                        if word in ("hundred", "thousands", "targets")
                        else word
                        for word in command.split()
                    ]
                    out, err = work / "stdout", work / "stderr"
                    statuses.clear()
                    metrics = measure([str(getattr(args, build)), *argv], env, out, err)
                    if sync and statuses != ([304] if index else [200]):
                        raise ValueError(
                            f"{name} unexpected feed responses: {statuses}"
                        )
                    result = signature(root, name, out, err)
                    if index:
                        samples.append(
                            dict(
                                case=name,
                                build=build,
                                round=index,
                                sync=sync,
                                signature=hashlib.sha256(result.encode()).hexdigest(),
                                stages_ms=stages(err.read_text()) if sync else {},
                                **metrics,
                            )
                        )
    return samples


def main() -> int:
    """Write a new evidence directory, refusing stale output or incomplete results."""
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("baseline", "candidate", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--frozen", type=Path)
    parser.add_argument("--rounds", choices=(10, 30), type=int, default=10)
    parser.add_argument("--cases", nargs="+", choices=CASES)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("local fixture benchmarks require an unprivileged user")
    cases = args.cases or [k for k in CASES if k != "frozen" or args.frozen]
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "environment.json").write_text(
        json.dumps(
            {
                "kernel": platform.release(),
                "cpus": sorted(os.sched_getaffinity(0)),
                "baseline": digest(args.baseline),
                "candidate": digest(args.candidate),
                "cases": cases,
                "rounds": args.rounds,
                "runner": digest(Path(__file__)),
            },
            indent=2,
        )
    )
    rows = []
    with (args.output / "samples.jsonl").open("x") as samples:
        for name in cases:
            print(f"Measuring {name}", flush=True)
            for row in run_case(name, args):
                print(json.dumps(row), file=samples, flush=True)
                rows.append(row)
    return 0 if compare(rows, args.output) else 1


if __name__ == "__main__":
    raise SystemExit(main())
