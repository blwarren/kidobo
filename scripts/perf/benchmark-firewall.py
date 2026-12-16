#!/usr/bin/env python3
"""Compare Kidobo sync implementations inside an explicitly identified disposable VM."""

import argparse
import contextlib
import hashlib
import http.server
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Generator, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from measure import compare, measure, stages

Range = tuple[int, int, int]  # IP version and inclusive bounds
FEED_PORT = 18975
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def run(*args: str, timeout: int = 180) -> str:
    result = subprocess.run(
        args, check=False, capture_output=True, text=True, timeout=timeout
    )
    if result.returncode:
        raise RuntimeError(
            f"{args} exited {result.returncode}: {result.stderr.strip()}"
        )
    return result.stdout


def sha(path: Path) -> str:
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def network_range(cidr: str) -> Range:
    net = ipaddress.ip_network(cidr, strict=False)
    return net.version, int(net.network_address), int(net.broadcast_address)


def parse_file(path: Path) -> Iterator[Range]:
    with path.open() as source:
        for number, line in enumerate(source, 1):
            value = line.partition("#")[0].strip()
            if value:
                try:
                    yield network_range(value)
                except ValueError as error:
                    raise ValueError(f"invalid CIDR at {path.name}:{number}") from error


def merged(ranges: Iterable[Range]) -> Iterator[Range]:
    previous: Range | None = None
    for family, first, last in sorted(ranges):
        if previous and previous[0] == family and first <= previous[2] + 1:
            previous = (family, previous[1], max(previous[2], last))
        else:
            if previous:
                yield previous
            previous = (family, first, last)
    if previous:
        yield previous


def coverage(ranges: Iterable[Range], safelist: Iterable[Range] = ()) -> str:
    """Hash covered address intervals independently of either backend's set representation."""
    exempt = iter(merged(safelist))
    safe = next(exempt, None)
    digest = hashlib.sha256()
    for family, first, last in merged(ranges):
        while safe and (safe[0], safe[2]) < (family, first):
            safe = next(exempt, None)
        while safe and safe[0] == family and safe[1] <= last:
            if safe[1] > first:
                digest.update(f"{family}:{first:x}-{safe[1] - 1:x}\n".encode())
            first = max(first, safe[2] + 1)
            if first > last:
                break
            safe = next(exempt, None)
        if first <= last:
            digest.update(f"{family}:{first:x}-{last:x}\n".encode())
    return digest.hexdigest()


@dataclass
class Dataset:
    directory: Path
    safe: list[str]
    feeds: list[Path]
    expected: list[str]
    counts: tuple[int, int] | None

    def blocklist(self, variant: int) -> Path:
        return self.directory / f"blocklist-{variant}.txt"


def make_dataset(name: str, work: Path, frozen: Path | None) -> Dataset:
    directory = work / name
    directory.mkdir()
    data = Dataset(directory, [], [], [], None)
    if name == "frozen":
        if frozen is None:
            raise ValueError("no frozen input directory supplied")
        config = frozen / "config.toml"
        if not config.is_file():
            config = frozen / "config/config.toml"
        data.safe = tomllib.loads(config.read_text()).get("safe", {}).get("ips", [])
        if not isinstance(data.safe, list) or not all(
            isinstance(item, str) for item in data.safe
        ):
            raise ValueError("invalid frozen safelist")
        local = frozen / "data/blocklist.txt"
        source_feeds = sorted((frozen / "cache/remote").glob("*.iplist"))
        if not source_feeds:
            raise ValueError("no frozen .iplist files")
        feed_dir = directory / "feeds"
        feed_dir.mkdir()
        for index, source in enumerate(source_feeds):
            destination = feed_dir / f"feed-{index}.txt"
            shutil.copyfile(source, destination)
            data.feeds.append(destination)
        for variant in (0, 1):
            shutil.copyfile(local, data.blocklist(variant))
            with data.blocklist(variant).open("a") as body:
                # Vary only local coverage. A separate phase refreshes the same feed bytes.
                print(
                    f"\n198.18.253.{1 + variant * 4}\n2001:db8:ffff::{1 + variant * 4}",
                    file=body,
                )
    else:
        data.counts = (259_172, 9_609) if name == "large" else (512, 64)
        for variant in (0, 1):
            with data.blocklist(variant).open("w") as body:
                for count, base in zip(
                    data.counts, ("10.0.0.0", "2001:db8::"), strict=True
                ):
                    start = ipaddress.ip_address(base)
                    for index in range(count):
                        offset = 32 * index + (8 if variant and index % 5 == 0 else 0)
                        addr = start + offset
                        print(f"{addr}/{addr.max_prefixlen - index % 3}", file=body)
    feed_ranges = [interval for feed in data.feeds for interval in parse_file(feed)]
    safe = [network_range(value) for value in data.safe]
    for variant in (0, 1):
        data.expected.append(
            coverage([*feed_ranges, *parse_file(data.blocklist(variant))], safe)
        )
    if data.expected[0] == data.expected[1]:
        raise ValueError(f"{name} variants cover identical addresses")
    return data


def nft_range(item: object) -> Range:
    if isinstance(item, str):
        return network_range(item)
    if isinstance(item, dict):
        if "prefix" in item:
            value = item["prefix"]
            return network_range(f"{value['addr']}/{value['len']}")
        if "range" in item:
            first, last = map(ipaddress.ip_address, item["range"])
            return first.version, int(first), int(last)
    raise ValueError(f"unexpected nft set element: {item!r}")


@dataclass
class Lane:
    name: str
    binary: Path
    backend: str
    namespace: str
    root: Path

    def command(self, *args: str) -> list[str]:
        return ["ip", "netns", "exec", self.namespace, *args]

    def ranges(self) -> Iterator[Range]:
        for family, set_name in (("ip", "bench"), ("ip6", "bench-v6")):
            if self.backend == "iptables":
                raw = run(*self.command("ipset", "save", set_name))
                for line in raw.splitlines():
                    fields = line.split()
                    if fields[:2] == ["add", set_name]:
                        yield network_range(fields[2])
            else:
                raw = run(
                    *self.command(
                        "nft", "-jn", "list", "set", family, "kidobo", "blocked_sources"
                    )
                )
                (obj,) = [
                    obj["set"] for obj in json.loads(raw)["nftables"] if "set" in obj
                ]
                for item in obj.get("elem", []):
                    yield nft_range(item)


def serve(directory: str) -> None:
    from functools import partial

    handler = partial(http.server.SimpleHTTPRequestHandler, directory=directory)
    with http.server.ThreadingHTTPServer(("127.0.0.1", FEED_PORT), handler) as server:
        print("ready", flush=True)
        server.serve_forever()


@contextlib.contextmanager
def setup_lane(lane: Lane, data: Dataset) -> Generator[None, None, None]:
    for subdir in ("data", "config", "cache/remote"):
        (lane.root / subdir).mkdir(parents=True)
    urls = [f"http://127.0.0.1:{FEED_PORT}/{feed.name}" for feed in data.feeds]
    (lane.root / "config/config.toml").write_text(
        f"[firewall]\nbackend = '{lane.backend}'\n[ipset]\nset_name='bench'\n"
        "enable_ipv6=true\nmaxelem=500000\ntimeout=0\n[safe]\ninclude_github_meta=false\n"
        f"ips={json.dumps(data.safe)}\n[remote]\nurls={json.dumps(urls)}\n"
    )
    run("ip", "netns", "add", lane.namespace)
    try:
        run(*lane.command("ip", "link", "set", "lo", "up"))
        if not data.feeds:
            yield
            return
        with (lane.root / "http.log").open("w") as log:
            server = subprocess.Popen(
                lane.command(
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--serve",
                    str(data.directory / "feeds"),
                ),
                stdout=subprocess.PIPE,
                stderr=log,
                text=True,
            )
            try:
                if server.stdout is None or server.stdout.readline().strip() != "ready":
                    raise RuntimeError(
                        f"HTTP server could not start: {(lane.root / 'http.log').read_text()}"
                    )
                yield
            finally:
                server.terminate()
                server.wait(timeout=10)
                if server.stdout:
                    server.stdout.close()
    finally:
        run("ip", "netns", "delete", lane.namespace)


def diagnostic_sudo(directory: Path) -> Path:
    """Time the two family submissions separately from the ordinary samples."""
    directory.mkdir()
    sudo = directory / "sudo"
    sudo.write_text("""#!/usr/bin/python3
import json, os, subprocess, sys, time
args = sys.argv[1:]
if args[:2] == ["-n", "nft"] and "--file" in args:
    with open(args[-1]) as batch:
        family = next(line.split()[2] for line in batch if line.startswith(("add set ", "flush set ")))
    start = time.monotonic_ns()
    result = subprocess.run(["/usr/bin/sudo", *args])
    with open(os.environ["KIDOBO_PERF_DIAGNOSTIC"], "a") as log:
        print(json.dumps({"family": family, "phase": "check" if "--check" in args else "apply",
                          "seconds": (time.monotonic_ns()-start)/1e9, "exit": result.returncode}), file=log)
    sys.exit(result.returncode)
os.execv("/usr/bin/sudo", ["sudo", *args])
""")
    sudo.chmod(0o700)
    return directory


def sync(
    lane: Lane,
    data: Dataset,
    variant: int,
    phase: str,
    index: int,
    output: Path,
    wrapper: Path,
    verify: bool,
) -> dict[str, object]:
    """Measure a sync, then validate its logs, HTTP behavior and selected kernel reads."""
    label = f"{data.directory.name}-{lane.name}-{phase}-{index}"
    shutil.copyfile(data.blocklist(variant), lane.root / "data/blocklist.txt")
    env = {
        "PATH": SYSTEM_PATH,
        "KIDOBO_ROOT": str(lane.root),
        "LC_ALL": "C",
        "KIDOBO_LOG_FORMAT": "journal",
        "HOME": "/root",
        "NO_PROXY": "*",
    }
    if phase == "diagnostic":
        env["PATH"] = f"{wrapper}:{SYSTEM_PATH}"
        env["KIDOBO_PERF_DIAGNOSTIC"] = str(output / f"{label}-commands.jsonl")
    http_log = lane.root / "http.log"
    http_offset = http_log.stat().st_size if data.feeds else 0
    stdout, stderr = output / f"{label}.out", output / f"{label}.log"
    metrics = measure(
        lane.command(str(lane.binary), "sync", "--timer"),
        env,
        stdout,
        stderr,
    )
    log = stdout.read_text() + stderr.read_text()
    counts = re.search(r"sync completed: ipv4_entries=(\d+) ipv6_entries=(\d+)", log)
    if not counts:
        raise RuntimeError(f"{label} missing sync summary")
    pair = tuple(map(int, counts.groups()))
    if data.counts and pair != data.counts:
        raise RuntimeError(
            f"{label} expected {data.counts} submitted counts, got {pair}"
        )
    sources = re.search(r"sync source counts: [^\n]+", log)
    if (
        not sources
        or f"sync final {'ipset' if lane.backend == 'iptables' else 'nftables'} counts:"
        not in log
    ):
        raise RuntimeError(f"{label} missing source or backend evidence")
    status = None
    if data.feeds:
        with http_log.open("rb") as stream:
            stream.seek(http_offset)
            status = (
                200 if phase in ("warm-first", "first", "warm-fresh", "fresh") else 304
            )
            responses = sorted(
                re.findall(rb'"GET /([^ ]+) HTTP/[0-9.]+" (\d+)', stream.read())
            )
            expected = sorted(
                (feed.name.encode(), str(status).encode()) for feed in data.feeds
            )
            if responses != expected:
                raise RuntimeError(f"{label} unexpected HTTP responses: {responses}")
    digest = coverage(lane.ranges()) if verify else None
    if verify and digest != data.expected[variant]:
        raise RuntimeError(
            f"{label} live membership differs from independently computed input coverage"
        )
    if phase == "diagnostic":
        commands = [
            json.loads(line)
            for line in Path(env["KIDOBO_PERF_DIAGNOSTIC"]).read_text().splitlines()
        ]
        if [(c["phase"], c["family"], c["exit"]) for c in commands] != [
            ("apply", family, 0) for family in ("ip6", "ip")
        ]:
            raise RuntimeError(
                f"incomplete native command timings for {label}: {commands}"
            )
    print(f"{label} {metrics['elapsed_s']:.3f}s", flush=True)
    return {
        **metrics,
        "case": f"{data.directory.name}-{lane.backend}-{phase}",
        "build": lane.name.split("-")[0],
        "sync": True,
        "signature": json.dumps([variant, pair, sources.group(), digest, status]),
        "stages_ms": stages(log),
        "dataset": data.directory.name,
        "lane": lane.name,
        "phase": phase,
        "round": index,
        "variant": variant,
        "http_status": status,
        "submitted": pair,
        "verified_coverage_sha256": digest,
    }


def phases(rounds: int, selected: list[str]) -> Iterator[tuple[str, int, int]]:
    """Yield each workload with a separate warm-up and matched input variants."""
    for phase in ("repeat", "changed", "fresh"):
        if phase not in selected:
            continue
        yield f"warm-{phase}", 0, int(phase == "changed")
        for index in range(1, rounds + 1):
            yield phase, index, (index - 1) % 2 if phase == "changed" else 0
    yield "diagnostic", 0, 1


def benchmark_dataset(
    data: Dataset,
    builds: dict[str, Path],
    rounds: int,
    output: Path,
    wrapper: Path,
    selected: list[str],
) -> Iterator[dict[str, object]]:
    """Start each first population with empty namespaces and private cache roots."""
    # All lanes share immutable feed payloads. Advance mtime by whole seconds in
    # the fresh phase so even fast requests get an HTTP 200 with a new validator.
    mtime = int(time.time()) - rounds - 60
    for feed in data.feeds:
        os.utime(feed, (mtime, mtime))

    initial_rounds = rounds if "first" in selected else 0
    for first in range(initial_rounds + 1):
        with contextlib.ExitStack() as stack:
            root = Path(
                stack.enter_context(tempfile.TemporaryDirectory(dir=data.directory))
            )
            lanes = []
            for backend in ("iptables", "nftables"):
                for build, binary in builds.items():
                    name = f"{build}-{backend}"
                    lane = Lane(
                        name,
                        binary,
                        backend,
                        f"kdb-{os.getpid()}-{len(lanes)}",
                        root / name,
                    )
                    stack.enter_context(setup_lane(lane, data))
                    lanes.append(lane)

            # Retain the final populated lanes for refresh measurements.
            steps = [("first" if first else "warm-first", first, 0)]
            if first == initial_rounds:
                steps.extend(phases(rounds, selected))
            for phase, index, variant in steps:
                if phase in ("warm-fresh", "fresh"):
                    mtime += 1
                    for feed in data.feeds:
                        os.utime(feed, (mtime, mtime))
                # Reverse each pair's build order and alternate which backend runs first.
                for lane in lanes if index % 2 else reversed(lanes):
                    if phase == "diagnostic" and lane.backend != "nftables":
                        continue
                    verify = index in (1, rounds) or phase == "warm-changed"
                    row = sync(
                        lane, data, variant, phase, index, output, wrapper, verify
                    )
                    if index:
                        yield row


def verify_resources() -> dict[str, int]:
    """Check guest-visible resources, allowing for kernel-reserved memory."""
    cpus = os.sysconf("SC_NPROCESSORS_ONLN")
    memory = dict(
        re.findall(
            r"^(MemTotal|SwapTotal):\s+(\d+) kB$",
            Path("/proc/meminfo").read_text(),
            re.MULTILINE,
        )
    )
    if "MemTotal" not in memory or "SwapTotal" not in memory:
        raise ValueError("could not read guest memory and swap totals")
    ram, swap = int(memory["MemTotal"]), int(memory["SwapTotal"])
    if cpus != 1 or not 1792 * 1024 <= ram <= 2048 * 1024 or swap:
        raise ValueError(
            f"expected one CPU, 2 GiB RAM and no swap, observed {cpus} CPUs and {memory} KiB"
        )
    return {"cpus": cpus, "mem_total_kib": ram, "swap_total_kib": swap}


def benchmark(args: argparse.Namespace) -> None:
    """Run only inside the selected VM, using a new private namespace for every lane."""
    if (
        os.geteuid() != 0
        or args.guest != socket.gethostname()
        or run("systemd-detect-virt", "--vm").strip() != "kvm"
    ):
        raise ValueError("requires root inside the specified disposable KVM guest")
    os_release = platform.freedesktop_os_release()
    if (os_release["ID"], os_release["VERSION_ID"]) != ("ubuntu", "26.04"):
        raise ValueError("requires Ubuntu 26.04")
    if not re.search(r"\bv1\.1\.6\b", run("nft", "--version")):
        raise ValueError("requires nftables 1.1.6")
    resources = verify_resources()
    os.umask(0o077)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    builds = {
        "baseline": args.baseline.resolve(strict=True),
        "candidate": args.candidate.resolve(strict=True),
    }
    tools = {
        name: run(name, "--version" if name != "ipset" else "version").strip()
        for name in ("nft", "ipset", "iptables", "ip6tables")
    }
    write_json(
        output / "environment.json",
        {
            "guest": args.guest,
            "kernel": platform.release(),
            **resources,
            "rounds": args.rounds,
            "datasets": args.datasets,
            "phases": args.phases,
            "measure_sha256": sha(Path(__file__).with_name("measure.py")),
            "os": os_release["PRETTY_NAME"],
            "tools": tools,
            "runner_sha256": sha(Path(__file__)),
            "binaries": {
                k: {"version": run(str(b), "--version").strip(), "sha256": sha(b)}
                for k, b in builds.items()
            },
        },
    )
    rows = []
    with (
        tempfile.TemporaryDirectory(prefix="kidobo-perf-") as scratch,
        (output / "samples.jsonl").open("x") as samples,
    ):
        work = Path(scratch)
        wrapper = diagnostic_sudo(work / "diag-bin")
        for name in args.datasets:
            data = make_dataset(name, work, args.frozen)
            write_json(
                output / f"{name}-inputs.json",
                {
                    "local_sha256": [sha(data.blocklist(i)) for i in (0, 1)],
                    "feeds_sha256": {f.name: sha(f) for f in data.feeds},
                    "safelist_sha256": hashlib.sha256(
                        json.dumps(data.safe).encode()
                    ).hexdigest(),
                    "expected_coverage_sha256": data.expected,
                },
            )
            selected = args.phases or ["first", "repeat", "changed"] + (
                ["fresh"] if data.feeds else []
            )
            for row in benchmark_dataset(
                data, builds, args.rounds, output, wrapper, selected
            ):
                print(json.dumps(row), file=samples, flush=True)
                rows.append(row)
    if not compare(rows, output):
        raise RuntimeError(f"review performance comparison in {output / 'report.md'}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--serve":
        serve(sys.argv[2])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--baseline", required=True, type=Path)
        parser.add_argument("--candidate", required=True, type=Path)
        parser.add_argument(
            "--guest", required=True, help="exact hostname of the disposable KVM guest"
        )
        parser.add_argument(
            "--output",
            required=True,
            type=Path,
            help="new directory for raw logs and results",
        )
        parser.add_argument("--frozen", type=Path, help="local frozen benchmark root")
        parser.add_argument(
            "--datasets",
            nargs="+",
            choices=("small", "large", "frozen"),
        )
        parser.add_argument(
            "--phases", nargs="+", choices=("first", "repeat", "changed", "fresh")
        )
        parser.add_argument("--rounds", type=int, choices=(10, 30), default=10)
        options = parser.parse_args()
        if options.datasets is None:
            options.datasets = ["small", "large"]
            if options.frozen:
                options.datasets.append("frozen")
        if (
            options.phases
            and "fresh" in options.phases
            and options.datasets != ["frozen"]
        ):
            parser.error("fresh downloads require --datasets frozen")
        if "frozen" in options.datasets and options.frozen is None:
            parser.error("the frozen dataset requires --frozen PATH")

        def interrupt(_signum: int, _frame: object) -> None:
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, interrupt)
        try:
            benchmark(options)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            sys.exit(f"benchmark failed: {error}")
