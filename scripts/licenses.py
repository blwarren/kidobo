"""Verify reviewed AWS-LC sources and reproduce the static binary's notices."""

import argparse
import hashlib
import json
import os
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-musl"
NOTICES = "THIRD-PARTY-NOTICES.txt"
AWS = {"aws-lc-rs", "aws-lc-sys"}
NOTICE_NAMES = (
    "license",
    "licence",
    "notice",
    "copyright",
    "copying",
    "authors",
    "attribution",
)


@dataclass(frozen=True)
class Package:
    """One Cargo package with its local source directory."""

    name: str
    version: str
    expression: str
    directory: Path

    @property
    def label(self) -> str:
        """Return the package identifier printed by cargo tree."""
        return f"{self.name} v{self.version}"


def check_policy(root: Path) -> list[str]:
    """Reject exceptions that could silently bypass the repository allowlist."""
    with (root / "deny.toml").open("rb") as stream:
        policy = tomllib.load(stream)
    licenses = policy["licenses"]
    if licenses.get("exceptions") or licenses.get("clarify") or licenses.get("private"):
        raise ValueError("license overrides require explicit review")
    for parent in (root, *root.parents):
        for name in (
            "deny.exceptions.toml",
            ".deny.exceptions.toml",
            ".cargo/deny.exceptions.toml",
            ".config/deny.exceptions.toml",
        ):
            path = parent / name
            if path.exists():
                raise ValueError(f"cargo-deny license overrides are prohibited: {path}")
    return policy["graph"]["targets"]


def cargo(*args: str) -> str:
    """Read the locked graph without executing any package build scripts."""
    return subprocess.check_output(
        ["cargo", *args, "--locked", "--color", "never"], cwd=ROOT, encoding="utf-8"
    )


def inventory(targets: list[str]) -> list[Package]:
    """Resolve paths via metadata, but use the actual release features for notices."""
    platforms = [arg for target in targets for arg in ("--filter-platform", target)]
    metadata = json.loads(
        cargo("metadata", "--format-version", "1", "--all-features", *platforms)
    )
    # Metadata also resolves optional features enabled by other workspace targets.
    tree = cargo(
        "tree",
        "-p",
        "kidobo",
        "--target",
        TARGET,
        "--prefix",
        "none",
        "--edges",
        "normal,no-proc-macro",
        "--format",
        "{p}",
    )
    shipped = {" ".join(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    seen = set()
    packages = []
    providers = []
    for item in metadata["packages"]:
        package = Package(
            item["name"],
            item["version"],
            item["license"],
            Path(item["manifest_path"]).parent,
        )
        if package.name.startswith("aws-lc-"):
            providers.append(package.name)
            if package.label not in shipped:
                raise ValueError(
                    f"additional AWS-LC package requires review: {package.label}"
                )
        if package.label not in shipped:
            continue
        if package.label in seen:
            raise ValueError(f"ambiguous package source: {package.label}")
        seen.add(package.label)
        if item["id"] not in metadata["workspace_members"]:
            packages.append(package)
    if missing := shipped - seen:
        raise ValueError(f"unresolved release packages: {sorted(missing)}")
    if sorted(providers) != sorted(AWS):
        raise ValueError("expected the non-FIPS AWS-LC provider in the release")
    return sorted(packages, key=lambda p: p.label)


def license_files(package: Package) -> dict[str, bytes]:
    """Collect notices, including nested licenses of bundled components."""

    def fail(error: OSError) -> None:
        raise error

    files = {}
    for directory, folders, names in os.walk(package.directory, onerror=fail):
        base = Path(directory)
        for entry in folders + names:
            path = base / entry
            if path.is_symlink():
                raise ValueError(f"{package.label}: unexpected symlink {path}")
            if entry in folders:
                continue
            name = path.relative_to(package.directory).as_posix()
            lower = name.lower()
            if not any(key in lower for key in NOTICE_NAMES):
                continue
            if not path.is_file() or not (data := path.read_bytes()).strip():
                raise ValueError(f"{package.label}: invalid notice {name}")
            files[name] = data
    return files


def check_aws(
    package: Package, files: dict[str, bytes], reviewed: dict[str, str]
) -> None:
    """Check raw bytes and the complete file list before any notice normalization."""
    actual = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    changes = [
        f"{name}: {actual.get(name, 'missing')}"
        for name in sorted(actual.keys() | reviewed.keys())
        if actual.get(name) != reviewed.get(name)
    ]
    if changes:
        raise ValueError(
            f"{package.label} requires license review in licenses/aws-lc.toml:\n"
            + "\n".join(changes)
        )


def select_license(package: Package, files: dict[str, bytes]) -> str:
    """Describe the elected terms and leave supplemental notices intact."""
    if not package.expression:
        raise ValueError(f"{package.label}: missing license expression")
    if package.name not in AWS:
        if " AND " in package.expression:
            raise ValueError(f"{package.label}: review combined licenses")
        if " OR " in package.expression:
            if (
                "MIT" not in package.expression.split(" OR ")
                or "LICENSE-MIT" not in files
            ):
                raise ValueError(f"{package.label}: review license alternatives")
            for name in (
                "LICENSE-APACHE",
                "LICENSE-ISC",
                "UNLICENSE",
                "LICENSE-Apache-2.0_WITH_LLVM-exception",
            ):
                files.pop(name, None)
            return " (using MIT)"
    if len(files.keys() & {"LICENSE", "LICENSE.txt", "LICENSE-MIT"}) != 1:
        raise ValueError(f"{package.label}: missing or ambiguous primary license text")
    if package.name in AWS:
        return " (using Apache-2.0 where offered as an alternative)"
    return ""


def render(packages: list[Package], root: Path) -> str:
    """Group identical texts and retain their package and source file attribution."""
    with (root / "licenses/aws-lc.toml").open("rb") as stream:
        approved = tomllib.load(stream)
    with (root / "rust-toolchain.toml").open("rb") as stream:
        channel = tomllib.load(stream)["toolchain"]["channel"]
    runtime = (root / "licenses/runtime.txt").read_text(encoding="utf-8")
    if f"runtime {channel} ({TARGET})" not in runtime:
        raise ValueError("review licenses/runtime.txt for the pinned release toolchain")

    lines = [
        "Kidobo third-party notices",
        "==========================",
        "",
        f"Release dependencies ({TARGET})",
        "",
    ]
    texts: dict[str, list[str]] = {}
    for package in packages:
        files = license_files(package)
        if package.name in AWS:
            check_aws(package, files, approved[package.name])
        choice = select_license(package, files)
        lines.append(f"{package.label} — {package.expression}{choice}")
        for name, data in sorted(files.items()):
            text = "\n".join(
                line.rstrip() for line in data.decode().splitlines()
            ).strip()
            texts.setdefault(text, []).append(f"{package.label}/{name}")

    lines.extend(
        [
            "",
            runtime.rstrip(),
            "",
            "License texts and attributions",
            "==============================",
        ]
    )
    for text, sources in texts.items():
        lines.extend(["", *sources, "", text])
    return "\n".join(lines) + "\n"


def main() -> None:
    """Only an explicit refresh may write the generated notice file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    try:
        packages = inventory(check_policy(ROOT))
        expected = render(packages, ROOT).encode()
        path = ROOT / NOTICES
        if path.is_symlink():
            raise ValueError(f"{NOTICES} must be a regular file")
        if args.refresh:
            path.write_bytes(expected)
            print(f"Review {NOTICES} before committing.")
        elif not path.is_file() or path.read_bytes() != expected:
            raise ValueError(
                f"{NOTICES} is stale or missing. Run just licenses-refresh and review the diff."
            )
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"license check failed: {error}") from error


if __name__ == "__main__":
    main()
