"""Regression tests for the Cargo policy and the static release notices."""

import hashlib
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import licenses


def test_policy_scope() -> None:
    policy = tomllib.loads((licenses.ROOT / "deny.toml").read_text())
    assert set(policy["licenses"]["allow"]) == {
        "Apache-2.0",
        "MIT",
        "BSD-3-Clause",
        "ISC",
        "Unicode-3.0",
        "Unlicense",
    }
    assert policy["licenses"]["include-build"] and policy["licenses"]["include-dev"]
    assert policy["graph"]["all-features"]
    assert set(licenses.check_policy(licenses.ROOT)) == {
        f"{arch}-unknown-linux-{abi}"
        for arch in ("x86_64", "aarch64")
        for abi in ("gnu", "musl")
    }


@pytest.mark.parametrize(
    ("expression", "kind", "allowed"),
    [
        ("MIT OR GPL-3.0-only", "dev-dependencies", True),
        ("MIT AND GPL-3.0-only", "dev-dependencies", False),
        ("GPL-3.0-only", "build-dependencies", False),
        ("AGPL-3.0-only", "dependencies", False),
        ("LGPL-2.1-only", "dependencies", False),
        ("MPL-2.0", "dependencies", False),
        ("OpenSSL", "dependencies", False),
        ("MIT-0", "dependencies", False),
        ("CC0-1.0", "dependencies", False),
        ("LicenseRef-Unknown", "dependencies", False),
        ("", "dependencies", False),
    ],
)
def test_cargo_deny(tmp_path: Path, expression: str, kind: str, allowed: bool) -> None:
    """Exercise the actual policy on a private, non-default workspace member."""
    shutil.copy(licenses.ROOT / "deny.toml", tmp_path)
    for name, license_id in (("root", "MIT"), ("member", "MIT"), ("dep", expression)):
        directory = tmp_path if name == "root" else tmp_path / name
        (directory / "src").mkdir(parents=True)
        (directory / "src/lib.rs").touch()
        manifest = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n'
        if license_id:
            manifest += f'license = "{license_id}"\n'
        if name == "root":
            manifest += '[workspace]\nmembers = ["member"]\nexclude = ["dep"]\n'
        if name == "member":
            manifest += f'publish = false\n[{kind}]\ndep = {{path = "../dep"}}\n'
        (directory / "Cargo.toml").write_text(manifest)
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline"], cwd=tmp_path, check=True
    )
    result = subprocess.run(
        ["cargo", "deny", "--frozen", "--workspace", "check", "licenses"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    if allowed:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert "dep v0.1.0" in result.stderr, result.stderr
        assert (
            "error[rejected]" in result.stderr or "error[unlicensed]" in result.stderr
        )


def test_no_policy_overrides(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    policy = root / "deny.toml"
    shutil.copy(licenses.ROOT / "deny.toml", policy)
    for name in (
        "deny.exceptions.toml",
        ".deny.exceptions.toml",
        ".cargo/deny.exceptions.toml",
        ".config/deny.exceptions.toml",
    ):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.touch()
        with pytest.raises(ValueError, match="overrides"):
            licenses.check_policy(root)
        path.unlink()
    policy.write_text(
        policy.read_text()
        + '\n[[licenses.exceptions]]\ncrate = "dep"\nallow = ["GPL-3.0-only"]\n'
    )
    with pytest.raises(ValueError, match="overrides"):
        licenses.check_policy(root)


def test_shipped_packages() -> None:
    packages = licenses.inventory(licenses.check_policy(licenses.ROOT))
    names = {p.name for p in packages}
    assert {"aws-lc-rs", "aws-lc-sys", "rustls", "reqwest"} <= names
    assert not names & {
        "kidobo",
        "ring",
        "aws-lc-fips-sys",
        "cmake",
        "criterion",
        "serde_derive",
    }
    assert (
        licenses.render(packages, licenses.ROOT).encode()
        == (licenses.ROOT / licenses.NOTICES).read_bytes()
    )


def test_notice_check_in_ascii_locale(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.setenv("PYTHONUTF8", "0")
    subprocess.run(
        [sys.executable, "scripts/licenses.py"], cwd=licenses.ROOT, check=True
    )


def test_refresh_requires_manual_aws_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutil.copy(licenses.ROOT / "deny.toml", tmp_path)
    shutil.copy(licenses.ROOT / "rust-toolchain.toml", tmp_path)
    reviewed = tmp_path / "licenses"
    reviewed.mkdir()
    shutil.copy(licenses.ROOT / "licenses/runtime.txt", reviewed)
    source = tmp_path / "crate"
    source.mkdir()
    package = licenses.Package("aws-lc-sys", "1.0.0", "ISC AND MIT", source)
    primary = source / "LICENSE"
    primary.write_bytes(b"original notice\n")
    digest = hashlib.sha256(primary.read_bytes()).hexdigest()
    fingerprints = reviewed / "aws-lc.toml"
    baseline = f'[aws-lc-sys]\nLICENSE = "{digest}"\n'
    fingerprints.write_text(baseline)
    monkeypatch.setattr(licenses, "ROOT", tmp_path)
    monkeypatch.setattr(licenses, "inventory", lambda targets: [package])
    monkeypatch.setattr(sys, "argv", ["licenses.py", "--refresh"])
    licenses.main()
    path = tmp_path / licenses.NOTICES
    expected = path.read_bytes()
    nested = source / "nested/LICENSES/extra.txt"
    nested.parent.mkdir(parents=True)
    nested.write_bytes(b"additional terms")
    for change in ("additional", "modified", "missing"):
        if change == "modified":
            nested.unlink()
            primary.write_bytes(b"original notice\r\n")
        if change == "missing":
            primary.unlink()
        with pytest.raises(SystemExit, match="requires license review"):
            licenses.main()
        assert path.read_bytes() == expected
        assert fingerprints.read_text() == baseline

    primary.write_bytes(b"original notice\n")
    monkeypatch.setattr(sys, "argv", ["licenses.py"])
    licenses.main()
    upgraded = licenses.Package(package.name, "1.0.1", package.expression, source)
    with monkeypatch.context() as context:
        context.setattr(licenses, "inventory", lambda targets: [upgraded])
        with pytest.raises(SystemExit, match="stale"):
            licenses.main()
    assert path.read_bytes() == expected
    path.write_bytes(b"stale")
    with pytest.raises(SystemExit, match="stale"):
        licenses.main()
    assert path.read_bytes() == b"stale"
    monkeypatch.setattr(sys, "argv", ["licenses.py", "--refresh"])
    licenses.main()
    assert path.read_bytes() == expected
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "next"\n')
    with pytest.raises(SystemExit, match="review licenses/runtime.txt"):
        licenses.main()
    assert path.read_bytes() == expected


def test_license_choice_preserves_supplemental_terms(tmp_path: Path) -> None:
    package = licenses.Package("example", "1", "Apache-2.0 OR MIT", tmp_path)
    (tmp_path / "LICENSE-APACHE").write_text("alternative terms")
    (tmp_path / "NOTICE").write_text("required attribution")
    with pytest.raises(ValueError, match="alternatives"):
        licenses.render([package], licenses.ROOT)
    (tmp_path / "LICENSE-MIT").write_text("selected terms")
    notices = licenses.render([package], licenses.ROOT)
    assert "selected terms" in notices and "alternative terms" not in notices
    assert "required attribution" in notices and "example v1/NOTICE" in notices


def test_missing_or_ambiguous_text_requires_review(tmp_path: Path) -> None:
    package = licenses.Package("example", "1", "MIT", tmp_path)
    with pytest.raises(ValueError, match="primary license"):
        licenses.render([package], licenses.ROOT)
    (tmp_path / "LICENSE").write_text("   ")
    with pytest.raises(ValueError, match="invalid notice"):
        licenses.render([package], licenses.ROOT)
    (tmp_path / "LICENSE").write_text("one")
    (tmp_path / "LICENSE.txt").write_text("two")
    with pytest.raises(ValueError, match="primary license"):
        licenses.render([package], licenses.ROOT)
