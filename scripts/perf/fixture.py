"""Isolated, stateful firewall commands shared with the CLI integration tests."""

import shutil
from pathlib import Path


def setup_firewall(root: Path) -> Path:
    """Prepare the CLI firewall fixtures in a fresh temporary Kidobo root.

    Args:
        root: The unprivileged benchmark's private KIDOBO_ROOT.

    Returns:
        The entire PATH for sandboxed commands, including only fixture utilities.
    """
    support = Path(__file__).resolve().parents[2] / "tests" / "support"
    bin_dir = root / "bin"
    bin_dir.mkdir()
    tools = ("awk", "bash", "cat", "cp", "grep", "mkdir", "mv", "rm", "sed", "sort")
    for tool in tools:
        (bin_dir / tool).symlink_to(Path("/usr/bin") / tool)
    for source, name in (
        ("iptables_fixture.sh", "iptables-fixture"),
        ("native_firewall.sh", "sudo"),
    ):
        shutil.copyfile(support / source, bin_dir / name)
        (bin_dir / name).chmod(0o700)

    state = root / "firewall"
    state.mkdir()
    for tool in ("iptables", "ip6tables"):
        for directory in (root, state / "xtables"):
            (directory / "cache" / f"test-{tool}").mkdir(parents=True)
    for family in ("ip", "ip6"):
        (state / f"host-{family}").write_text("host_filter")
    return bin_dir
