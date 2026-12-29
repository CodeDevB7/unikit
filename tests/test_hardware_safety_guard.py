"""Permanent CI guard against motherboard-risky hardware access and personal data leaks.

UniKit MUST NEVER:
1. Touch raw hardware buses, BIOS/UEFI firmware, EC registers, voltage/TDP/overclock
   controls, or raw disk partitioning/formatting tools.
2. Access any /sys/ path outside the audited static Linux kernel driver whitelist.
3. Commit personal information (usernames in /home/ or /media/ paths, personal email
   addresses, private keys, or API/GitHub tokens) anywhere in the repository.

Any violation fails pytest, GitHub Actions CI, and automated release builds immediately.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "unikit"
PACKAGING_ROOT = REPO_ROOT / "packaging"
SELF_PATH = Path(__file__).resolve()

FORBIDDEN_HARDWARE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("i2c device/bus", re.compile(r"(?:/dev/i2c|\bi2c[-_]|\bi2c\b)", re.IGNORECASE)),
    ("smbus access", re.compile(r"\bsmbus2?\b", re.IGNORECASE)),
    ("gpio device/library", re.compile(r"(?:/dev/gpiochip|\bgpio(?:d|chip)?\b)", re.IGNORECASE)),
    (
        "embedded controller / raw ACPI override",
        re.compile(r"\b(?:ec_sys|acpi_call|thinkpad_ec|tp_smapi)\b", re.IGNORECASE),
    ),
    ("raw I/O port device", re.compile(r"/dev/port\b", re.IGNORECASE)),
    ("raw kernel/physical memory", re.compile(r"/dev/(?:k?mem)\b", re.IGNORECASE)),
    (
        "CPU MSR register access",
        re.compile(r"(?:/dev/cpu/\d+/msr|\bwrmsr\b|\brdmsr\b|\bmsr\b)", re.IGNORECASE),
    ),
    (
        "CPU/GPU voltage, TDP, or overclock override",
        re.compile(
            r"(?:\bintel-undervolt\b|\bundervolt\b|\bryzenadj\b|\bthrottled\b|\bnvclock\b|"
            r"nvidia-smi[^\n]*(?:-pl\b|--power-limit\b))",
            re.IGNORECASE,
        ),
    ),
    (
        "SPI/BIOS/UEFI firmware flashing or NVRAM mutation",
        re.compile(
            r"\b(?:flashrom|fwupdmgr|efibootmgr|efivars?)\b|dmidecode[^\n]*-w\b",
            re.IGNORECASE,
        ),
    ),
    ("raw PCI config write", re.compile(r"\bsetpci\b", re.IGNORECASE)),
    ("raw x86 port I/O", re.compile(r"\b(?:outb|inb|ioperm|iopl)\b", re.IGNORECASE)),
    (
        "raw disk partitioning/formatting/wipe tool",
        re.compile(
            r"\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|gdisk|parted|wipefs|blkdiscard)\b|"
            r"hdparm[^\n]*--security",
            re.IGNORECASE,
        ),
    ),
    (
        "direct raw block device access",
        re.compile(r"/dev/(?:sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?)\b", re.IGNORECASE),
    ),
)

# Exact static /sys/ paths permitted anywhere in src/unikit/.
ALLOWED_SYSFS_PATHS: frozenset[str] = frozenset(
    {
        "/sys/module",
        "/sys/bus/platform/drivers/ideapad_acpi/VPC2004:00/conservation_mode",
        "/sys/bus/platform/drivers/ideapad_acpi/VPC2004:00/rapid_charge",
        "/sys/firmware/acpi/platform_profile",
        "/sys/firmware/acpi/platform_profile_choices",
        "/sys/class/power_supply/BAT0/charge_control_start_threshold",
        "/sys/class/power_supply/BAT0/charge_control_end_threshold",
    }
)

_SAFE_PLACEHOLDER_USERS: frozenset[str] = frozenset(
    {"user", "vmuser", "test", "testuser", "alice", "bob", "demo", "example", "fake", "ubuntu"}
)
_USER_PATH_RE = re.compile(r"/(?:home|run/media|media)/([A-Za-z0-9._-]+)/")
_PERSONAL_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|outlook|hotmail|icloud|protonmail)\.com\b|"
    r"\b[A-Za-z0-9._%+-]+@proton\.me\b",
    re.IGNORECASE,
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(r"BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

_BINARY_SUFFIXES: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".svg", ".ico", ".deb", ".pyc", ".zip", ".gz", ".xz", ".qcow2"}
)


def _iter_hardware_guarded_files() -> list[Path]:
    files = sorted(SRC_ROOT.rglob("*.py"))
    files.extend(
        pkg_file
        for pkg_file in sorted(PACKAGING_ROOT.rglob("*"))
        if pkg_file.is_file()
        and "__pycache__" not in pkg_file.parts
        and pkg_file.suffix.lower() not in _BINARY_SUFFIXES
    )
    return files


def _iter_privacy_guarded_files() -> list[Path]:
    roots = (
        SRC_ROOT,
        PACKAGING_ROOT,
        REPO_ROOT / "scripts",
        REPO_ROOT / "docs",
        REPO_ROOT / "tests",
        REPO_ROOT / ".github",
    )
    files: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for candidate in sorted(root.rglob("*")):
            if (
                candidate.is_file()
                and candidate.resolve() != SELF_PATH
                and "__pycache__" not in candidate.parts
                and candidate.suffix.lower() not in _BINARY_SUFFIXES
            ):
                files.append(candidate)
    for top_name in ("README.md", "AGENTS.md", "pyproject.toml"):
        top_file = REPO_ROOT / top_name
        if top_file.is_file():
            files.append(top_file)
    return files


# Exact read-only package-name filter lines (NEVER executed as commands) permitted in apps/manager.py
# so UniKit hides/protects core OS boot & disk utilities from accidental user uninstallation.
_ALLOWED_PACKAGE_FILTER_LINES: frozenset[tuple[str, str]] = frozenset(
    {
        ("src/unikit/modules/apps/manager.py", '"efibootmgr",'),
        ("src/unikit/modules/apps/manager.py", '"gdisk",'),
    }
)


def test_no_forbidden_low_level_hardware_interfaces_in_codebase() -> None:
    """Fail CI if any forbidden motherboard/firmware/raw-disk interface appears in src/ or packaging/."""
    violations: list[str] = []
    for path in _iter_hardware_guarded_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if (rel, line.strip()) in _ALLOWED_PACKAGE_FILTER_LINES:
                continue
            for label, pattern in FORBIDDEN_HARDWARE_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel}:{lineno}: forbidden {label}: {line.strip()!r}")
    assert not violations, (
        "Motherboard/firmware-risky low-level hardware references detected:\n"
        + "\n".join(violations)
    )


def test_sysfs_paths_strictly_whitelisted() -> None:
    """Fail CI if src/unikit/ introduces any /sys/ path outside the audited static whitelist."""
    violations: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(REPO_ROOT)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if "/sys/" in val:
                    # Extract every root /sys/... sysfs path token (ignoring /proc/sys/...).
                    for match in re.finditer(r"(?<![A-Za-z0-9_/-])/sys/[A-Za-z0-9_./:-]+", val):
                        candidate = match.group(0).rstrip(".,;:)'\"")
                        if candidate not in ALLOWED_SYSFS_PATHS:
                            violations.append(
                                f"{rel}:{getattr(node, 'lineno', 0)}: "
                                f"non-whitelisted sysfs path {candidate!r}"
                            )
    assert not violations, (
        "Unwhitelisted /sys/ paths detected in src/unikit/:\n"
        + "\n".join(violations)
    )


def test_no_personal_info_or_secrets_in_repo() -> None:
    """Fail CI if personal usernames/paths, personal emails, private keys, or tokens leak into repo."""
    violations: list[str] = []
    for path in _iter_privacy_guarded_files():
        rel = path.relative_to(REPO_ROOT)
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in _USER_PATH_RE.finditer(line):
                user_segment = match.group(1)
                if (
                    user_segment.lower() not in _SAFE_PLACEHOLDER_USERS
                    and not user_segment.startswith(("<", "$", "{"))
                ):
                    violations.append(
                        f"{rel}:{lineno}: personal local path detected ({match.group(0)!r})"
                    )
            email_match = _PERSONAL_EMAIL_RE.search(line)
            if email_match:
                violations.append(
                    f"{rel}:{lineno}: personal email address detected ({email_match.group(0)!r}); "
                    "use GitHub noreply address instead"
                )
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel}:{lineno}: forbidden {label} detected")
    assert not violations, (
        "Personal information or secret leaks detected in repository:\n"
        + "\n".join(violations)
    )
