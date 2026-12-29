"""Read-only inspection and safety guards for incomplete Timeshift and Snapper snapshots.

Every check fails safe: if Timeshift/Snapper is actively running, if a directory is
newer than the grace window, if metadata cannot be read due to permissions, or if a
snapshot has valid metadata/tags/active-boot references, it is NEVER marked incomplete.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

TIMESHIFT_SNAPSHOT_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\Z")
SNAPPER_SNAPSHOT_RE = re.compile(r"\A[1-9][0-9]*\Z")
TIMESHIFT_TAG_DIRS: tuple[str, ...] = (
    "snapshots-boot",
    "snapshots-hourly",
    "snapshots-daily",
    "snapshots-weekly",
    "snapshots-monthly",
    "snapshots-ondemand",
)
TIMESHIFT_PROCESS_NAMES: frozenset[str] = frozenset({"timeshift", "timeshift-gtk"})
SNAPPER_PROCESS_NAMES: frozenset[str] = frozenset({"snapper", "snapperd"})
INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS = 300
BTRFS_SUBVOL_ROOT_INODE = 256


@dataclass(frozen=True, slots=True)
class IncompleteSnapshot:
    """Verified incomplete/interrupted snapshot directory safe to clean up."""

    tool: str
    snapshot_id: str
    path: Path
    size_bytes: int
    reason: str


def is_process_running(
    process_names: frozenset[str],
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Return True if any process matching process_names is active under proc_root."""
    if not proc_root.is_dir():
        return proc_root == Path("/proc")
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return True

    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            if comm in process_names:
                return True
        except OSError:
            pass
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            if raw_cmd:
                argv0 = raw_cmd.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if Path(argv0).name in process_names:
                    return True
        except OSError:
            continue
    return False


def _mount_fstype_for_path(target: Path, mountinfo_path: Path) -> str | None:
    if not mountinfo_path.is_file():
        return None
    try:
        resolved = str(target.resolve())
        lines = mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    best_len = -1
    best_fs: str | None = None
    for line in lines:
        before, sep, after = line.partition(" - ")
        if not sep:
            continue
        fields = before.split()
        after_fields = after.split()
        if len(fields) < 5 or not after_fields:
            continue
        mount_point = fields[4].replace("\\040", " ")
        fstype = after_fields[0]
        if (
            resolved == mount_point
            or (mount_point == "/" and resolved.startswith("/"))
            or resolved.startswith(mount_point.rstrip("/") + "/")
        ) and len(mount_point) > best_len:
            best_len = len(mount_point)
            best_fs = fstype
    return best_fs


def _booted_root_subvolume(mountinfo_path: Path) -> str | None:
    if not mountinfo_path.is_file():
        return None
    try:
        lines = mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        before, sep, after = line.partition(" - ")
        if not sep:
            continue
        fields = before.split()
        after_fields = after.split()
        if len(fields) < 5 or len(after_fields) < 3 or fields[4] != "/":
            continue
        for opt in after_fields[2].split(","):
            if opt.startswith("subvol="):
                return opt.partition("=")[2].strip()
    return None


def _is_btrfs_subvolume(path: Path, mountinfo_path: Path) -> bool:
    fstype = _mount_fstype_for_path(path, mountinfo_path)
    if fstype != "btrfs":
        return False
    try:
        return path.stat().st_ino == BTRFS_SUBVOL_ROOT_INODE
    except OSError:
        return True


def _is_older_than_grace(
    snapshot_dir: Path,
    *,
    min_age_seconds: int,
    now: float,
) -> bool:
    cutoff = now - max(0, min_age_seconds)
    try:
        if snapshot_dir.stat().st_mtime > cutoff:
            return False
        for child in snapshot_dir.iterdir():
            try:
                if child.lstat().st_mtime > cutoff:
                    return False
            except OSError:
                return False
    except OSError:
        return False
    return True


def _measure_dir_bytes(path: Path) -> int:
    total = 0
    stack: list[Path] = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file():
                    total += max(0, entry.stat().st_size)
                elif entry.is_dir():
                    stack.append(entry)
            except OSError:
                continue
    return total


def _has_valid_timeshift_info(snapshot_dir: Path) -> bool:
    """Return True if info.json exists and is valid (or unreadable -> fail safe)."""
    info_path = snapshot_dir / "info.json"
    if not info_path.exists() and not info_path.is_symlink():
        return False
    try:
        raw = info_path.read_text(encoding="utf-8")
    except PermissionError:
        return True
    except OSError:
        return True
    if not raw.strip():
        return False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return False
    return isinstance(parsed, dict) and bool(
        parsed.get("created") or parsed.get("sys-uuid") or parsed.get("tags")
    )


def _collect_tagged_timeshift_names(timeshift_root: Path) -> set[str] | None:
    """Return all snapshot names linked in snapshots-* tag folders (None on read error)."""
    tagged: set[str] = set()
    for tag_dir_name in TIMESHIFT_TAG_DIRS:
        tag_dir = timeshift_root / tag_dir_name
        if not tag_dir.exists():
            continue
        try:
            entries = list(tag_dir.iterdir())
        except OSError:
            return None
        for entry in entries:
            tagged.add(entry.name)
            if entry.is_symlink():
                try:
                    tagged.add(Path(os.readlink(entry)).name)
                except OSError:
                    return None
    return tagged


def find_incomplete_timeshift_snapshots(
    *,
    timeshift_root: Path = Path("/timeshift"),
    proc_root: Path = Path("/proc"),
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
    min_age_seconds: int = INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
    measure_size: bool = True,
    now: float | None = None,
) -> tuple[list[IncompleteSnapshot], str | None]:
    """Find interrupted/incomplete Timeshift RSYNC snapshot directories safely."""
    snapshots_dir = timeshift_root / "snapshots"
    if not snapshots_dir.is_dir():
        return [], None

    if is_process_running(TIMESHIFT_PROCESS_NAMES, proc_root=proc_root):
        return [], "Timeshift is currently running; skipping incomplete snapshot scan."

    tagged_names = _collect_tagged_timeshift_names(timeshift_root)
    if tagged_names is None:
        return [], "Unable to verify Timeshift tag directories; skipping for safety."

    try:
        candidates = sorted(snapshots_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return [], "Unable to read Timeshift snapshots directory; skipping for safety."

    current_time = time.time() if now is None else now
    found: list[IncompleteSnapshot] = []
    for entry in candidates:
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not TIMESHIFT_SNAPSHOT_RE.match(entry.name):
            continue
        if entry.name in tagged_names:
            continue
        if _has_valid_timeshift_info(entry):
            continue
        if _is_btrfs_subvolume(entry, mountinfo_path):
            continue
        if not _is_older_than_grace(entry, min_age_seconds=min_age_seconds, now=current_time):
            continue
        size_bytes = _measure_dir_bytes(entry) if measure_size else 0
        found.append(
            IncompleteSnapshot(
                tool="timeshift",
                snapshot_id=entry.name,
                path=entry,
                size_bytes=size_bytes,
                reason="Missing valid info.json and untagged in snapshots-*",
            )
        )
    return found, None


def _has_valid_snapper_info(snapshot_dir: Path) -> bool:
    """Return True if info.xml exists and contains <snapshot> (or unreadable -> fail safe)."""
    info_path = snapshot_dir / "info.xml"
    if not info_path.exists() and not info_path.is_symlink():
        return False
    try:
        raw = info_path.read_text(encoding="utf-8")
    except OSError:
        return True
    return "<snapshot>" in raw and "</snapshot>" in raw


def find_incomplete_snapper_snapshots(
    *,
    snapshots_root: Path = Path("/.snapshots"),
    proc_root: Path = Path("/proc"),
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
    known_snapper_ids: set[str] | None = None,
    min_age_seconds: int = INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
    measure_size: bool = True,
    now: float | None = None,
) -> tuple[list[IncompleteSnapshot], str | None]:
    """Find orphaned/incomplete Snapper Btrfs snapshot directories lacking valid info.xml."""
    if not snapshots_root.is_dir():
        return [], None

    if is_process_running(SNAPPER_PROCESS_NAMES, proc_root=proc_root):
        return [], "Snapper is currently running; skipping incomplete snapshot scan."

    try:
        entries = sorted(snapshots_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return [], "Unable to read Snapper /.snapshots directory; skipping for safety."

    booted_subvol = _booted_root_subvolume(mountinfo_path) or ""
    known = known_snapper_ids or set()
    current_time = time.time() if now is None else now

    found: list[IncompleteSnapshot] = []
    for entry in entries:
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not SNAPPER_SNAPSHOT_RE.match(entry.name):
            continue
        if entry.name in known:
            continue
        if f"/.snapshots/{entry.name}/" in f"{booted_subvol}/" or booted_subvol.endswith(
            f"/.snapshots/{entry.name}/snapshot"
        ):
            continue
        if _has_valid_snapper_info(entry):
            continue
        if not _is_older_than_grace(entry, min_age_seconds=min_age_seconds, now=current_time):
            continue
        size_bytes = _measure_dir_bytes(entry) if measure_size else 0
        found.append(
            IncompleteSnapshot(
                tool="snapper",
                snapshot_id=entry.name,
                path=entry,
                size_bytes=size_bytes,
                reason="Missing valid info.xml and not tracked by Snapper",
            )
        )
    return found, None


__all__ = [
    "BTRFS_SUBVOL_ROOT_INODE",
    "INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS",
    "SNAPPER_PROCESS_NAMES",
    "SNAPPER_SNAPSHOT_RE",
    "TIMESHIFT_PROCESS_NAMES",
    "TIMESHIFT_SNAPSHOT_RE",
    "TIMESHIFT_TAG_DIRS",
    "IncompleteSnapshot",
    "find_incomplete_snapper_snapshots",
    "find_incomplete_timeshift_snapshots",
    "is_process_running",
]
