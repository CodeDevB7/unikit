"""Polite, OS-LTS-aware GitHub Releases update checker for UniKit (read-only, zero root).

Checks https://api.github.com/repos/CodeDevB7/unikit/releases at most once per 24 hours
(cached atomically in $XDG_CACHE_HOME/unikit/update-check.json), aligns strictly with
the host Ubuntu LTS generation read from /etc/os-release (v1.x.x -> 26.04 LTS,
v2.x.x -> 28.04 LTS), and fails silently offline.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.metadata
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from unikit import __version__ as _PKG_VERSION
from unikit.core.config import XDGPaths, get_xdg_paths
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

GITHUB_REPO = "CodeDevB7/unikit"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
GITHUB_RELEASES_PAGE_URL = f"{GITHUB_REPO_URL}/releases"
GITHUB_ISSUES_URL = f"{GITHUB_REPO_URL}/issues"
GITHUB_RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=20"

UPDATE_CACHE_TTL_SECONDS = 86_400
UPDATE_HTTP_TIMEOUT_SECONDS = 5.0
MAX_RELEASE_NOTES_CHARS = 1800

_SEMVER_RE = re.compile(r"\Av?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?\Z")
_STRICT_VERSION_RE = re.compile(r"\Av?([1-9]\d*)\.(\d+)\.(\d+)\Z")
_OS_LTS_VER_RE = re.compile(r"\A(\d{2})\.04\Z")


def parse_semver(raw: str | None) -> tuple[int, int, int] | None:
    """Parse a release tag or version string (e.g. 'v1.2.0', '1.2.0-1') into (M, m, p)."""
    if not isinstance(raw, str):
        return None
    match = _SEMVER_RE.match(raw.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def validate_release_version(version: Any) -> str:
    """Strictly validate a UniKit release version ('1.2.0' or 'v1.2.0') and return 'X.Y.Z'."""
    if not isinstance(version, str):
        raise TypeError("Release version must be a string.")
    match = _STRICT_VERSION_RE.match(version.strip())
    if not match:
        raise ValueError(
            f"Invalid UniKit release version {version!r}. Expected 'X.Y.Z' or 'vX.Y.Z'."
        )
    return f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"


def format_semver(parts: tuple[int, int, int]) -> str:
    """Format a semantic version tuple as 'X.Y.Z'."""
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def lts_version_for_major(major: int) -> str:
    """Map UniKit major version to its target Ubuntu LTS (v1 -> 26.04, v2 -> 28.04...)."""
    safe_major = max(1, int(major))
    year = 26 + (safe_major - 1) * 2
    return f"{year}.04"


def major_for_lts_version(version_id: str | None) -> int | None:
    """Map an Ubuntu LTS VERSION_ID ('26.04' -> 1, '28.04' -> 2...) to major series."""
    if not isinstance(version_id, str):
        return None
    match = _OS_LTS_VER_RE.match(version_id.strip())
    if not match:
        return None
    year = int(match.group(1))
    if year < 26 or (year - 26) % 2 != 0:
        return None
    return 1 + (year - 26) // 2


def detect_host_os_lts(
    os_release_path: Path = Path("/etc/os-release"),
) -> tuple[str | None, int | None]:
    """Read /etc/os-release VERSION_ID and return (version_id, matching_app_major_or_None)."""
    if not os_release_path.is_file():
        return None, None
    try:
        text = os_release_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    version_id: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("VERSION_ID="):
            version_id = stripped.split("=", 1)[1].strip().strip('"').strip("'")
            break
    if not version_id:
        return None, None
    return version_id, major_for_lts_version(version_id)


def get_installed_version() -> str:
    """Return the installed UniKit semantic version string (e.g. '1.2.0')."""
    pkg_parsed = parse_semver(_PKG_VERSION)
    if pkg_parsed is not None and pkg_parsed != (1, 0, 0):
        return format_semver(pkg_parsed)
    with contextlib.suppress(importlib.metadata.PackageNotFoundError):
        dist_ver = importlib.metadata.version("unikit")
        dist_parsed = parse_semver(dist_ver)
        if dist_parsed is not None:
            return format_semver(dist_parsed)
    return format_semver(pkg_parsed) if pkg_parsed is not None else "1.0.0"


def validate_github_url(url: str) -> str:
    """Validate that an external URL is strictly an HTTPS URL under github.com/CodeDevB7/unikit."""
    if not isinstance(url, str):
        raise TypeError("URL must be a string.")
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError(f"Refused non-GitHub URL: {cleaned!r}")
    norm_path = parsed.path.rstrip("/")
    allowed_prefix = f"/{GITHUB_REPO}"
    if norm_path != allowed_prefix and not norm_path.startswith(f"{allowed_prefix}/"):
        raise ValueError(f"Refused URL outside repository scope: {cleaned!r}")
    return cleaned


def extract_changelog_notes(raw: Any) -> str:
    """Extract clean human-readable changelog notes from a GitHub Release body.

    Prioritizes the '## What's Changed' section (stripping boilerplate '## Install on ...'
    instructions when a real changelog is present) so users immediately see new features
    and fixes inside the app's Latest Release Notes box.
    """
    text = str(raw or "").strip()
    if not text:
        return ""

    marker = "## What's Changed"
    idx = text.find(marker)
    if idx >= 0:
        section = text[idx:]
        install_idx = section.find("\n## Install on ")
        if install_idx > 0:
            section = section[:install_idx].rstrip()
        text = section.strip()

    if len(text) <= MAX_RELEASE_NOTES_CHARS:
        return text
    return text[: MAX_RELEASE_NOTES_CHARS - 3].rstrip() + "..."


@dataclass(frozen=True, slots=True)
class UpdateCheckResult:
    """Structured snapshot of a UniKit GitHub Releases update check."""

    current_version: str
    current_major: int
    target_lts: str
    status: str  # "up_to_date" | "update_available" | "offline" | "not_checked"
    latest_version: str | None
    release_url: str
    release_title: str
    release_notes: str
    published_at: str
    deb_asset_name: str | None
    next_major_version: str | None
    next_major_lts: str | None
    checked_at: str | None
    from_cache: bool
    summary: str
    error: str | None = None
    host_os_version: str | None = None
    target_major: int = 1
    lts_upgrade_available: bool = False

    @property
    def update_available(self) -> bool:
        return self.status == "update_available" and self.latest_version is not None

    @property
    def apt_install_command(self) -> str:
        asset = self.deb_asset_name or f"unikit_{self.latest_version or self.current_version}-1_all.deb"
        return f"sudo apt install ./{asset}"

    def to_cache_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "current_major": self.current_major,
            "target_major": self.target_major,
            "target_lts": self.target_lts,
            "host_os_version": self.host_os_version,
            "status": self.status,
            "latest_version": self.latest_version,
            "release_url": self.release_url,
            "release_title": self.release_title,
            "release_notes": self.release_notes,
            "published_at": self.published_at,
            "deb_asset_name": self.deb_asset_name,
            "next_major_version": self.next_major_version,
            "next_major_lts": self.next_major_lts,
            "checked_at": self.checked_at,
            "summary": self.summary,
        }


def _extract_deb_asset_name(release_obj: dict[str, Any]) -> str | None:
    assets = release_obj.get("assets")
    if not isinstance(assets, list):
        return None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", "")).strip()
        if name.startswith("unikit_") and name.endswith(".deb") and "/" not in name:
            return name
    return None


def _safe_release_url(raw: Any) -> str:
    if isinstance(raw, str):
        with contextlib.suppress(ValueError, TypeError):
            return validate_github_url(raw)
    return GITHUB_RELEASES_PAGE_URL


def select_matching_releases(
    releases: list[Any],
    current_ver: tuple[int, int, int],
    *,
    target_major: int | None = None,
) -> tuple[
    tuple[tuple[int, int, int], dict[str, Any]] | None,
    tuple[tuple[int, int, int], dict[str, Any]] | None,
]:
    """Select (latest_for_target_major, latest_next_major) from GitHub Releases API JSON list."""
    desired_major = target_major if target_major is not None else current_ver[0]
    same_major: tuple[tuple[int, int, int], dict[str, Any]] | None = None
    next_major: tuple[tuple[int, int, int], dict[str, Any]] | None = None

    for item in releases:
        if not isinstance(item, dict):
            continue
        if item.get("draft") or item.get("prerelease"):
            continue
        parsed = parse_semver(str(item.get("tag_name", "")))
        if parsed is None:
            continue
        if parsed[0] == desired_major and (same_major is None or parsed > same_major[0]):
            same_major = (parsed, item)
        elif parsed[0] > desired_major and (next_major is None or parsed > next_major[0]):
            next_major = (parsed, item)

    return same_major, next_major


def _default_fetch_json(url: str, timeout_seconds: float) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"UniKit/{get_installed_version()}",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
    return json.loads(raw)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(payload, tmp, indent=2, ensure_ascii=False)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


class UpdateChecker:
    """Polite, cached, OS-LTS-aligned GitHub Releases checker for UniKit."""

    def __init__(
        self,
        *,
        paths: XDGPaths | None = None,
        current_version: str | None = None,
        fetch_json_fn: Callable[[str, float], Any] | None = None,
        cache_ttl_seconds: int = UPDATE_CACHE_TTL_SECONDS,
        timeout_seconds: float = UPDATE_HTTP_TIMEOUT_SECONDS,
        os_release_path: Path = Path("/etc/os-release"),
    ) -> None:
        self._paths = paths or get_xdg_paths()
        resolved = (
            parse_semver(current_version)
            if current_version
            else parse_semver(get_installed_version())
        )
        self._current_tuple: tuple[int, int, int] = resolved or (1, 0, 0)
        self._current_version = format_semver(self._current_tuple)
        self._fetch_json = fetch_json_fn or _default_fetch_json
        self._cache_ttl = max(0, int(cache_ttl_seconds))
        self._timeout = max(1.0, float(timeout_seconds))
        self._os_release_path = os_release_path

    @property
    def current_version(self) -> str:
        return self._current_version

    @property
    def cache_file(self) -> Path:
        return self._paths.cache_dir / "update-check.json"

    def _effective_target_series(self) -> tuple[str | None, int, str]:
        """Return (host_os_version, target_major, target_lts).

        Locks Ubuntu 26.04 LTS hosts strictly to v1.x.x so v2.x.x can never break 26.04;
        automatically unlocks v2.x.x once the user upgrades their OS to 28.04 LTS.
        """
        host_os_ver, host_major = detect_host_os_lts(self._os_release_path)
        current_major = self._current_tuple[0]
        target_major = host_major if host_major is not None else current_major
        return host_os_ver, target_major, lts_version_for_major(target_major)

    def _load_fresh_cache(self, *, ignore_ttl: bool = False) -> UpdateCheckResult | None:
        if not self.cache_file.is_file():
            return None
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        checked_at = data.get("checked_at")
        if not isinstance(checked_at, str):
            return None
        try:
            checked_dt = datetime.fromisoformat(checked_at)
        except ValueError:
            return None
        if checked_dt.tzinfo is None:
            checked_dt = checked_dt.replace(tzinfo=UTC)
        age = (datetime.now(UTC) - checked_dt).total_seconds()
        if not ignore_ttl and age > self._cache_ttl:
            return None

        host_os_ver, target_major, target_lts = self._effective_target_series()
        cached_target_major = data.get("target_major", data.get("current_major"))
        if cached_target_major != target_major:
            return None

        latest_raw = data.get("latest_version")
        latest_tuple = parse_semver(latest_raw) if isinstance(latest_raw, str) else None
        if latest_tuple is None or latest_tuple[0] != target_major:
            return None

        current_major = self._current_tuple[0]
        lts_upgrade = target_major > current_major and latest_tuple > self._current_tuple
        if latest_tuple > self._current_tuple:
            status = "update_available"
            if lts_upgrade:
                summary = (
                    f"Ubuntu {target_lts} LTS detected! Upgrade available: "
                    f"v{self._current_version} -> v{format_semver(latest_tuple)}."
                )
            else:
                summary = (
                    f"Update available: v{self._current_version} -> v{format_semver(latest_tuple)} "
                    f"(Ubuntu {target_lts} LTS series)."
                )
        else:
            status = "up_to_date"
            summary = (
                f"Up to date (v{self._current_version} — latest in Ubuntu {target_lts} LTS series)."
            )

        return UpdateCheckResult(
            current_version=self._current_version,
            current_major=current_major,
            target_major=target_major,
            target_lts=target_lts,
            host_os_version=host_os_ver,
            lts_upgrade_available=lts_upgrade,
            status=status,
            latest_version=format_semver(latest_tuple),
            release_url=_safe_release_url(data.get("release_url")),
            release_title=str(data.get("release_title") or f"UniKit v{format_semver(latest_tuple)}"),
            release_notes=str(data.get("release_notes") or ""),
            published_at=str(data.get("published_at") or ""),
            deb_asset_name=(
                str(data["deb_asset_name"])
                if isinstance(data.get("deb_asset_name"), str)
                else None
            ),
            next_major_version=(
                str(data["next_major_version"])
                if isinstance(data.get("next_major_version"), str)
                else None
            ),
            next_major_lts=(
                str(data["next_major_lts"])
                if isinstance(data.get("next_major_lts"), str)
                else None
            ),
            checked_at=checked_at,
            from_cache=True,
            summary=summary,
        )

    def _make_not_checked(self) -> UpdateCheckResult:
        host_os_ver, target_major, target_lts = self._effective_target_series()
        return UpdateCheckResult(
            current_version=self._current_version,
            current_major=self._current_tuple[0],
            target_major=target_major,
            target_lts=target_lts,
            host_os_version=host_os_ver,
            lts_upgrade_available=False,
            status="not_checked",
            latest_version=None,
            release_url=GITHUB_RELEASES_PAGE_URL,
            release_title="",
            release_notes="",
            published_at="",
            deb_asset_name=None,
            next_major_version=None,
            next_major_lts=None,
            checked_at=None,
            from_cache=False,
            summary=(
                f"Installed v{self._current_version} (Ubuntu {target_lts} LTS series). "
                "Not checked yet — click 'Check for Updates Now'."
            ),
        )

    async def check_for_updates(
        self,
        *,
        force: bool = False,
        allow_network: bool = True,
        token: CancellationToken | None = None,
    ) -> UpdateCheckResult:
        """Check GitHub Releases for the latest release matching the host Ubuntu LTS series."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Update check cancelled by user.")

        if not force:
            cached = await asyncio.to_thread(self._load_fresh_cache)
            if cached is not None:
                return cached

        if not allow_network:
            stale = await asyncio.to_thread(self._load_fresh_cache, ignore_ttl=True)
            return stale if stale is not None else self._make_not_checked()

        host_os_ver, target_major, target_lts = self._effective_target_series()
        current_major = self._current_tuple[0]

        try:
            raw_releases = await asyncio.to_thread(
                self._fetch_json,
                GITHUB_RELEASES_API_URL,
                self._timeout,
            )
            if not isinstance(raw_releases, list):
                raise TypeError("Unexpected response format from GitHub Releases API.")
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            return UpdateCheckResult(
                current_version=self._current_version,
                current_major=current_major,
                target_major=target_major,
                target_lts=target_lts,
                host_os_version=host_os_ver,
                lts_upgrade_available=False,
                status="offline",
                latest_version=None,
                release_url=GITHUB_RELEASES_PAGE_URL,
                release_title="",
                release_notes="",
                published_at="",
                deb_asset_name=None,
                next_major_version=None,
                next_major_lts=None,
                checked_at=None,
                from_cache=False,
                summary=(
                    f"Installed v{self._current_version} (Ubuntu {target_lts} LTS series). "
                    "Could not reach GitHub Releases (offline or rate-limited)."
                ),
                error=str(exc),
            )

        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Update check cancelled by user.")

        same_major, next_major = select_matching_releases(
            raw_releases,
            self._current_tuple,
            target_major=target_major,
        )
        checked_at = datetime.now(UTC).isoformat(timespec="seconds")

        next_major_ver = format_semver(next_major[0]) if next_major is not None else None
        next_major_lts = lts_version_for_major(next_major[0][0]) if next_major is not None else None

        if same_major is None:
            result = UpdateCheckResult(
                current_version=self._current_version,
                current_major=current_major,
                target_major=target_major,
                target_lts=target_lts,
                host_os_version=host_os_ver,
                lts_upgrade_available=False,
                status="up_to_date",
                latest_version=self._current_version,
                release_url=GITHUB_RELEASES_PAGE_URL,
                release_title=f"UniKit v{self._current_version}",
                release_notes="",
                published_at="",
                deb_asset_name=None,
                next_major_version=next_major_ver,
                next_major_lts=next_major_lts,
                checked_at=checked_at,
                from_cache=False,
                summary=(
                    f"Up to date (v{self._current_version} — Ubuntu {target_lts} LTS series)."
                ),
            )
        else:
            latest_tuple, rel_obj = same_major
            latest_str = format_semver(latest_tuple)
            has_update = latest_tuple > self._current_tuple
            lts_upgrade = has_update and target_major > current_major
            status = "update_available" if has_update else "up_to_date"
            if lts_upgrade:
                summary = (
                    f"Ubuntu {target_lts} LTS detected! Upgrade available: "
                    f"v{self._current_version} -> v{latest_str}."
                )
            elif has_update:
                summary = (
                    f"Update available: v{self._current_version} -> v{latest_str} "
                    f"(Ubuntu {target_lts} LTS series)."
                )
            else:
                summary = (
                    f"Up to date (v{self._current_version} — latest in Ubuntu {target_lts} LTS series)."
                )
            result = UpdateCheckResult(
                current_version=self._current_version,
                current_major=current_major,
                target_major=target_major,
                target_lts=target_lts,
                host_os_version=host_os_ver,
                lts_upgrade_available=lts_upgrade,
                status=status,
                latest_version=latest_str,
                release_url=_safe_release_url(rel_obj.get("html_url")),
                release_title=str(rel_obj.get("name") or f"UniKit v{latest_str}"),
                release_notes=extract_changelog_notes(rel_obj.get("body")),
                published_at=str(rel_obj.get("published_at") or ""),
                deb_asset_name=_extract_deb_asset_name(rel_obj),
                next_major_version=next_major_ver,
                next_major_lts=next_major_lts,
                checked_at=checked_at,
                from_cache=False,
                summary=summary,
            )

        with contextlib.suppress(OSError):
            await asyncio.to_thread(_atomic_write_json, self.cache_file, result.to_cache_dict())
        return result

    def install_update_job(
        self,
        engine: UniKitEngine,
        version: str,
        *,
        dry_run: bool | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Run verified SHA-256 download, LTS check, APT install, and temp cleanup via daemon."""
        clean_ver = validate_release_version(version)
        effective_dry_run = engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            parsed = parse_semver(clean_ver)
            assert parsed is not None
            host_os_ver, host_major = detect_host_os_lts(self._os_release_path)
            if host_major is not None and parsed[0] > host_major:
                req_lts = lts_version_for_major(parsed[0])
                msg = (
                    f"Blocked installing UniKit v{clean_ver} (for Ubuntu {req_lts} LTS) "
                    f"on Ubuntu {host_os_ver} LTS. Stay on v{host_major}.x.x until you upgrade "
                    f"your OS to Ubuntu {req_lts} LTS."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "ok": False,
                        "dry_run": effective_dry_run,
                        "version": clean_ver,
                        "blocked_by_lts_guard": True,
                        "message": msg,
                    },
                )
                return

            if effective_dry_run:
                msg = (
                    f"Dry run: would download UniKit v{clean_ver} (.deb + SHA256SUMS.txt) "
                    "via PolicyKit daemon, verify SHA-256 & Ubuntu LTS compatibility, "
                    "install via APT, and delete all downloaded temporary files automatically."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "ok": True,
                        "dry_run": True,
                        "version": clean_ver,
                        "cleaned_temp": True,
                        "restart_required": False,
                        "message": msg,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Downloading & verifying UniKit v{clean_ver} (SHA-256 + APT; "
                    "awaiting PolicyKit authorization)..."
                ),
                percent=None,
            )
            if daemon_client is not None:
                response = await daemon_client.self_update_app(
                    clean_ver, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.self_update_app(
                        clean_ver, dry_run=False, token=cancel_token
                    )

            # Invalidate local update cache after successful install so next check reflects new version.
            if response.ok:
                with contextlib.suppress(OSError):
                    await asyncio.to_thread(self.cache_file.unlink, missing_ok=True)

            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "ok": response.ok,
                    "dry_run": False,
                    "version": clean_ver,
                    "restart_required": bool(response.ok),
                    "cleaned_temp": True,
                    "message": response.message,
                    **response.details,
                },
            )

        return engine.run_job(
            action="app.self_update",
            target=f"v{clean_ver}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


__all__ = [
    "GITHUB_ISSUES_URL",
    "GITHUB_RELEASES_API_URL",
    "GITHUB_RELEASES_PAGE_URL",
    "GITHUB_REPO",
    "GITHUB_REPO_URL",
    "UPDATE_CACHE_TTL_SECONDS",
    "UPDATE_HTTP_TIMEOUT_SECONDS",
    "UpdateCheckResult",
    "UpdateChecker",
    "detect_host_os_lts",
    "extract_changelog_notes",
    "format_semver",
    "get_installed_version",
    "lts_version_for_major",
    "major_for_lts_version",
    "parse_semver",
    "select_matching_releases",
    "validate_github_url",
    "validate_release_version",
]
