"""Polite, LTS-aware GitHub Releases update checker for UniKit (read-only, zero root).

Checks https://api.github.com/repos/CodeDevB7/unikit/releases at most once per 24 hours
(cached atomically in $XDG_CACHE_HOME/unikit/update-check.json), stays strictly within
the installed LTS major series (v1.x.x -> Ubuntu 26.04 LTS), and fails silently offline.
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
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from unikit import __version__ as _PKG_VERSION
from unikit.core.config import XDGPaths, get_xdg_paths
from unikit.core.events import CancellationToken

GITHUB_REPO = "CodeDevB7/unikit"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
GITHUB_RELEASES_PAGE_URL = f"{GITHUB_REPO_URL}/releases"
GITHUB_ISSUES_URL = f"{GITHUB_REPO_URL}/issues"
GITHUB_RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=20"

UPDATE_CACHE_TTL_SECONDS = 86_400
UPDATE_HTTP_TIMEOUT_SECONDS = 5.0
MAX_RELEASE_NOTES_CHARS = 1600

_SEMVER_RE = re.compile(r"\Av?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?\Z")


def parse_semver(raw: str | None) -> tuple[int, int, int] | None:
    """Parse a release tag or version string (e.g. 'v1.2.0', '1.2.0-1') into (M, m, p)."""
    if not isinstance(raw, str):
        return None
    match = _SEMVER_RE.match(raw.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_semver(parts: tuple[int, int, int]) -> str:
    """Format a semantic version tuple as 'X.Y.Z'."""
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def lts_version_for_major(major: int) -> str:
    """Map UniKit major version to its target Ubuntu LTS (v1 -> 26.04, v2 -> 28.04...)."""
    safe_major = max(1, int(major))
    year = 26 + (safe_major - 1) * 2
    return f"{year}.04"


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
            "target_lts": self.target_lts,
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


def _truncate_notes(raw: Any) -> str:
    text = str(raw or "").strip()
    if len(text) <= MAX_RELEASE_NOTES_CHARS:
        return text
    return text[: MAX_RELEASE_NOTES_CHARS - 3].rstrip() + "..."


def _safe_release_url(raw: Any) -> str:
    if isinstance(raw, str):
        with contextlib.suppress(ValueError):
            return validate_github_url(raw)
    return GITHUB_RELEASES_PAGE_URL


def select_matching_releases(
    releases: list[Any],
    current_ver: tuple[int, int, int],
) -> tuple[tuple[tuple[int, int, int], dict[str, Any]] | None, tuple[tuple[int, int, int], dict[str, Any]] | None]:
    """Select (latest_same_major, latest_next_major) from GitHub Releases API JSON list."""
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
        if parsed[0] == current_ver[0] and (same_major is None or parsed > same_major[0]):
            same_major = (parsed, item)
        elif parsed[0] > current_ver[0] and (next_major is None or parsed > next_major[0]):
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
    """Polite, cached, LTS-aligned GitHub Releases checker for UniKit."""

    def __init__(
        self,
        *,
        paths: XDGPaths | None = None,
        current_version: str | None = None,
        fetch_json_fn: Callable[[str, float], Any] | None = None,
        cache_ttl_seconds: int = UPDATE_CACHE_TTL_SECONDS,
        timeout_seconds: float = UPDATE_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self._paths = paths or get_xdg_paths()
        resolved = parse_semver(current_version) if current_version else parse_semver(get_installed_version())
        self._current_tuple: tuple[int, int, int] = resolved or (1, 0, 0)
        self._current_version = format_semver(self._current_tuple)
        self._fetch_json = fetch_json_fn or _default_fetch_json
        self._cache_ttl = max(0, int(cache_ttl_seconds))
        self._timeout = max(1.0, float(timeout_seconds))

    @property
    def current_version(self) -> str:
        return self._current_version

    @property
    def cache_file(self) -> Path:
        return self._paths.cache_dir / "update-check.json"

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

        # Re-evaluate against current_version in case the user just upgraded locally!
        latest_raw = data.get("latest_version")
        latest_tuple = parse_semver(latest_raw) if isinstance(latest_raw, str) else None
        major = self._current_tuple[0]
        target_lts = lts_version_for_major(major)
        if latest_tuple is not None and latest_tuple[0] != major:
            return None

        if latest_tuple is not None and latest_tuple > self._current_tuple:
            status = "update_available"
            summary = (
                f"Update available: v{self._current_version} -> v{format_semver(latest_tuple)} "
                f"(Ubuntu {target_lts} LTS series)."
            )
        elif latest_tuple is not None:
            status = "up_to_date"
            summary = (
                f"Up to date (v{self._current_version} — latest in Ubuntu {target_lts} LTS series)."
            )
        else:
            return None

        return UpdateCheckResult(
            current_version=self._current_version,
            current_major=major,
            target_lts=target_lts,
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
        major = self._current_tuple[0]
        target_lts = lts_version_for_major(major)
        return UpdateCheckResult(
            current_version=self._current_version,
            current_major=major,
            target_lts=target_lts,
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
        """Check GitHub Releases for the latest release matching the current LTS major series."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Update check cancelled by user.")

        if not force:
            cached = await asyncio.to_thread(self._load_fresh_cache)
            if cached is not None:
                return cached

        if not allow_network:
            stale = await asyncio.to_thread(self._load_fresh_cache, ignore_ttl=True)
            return stale if stale is not None else self._make_not_checked()

        major = self._current_tuple[0]
        target_lts = lts_version_for_major(major)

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
                current_major=major,
                target_lts=target_lts,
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

        same_major, next_major = select_matching_releases(raw_releases, self._current_tuple)
        checked_at = datetime.now(UTC).isoformat(timespec="seconds")

        next_major_ver = format_semver(next_major[0]) if next_major is not None else None
        next_major_lts = lts_version_for_major(next_major[0][0]) if next_major is not None else None

        if same_major is None:
            result = UpdateCheckResult(
                current_version=self._current_version,
                current_major=major,
                target_lts=target_lts,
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
            status = "update_available" if has_update else "up_to_date"
            summary = (
                f"Update available: v{self._current_version} -> v{latest_str} "
                f"(Ubuntu {target_lts} LTS series)."
                if has_update
                else f"Up to date (v{self._current_version} — latest in Ubuntu {target_lts} LTS series)."
            )
            result = UpdateCheckResult(
                current_version=self._current_version,
                current_major=major,
                target_lts=target_lts,
                status=status,
                latest_version=latest_str,
                release_url=_safe_release_url(rel_obj.get("html_url")),
                release_title=str(rel_obj.get("name") or f"UniKit v{latest_str}"),
                release_notes=_truncate_notes(rel_obj.get("body")),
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
    "format_semver",
    "get_installed_version",
    "lts_version_for_major",
    "parse_semver",
    "select_matching_releases",
    "validate_github_url",
]
