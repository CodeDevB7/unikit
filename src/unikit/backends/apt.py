"""APT backend using python3-apt (libapt-pkg bindings) with a mockable cache adapter.

Never parses `apt` CLI stdout. User-space calls only inspect the cache or run
in-memory dry-run simulations; real mutations delegate to `org.unikit.Daemon`.
"""

from __future__ import annotations

import asyncio
import importlib.util
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from unikit.backends.base import CleanCandidate, InstalledApp, PackageBackend
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.events import CancellationToken

APT_PACKAGE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9+.-]{1,127}\Z")
MAX_PACKAGES_PER_REQUEST = 100
MAX_PREVIEW_LENGTH = 128

APT_NONINTERACTIVE_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "NEEDRESTART_SUSPEND": "1",
}
ALLOWED_APT_OPERATIONS: frozenset[str] = frozenset(
    {"install", "remove", "purge", "autoremove"}
)


class AptBackendError(RuntimeError):
    """Base exception for APT backend errors."""


class AptUnavailableError(AptBackendError):
    """Raised when python3-apt is unavailable or the APT cache cannot be opened."""


class AptValidationError(AptBackendError, ValueError):
    """Raised when APT package names or operation parameters fail validation."""


class AptPackageNotFoundError(AptBackendError, KeyError):
    """Raised when a requested package is not installed in the APT cache."""


class AptEssentialPackageError(AptBackendError, ValueError):
    """Raised when an uninstall or purge would remove an essential system package."""


@dataclass(frozen=True, slots=True)
class AptOrphanPackage:
    """Auto-installed APT package no longer required by any installed package."""

    name: str
    version: str
    size_bytes: int
    summary: str = ""

    def to_clean_candidate(self) -> CleanCandidate:
        """Convert this orphan package into a Cleaner candidate for 3-stage cleanup."""
        return CleanCandidate(
            id=f"apt-orphan:{self.name}",
            category="apt-orphan",
            path=f"apt://{self.name}",
            size_bytes=self.size_bytes,
            impact_note=(
                f"Unused dependency ({self.version}) no longer required by any installed "
                "application. Safe to remove."
            ),
            requires_admin=True,
        )


@dataclass(frozen=True, slots=True)
class AptRemovalPlan:
    """In-memory dry-run simulation result for removing or purging APT packages."""

    requested_packages: tuple[str, ...]
    packages_to_remove: tuple[str, ...]
    purge: bool
    freed_bytes: int
    warnings: tuple[str, ...] = ()
    dry_run: bool = True


class AptCacheAdapter(Protocol):
    """Protocol abstracting python3-apt so unit tests run cleanly without system APT."""

    def is_available(self) -> bool:
        """Return True if the APT cache provider can be used in this environment."""

    def open_cache(self) -> Any:
        """Open and return an apt.Cache-compatible object."""


class PythonAptCacheAdapter:
    """Production adapter lazily binding to system `python3-apt` (`libapt-pkg`)."""

    def is_available(self) -> bool:
        """Return True when the `apt` module from `python3-apt` is importable."""
        return importlib.util.find_spec("apt") is not None

    def open_cache(self) -> Any:
        """Open the local APT cache via `python3-apt` without shelling out."""
        try:
            import apt  # type: ignore[import-not-found]
        except ImportError as exc:
            raise AptUnavailableError(
                "The 'python3-apt' system package is not available in this Python environment."
            ) from exc

        try:
            return apt.Cache()
        except (OSError, SystemError, RuntimeError) as exc:
            raise AptUnavailableError(f"Unable to open the APT package cache: {exc}") from exc


def _sanitize_preview(value: Any, *, max_len: int = MAX_PREVIEW_LENGTH) -> str:
    raw = value if isinstance(value, str) else repr(value)
    bounded = raw[: max_len + 1]
    cleaned = "".join(ch if ch.isprintable() and ch not in "\r\n\t\x00" else "?" for ch in bounded)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def validate_apt_package_name(name: Any) -> str:
    """Validate a Debian/Ubuntu package name against a strict allowlist regex."""
    if not isinstance(name, str) or not APT_PACKAGE_NAME_RE.match(name):
        raise AptValidationError(f"Invalid APT package name: {_sanitize_preview(name)!r}")
    return name


def _validate_package_names(
    package_names: Sequence[str],
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if isinstance(package_names, (str, bytes)) or not isinstance(package_names, Sequence):
        raise AptValidationError("Parameter 'package_names' must be a sequence of package names.")
    if len(package_names) > MAX_PACKAGES_PER_REQUEST:
        raise AptValidationError(
            f"Too many packages requested ({len(package_names)}). "
            f"Maximum allowed is {MAX_PACKAGES_PER_REQUEST}."
        )
    if not allow_empty and len(package_names) == 0:
        raise AptValidationError("At least one APT package name must be provided.")

    seen: set[str] = set()
    ordered: list[str] = []
    for raw_name in package_names:
        valid = validate_apt_package_name(raw_name)
        if valid not in seen:
            seen.add(valid)
            ordered.append(valid)
    return tuple(ordered)


def _extract_installed_size(version: Any) -> int:
    raw_size = getattr(version, "installed_size", 0)
    if isinstance(raw_size, int) and not isinstance(raw_size, bool):
        return max(0, raw_size)
    return 0


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"APT {operation} cancelled by user.")


def _close_cache(cache: Any, *, clear: bool = False) -> None:
    if clear:
        clear_fn = getattr(cache, "clear", None)
        if callable(clear_fn):
            clear_fn()
    close_fn = getattr(cache, "close", None)
    if callable(close_fn):
        close_fn()


def build_apt_get_command(
    operation: str,
    packages: Sequence[str] = (),
) -> tuple[list[str], dict[str, str]]:
    """Build a safe, non-interactive argv list and environment for daemon-side apt-get calls."""
    if not isinstance(operation, str) or operation not in ALLOWED_APT_OPERATIONS:
        allowed = ", ".join(sorted(ALLOWED_APT_OPERATIONS))
        raise AptValidationError(
            f"Invalid APT operation {_sanitize_preview(operation)!r}. Expected one of: {allowed}."
        )
    validated_pkgs = _validate_package_names(packages, allow_empty=(operation == "autoremove"))
    argv = ["/usr/bin/apt-get", "-y", operation]
    if validated_pkgs:
        argv.extend(["--", *validated_pkgs])
    return argv, dict(APT_NONINTERACTIVE_ENV)


class AptBackend(PackageBackend):
    """Async, cancellable APT package backend backed by python3-apt and the privileged daemon."""

    source_name = "apt"

    def __init__(
        self,
        *,
        adapter: AptCacheAdapter | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
    ) -> None:
        self._adapter: AptCacheAdapter = adapter or PythonAptCacheAdapter()
        self._daemon_client = daemon_client

    async def is_available(self) -> bool:
        """Return True when python3-apt is available in this Python environment."""
        return await asyncio.to_thread(self._adapter.is_available)

    def _list_installed_sync(
        self,
        *,
        manually_installed_only: bool,
        token: CancellationToken | None,
    ) -> list[InstalledApp]:
        _check_cancelled(token, "package listing")
        cache = self._adapter.open_cache()
        try:
            apps: list[InstalledApp] = []
            for pkg in cache:
                _check_cancelled(token, "package listing")
                if not getattr(pkg, "is_installed", False):
                    continue
                installed = getattr(pkg, "installed", None)
                if installed is None:
                    continue
                if manually_installed_only and bool(getattr(pkg, "is_auto_installed", False)):
                    continue
                apps.append(
                    InstalledApp(
                        id=str(pkg.name),
                        name=str(pkg.name),
                        source=self.source_name,
                        version=str(getattr(installed, "version", "")),
                        size_bytes=_extract_installed_size(installed),
                        summary=str(getattr(installed, "summary", "") or ""),
                    )
                )
            apps.sort(key=lambda item: item.id)
            return apps
        finally:
            _close_cache(cache)

    async def list_installed(
        self,
        *,
        manually_installed_only: bool = False,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """List installed APT packages with version, size in bytes, and summary."""
        _check_cancelled(token, "package listing")
        return await asyncio.to_thread(
            self._list_installed_sync,
            manually_installed_only=manually_installed_only,
            token=token,
        )

    def _get_package_size_sync(
        self,
        package_name: str,
        token: CancellationToken | None,
    ) -> int:
        _check_cancelled(token, "package size lookup")
        cache = self._adapter.open_cache()
        try:
            if package_name not in cache:
                raise AptPackageNotFoundError(f"APT package '{package_name}' was not found.")
            pkg = cache[package_name]
            installed = getattr(pkg, "installed", None)
            if not getattr(pkg, "is_installed", False) or installed is None:
                raise AptPackageNotFoundError(f"APT package '{package_name}' is not installed.")
            return _extract_installed_size(installed)
        finally:
            _close_cache(cache)

    async def get_package_size(
        self,
        package_name: str,
        *,
        token: CancellationToken | None = None,
    ) -> int:
        """Return the installed size in bytes of an installed APT package."""
        valid_name = validate_apt_package_name(package_name)
        _check_cancelled(token, "package size lookup")
        return await asyncio.to_thread(self._get_package_size_sync, valid_name, token)

    def _list_orphans_sync(self, token: CancellationToken | None) -> list[AptOrphanPackage]:
        _check_cancelled(token, "orphan scan")
        cache = self._adapter.open_cache()
        try:
            orphans: list[AptOrphanPackage] = []
            for pkg in cache:
                _check_cancelled(token, "orphan scan")
                if not getattr(pkg, "is_installed", False):
                    continue
                if not bool(getattr(pkg, "is_auto_removable", False)):
                    continue
                installed = getattr(pkg, "installed", None)
                if installed is None:
                    continue
                orphans.append(
                    AptOrphanPackage(
                        name=str(pkg.name),
                        version=str(getattr(installed, "version", "")),
                        size_bytes=_extract_installed_size(installed),
                        summary=str(getattr(installed, "summary", "") or ""),
                    )
                )
            orphans.sort(key=lambda item: (-item.size_bytes, item.name))
            return orphans
        finally:
            _close_cache(cache)

    async def list_orphans(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[AptOrphanPackage]:
        """Detect auto-installed orphan dependencies that are safe to autoremove."""
        _check_cancelled(token, "orphan scan")
        return await asyncio.to_thread(self._list_orphans_sync, token)

    def _plan_removal_sync(
        self,
        package_names: tuple[str, ...],
        *,
        purge: bool,
        token: CancellationToken | None,
    ) -> AptRemovalPlan:
        _check_cancelled(token, "removal simulation")
        cache = self._adapter.open_cache()
        try:
            target_pkgs: list[Any] = []
            for name in package_names:
                _check_cancelled(token, "removal simulation")
                if name not in cache:
                    raise AptPackageNotFoundError(f"APT package '{name}' was not found.")
                pkg = cache[name]
                if not getattr(pkg, "is_installed", False):
                    raise AptPackageNotFoundError(f"APT package '{name}' is not installed.")
                if bool(getattr(pkg, "essential", False)):
                    raise AptEssentialPackageError(
                        f"Cannot remove essential system package '{name}'."
                    )
                target_pkgs.append(pkg)

            for pkg in target_pkgs:
                _check_cancelled(token, "removal simulation")
                try:
                    pkg.mark_delete(auto_fix=True, purge=purge)
                except (RuntimeError, SystemError) as exc:
                    raise AptBackendError(
                        f"Unable to resolve removal dependencies for '{pkg.name}': {exc}"
                    ) from exc

            changes = list(cache.get_changes())
            to_remove = [pkg for pkg in changes if bool(getattr(pkg, "marked_delete", False))]
            if not to_remove:
                to_remove = target_pkgs

            essential_cascade = sorted(
                str(pkg.name) for pkg in to_remove if bool(getattr(pkg, "essential", False))
            )
            if essential_cascade:
                names = ", ".join(essential_cascade)
                raise AptEssentialPackageError(
                    f"Removal aborted because it would remove essential system package(s): {names}."
                )

            packages_to_remove = tuple(sorted({str(pkg.name) for pkg in to_remove}))
            freed_bytes = 0
            counted: set[str] = set()
            for pkg in to_remove:
                pkg_name = str(pkg.name)
                if pkg_name in counted:
                    continue
                counted.add(pkg_name)
                installed = getattr(pkg, "installed", None)
                if installed is not None:
                    freed_bytes += _extract_installed_size(installed)

            warnings: list[str] = []
            extra_packages = sorted(set(packages_to_remove) - set(package_names))
            if extra_packages:
                warnings.append(
                    f"Removing the selected package(s) will also remove {len(extra_packages)} "
                    f"dependent package(s): {', '.join(extra_packages)}."
                )
            if purge:
                warnings.append(
                    "Purge mode will also delete system-wide configuration files owned by "
                    "these packages."
                )

            return AptRemovalPlan(
                requested_packages=package_names,
                packages_to_remove=packages_to_remove,
                purge=purge,
                freed_bytes=freed_bytes,
                warnings=tuple(warnings),
                dry_run=True,
            )
        finally:
            _close_cache(cache, clear=True)

    async def plan_removal(
        self,
        package_names: Sequence[str],
        *,
        purge: bool = False,
        token: CancellationToken | None = None,
    ) -> AptRemovalPlan:
        """Simulate uninstall or purge in memory via python3-apt without modifying the system."""
        if not isinstance(purge, bool):
            raise AptValidationError("Parameter 'purge' must be a boolean.")
        validated_names = _validate_package_names(package_names)
        _check_cancelled(token, "removal simulation")
        return await asyncio.to_thread(
            self._plan_removal_sync,
            validated_names,
            purge=purge,
            token=token,
        )

    async def uninstall(
        self,
        package_names: Sequence[str],
        *,
        purge: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> AptRemovalPlan | DaemonResponse:
        """Preview (dry_run=True) or execute uninstall/purge via org.unikit.Daemon."""
        if not isinstance(dry_run, bool):
            raise AptValidationError("Parameter 'dry_run' must be a boolean.")

        plan = await self.plan_removal(package_names, purge=purge, token=token)
        if dry_run:
            return plan

        _check_cancelled(token, "uninstall")
        operation = "purge" if purge else "remove"
        if self._daemon_client is not None:
            return await self._daemon_client.manage_packages(
                operation,
                plan.requested_packages,
                dry_run=False,
                token=token,
            )

        async with PrivilegedDaemonClient() as client:
            return await client.manage_packages(
                operation,
                plan.requested_packages,
                dry_run=False,
                token=token,
            )
