"""Mocked unit tests for the python3-apt backend (runs without system python3-apt)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from unittest.mock import AsyncMock, patch

import pytest

from unikit.backends.apt import (
    APT_NONINTERACTIVE_ENV,
    AptBackend,
    AptBackendError,
    AptEssentialPackageError,
    AptPackageNotFoundError,
    AptRemovalPlan,
    AptUnavailableError,
    AptValidationError,
    PythonAptCacheAdapter,
    build_apt_get_command,
)
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.events import CancellationToken


@dataclass
class _FakeVersion:
    version: str
    installed_size: int
    summary: str = ""


@dataclass
class _FakePackage:
    name: str
    is_installed: bool = True
    installed: _FakeVersion | None = None
    is_auto_installed: bool = False
    is_auto_removable: bool = False
    essential: bool = False
    reverse_deps: tuple[str, ...] = ()
    marked_delete: bool = False
    marked_purge: bool = False
    _cache: _FakeAptCache | None = field(default=None, repr=False)

    def mark_delete(self, *, auto_fix: bool = True, purge: bool = False) -> None:
        self.marked_delete = True
        self.marked_purge = purge
        if auto_fix and self._cache is not None:
            for dep_name in self.reverse_deps:
                if dep_name in self._cache:
                    dep_pkg = self._cache[dep_name]
                    if dep_pkg.is_installed and not dep_pkg.marked_delete:
                        dep_pkg.mark_delete(auto_fix=True, purge=purge)


class _FakeAptCache:
    """In-memory fake mimicking python3-apt's apt.Cache contract."""

    def __init__(self, packages: list[_FakePackage]) -> None:
        self._packages = {pkg.name: pkg for pkg in packages}
        for pkg in packages:
            pkg._cache = self
        self.cleared = False
        self.closed = False
        self.commit_called = False

    def __iter__(self):
        return iter(self._packages.values())

    def __contains__(self, name: str) -> bool:
        return name in self._packages

    def __getitem__(self, name: str) -> _FakePackage:
        return self._packages[name]

    def get_changes(self) -> list[_FakePackage]:
        return [pkg for pkg in self._packages.values() if pkg.marked_delete]

    def clear(self) -> None:
        self.cleared = True
        for pkg in self._packages.values():
            pkg.marked_delete = False
            pkg.marked_purge = False

    def close(self) -> None:
        self.closed = True

    def commit(self) -> None:
        self.commit_called = True
        raise AssertionError("AptBackend must never call cache.commit() in user-space!")


class _FakeAdapter:
    def __init__(self, cache: _FakeAptCache, *, available: bool = True) -> None:
        self.cache = cache
        self._available = available

    def is_available(self) -> bool:
        return self._available

    def open_cache(self) -> _FakeAptCache:
        if not self._available:
            raise AptUnavailableError("python3-apt unavailable")
        return self.cache


def _sample_cache() -> _FakeAptCache:
    return _FakeAptCache(
        [
            _FakePackage(
                name="vlc",
                is_installed=True,
                installed=_FakeVersion("3.0.21-1", 45_000_000, "Multimedia player"),
                is_auto_installed=False,
                reverse_deps=("vlc-plugin-qt",),
            ),
            _FakePackage(
                name="vlc-plugin-qt",
                is_installed=True,
                installed=_FakeVersion("3.0.21-1", 5_000_000, "Qt interface plugin for VLC"),
                is_auto_installed=True,
            ),
            _FakePackage(
                name="firefox",
                is_installed=True,
                installed=_FakeVersion("130.0-1", 250_000_000, "Web browser"),
                is_auto_installed=False,
            ),
            _FakePackage(
                name="libold-unused1",
                is_installed=True,
                installed=_FakeVersion("1.2.3-4", 12_000_000, "Legacy helper library"),
                is_auto_installed=True,
                is_auto_removable=True,
            ),
            _FakePackage(
                name="libtiny-orphan0",
                is_installed=True,
                installed=_FakeVersion("0.9-1", 2_000_000, "Small orphaned dependency"),
                is_auto_installed=True,
                is_auto_removable=True,
            ),
            _FakePackage(
                name="gimp",
                is_installed=False,
                installed=None,
            ),
            _FakePackage(
                name="dpkg",
                is_installed=True,
                installed=_FakeVersion("1.22.6", 8_000_000, "Debian package management system"),
                essential=True,
            ),
            _FakePackage(
                name="broken-meta",
                is_installed=True,
                installed=_FakeVersion("1.0", 1_000, "Meta package depending on dpkg"),
                reverse_deps=("dpkg",),
            ),
        ]
    )


def test_python_apt_adapter_graceful_fallback_when_unavailable() -> None:
    adapter = PythonAptCacheAdapter()

    with patch("unikit.backends.apt.importlib.util.find_spec", return_value=None):
        assert adapter.is_available() is False
        backend = AptBackend(adapter=adapter)
        assert asyncio.run(backend.is_available()) is False

    with (
        patch.dict("sys.modules", {"apt": None}),
        pytest.raises(AptUnavailableError, match="python3-apt"),
    ):
        adapter.open_cache()


def test_list_installed_returns_sorted_apps_with_sizes_and_manual_filter() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    all_apps = asyncio.run(backend.list_installed())
    assert [app.id for app in all_apps] == [
        "broken-meta",
        "dpkg",
        "firefox",
        "libold-unused1",
        "libtiny-orphan0",
        "vlc",
        "vlc-plugin-qt",
    ]
    assert all(app.source == "apt" for app in all_apps)
    vlc = next(app for app in all_apps if app.id == "vlc")
    assert vlc.version == "3.0.21-1"
    assert vlc.size_bytes == 45_000_000
    assert vlc.summary == "Multimedia player"
    assert cache.closed is True

    manual_apps = asyncio.run(backend.list_installed(manually_installed_only=True))
    assert [app.id for app in manual_apps] == ["broken-meta", "dpkg", "firefox", "vlc"]


def test_get_package_size_returns_bytes_and_handles_missing_or_invalid_name() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    assert asyncio.run(backend.get_package_size("firefox")) == 250_000_000

    with pytest.raises(AptPackageNotFoundError):
        asyncio.run(backend.get_package_size("gimp"))

    with pytest.raises(AptPackageNotFoundError):
        asyncio.run(backend.get_package_size("nonexistent-pkg"))

    with pytest.raises(AptValidationError):
        asyncio.run(backend.get_package_size("vlc; rm -rf /"))

    with pytest.raises(AptValidationError):
        asyncio.run(backend.get_package_size("vlc\n"))


def test_list_orphans_detects_auto_removable_and_converts_to_clean_candidate() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    orphans = asyncio.run(backend.list_orphans())
    assert [o.name for o in orphans] == ["libold-unused1", "libtiny-orphan0"]
    assert orphans[0].size_bytes == 12_000_000
    assert orphans[1].size_bytes == 2_000_000

    candidate = orphans[0].to_clean_candidate()
    assert candidate.id == "apt-orphan:libold-unused1"
    assert candidate.category == "apt-orphan"
    assert candidate.size_bytes == 12_000_000
    assert candidate.requires_admin is True
    assert "Safe to remove" in candidate.impact_note


def test_plan_removal_simulates_uninstall_and_purge_with_reverse_deps() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    plan = asyncio.run(backend.plan_removal(["vlc", "vlc"], purge=False))
    assert isinstance(plan, AptRemovalPlan)
    assert plan.requested_packages == ("vlc",)
    assert plan.packages_to_remove == ("vlc", "vlc-plugin-qt")
    assert plan.freed_bytes == 50_000_000
    assert plan.purge is False
    assert plan.dry_run is True
    assert any("vlc-plugin-qt" in w for w in plan.warnings)
    assert cache.cleared is True
    assert cache.closed is True
    assert cache.commit_called is False

    purge_plan = asyncio.run(backend.plan_removal(["firefox"], purge=True))
    assert purge_plan.purge is True
    assert purge_plan.packages_to_remove == ("firefox",)
    assert purge_plan.freed_bytes == 250_000_000
    assert any("configuration files" in w for w in purge_plan.warnings)
    assert cache.commit_called is False


def test_plan_removal_blocks_direct_and_cascading_essential_packages() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    with pytest.raises(AptEssentialPackageError, match="dpkg"):
        asyncio.run(backend.plan_removal(["dpkg"]))

    with pytest.raises(AptEssentialPackageError, match="dpkg"):
        asyncio.run(backend.plan_removal(["broken-meta"]))

    assert cache.cleared is True
    assert cache.closed is True


def test_plan_removal_rejects_invalid_empty_or_uninstalled_packages() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))

    with pytest.raises(AptValidationError):
        asyncio.run(backend.plan_removal([]))
    with pytest.raises(AptValidationError):
        asyncio.run(backend.plan_removal(["vlc; id"]))
    with pytest.raises(AptValidationError):
        asyncio.run(backend.plan_removal([f"pkg-{i}" for i in range(101)]))
    with pytest.raises(AptValidationError):
        asyncio.run(backend.plan_removal(["vlc"], purge="yes"))  # type: ignore[arg-type]
    with pytest.raises(AptPackageNotFoundError):
        asyncio.run(backend.plan_removal(["gimp"]))


def test_uninstall_dry_run_skips_daemon_and_real_mode_delegates_to_dbus_client() -> None:
    cache = _sample_cache()
    mock_client = AsyncMock(spec=PrivilegedDaemonClient)
    mock_client.manage_packages.return_value = DaemonResponse(
        ok=True,
        action="daemon.manage_packages",
        message="Removed package(s).",
        dry_run=False,
    )
    backend = AptBackend(adapter=_FakeAdapter(cache), daemon_client=mock_client)

    # Dry run returns AptRemovalPlan and never contacts D-Bus daemon.
    dry_result = asyncio.run(backend.uninstall(["vlc"], purge=False, dry_run=True))
    assert isinstance(dry_result, AptRemovalPlan)
    mock_client.manage_packages.assert_not_called()

    # Non-dry-run delegates strictly to PrivilegedDaemonClient.
    real_remove = asyncio.run(backend.uninstall(["vlc"], purge=False, dry_run=False))
    assert isinstance(real_remove, DaemonResponse)
    assert real_remove.ok is True
    mock_client.manage_packages.assert_awaited_once_with(
        "remove",
        ("vlc",),
        dry_run=False,
        token=None,
    )

    mock_client.manage_packages.reset_mock()
    asyncio.run(backend.uninstall(["firefox"], purge=True, dry_run=False))
    mock_client.manage_packages.assert_awaited_once_with(
        "purge",
        ("firefox",),
        dry_run=False,
        token=None,
    )


def test_apt_backend_honors_cancellation_token() -> None:
    cache = _sample_cache()
    backend = AptBackend(adapter=_FakeAdapter(cache))
    token = CancellationToken()
    token.cancel()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(backend.list_installed(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(backend.list_orphans(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(backend.plan_removal(["vlc"], token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(backend.get_package_size("vlc", token=token))

    # Mid-iteration cancellation also aborts cleanly and closes cache.
    mid_token = CancellationToken()

    class _CancellingCache(_FakeAptCache):
        def __iter__(self):
            for idx, pkg in enumerate(self._packages.values()):
                if idx == 1:
                    mid_token.cancel()
                yield pkg

    mid_cache = _CancellingCache(list(_sample_cache()._packages.values()))
    mid_backend = AptBackend(adapter=_FakeAdapter(mid_cache))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(mid_backend.list_installed(token=mid_token))
    assert mid_cache.closed is True


def test_plan_removal_wraps_resolver_errors_cleanly() -> None:
    bad_pkg = _FakePackage(
        name="broken-pkg",
        is_installed=True,
        installed=_FakeVersion("1.0", 1024),
    )

    def _boom(*, auto_fix: bool = True, purge: bool = False) -> None:
        raise SystemError("Broken packages held")

    bad_pkg.mark_delete = _boom  # type: ignore[method-assign]
    cache = _FakeAptCache([bad_pkg])
    backend = AptBackend(adapter=_FakeAdapter(cache))

    with pytest.raises(AptBackendError, match="Unable to resolve removal dependencies"):
        asyncio.run(backend.plan_removal(["broken-pkg"]))
    assert cache.cleared is True
    assert cache.closed is True


def test_build_apt_get_command_enforces_noninteractive_env_and_validation() -> None:
    argv, env = build_apt_get_command("purge", ["vlc", "firefox"])
    assert argv == ["/usr/bin/apt-get", "-y", "purge", "--", "vlc", "firefox"]
    assert env == APT_NONINTERACTIVE_ENV
    assert env["LC_ALL"] == "C"
    assert env["DEBIAN_FRONTEND"] == "noninteractive"

    auto_argv, auto_env = build_apt_get_command("autoremove")
    assert auto_argv == ["/usr/bin/apt-get", "-y", "autoremove"]
    assert auto_env == APT_NONINTERACTIVE_ENV

    with pytest.raises(AptValidationError):
        build_apt_get_command("shell-exec", ["vlc"])
    with pytest.raises(AptValidationError):
        build_apt_get_command("remove", [])
    with pytest.raises(AptValidationError):
        build_apt_get_command("remove", ["vlc; rm -rf /"])
