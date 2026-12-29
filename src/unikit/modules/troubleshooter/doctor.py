"""System Doctor read-only health checks and daemon-delegated Quick Fixes (Task 2.4)."""

from __future__ import annotations

import asyncio
import fcntl
import os
import shutil
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

ALLOWED_FIX_ACTIONS: frozenset[str] = frozenset(
    {
        "dpkg-configure",
        "apt-fix-broken",
        "flush-dns-cache",
        "wifi-reset",
        "audio-restart",
        "bluetooth-restart",
        "nvidia-sleep-enable",
        "waydroid-ufw",
        "protonvpn-killswitch-fix",
    }
)

_NVIDIA_SLEEP_UNITS: tuple[str, ...] = (
    "nvidia-suspend.service",
    "nvidia-hibernate.service",
    "nvidia-resume.service",
)

DEFAULT_APT_LOCK_PATHS: tuple[Path, ...] = (
    Path("/var/lib/dpkg/lock-frontend"),
    Path("/var/lib/apt/lists/lock"),
    Path("/var/cache/apt/archives/lock"),
)
DEFAULT_DISK_PATHS: tuple[Path, ...] = (Path("/"), Path("/boot"))
KNOWN_GPU_MODULES: tuple[str, ...] = ("nvidia", "nouveau", "i915", "xe", "amdgpu")

_ONE_GIB = 1024**3
_TWO_HUNDRED_MIB = 200 * 1024**2
_APT_LOCK_PERMISSION_MARKERS: tuple[str, ...] = (
    "permission denied",
    "could not open lock file",
    "unable to acquire the dpkg frontend lock",
    "unable to lock",
    "could not get lock",
    "are you root",
)
_APT_DEPENDENCY_ERROR_MARKERS: tuple[str, ...] = (
    "unmet dependencies",
    "broken packages",
)


class DoctorError(RuntimeError):
    """Base exception for System Doctor errors."""


class DoctorValidationError(DoctorError, ValueError):
    """Raised when an invalid quick-fix action is requested."""


class CheckSeverity(str, Enum):
    """Severity level reported for each diagnostic check."""

    OK = "ok"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class DiagnosticCheck:
    """Single read-only diagnostic check result."""

    id: str
    title: str
    severity: CheckSeverity
    summary: str
    fix_action: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this check result into a plain JSON-friendly dictionary."""
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "summary": self.summary,
            "fix_action": self.fix_action,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Aggregated System Doctor diagnostic report."""

    checks: tuple[DiagnosticCheck, ...]
    overall_status: CheckSeverity

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full diagnostic report into a JSON-friendly dictionary."""
        return {
            "overall_status": self.overall_status.value,
            "checks": [check.to_dict() for check in self.checks],
        }


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"System Doctor {operation} cancelled by user.")


def _is_apt_permission_or_lock_error(output: str) -> bool:
    """Return True when APT failed only due to lock or permission errors."""
    lowered = output.lower()
    if any(marker in lowered for marker in _APT_DEPENDENCY_ERROR_MARKERS):
        return False
    return any(marker in lowered for marker in _APT_LOCK_PERMISSION_MARKERS)


def _is_lock_held_in_proc_locks(
    path: Path,
    *,
    proc_locks_path: Path = Path("/proc/locks"),
) -> bool | None:
    """Inspect world-readable /proc/locks for active POSIX/FLOCK write locks on path.

    Works as a non-root user even when APT/dpkg lock files are mode 0640 root:root.
    Returns None if /proc/locks cannot be read so callers can fall back to flock().
    """
    try:
        st = path.stat()
    except OSError:
        return False
    try:
        raw = proc_locks_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    target_key = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    for line in raw.splitlines():
        fields = line.split()
        # Active held lock line: "<n>: <TYPE> <MODE> <ACCESS> <PID> <MAJ>:<MIN>:<INO> ..."
        # Skip blocked waiter lines whose second field is "->".
        if len(fields) < 6 or fields[1] == "->":
            continue
        if fields[3].upper() != "WRITE":
            continue
        dev_ino = fields[5].split(":")
        if len(dev_ino) != 3:
            continue
        try:
            key = (int(dev_ino[0], 16), int(dev_ino[1], 16), int(dev_ino[2], 10))
        except ValueError:
            continue
        if key == target_key:
            return True
    return False


def _default_is_lock_held(path: Path) -> bool:
    """Read-only non-blocking check whether a lock file is currently held by another process."""
    if not path.exists():
        return False
    proc_result = _is_lock_held_in_proc_locks(path)
    if proc_result is not None:
        return proc_result
    fd: int | None = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    else:
        return False
    finally:
        if fd is not None:
            os.close(fd)


class SystemDoctor:
    """Runs read-only system health checks and delegates approved Quick Fixes to the daemon."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        lock_paths: Sequence[Path] = DEFAULT_APT_LOCK_PATHS,
        disk_paths: Sequence[Path] = DEFAULT_DISK_PATHS,
        sys_modules_dir: Path = Path("/sys/module"),
        lock_checker: Callable[[Path], bool] | None = None,
        disk_usage_fn: Callable[[Path], Any] | None = None,
        efi_microsoft_path: Path = Path("/boot/efi/EFI/Microsoft"),
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._lock_paths = tuple(lock_paths)
        self._disk_paths = tuple(disk_paths)
        self._sys_modules_dir = sys_modules_dir
        self._lock_checker = lock_checker or _default_is_lock_held
        self._disk_usage_fn = disk_usage_fn or shutil.disk_usage
        self._efi_microsoft_path = efi_microsoft_path

    async def _check_dpkg_apt_health(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "dpkg/apt health check")
        has_dpkg = self._runner.which("dpkg") is not None
        has_apt_get = self._runner.which("apt-get") is not None
        if not has_dpkg and not has_apt_get:
            return DiagnosticCheck(
                id="dpkg-apt-health",
                title="Package Manager Health (dpkg/APT)",
                severity=CheckSeverity.WARNING,
                summary="dpkg and apt-get were not found on PATH.",
            )

        if has_dpkg:
            dpkg_res = await self._runner.run(["dpkg", "--audit"], token=token)
            if dpkg_res.returncode != 0 or dpkg_res.stdout.strip():
                return DiagnosticCheck(
                    id="dpkg-apt-health",
                    title="Package Manager Health (dpkg/APT)",
                    severity=CheckSeverity.ERROR,
                    summary="Some packages are only partially configured or broken.",
                    fix_action="dpkg-configure",
                    details={"dpkg_audit": dpkg_res.stdout.strip() or dpkg_res.stderr.strip()},
                )

        if has_apt_get:
            apt_res = await self._runner.run(["apt-get", "-s", "check"], token=token)
            if apt_res.returncode != 0:
                combined = f"{apt_res.stderr}\n{apt_res.stdout}"
                detail = apt_res.stderr.strip() or apt_res.stdout.strip()
                if _is_apt_permission_or_lock_error(combined):
                    return DiagnosticCheck(
                        id="dpkg-apt-health",
                        title="Package Manager Health (dpkg/APT)",
                        severity=CheckSeverity.WARNING,
                        summary=(
                            "APT dependency simulation could not run due to lock or "
                            "permission restrictions."
                        ),
                        fix_action=None,
                        details={"apt_check": detail},
                    )
                return DiagnosticCheck(
                    id="dpkg-apt-health",
                    title="Package Manager Health (dpkg/APT)",
                    severity=CheckSeverity.ERROR,
                    summary="APT detected broken or unmet package dependencies.",
                    fix_action="apt-fix-broken",
                    details={"apt_check": detail},
                )

        return DiagnosticCheck(
            id="dpkg-apt-health",
            title="Package Manager Health (dpkg/APT)",
            severity=CheckSeverity.OK,
            summary="No broken packages or interrupted installations detected.",
        )

    async def _check_apt_locks(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "APT lock check")

        def _scan_locks() -> list[str]:
            held: list[str] = []
            for path in self._lock_paths:
                _check_cancelled(token, "APT lock check")
                if self._lock_checker(path):
                    held.append(str(path))
            return held

        held_locks = await asyncio.to_thread(_scan_locks)
        if held_locks:
            return DiagnosticCheck(
                id="apt-lock-files",
                title="Package Manager Lock Files",
                severity=CheckSeverity.WARNING,
                summary=(
                    "Another package manager appears to be running and holding "
                    f"{len(held_locks)} lock file(s)."
                ),
                details={"held_locks": held_locks},
            )
        return DiagnosticCheck(
            id="apt-lock-files",
            title="Package Manager Lock Files",
            severity=CheckSeverity.OK,
            summary="All APT/dpkg lock files are free.",
        )

    async def _check_disk_space(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "disk space check")

        def _inspect() -> tuple[CheckSeverity, list[str], dict[str, dict[str, int]]]:
            seen_devs: set[int] = set()
            issues: list[str] = []
            usage_map: dict[str, dict[str, int]] = {}
            worst = CheckSeverity.OK

            for path in self._disk_paths:
                _check_cancelled(token, "disk space check")
                if not path.exists():
                    continue
                if self._disk_usage_fn is shutil.disk_usage:
                    try:
                        dev_id = path.stat().st_dev
                    except OSError:
                        continue
                    if dev_id in seen_devs:
                        continue
                    seen_devs.add(dev_id)

                try:
                    usage = self._disk_usage_fn(path)
                except OSError:
                    continue

                total = int(usage.total)
                free = int(usage.free)
                if total <= 0:
                    continue
                free_pct = round((free / total) * 100.0, 1)
                usage_map[str(path)] = {
                    "total_bytes": total,
                    "free_bytes": free,
                    "free_percent": int(free_pct),
                }

                low_abs = (path == Path("/") and free < _ONE_GIB) or (
                    path == Path("/boot") and free < _TWO_HUNDRED_MIB
                )
                if free_pct < 10.0 or low_abs:
                    worst = CheckSeverity.ERROR
                    issues.append(f"{path} is critically low ({free_pct}% free)")
                elif free_pct < 20.0:
                    if worst == CheckSeverity.OK:
                        worst = CheckSeverity.WARNING
                    issues.append(f"{path} is running low ({free_pct}% free)")

            return worst, issues, usage_map

        severity, issues, usage_map = await asyncio.to_thread(_inspect)
        if issues:
            summary = "; ".join(issues) + "."
        else:
            summary = "Sufficient free disk space is available on checked partitions."
        return DiagnosticCheck(
            id="disk-space",
            title="Disk Space (/ and /boot)",
            severity=severity,
            summary=summary,
            details={"partitions": usage_map},
        )

    async def _check_gpu_driver(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "GPU driver check")
        gpus: list[str] = []
        if self._runner.which("lspci") is not None:
            result = await self._runner.run(["lspci"], token=token)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    lowered = line.lower()
                    if any(tag in lowered for tag in ("vga compatible", "3d controller", "display controller")):
                        gpus.append(line.strip())

        def _detect_modules() -> list[str]:
            if not self._sys_modules_dir.is_dir():
                return []
            return [mod for mod in KNOWN_GPU_MODULES if (self._sys_modules_dir / mod).exists()]

        active_modules = await asyncio.to_thread(_detect_modules)
        details: dict[str, Any] = {"gpus": gpus, "active_modules": active_modules}

        if not gpus and self._runner.which("lspci") is None:
            return DiagnosticCheck(
                id="gpu-driver",
                title="GPU Hardware & Kernel Driver",
                severity=CheckSeverity.WARNING,
                summary="Could not inspect GPUs because 'lspci' is not installed.",
                details=details,
            )

        if gpus and not active_modules:
            return DiagnosticCheck(
                id="gpu-driver",
                title="GPU Hardware & Kernel Driver",
                severity=CheckSeverity.WARNING,
                summary="GPU detected, but no standard kernel graphics driver module appears loaded.",
                details=details,
            )

        module_label = ", ".join(active_modules) if active_modules else "none detected"
        return DiagnosticCheck(
            id="gpu-driver",
            title="GPU Hardware & Kernel Driver",
            severity=CheckSeverity.OK,
            summary=f"Detected {len(gpus)} GPU(s); loaded driver module(s): {module_label}.",
            details=details,
        )

    async def _check_vaapi_status(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "VA-API check")
        if self._runner.which("vainfo") is None:
            return DiagnosticCheck(
                id="vaapi-status",
                title="Hardware Video Acceleration (VA-API)",
                severity=CheckSeverity.WARNING,
                summary=(
                    "'vainfo' is not installed; install it to verify hardware video acceleration."
                ),
            )

        result = await self._runner.run(["vainfo"], token=token)
        profile_lines = [
            line.strip() for line in result.stdout.splitlines() if "VAProfile" in line
        ]
        if result.returncode == 0 and profile_lines:
            return DiagnosticCheck(
                id="vaapi-status",
                title="Hardware Video Acceleration (VA-API)",
                severity=CheckSeverity.OK,
                summary=f"VA-API is active with {len(profile_lines)} supported video profile(s).",
                details={"profile_count": len(profile_lines)},
            )

        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        return DiagnosticCheck(
            id="vaapi-status",
            title="Hardware Video Acceleration (VA-API)",
            severity=CheckSeverity.WARNING,
            summary="VA-API hardware acceleration could not be confirmed.",
            details={"output": sanitize_preview(detail, max_len=240)},
        )

    async def _check_wifi_adapter(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "Wi-Fi adapter check")
        wifi_devices: list[dict[str, str]] = []
        if self._runner.which("lspci") is not None:
            res = await self._runner.run(["lspci", "-D", "-nnk"], token=token, timeout_seconds=10.0)
            if res.returncode == 0:
                current: dict[str, str] | None = None
                for line in res.stdout.splitlines():
                    if not line.startswith(("\t", " ")):
                        low = line.lower()
                        if (
                            "network controller" in low
                            or "wireless" in low
                            or "wi-fi" in low
                            or "wifi" in low
                        ):
                            desc = line.split(":", 3)[-1].strip() if ":" in line else line.strip()
                            current = {"model": desc, "driver": "", "modules": ""}
                            wifi_devices.append(current)
                        else:
                            current = None
                    elif current is not None:
                        st = line.strip()
                        st_low = st.lower()
                        if st_low.startswith("kernel driver in use:"):
                            current["driver"] = st.split(":", 1)[1].strip()
                        elif st_low.startswith("kernel modules:"):
                            current["modules"] = st.split(":", 1)[1].strip()

        soft_blocked = False
        hard_blocked = False
        if self._runner.which("rfkill") is not None:
            rf_res = await self._runner.run(["rfkill", "list"], token=token, timeout_seconds=5.0)
            if rf_res.returncode == 0:
                in_wlan = False
                for line in rf_res.stdout.splitlines():
                    if not line.startswith(("\t", " ")):
                        in_wlan = "wireless lan" in line.lower() or "wlan" in line.lower()
                    elif in_wlan:
                        st_low = line.strip().lower()
                        if st_low.startswith("soft blocked:") and "yes" in st_low:
                            soft_blocked = True
                        if st_low.startswith("hard blocked:") and "yes" in st_low:
                            hard_blocked = True

        details: dict[str, Any] = {
            "wifi_devices": wifi_devices,
            "soft_blocked": soft_blocked,
            "hard_blocked": hard_blocked,
        }
        if not wifi_devices:
            return DiagnosticCheck(
                id="wifi-adapter",
                title="Wi-Fi Adapter & Dual-Boot Health",
                severity=CheckSeverity.OK,
                summary="No PCI Wi-Fi adapter detected (wired Ethernet or virtual network).",
                details=details,
            )

        missing_driver = [d for d in wifi_devices if not d["driver"]]
        if missing_driver:
            model = missing_driver[0]["model"]
            return DiagnosticCheck(
                id="wifi-adapter",
                title="Wi-Fi Adapter & Dual-Boot Health",
                severity=CheckSeverity.ERROR,
                summary=(
                    f"Wi-Fi adapter detected ({model}) with no active driver — common after "
                    "Windows Fast Startup. Run Wi-Fi Reset or reboot."
                ),
                fix_action="wifi-reset",
                details=details,
            )

        if hard_blocked:
            return DiagnosticCheck(
                id="wifi-adapter",
                title="Wi-Fi Adapter & Dual-Boot Health",
                severity=CheckSeverity.WARNING,
                summary="Wi-Fi is hardware-blocked by a physical switch or Fn airplane key.",
                details=details,
            )

        if soft_blocked:
            return DiagnosticCheck(
                id="wifi-adapter",
                title="Wi-Fi Adapter & Dual-Boot Health",
                severity=CheckSeverity.WARNING,
                summary="Wi-Fi is soft-blocked (rfkill). Run Wi-Fi Reset to unblock.",
                fix_action="wifi-reset",
                details=details,
            )

        primary = wifi_devices[0]
        return DiagnosticCheck(
            id="wifi-adapter",
            title="Wi-Fi Adapter & Dual-Boot Health",
            severity=CheckSeverity.OK,
            summary=(
                f"Wi-Fi active ({primary['model']}, driver: {primary['driver']}, "
                "rfkill unblocked)."
            ),
            details=details,
        )

    async def _check_nvidia_sleep(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "NVIDIA sleep check")
        nvidia_loaded = await asyncio.to_thread(
            lambda: (self._sys_modules_dir / "nvidia").exists()
        )
        if not nvidia_loaded:
            return DiagnosticCheck(
                id="nvidia-sleep",
                title="NVIDIA Sleep / Resume Services",
                severity=CheckSeverity.OK,
                summary="Not applicable (proprietary NVIDIA kernel driver is not active).",
                details={"nvidia_loaded": False},
            )

        if self._runner.which("systemctl") is None:
            return DiagnosticCheck(
                id="nvidia-sleep",
                title="NVIDIA Sleep / Resume Services",
                severity=CheckSeverity.OK,
                summary="NVIDIA driver is active ('systemctl' unavailable to inspect sleep units).",
                details={"nvidia_loaded": True},
            )

        disabled_units: list[str] = []
        unit_states: dict[str, str] = {}
        for unit in _NVIDIA_SLEEP_UNITS:
            res = await self._runner.run(
                ["systemctl", "is-enabled", unit],
                token=token,
                timeout_seconds=5.0,
            )
            state = (res.stdout.strip() or res.stderr.strip() or "unknown").splitlines()[0]
            unit_states[unit] = state
            if state.lower() in {"disabled", "masked", "indirect"}:
                disabled_units.append(unit)

        details = {"nvidia_loaded": True, "unit_states": unit_states}
        if disabled_units:
            return DiagnosticCheck(
                id="nvidia-sleep",
                title="NVIDIA Sleep / Resume Services",
                severity=CheckSeverity.WARNING,
                summary=(
                    f"NVIDIA sleep service(s) disabled: {', '.join(disabled_units)}. "
                    "Enable them to help prevent black screens after suspend/resume."
                ),
                fix_action="nvidia-sleep-enable",
                details=details,
            )

        return DiagnosticCheck(
            id="nvidia-sleep",
            title="NVIDIA Sleep / Resume Services",
            severity=CheckSeverity.OK,
            summary="NVIDIA suspend, hibernate, and resume systemd services are enabled.",
            details=details,
        )

    async def _check_dual_boot_clock(self, token: CancellationToken | None) -> DiagnosticCheck:
        _check_cancelled(token, "dual-boot clock check")
        rtc_local: bool | None = None
        ntp_active: bool | None = None
        if self._runner.which("timedatectl") is not None:
            res = await self._runner.run(
                ["timedatectl", "status"], token=token, timeout_seconds=5.0
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    low = line.strip().lower()
                    if low.startswith("rtc in local tz:"):
                        rtc_local = "yes" in low
                    elif low.startswith("ntp service:"):
                        ntp_active = "active" in low

        def _has_windows_efi() -> bool:
            try:
                return self._efi_microsoft_path.is_dir()
            except OSError:
                return False

        windows_detected = await asyncio.to_thread(_has_windows_efi)
        details: dict[str, Any] = {
            "rtc_in_local_tz": rtc_local,
            "ntp_active": ntp_active,
            "windows_efi_detected": windows_detected,
        }

        if rtc_local is True:
            return DiagnosticCheck(
                id="dual-boot-clock",
                title="System Clock & Dual-Boot Sync",
                severity=CheckSeverity.OK,
                summary=(
                    "Hardware clock (RTC) uses local time (Windows dual-boot compatible; "
                    "note Linux prefers UTC + Windows RealTimeIsUniversal=1)."
                ),
                details=details,
            )

        if windows_detected and rtc_local is False:
            return DiagnosticCheck(
                id="dual-boot-clock",
                title="System Clock & Dual-Boot Sync",
                severity=CheckSeverity.WARNING,
                summary=(
                    "Windows Boot Manager detected while Linux RTC uses UTC. If Windows clock "
                    "shifts after Linux boots, set RealTimeIsUniversal=1 in Windows Registry "
                    "and disable Windows Fast Startup."
                ),
                details=details,
            )

        ntp_note = (
            "NTP active"
            if ntp_active is True
            else ("NTP inactive" if ntp_active is False else "NTP status unknown")
        )
        return DiagnosticCheck(
            id="dual-boot-clock",
            title="System Clock & Dual-Boot Sync",
            severity=CheckSeverity.OK,
            summary=(
                f"System clock uses standard UTC ({ntp_note}). "
                "Dual-boot tip: disable Windows Fast Startup and set RealTimeIsUniversal=1 "
                "if Windows time shifts."
            ),
            details=details,
        )

    async def run_checks(self, *, token: CancellationToken | None = None) -> DoctorReport:
        """Run all read-only System Doctor health checks."""
        _check_cancelled(token, "health checks")
        checks = (
            await self._check_dpkg_apt_health(token),
            await self._check_apt_locks(token),
            await self._check_disk_space(token),
            await self._check_gpu_driver(token),
            await self._check_vaapi_status(token),
            await self._check_wifi_adapter(token),
            await self._check_nvidia_sleep(token),
            await self._check_dual_boot_clock(token),
        )
        severities = {check.severity for check in checks}
        if CheckSeverity.ERROR in severities:
            overall = CheckSeverity.ERROR
        elif CheckSeverity.WARNING in severities:
            overall = CheckSeverity.WARNING
        else:
            overall = CheckSeverity.OK
        return DoctorReport(checks=checks, overall_status=overall)

    def run_checks_job(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Run System Doctor checks through UniKitEngine emitting ProgressEvent records."""

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            report = await self.run_checks(token=cancel_token)
            yield ProgressEvent(
                job_id=job_id,
                message=f"System health check finished ({report.overall_status.value}).",
                percent=95.0,
                payload=report.to_dict(),
            )

        return self.engine.run_job(
            action="doctor.check",
            target="system",
            worker=worker,
            dry_run=True,
            token=token,
        )

    def apply_fix_job(
        self,
        fix_action: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Apply a whitelisted Quick Fix via org.unikit.Daemon with dry-run & audit log."""
        if not isinstance(fix_action, str) or fix_action not in ALLOWED_FIX_ACTIONS:
            allowed = ", ".join(sorted(ALLOWED_FIX_ACTIONS))
            raise DoctorValidationError(
                f"Invalid repair action {sanitize_preview(fix_action)!r}. "
                f"Expected one of: {allowed}."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: repair action '{fix_action}' validated; no changes made.",
                    percent=90.0,
                    payload={"fix_action": fix_action, "dry_run": True},
                )
                return

            _check_cancelled(cancel_token, "quick fix")
            if fix_action == "audio-restart":
                systemctl_bin = self._runner.which("systemctl")
                if systemctl_bin is None:
                    yield ProgressEvent(
                        job_id=job_id,
                        message="'systemctl' is not available to restart PipeWire/WirePlumber.",
                        percent=95.0,
                        payload={"fix_action": fix_action, "ok": False, "dry_run": False},
                    )
                    return
                yield ProgressEvent(
                    job_id=job_id,
                    message="Restarting user audio services (PipeWire & WirePlumber)...",
                    percent=None,
                )
                audio_res = await self._runner.run(
                    [systemctl_bin, "--user", "restart", "pipewire", "wireplumber"],
                    token=cancel_token,
                    timeout_seconds=20.0,
                )
                ok = audio_res.returncode == 0
                detail = (
                    audio_res.stderr.strip()
                    or audio_res.stdout.strip()
                    or f"exit code {audio_res.returncode}"
                )
                msg = (
                    "Restarted PipeWire & WirePlumber audio services (no admin password needed)."
                    if ok
                    else f"Failed to restart PipeWire/WirePlumber: {sanitize_preview(detail)}"
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "fix_action": fix_action,
                        "ok": ok,
                        "dry_run": False,
                        "details": {"returncode": audio_res.returncode},
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=f"Running system repair '{fix_action}' (awaiting PolicyKit)...",
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    fix_action,
                    dry_run=False,
                    token=cancel_token,
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        fix_action,
                        dry_run=False,
                        token=cancel_token,
                    )

            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "fix_action": fix_action,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="doctor.fix",
            target=fix_action,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
