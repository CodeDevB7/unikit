"""Lenovo laptop power & battery charging adapter (IdeaPad/Legion & ThinkPad — Task 5.4)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner
from unikit.backends.base import ChargingMode, PerformanceProfile, PowerVendorBackend
from unikit.core.events import CancellationToken

# Whitelisted sysfs paths — daemon MUST NEVER accept arbitrary paths from clients.
IDEAPAD_CONSERVATION_PATH = "/sys/bus/platform/drivers/ideapad_acpi/VPC2004:00/conservation_mode"
IDEAPAD_RAPID_CHARGE_PATH = "/sys/bus/platform/drivers/ideapad_acpi/VPC2004:00/rapid_charge"
PLATFORM_PROFILE_PATH = "/sys/firmware/acpi/platform_profile"
PLATFORM_PROFILE_CHOICES_PATH = "/sys/firmware/acpi/platform_profile_choices"
THINKPAD_START_THRESHOLD_PATH = "/sys/class/power_supply/BAT0/charge_control_start_threshold"
THINKPAD_END_THRESHOLD_PATH = "/sys/class/power_supply/BAT0/charge_control_end_threshold"


class PowerBackendError(RuntimeError):
    """Base exception for laptop power and battery backend errors."""


class PowerValidationError(PowerBackendError, ValueError):
    """Raised when power profile or battery threshold parameters fail validation."""


@dataclass(frozen=True, slots=True)
class ThinkPadThresholds:
    """Validated custom charge start/end thresholds for ThinkPad laptops."""

    start_percent: int
    end_percent: int


@dataclass(frozen=True, slots=True)
class BatteryTelemetry:
    """Read-only live battery telemetry parsed from UPower (zero raw sysfs writes)."""

    percentage: float | None = None
    state: str = "unknown"
    energy_rate_watts: float | None = None
    energy_wh: float | None = None
    energy_full_wh: float | None = None
    energy_full_design_wh: float | None = None
    health_percent: float | None = None
    charge_cycles: int | None = None
    model: str = ""


@dataclass(frozen=True, slots=True)
class PowerStatus:
    """Read-only snapshot of system performance profile and battery charging state."""

    vendor_family: str  # "ideapad" | "thinkpad" | "generic"
    battery_controls_supported: bool
    current_profile: PerformanceProfile | None
    available_profiles: tuple[PerformanceProfile, ...]
    current_charging_mode: ChargingMode | None
    supported_charging_modes: tuple[ChargingMode, ...]
    thinkpad_thresholds: ThinkPadThresholds | None = None
    battery_telemetry: BatteryTelemetry | None = None


def resolve_ideapad_sysfs_states(mode: ChargingMode) -> dict[str, int]:
    """Enforce mutual exclusivity between Conservation Mode and Rapid Charge (like Lenovo Vantage)."""
    if mode == ChargingMode.CONSERVATION:
        return {"conservation_mode": 1, "rapid_charge": 0}
    if mode == ChargingMode.RAPID:
        return {"conservation_mode": 0, "rapid_charge": 1}
    if mode == ChargingMode.NORMAL:
        return {"conservation_mode": 0, "rapid_charge": 0}
    raise ValueError(f"Unknown charging mode: {mode!r}")


def validate_thinkpad_thresholds(start_percent: int, end_percent: int) -> ThinkPadThresholds:
    """Validate ThinkPad start/end charge thresholds."""
    if (
        isinstance(start_percent, bool)
        or isinstance(end_percent, bool)
        or not isinstance(start_percent, int)
        or not isinstance(end_percent, int)
    ):
        raise PowerValidationError("Charge thresholds must be integers.")
    if not (0 <= start_percent < end_percent <= 100):
        raise PowerValidationError(
            "Charge thresholds must satisfy 0 <= start < end <= 100."
        )
    if end_percent - start_percent < 5:
        raise PowerValidationError(
            "End charge threshold must be at least 5% higher than start threshold."
        )
    return ThinkPadThresholds(start_percent=start_percent, end_percent=end_percent)


def render_systemd_persistence_unit(mode: ChargingMode) -> str:
    """Render a systemd oneshot unit restoring a Lenovo IdeaPad charging mode on boot."""
    states = resolve_ideapad_sysfs_states(mode)
    return (
        "[Unit]\n"
        "Description=UniKit Lenovo Battery Charging Mode Persistence\n"
        "After=multi-user.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart=/usr/bin/python3 -c \"from pathlib import Path; "
        f"c = Path('{IDEAPAD_CONSERVATION_PATH}'); "
        f"r = Path('{IDEAPAD_RAPID_CHARGE_PATH}'); "
        f"r.exists() and r.write_text('{states['rapid_charge']}\\n'); "
        f"c.exists() and c.write_text('{states['conservation_mode']}\\n')\"\n"
        "RemainAfterExit=yes\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _read_text_optional(path: Path) -> str | None:
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return None


def _parse_int_optional(raw: str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _parse_float_prefix(raw: str) -> float | None:
    token = raw.strip().split()[0].rstrip("%").replace(",", ".") if raw.strip() else ""
    if not token:
        return None
    try:
        return float(token)
    except ValueError:
        return None


def parse_upower_battery(stdout: str) -> BatteryTelemetry | None:
    """Parse `upower -i <battery_device>` output into read-only BatteryTelemetry."""
    fields: dict[str, str] = {}
    for line in stdout.splitlines():
        stripped = line.strip()
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k not in fields:
            fields[k] = v

    if not fields:
        return None
    if fields.get("present", "").lower() == "no":
        return None

    percentage = _parse_float_prefix(fields.get("percentage", ""))
    state = fields.get("state", "unknown").strip().lower() or "unknown"
    energy_rate = _parse_float_prefix(fields.get("energy-rate", ""))
    energy_wh = _parse_float_prefix(fields.get("energy", ""))
    energy_full = _parse_float_prefix(fields.get("energy-full", ""))
    energy_design = _parse_float_prefix(fields.get("energy-full-design", ""))
    health = _parse_float_prefix(fields.get("capacity", ""))
    if health is None and energy_full is not None and energy_design and energy_design > 0:
        health = round((energy_full / energy_design) * 100.0, 1)
    elif health is not None:
        health = round(health, 1)

    cycles_raw = _parse_int_optional(fields.get("charge-cycles"))
    cycles = cycles_raw if (cycles_raw is not None and cycles_raw >= 0) else None
    model = fields.get("model", "").strip()

    if percentage is None and state == "unknown" and health is None:
        return None
    return BatteryTelemetry(
        percentage=percentage,
        state=state,
        energy_rate_watts=round(energy_rate, 2) if energy_rate is not None else None,
        energy_wh=round(energy_wh, 2) if energy_wh is not None else None,
        energy_full_wh=round(energy_full, 2) if energy_full is not None else None,
        energy_full_design_wh=round(energy_design, 2) if energy_design is not None else None,
        health_percent=health,
        charge_cycles=cycles,
        model=model,
    )


def _parse_profile(raw: str | None) -> PerformanceProfile | None:
    if raw is None:
        return None
    cleaned = raw.strip().lower()
    if cleaned in {"power-saver", "quiet"}:
        return PerformanceProfile.LOW_POWER
    for profile in PerformanceProfile:
        if profile.value == cleaned:
            return profile
    return None


class LenovoPowerBackend(PowerVendorBackend):
    """Auto-detecting read-only adapter for Lenovo IdeaPad/Legion and ThinkPad sysfs controls."""

    vendor_name = "lenovo"

    def __init__(
        self,
        *,
        sysfs_root: Path = Path("/"),
        runner: CommandRunner | None = None,
    ) -> None:
        self._sysfs_root = sysfs_root
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()

    def _sysfs(self, whitelisted_path: str) -> Path:
        return self._sysfs_root / whitelisted_path.lstrip("/")

    def _detect_vendor_family(self) -> str:
        if self._sysfs(IDEAPAD_CONSERVATION_PATH).exists():
            return "ideapad"
        if (
            self._sysfs(THINKPAD_START_THRESHOLD_PATH).exists()
            and self._sysfs(THINKPAD_END_THRESHOLD_PATH).exists()
        ):
            return "thinkpad"
        return "generic"

    async def is_supported(self) -> bool:
        """Return True if supported Lenovo battery charging sysfs nodes exist."""
        return await asyncio.to_thread(lambda: self._detect_vendor_family() != "generic")

    async def get_supported_charging_modes(self) -> list[ChargingMode]:
        """Return charging modes exposed by the current laptop firmware."""

        def _detect() -> list[ChargingMode]:
            family = self._detect_vendor_family()
            if family == "ideapad":
                modes = [ChargingMode.NORMAL, ChargingMode.CONSERVATION]
                if self._sysfs(IDEAPAD_RAPID_CHARGE_PATH).exists():
                    modes.append(ChargingMode.RAPID)
                return modes
            if family == "thinkpad":
                return [ChargingMode.NORMAL, ChargingMode.CONSERVATION]
            return []

        return await asyncio.to_thread(_detect)

    async def read_status(self, *, token: CancellationToken | None = None) -> PowerStatus:
        """Read current thermal profile and Lenovo battery charging state safely."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Power status read cancelled by user.")

        def _read_sysfs() -> PowerStatus:
            family = self._detect_vendor_family()
            current_profile = _parse_profile(_read_text_optional(self._sysfs(PLATFORM_PROFILE_PATH)))
            raw_choices = _read_text_optional(self._sysfs(PLATFORM_PROFILE_CHOICES_PATH))
            available: list[PerformanceProfile] = []
            if raw_choices:
                for tok in raw_choices.split():
                    parsed = _parse_profile(tok)
                    if parsed is not None and parsed not in available:
                        available.append(parsed)

            current_mode: ChargingMode | None = None
            supported_modes: list[ChargingMode] = []
            thresholds: ThinkPadThresholds | None = None

            if family == "ideapad":
                supported_modes = [ChargingMode.NORMAL, ChargingMode.CONSERVATION]
                if self._sysfs(IDEAPAD_RAPID_CHARGE_PATH).exists():
                    supported_modes.append(ChargingMode.RAPID)
                cons = _parse_int_optional(_read_text_optional(self._sysfs(IDEAPAD_CONSERVATION_PATH)))
                rapid = _parse_int_optional(_read_text_optional(self._sysfs(IDEAPAD_RAPID_CHARGE_PATH)))
                if cons == 1:
                    current_mode = ChargingMode.CONSERVATION
                elif rapid == 1:
                    current_mode = ChargingMode.RAPID
                elif cons == 0:
                    current_mode = ChargingMode.NORMAL
            elif family == "thinkpad":
                supported_modes = [ChargingMode.NORMAL, ChargingMode.CONSERVATION]
                start = _parse_int_optional(
                    _read_text_optional(self._sysfs(THINKPAD_START_THRESHOLD_PATH))
                )
                end = _parse_int_optional(
                    _read_text_optional(self._sysfs(THINKPAD_END_THRESHOLD_PATH))
                )
                if start is not None and end is not None:
                    thresholds = ThinkPadThresholds(start_percent=start, end_percent=end)
                    current_mode = ChargingMode.CONSERVATION if end <= 80 else ChargingMode.NORMAL

            return PowerStatus(
                vendor_family=family,
                battery_controls_supported=(family != "generic"),
                current_profile=current_profile,
                available_profiles=tuple(available),
                current_charging_mode=current_mode,
                supported_charging_modes=tuple(supported_modes),
                thinkpad_thresholds=thresholds,
            )

        status = await asyncio.to_thread(_read_sysfs)
        if status.current_profile is None and self._runner.which("powerprofilesctl") is not None:
            res = await self._runner.run(["powerprofilesctl", "get"], token=token)
            if res.returncode == 0:
                fallback_profile = _parse_profile(res.stdout)
                detected_profiles: list[PerformanceProfile] = list(status.available_profiles)
                if not detected_profiles:
                    list_res = await self._runner.run(["powerprofilesctl", "list"], token=token)
                    if list_res.returncode == 0:
                        for line in list_res.stdout.splitlines():
                            stripped = line.lstrip("* ").strip()
                            if stripped.endswith(":"):
                                parsed_opt = _parse_profile(stripped[:-1])
                                if parsed_opt is not None and parsed_opt not in detected_profiles:
                                    detected_profiles.append(parsed_opt)
                if fallback_profile is not None:
                    status = PowerStatus(
                        vendor_family=status.vendor_family,
                        battery_controls_supported=status.battery_controls_supported,
                        current_profile=fallback_profile,
                        available_profiles=tuple(detected_profiles) or tuple(PerformanceProfile),
                        current_charging_mode=status.current_charging_mode,
                        supported_charging_modes=status.supported_charging_modes,
                        thinkpad_thresholds=status.thinkpad_thresholds,
                        battery_telemetry=status.battery_telemetry,
                    )

        telemetry = await self._read_upower_telemetry(token=token)
        if telemetry is not None:
            status = PowerStatus(
                vendor_family=status.vendor_family,
                battery_controls_supported=status.battery_controls_supported,
                current_profile=status.current_profile,
                available_profiles=status.available_profiles,
                current_charging_mode=status.current_charging_mode,
                supported_charging_modes=status.supported_charging_modes,
                thinkpad_thresholds=status.thinkpad_thresholds,
                battery_telemetry=telemetry,
            )
        return status

    async def _read_upower_telemetry(
        self, *, token: CancellationToken | None = None
    ) -> BatteryTelemetry | None:
        if self._runner.which("upower") is None:
            return None
        enum_res = await self._runner.run(["upower", "-e"], token=token, timeout_seconds=5.0)
        if enum_res.returncode != 0:
            return None
        bat_dev = next(
            (
                line.strip()
                for line in enum_res.stdout.splitlines()
                if "battery_" in line.lower() or "/bat" in line.lower()
            ),
            None,
        )
        if not bat_dev:
            return None
        info_res = await self._runner.run(
            ["upower", "-i", bat_dev], token=token, timeout_seconds=5.0
        )
        if info_res.returncode != 0:
            return None
        return parse_upower_battery(info_res.stdout)
