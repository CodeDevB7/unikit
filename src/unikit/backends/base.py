"""Abstract backend contracts so UniKit Core remains distro- and vendor-agnostic."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum


@dataclass(slots=True)
class InstalledApp:
    id: str
    name: str
    source: str  # "apt" | "flatpak" | "snap" | "appimage"
    version: str
    size_bytes: int = 0
    summary: str = ""


@dataclass(slots=True)
class CleanCandidate:
    id: str
    category: str
    path: str
    size_bytes: int
    impact_note: str
    requires_admin: bool = False


class ChargingMode(str, Enum):
    NORMAL = "normal"
    CONSERVATION = "conservation"  # ~60% limit for plugged-in longevity
    RAPID = "rapid"                # Fast charging


class PerformanceProfile(str, Enum):
    LOW_POWER = "low-power"
    BALANCED = "balanced"
    PERFORMANCE = "performance"


class NvidiaDriverFlavor(str, Enum):
    NOUVEAU = "nouveau"
    NVIDIA_OPEN = "nvidia-open"                # Official default for GTX 16 / RTX 20-50
    NVIDIA_PROPRIETARY = "nvidia-proprietary"  # Legacy GPUs (Maxwell / Pascal)


class PackageBackend(ABC):
    source_name: str

    @abstractmethod
    async def is_available(self) -> bool:
        """Return True if this package manager is available on the host."""

    @abstractmethod
    async def list_installed(self) -> list[InstalledApp]:
        """List installed applications from this backend."""


class CleanerBackend(ABC):
    @abstractmethod
    async def scan(self) -> list[CleanCandidate]:
        """Scan for cleanable items without modifying anything."""


class PowerVendorBackend(ABC):
    vendor_name: str

    @abstractmethod
    async def is_supported(self) -> bool:
        """Return True if this laptop vendor hardware control is present."""

    @abstractmethod
    async def get_supported_charging_modes(self) -> list[ChargingMode]:
        """Return charging modes exposed by the current kernel/firmware."""
