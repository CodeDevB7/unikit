"""Gaming setup module for Ubuntu (Steam, Lutris, Vulkan 32-bit, GameMode & MangoHud)."""

from unikit.modules.gaming.manager import (
    INSTALL_METHODS,
    LUTRIS_FLATPAK_ID,
    STEAM_DESKTOP_CANDIDATES,
    STEAM_FLATPAK_ID,
    STEAM_HYBRID_MODES,
    STEAM_NVIDIA_LAUNCH_OPTION,
    GamingError,
    GamingManager,
    GamingStatus,
    GamingValidationError,
    HybridGpuGamingStatus,
)

__all__ = [
    "INSTALL_METHODS",
    "LUTRIS_FLATPAK_ID",
    "STEAM_DESKTOP_CANDIDATES",
    "STEAM_FLATPAK_ID",
    "STEAM_HYBRID_MODES",
    "STEAM_NVIDIA_LAUNCH_OPTION",
    "GamingError",
    "GamingManager",
    "GamingStatus",
    "GamingValidationError",
    "HybridGpuGamingStatus",
]
