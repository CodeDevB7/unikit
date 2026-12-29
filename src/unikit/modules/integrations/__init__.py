"""Quick Integrations (Waydroid, ZeroTier, Proton VPN) & Global Private DNS (Tasks 5.6-5.8)."""

from unikit.modules.integrations.dns import DnsManager
from unikit.modules.integrations.virtmanager import (
    VM_LOW_SPACE_BYTES,
    VirtManagerController,
    VirtManagerError,
    VirtManagerStatus,
)
from unikit.modules.integrations.vpn import (
    ZEROTIER_ALLOWED_SETTINGS,
    ProtonVpnError,
    ProtonVpnManager,
    ProtonVpnStatus,
    ProtonVpnValidationError,
    ZeroTierError,
    ZeroTierManager,
    ZeroTierNetwork,
    ZeroTierValidationError,
    validate_zerotier_network_id,
)
from unikit.modules.integrations.waydroid import (
    ALLOWED_ARM_LAYERS,
    ALLOWED_SESSION_ACTIONS,
    ALLOWED_WAYDROID_VARIANTS,
    WaydroidError,
    WaydroidManager,
    WaydroidStatus,
    WaydroidValidationError,
    detect_cpu_vendor,
)

__all__ = [
    "ALLOWED_ARM_LAYERS",
    "ALLOWED_SESSION_ACTIONS",
    "ALLOWED_WAYDROID_VARIANTS",
    "VM_LOW_SPACE_BYTES",
    "ZEROTIER_ALLOWED_SETTINGS",
    "DnsManager",
    "ProtonVpnError",
    "ProtonVpnManager",
    "ProtonVpnStatus",
    "ProtonVpnValidationError",
    "VirtManagerController",
    "VirtManagerError",
    "VirtManagerStatus",
    "WaydroidError",
    "WaydroidManager",
    "WaydroidStatus",
    "WaydroidValidationError",
    "ZeroTierError",
    "ZeroTierManager",
    "ZeroTierNetwork",
    "ZeroTierValidationError",
    "detect_cpu_vendor",
    "validate_zerotier_network_id",
]
