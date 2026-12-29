"""Simplified Flatpak & Snap sandbox permission toggles (Task 5.5)."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import dataclass

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.flatpak import validate_flatpak_app_id
from unikit.backends.snap import validate_snap_name
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

_SNAP_INTERFACE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")


class SandboxError(RuntimeError):
    """Base exception for sandbox permission inspection and toggle errors."""


class SandboxValidationError(SandboxError, ValueError):
    """Raised when a sandbox source, app ID, or permission ID fails validation."""


@dataclass(frozen=True, slots=True)
class SandboxPermissionSpec:
    """Definition of a beginner-friendly Flatpak permission toggle."""

    id: str
    label: str
    description: str
    grant_flag: str
    revoke_flag: str
    section: str
    token: str


FLATPAK_PERMISSIONS: dict[str, SandboxPermissionSpec] = {
    "home-files": SandboxPermissionSpec(
        id="home-files",
        label="Home Folder Access",
        description="Allow reading and writing files inside your home directory.",
        grant_flag="--filesystem=home",
        revoke_flag="--nofilesystem=home",
        section="Context",
        token="home",
    ),
    "host-files": SandboxPermissionSpec(
        id="host-files",
        label="Full System Files Access",
        description="Allow broad access to files outside your home folder.",
        grant_flag="--filesystem=host",
        revoke_flag="--nofilesystem=host",
        section="Context",
        token="host",
    ),
    "network": SandboxPermissionSpec(
        id="network",
        label="Network Access",
        description="Allow this app to connect to the internet or local network.",
        grant_flag="--share=network",
        revoke_flag="--unshare=network",
        section="Context",
        token="network",
    ),
    "wayland": SandboxPermissionSpec(
        id="wayland",
        label="Wayland Display",
        description="Allow native rendering on Ubuntu GNOME Wayland.",
        grant_flag="--socket=wayland",
        revoke_flag="--nosocket=wayland",
        section="Context",
        token="wayland",
    ),
    "gpu": SandboxPermissionSpec(
        id="gpu",
        label="GPU Acceleration (DRI)",
        description="Allow access to graphics hardware for smooth video and 3D rendering.",
        grant_flag="--device=dri",
        revoke_flag="--nodevice=dri",
        section="Context",
        token="dri",
    ),
    "audio": SandboxPermissionSpec(
        id="audio",
        label="Audio Output (PulseAudio/PipeWire)",
        description="Allow this app to play or record sound.",
        grant_flag="--socket=pulseaudio",
        revoke_flag="--nosocket=pulseaudio",
        section="Context",
        token="pulseaudio",
    ),
}


@dataclass(frozen=True, slots=True)
class SandboxPermissionState:
    """Current enabled/disabled state for a single sandbox permission."""

    id: str
    label: str
    description: str
    enabled: bool
    source: str


def _validate_source(source: str) -> str:
    if source not in {"flatpak", "snap"}:
        raise SandboxValidationError(
            f"Unsupported sandbox source {sanitize_preview(source)!r}. Expected 'flatpak' or 'snap'."
        )
    return source


def _parse_flatpak_tokens(text: str) -> dict[str, set[str]]:
    values: dict[str, set[str]] = {"filesystems": set(), "shared": set(), "sockets": set(), "devices": set()}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if "=" not in line or line.startswith("["):
            continue
        key, raw_val = line.split("=", 1)
        bucket = key.strip()
        if bucket in values:
            for item in raw_val.split(";"):
                tok = item.strip()
                if tok:
                    values[bucket].add(tok)
    return values


class SandboxPermissionManager:
    """Inspects and toggles simplified Flatpak and Snap sandbox permissions."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        flatpak_binary: str = "flatpak",
        snap_binary: str = "snap",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._flatpak_binary = flatpak_binary
        self._snap_binary = snap_binary

    async def list_permissions(
        self,
        source: str,
        app_id: str,
        *,
        token: CancellationToken | None = None,
    ) -> list[SandboxPermissionState]:
        """List simplified sandbox permissions for a Flatpak or Snap application."""
        valid_source = _validate_source(source)
        if valid_source == "flatpak":
            valid_id = validate_flatpak_app_id(app_id)
            if self._runner.which(self._flatpak_binary) is None:
                raise SandboxError("Flatpak is not installed or not available on PATH.")
            info_res = await self._runner.run(
                [self._flatpak_binary, "info", "--show-permissions", "--", valid_id],
                token=token,
            )
            if info_res.returncode != 0:
                detail = info_res.stderr.strip() or f"exit code {info_res.returncode}"
                raise SandboxError(f"Failed to read Flatpak permissions for '{valid_id}': {detail}")
            override_res = await self._runner.run(
                [self._flatpak_binary, "override", "--user", "--show", "--", valid_id],
                token=token,
            )
            merged = _parse_flatpak_tokens(info_res.stdout)
            if override_res.returncode == 0 and override_res.stdout.strip():
                overrides = _parse_flatpak_tokens(override_res.stdout)
                for bucket, tokens in overrides.items():
                    for tok in tokens:
                        if tok.startswith("!"):
                            merged[bucket].discard(tok[1:])
                        else:
                            merged[bucket].add(tok)

            all_enabled = {
                "home-files": "home" in merged["filesystems"],
                "host-files": "host" in merged["filesystems"],
                "network": "network" in merged["shared"],
                "wayland": "wayland" in merged["sockets"],
                "gpu": "dri" in merged["devices"],
                "audio": "pulseaudio" in merged["sockets"],
            }
            return [
                SandboxPermissionState(
                    id=spec.id,
                    label=spec.label,
                    description=spec.description,
                    enabled=all_enabled[spec.id],
                    source="flatpak",
                )
                for spec in FLATPAK_PERMISSIONS.values()
            ]

        valid_snap = validate_snap_name(app_id)
        if self._runner.which(self._snap_binary) is None:
            raise SandboxError("Snap is not installed or not available on PATH.")
        snap_res = await self._runner.run([self._snap_binary, "connections", valid_snap], token=token)
        if snap_res.returncode != 0:
            detail = snap_res.stderr.strip() or f"exit code {snap_res.returncode}"
            raise SandboxError(f"Failed to read Snap connections for '{valid_snap}': {detail}")

        states: list[SandboxPermissionState] = []
        for line in snap_res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 3 or parts[0] == "Interface":
                continue
            iface, plug, slot = parts[0], parts[1], parts[2]
            if not _SNAP_INTERFACE_RE.match(iface):
                continue
            states.append(
                SandboxPermissionState(
                    id=iface,
                    label=iface.replace("-", " ").title(),
                    description=f"Snap interface plug '{plug}' connection status.",
                    enabled=(slot != "-"),
                    source="snap",
                )
            )
        return states

    def toggle_permission_job(
        self,
        source: str,
        app_id: str,
        permission_id: str,
        *,
        enabled: bool,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Toggle a Flatpak user override (or preview a Snap interface change) via Core."""
        valid_source = _validate_source(source)
        if not isinstance(enabled, bool):
            raise SandboxValidationError("Parameter 'enabled' must be a boolean.")
        if valid_source == "flatpak":
            valid_app = validate_flatpak_app_id(app_id)
            if permission_id not in FLATPAK_PERMISSIONS:
                allowed = ", ".join(sorted(FLATPAK_PERMISSIONS))
                raise SandboxValidationError(
                    f"Unknown Flatpak permission {sanitize_preview(permission_id)!r}. "
                    f"Expected one of: {allowed}."
                )
        else:
            valid_app = validate_snap_name(app_id)
            if not _SNAP_INTERFACE_RE.match(permission_id):
                raise SandboxValidationError(
                    f"Invalid Snap interface name: {sanitize_preview(permission_id)!r}"
                )

        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            verb = "grant" if enabled else "revoke"
            if valid_source == "flatpak":
                spec = FLATPAK_PERMISSIONS[permission_id]
                flag = spec.grant_flag if enabled else spec.revoke_flag
                if effective_dry_run:
                    yield ProgressEvent(
                        job_id=job_id,
                        message=f"Dry run: would {verb} '{spec.label}' for {valid_app} ({flag}).",
                        percent=95.0,
                        payload={
                            "source": "flatpak",
                            "app_id": valid_app,
                            "permission_id": permission_id,
                            "enabled": enabled,
                            "flag": flag,
                            "dry_run": True,
                        },
                    )
                    return

                if self._runner.which(self._flatpak_binary) is None:
                    raise SandboxError("Flatpak is not installed or not available on PATH.")
                res = await self._runner.run(
                    [self._flatpak_binary, "override", "--user", flag, "--", valid_app],
                    token=cancel_token,
                )
                if res.returncode != 0:
                    detail = res.stderr.strip() or f"exit code {res.returncode}"
                    raise SandboxError(f"Failed to update Flatpak permission: {detail}")
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Updated '{spec.label}' for {valid_app} ({'enabled' if enabled else 'disabled'}).",
                    percent=95.0,
                    payload={
                        "source": "flatpak",
                        "app_id": valid_app,
                        "permission_id": permission_id,
                        "enabled": enabled,
                        "flag": flag,
                        "dry_run": False,
                    },
                )
                return

            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: Snap interface '{permission_id}' would be "
                        f"{'connected' if enabled else 'disconnected'} for {valid_app}."
                    ),
                    percent=95.0,
                    payload={
                        "source": "snap",
                        "app_id": valid_app,
                        "permission_id": permission_id,
                        "enabled": enabled,
                        "dry_run": True,
                    },
                )
                return

            raise SandboxError(
                "Changing live Snap interface connections requires administrator authorization "
                "via the privileged daemon."
            )

        return self.engine.run_job(
            action="apps.sandbox_permission",
            target=f"{valid_source}:{valid_app}:{permission_id}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
