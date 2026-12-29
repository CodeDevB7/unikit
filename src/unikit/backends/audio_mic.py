"""User-space PipeWire WebRTC Clean Mic DSP backend (phase-inversion, DC offset, AEC, NS, AGC).

Operates strictly in user-space (~/.config/pipewire/pipewire.conf.d/) with zero root
privileges, zero /sys/ writes, and Trash-first revert via `gio trash --`.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.events import CancellationToken

CLEAN_MIC_NODE_NAME = "clean_mic_source"
CLEAN_MIC_CONF_FILENAME = "10-unikit-clean-mic.conf"
LEGACY_CLEAN_MIC_CONF_FILENAME = "10-clean-mic.conf"

ALLOWED_MIC_CHANNELS: frozenset[str] = frozenset({"fl", "fr", "auto"})
DEFAULT_HW_GAIN_PERCENT = 28
DEFAULT_RESTORE_HW_GAIN_PERCENT = 50

_ALSA_SOURCE_NAME_RE = re.compile(r"\Aalsa_input\.[A-Za-z0-9._:-]{2,160}\Z")
_TARGET_OBJ_RE = re.compile(r'target\.object\s*=\s*"([^"]+)"')
_POSITION_RE = re.compile(r"audio\.position\s*=\s*\[\s*([A-Za-z]+)\s*\]")
_PREV_GAIN_RE = re.compile(r"^#\s*unikit\.prev_hw_gain\s*=\s*(\d{1,3})\s*$", re.MULTILINE)
_PACTL_VOL_PCT_RE = re.compile(r"/\s*(\d{1,3})%\s*/")


class AudioMicError(RuntimeError):
    """Base exception for PipeWire Clean Mic DSP errors."""


class AudioMicValidationError(AudioMicError, ValueError):
    """Raised when microphone source, channel mode, or gain arguments fail validation."""


@dataclass(frozen=True, slots=True)
class MicSourceInfo:
    """Single ALSA hardware microphone source reported by `pactl list short sources`."""

    name: str
    format_spec: str
    state: str


@dataclass(frozen=True, slots=True)
class CleanMicStatus:
    """Read-only status snapshot for PipeWire WebRTC Clean Mic DSP."""

    pactl_available: bool
    config_present: bool
    config_path: Path | None
    node_active: bool
    is_default_source: bool
    active: bool
    configured_target: str
    configured_channel: str
    available_sources: tuple[MicSourceInfo, ...]
    recommended_source: str | None
    default_source: str
    summary: str


def validate_alsa_source_name(source_name: str) -> str:
    """Validate an ALSA PipeWire input source name strictly before rendering SPA-JSON."""
    if not isinstance(source_name, str) or not _ALSA_SOURCE_NAME_RE.match(source_name):
        raise AudioMicValidationError(
            f"Invalid ALSA microphone source name: {sanitize_preview(source_name)!r}. "
            "Expected an 'alsa_input.*' PipeWire source."
        )
    if source_name.endswith(".monitor"):
        raise AudioMicValidationError(
            "Monitor loopback sources cannot be used as a microphone input."
        )
    return source_name


def validate_channel_mode(channel_mode: str) -> str:
    """Validate microphone capture channel mode ('fl', 'fr', or 'auto')."""
    norm = channel_mode.strip().lower() if isinstance(channel_mode, str) else ""
    if norm not in ALLOWED_MIC_CHANNELS:
        allowed = ", ".join(sorted(ALLOWED_MIC_CHANNELS))
        raise AudioMicValidationError(
            f"Invalid microphone channel mode {sanitize_preview(channel_mode)!r}. "
            f"Expected one of: {allowed}."
        )
    return norm


def validate_hw_gain_percent(hw_gain_percent: int | None) -> int | None:
    """Validate optional raw ALSA hardware microphone gain percentage (10-100 or None)."""
    if hw_gain_percent is None:
        return None
    if isinstance(hw_gain_percent, bool) or not isinstance(hw_gain_percent, int):
        raise AudioMicValidationError(
            "Hardware microphone gain must be an integer percentage or None."
        )
    if not (10 <= hw_gain_percent <= 100):
        raise AudioMicValidationError(
            f"Hardware microphone gain must be between 10% and 100% (got {hw_gain_percent}%)."
        )
    return hw_gain_percent


def parse_pactl_short_sources(stdout: str) -> tuple[list[MicSourceInfo], bool]:
    """Parse `pactl list short sources` into (alsa_input_sources, clean_mic_node_present)."""
    alsa_sources: list[MicSourceInfo] = []
    clean_active = False
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1].strip()
        if name == CLEAN_MIC_NODE_NAME:
            clean_active = True
            continue
        if name.startswith("alsa_input.") and not name.endswith(".monitor"):
            fmt = parts[3].strip() if len(parts) >= 4 else ""
            state = parts[4].strip() if len(parts) >= 5 else ""
            alsa_sources.append(MicSourceInfo(name=name, format_spec=fmt, state=state))
    return alsa_sources, clean_active


def choose_recommended_source(sources: list[MicSourceInfo]) -> str | None:
    """Prefer built-in PCI analog-stereo / HiFi microphone over external USB inputs."""
    if not sources:
        return None
    for src in sources:
        low = src.name.lower()
        if ".pci-" in low and ("analog-stereo" in low or "hifi" in low):
            return src.name
    for src in sources:
        if ".pci-" in src.name.lower():
            return src.name
    return sources[0].name


def parse_pactl_volume_percent(stdout: str) -> int | None:
    """Extract channel percentage from `pactl get-source-volume <source>` output."""
    match = _PACTL_VOL_PCT_RE.search(stdout)
    if not match:
        return None
    val = int(match.group(1))
    if not (1 <= val <= 150):
        return None
    return max(10, min(100, val))


def render_clean_mic_conf(
    target_source: str,
    *,
    channel_mode: str = "fl",
    prev_hw_gain: int | None = None,
) -> str:
    """Render SPA-JSON PipeWire WebRTC Echo/Noise/Phase-Inversion DSP configuration."""
    valid_source = validate_alsa_source_name(target_source)
    valid_channel = validate_channel_mode(channel_mode)
    valid_prev_gain = validate_hw_gain_percent(prev_hw_gain)

    if valid_channel == "fl":
        capture_desc = "Built-in Mic Raw Capture (FL only)"
        pos_line = (
            "                audio.position    = [ FL ]\n"
            "                stream.dont-remix = true\n"
        )
    elif valid_channel == "fr":
        capture_desc = "Built-in Mic Raw Capture (FR only)"
        pos_line = (
            "                audio.position    = [ FR ]\n"
            "                stream.dont-remix = true\n"
        )
    else:
        capture_desc = "Built-in Mic Raw Capture (Mono)"
        pos_line = "                audio.position    = [ MONO ]\n"

    prev_gain_line = (
        f"# unikit.prev_hw_gain = {valid_prev_gain}\n" if valid_prev_gain is not None else ""
    )

    return (
        "# Managed by UniKit — PipeWire WebRTC Clean Mic DSP\n"
        "# Fixes built-in laptop mic stereo phase inversion, DC offset, fan rumble,\n"
        "# background noise, echo, and keyboard/mouse transients in user-space.\n"
        f"{prev_gain_line}"
        "\n"
        "context.modules = [\n"
        "    {   name = libpipewire-module-echo-cancel\n"
        "        args = {\n"
        "            library.name  = aec/libspa-aec-webrtc\n"
        "            monitor.mode  = true\n"
        "            audio.rate    = 48000\n"
        "            aec.args = {\n"
        "                webrtc.high_pass_filter      = true\n"
        "                webrtc.noise_suppression     = true\n"
        "                webrtc.gain_control          = true\n"
        "                webrtc.transient_suppression = true\n"
        "                webrtc.voice_detection       = true\n"
        "            }\n"
        "            capture.props = {\n"
        '                node.name         = "clean_mic_capture"\n'
        f'                node.description  = "{capture_desc}"\n'
        f'                target.object     = "{valid_source}"\n'
        "                audio.channels    = 1\n"
        f"{pos_line}"
        "                node.passive      = true\n"
        "            }\n"
        "            source.props = {\n"
        f'                node.name        = "{CLEAN_MIC_NODE_NAME}"\n'
        '                node.description = "Built-in Mic (Clean DSP)"\n'
        "                audio.channels   = 1\n"
        "                audio.position   = [ MONO ]\n"
        "                priority.session = 2500\n"
        "            }\n"
        "            sink.props = {\n"
        '                node.name        = "clean_mic_aec_monitor"\n'
        '                node.description = "Clean Mic AEC Speaker Reference"\n'
        "                node.passive     = true\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "]\n"
    )


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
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
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


def _parse_existing_conf(conf_path: Path) -> tuple[str, str, int | None]:
    """Return (configured_target, configured_channel, prev_hw_gain) from a Clean Mic conf."""
    try:
        text = conf_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", "fl", None
    t_match = _TARGET_OBJ_RE.search(text)
    target = t_match.group(1).strip() if t_match else ""
    channel = "auto"
    if "stream.dont-remix" in text:
        p_match = _POSITION_RE.search(text)
        pos = p_match.group(1).strip().lower() if p_match else "fl"
        if pos in {"fl", "fr"}:
            channel = pos
        else:
            channel = "fl"
    g_match = _PREV_GAIN_RE.search(text)
    prev_gain: int | None = None
    if g_match:
        parsed = int(g_match.group(1))
        if 10 <= parsed <= 100:
            prev_gain = parsed
    return target, channel, prev_gain


class AudioMicBackend:
    """User-space PipeWire WebRTC Clean Mic DSP manager (zero root, Trash-first revert)."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        config_dir: Path | None = None,
        settle_attempts: int = 12,
        settle_interval: float = 0.5,
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._config_dir = (
            config_dir
            if config_dir is not None
            else Path.home() / ".config" / "pipewire" / "pipewire.conf.d"
        )
        self._settle_attempts = max(1, settle_attempts)
        self._settle_interval = max(0.0, settle_interval)

    @property
    def managed_conf_path(self) -> Path:
        return self._config_dir / CLEAN_MIC_CONF_FILENAME

    @property
    def legacy_conf_path(self) -> Path:
        return self._config_dir / LEGACY_CLEAN_MIC_CONF_FILENAME

    def _active_conf_paths(self) -> list[Path]:
        paths: list[Path] = []
        for candidate in (self.managed_conf_path, self.legacy_conf_path):
            if candidate.is_file():
                paths.append(candidate)
        return paths

    async def inspect_status(self, *, token: CancellationToken | None = None) -> CleanMicStatus:
        """Inspect PipeWire ALSA mic sources, active Clean Mic config, and default source."""
        pactl_available = self._runner.which("pactl") is not None
        available_sources: list[MicSourceInfo] = []
        node_active = False
        default_source = ""

        if pactl_available:
            list_res = await self._runner.run(
                ["pactl", "list", "short", "sources"],
                token=token,
                timeout_seconds=10.0,
            )
            if list_res.returncode == 0:
                available_sources, node_active = parse_pactl_short_sources(list_res.stdout)
            def_res = await self._runner.run(
                ["pactl", "get-default-source"],
                token=token,
                timeout_seconds=5.0,
            )
            if def_res.returncode == 0:
                default_source = def_res.stdout.strip()

        conf_paths = self._active_conf_paths()
        primary_conf = conf_paths[0] if conf_paths else None
        config_present = primary_conf is not None
        configured_target = ""
        configured_channel = "fl"
        if primary_conf is not None:
            configured_target, configured_channel, _prev_gain = await asyncio.to_thread(
                _parse_existing_conf, primary_conf
            )

        recommended = choose_recommended_source(available_sources)
        is_default = default_source == CLEAN_MIC_NODE_NAME
        active = config_present and node_active

        if active:
            def_tag = "default input" if is_default else "available (not default)"
            summary = (
                f"ACTIVE ({def_tag}) — Channel: {configured_channel.upper()} | "
                f"Target: {configured_target or 'auto'} | File: {primary_conf.name}"
            )
        elif config_present:
            summary = (
                f"CONFIGURED ({primary_conf.name}), waiting for PipeWire restart "
                "(clean_mic_source not yet active)."
            )
        elif not pactl_available:
            summary = "Unavailable ('pactl' was not found; install pulseaudio-utils)."
        elif not available_sources:
            summary = "Not configured (no ALSA hardware microphone detected)."
        else:
            summary = f"Not configured (detected {len(available_sources)} ALSA mic input(s))."

        return CleanMicStatus(
            pactl_available=pactl_available,
            config_present=config_present,
            config_path=primary_conf,
            node_active=node_active,
            is_default_source=is_default,
            active=active,
            configured_target=configured_target,
            configured_channel=configured_channel,
            available_sources=tuple(available_sources),
            recommended_source=recommended,
            default_source=default_source,
            summary=summary,
        )

    async def _trash_file(self, path: Path, *, token: CancellationToken | None) -> None:
        if not path.exists():
            return
        gio_bin = self._runner.which("gio")
        if gio_bin is not None:
            res = await self._runner.run([gio_bin, "trash", "--", str(path)], token=token)
            if res.returncode == 0 or not path.exists():
                return
        await asyncio.to_thread(path.unlink, missing_ok=True)

    async def _restart_pipewire_user(self, *, token: CancellationToken | None) -> None:
        systemctl_bin = self._runner.which("systemctl")
        if systemctl_bin is None:
            raise AudioMicError("'systemctl' is required to restart PipeWire user services.")
        res = await self._runner.run(
            [systemctl_bin, "--user", "restart", "pipewire", "pipewire-pulse", "wireplumber"],
            token=token,
            timeout_seconds=20.0,
        )
        if res.returncode != 0:
            detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
            raise AudioMicError(f"Failed to restart PipeWire services: {sanitize_preview(detail)}")

    async def _wait_for_pipewire_ready(
        self,
        target_source: str,
        *,
        token: CancellationToken | None,
    ) -> tuple[bool, bool]:
        """Wait until both clean_mic_source and the target ALSA hardware mic are registered.

        PipeWire creates `clean_mic_source` immediately from `context.modules`, whereas
        WirePlumber takes ~1-2s after restart to re-probe ALSA PCI devices and restore
        saved default-nodes/volumes. Waiting for both + a short settle grace prevents
        WirePlumber's startup restore from overwriting our gain and default-source calls.
        """
        node_ready = False
        target_ready = False
        for attempt in range(self._settle_attempts):
            if token is not None and token.is_cancelled:
                raise asyncio.CancelledError("Clean Mic activation check cancelled by user.")
            res = await self._runner.run(
                ["pactl", "list", "short", "sources"],
                token=token,
                timeout_seconds=5.0,
            )
            if res.returncode == 0:
                sources, active = parse_pactl_short_sources(res.stdout)
                node_ready = active
                target_ready = any(s.name == target_source for s in sources)
                if node_ready and target_ready:
                    break
            if attempt + 1 < self._settle_attempts and self._settle_interval > 0:
                await asyncio.sleep(self._settle_interval)

        if node_ready and self._settle_interval > 0:
            # Allow WirePlumber's async default-nodes / volume state restore to finish.
            await asyncio.sleep(min(1.0, self._settle_interval * 2))
        return node_ready, target_ready

    async def _read_source_volume(
        self,
        source_name: str,
        *,
        token: CancellationToken | None,
    ) -> int | None:
        res = await self._runner.run(
            ["pactl", "get-source-volume", source_name],
            token=token,
            timeout_seconds=5.0,
        )
        if res.returncode != 0:
            return None
        return parse_pactl_volume_percent(res.stdout)

    async def _wait_for_pipewire_reverted(
        self,
        preferred_source: str | None,
        *,
        token: CancellationToken | None,
    ) -> tuple[bool, list[MicSourceInfo]]:
        """Wait after revert restart until ALSA mics return and clean_mic_source is gone."""
        node_still_active = False
        sources: list[MicSourceInfo] = []
        for attempt in range(self._settle_attempts):
            if token is not None and token.is_cancelled:
                raise asyncio.CancelledError("Clean Mic revert check cancelled by user.")
            res = await self._runner.run(
                ["pactl", "list", "short", "sources"],
                token=token,
                timeout_seconds=5.0,
            )
            if res.returncode == 0:
                sources, node_still_active = parse_pactl_short_sources(res.stdout)
                target_present = (
                    any(s.name == preferred_source for s in sources)
                    if preferred_source
                    else bool(sources)
                )
                if not node_still_active and target_present:
                    break
            if attempt + 1 < self._settle_attempts and self._settle_interval > 0:
                await asyncio.sleep(self._settle_interval)

        if self._settle_interval > 0:
            # Allow WirePlumber's async default-nodes / volume state restore to finish.
            await asyncio.sleep(min(1.0, self._settle_interval * 2))
        return node_still_active, sources

    async def enable_clean_mic(
        self,
        *,
        source_name: str | None = None,
        channel_mode: str = "fl",
        hw_gain_percent: int | None = DEFAULT_HW_GAIN_PERCENT,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> dict[str, Any]:
        """Write user-space PipeWire WebRTC DSP config, restart PipeWire, and tune default mic."""
        valid_channel = validate_channel_mode(channel_mode)
        valid_gain = validate_hw_gain_percent(hw_gain_percent)

        status = await self.inspect_status(token=token)
        chosen_source = (
            source_name.strip()
            if isinstance(source_name, str) and source_name.strip()
            else status.recommended_source
        )
        if not chosen_source:
            raise AudioMicError(
                "No ALSA hardware microphone ('alsa_input.*') was detected via pactl."
            )
        valid_source = validate_alsa_source_name(chosen_source)

        # Preserve previously recorded pre-DSP hardware gain if re-applying, otherwise snapshot
        # the current ALSA volume before lowering it so Revert can restore it cleanly.
        prev_hw_gain: int | None = None
        for existing_conf in self._active_conf_paths():
            _, _, recorded_gain = await asyncio.to_thread(_parse_existing_conf, existing_conf)
            if recorded_gain is not None:
                prev_hw_gain = recorded_gain
                break
        if prev_hw_gain is None and valid_gain is not None and status.pactl_available:
            current_vol = await self._read_source_volume(valid_source, token=token)
            if current_vol is not None:
                prev_hw_gain = current_vol

        conf_text = render_clean_mic_conf(
            valid_source,
            channel_mode=valid_channel,
            prev_hw_gain=prev_hw_gain,
        )
        target_conf = self.managed_conf_path

        gain_desc = (
            f"set raw mic hardware gain to {valid_gain}%"
            if valid_gain is not None
            else "keep current hardware gain"
        )
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "source_name": valid_source,
                "channel_mode": valid_channel,
                "hw_gain_percent": valid_gain,
                "config_path": str(target_conf),
                "message": (
                    f"Dry run: would write {target_conf} targeting '{valid_source}' "
                    f"(channel={valid_channel.upper()}), restart PipeWire user services, "
                    f"{gain_desc}, and select '{CLEAN_MIC_NODE_NAME}' as default input."
                ),
            }

        if not status.pactl_available:
            raise AudioMicError("'pactl' is required to configure PipeWire Clean Mic DSP.")

        # Avoid duplicate `clean_mic_source` nodes if a manual 10-clean-mic.conf already exists.
        if self.legacy_conf_path.is_file():
            await self._trash_file(self.legacy_conf_path, token=token)

        await asyncio.to_thread(_atomic_write_text, target_conf, conf_text, mode=0o644)
        await self._restart_pipewire_user(token=token)
        node_ready, _target_ready = await self._wait_for_pipewire_ready(valid_source, token=token)

        is_default = False
        if node_ready:
            for attempt in range(3):
                if valid_gain is not None:
                    await self._runner.run(
                        ["pactl", "set-source-volume", valid_source, f"{valid_gain}%"],
                        token=token,
                        timeout_seconds=10.0,
                    )
                await self._runner.run(
                    ["pactl", "set-default-source", CLEAN_MIC_NODE_NAME],
                    token=token,
                    timeout_seconds=10.0,
                )
                await self._runner.run(
                    ["pactl", "set-source-volume", CLEAN_MIC_NODE_NAME, "100%"],
                    token=token,
                    timeout_seconds=10.0,
                )
                def_res = await self._runner.run(
                    ["pactl", "get-default-source"],
                    token=token,
                    timeout_seconds=5.0,
                )
                if def_res.returncode == 0 and def_res.stdout.strip() == CLEAN_MIC_NODE_NAME:
                    is_default = True
                    break
                if attempt < 2 and self._settle_interval > 0:
                    await asyncio.sleep(self._settle_interval)
        elif valid_gain is not None:
            await self._runner.run(
                ["pactl", "set-source-volume", valid_source, f"{valid_gain}%"],
                token=token,
                timeout_seconds=10.0,
            )

        if node_ready and is_default:
            msg = (
                f"Enabled PipeWire WebRTC Clean Mic DSP ('{CLEAN_MIC_NODE_NAME}') as default input "
                f"for '{valid_source}' (channel={valid_channel.upper()}, {gain_desc})."
            )
        elif node_ready:
            msg = (
                f"Enabled PipeWire WebRTC Clean Mic DSP ('{CLEAN_MIC_NODE_NAME}'), but WirePlumber "
                "kept another default input. Select 'Built-in Mic (Clean DSP)' in Sound Settings."
            )
        else:
            msg = (
                f"Wrote {target_conf.name} and restarted PipeWire, but '{CLEAN_MIC_NODE_NAME}' "
                "did not appear yet. Verify 'libpipewire-0.3-modules' & 'libspa-0.2-modules' "
                "are installed and click Inspect."
            )
        return {
            "ok": node_ready,
            "dry_run": False,
            "source_name": valid_source,
            "channel_mode": valid_channel,
            "hw_gain_percent": valid_gain,
            "config_path": str(target_conf),
            "node_active": node_ready,
            "is_default_source": is_default,
            "message": msg,
        }

    async def disable_clean_mic(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> dict[str, Any]:
        """Move Clean Mic PipeWire config(s) to Trash, restart PipeWire, and restore raw mic."""
        conf_paths = self._active_conf_paths()
        status = await self.inspect_status(token=token)
        if not conf_paths and not status.node_active:
            return {
                "ok": True,
                "dry_run": dry_run,
                "removed_paths": [],
                "restored_source": status.default_source or status.recommended_source,
                "restored_hw_gain": None,
                "node_still_active": False,
                "message": (
                    "PipeWire Clean Mic DSP is already disabled "
                    "(no config file or active node found)."
                ),
            }

        configured_target = ""
        recorded_prev_gain: int | None = None
        for path in conf_paths:
            target, _, prev_gain = await asyncio.to_thread(_parse_existing_conf, path)
            if target and not configured_target:
                configured_target = target
            if prev_gain is not None and recorded_prev_gain is None:
                recorded_prev_gain = prev_gain

        preferred_hw_mic = configured_target or status.recommended_source
        restore_gain: int | None = recorded_prev_gain
        if restore_gain is None and preferred_hw_mic and status.pactl_available:
            current_vol = await self._read_source_volume(preferred_hw_mic, token=token)
            if current_vol is not None and current_vol <= 35:
                restore_gain = DEFAULT_RESTORE_HW_GAIN_PERCENT

        path_strs = [str(p) for p in conf_paths]
        if dry_run:
            action_part = (
                f"move {', '.join(p.name for p in conf_paths)} to Trash and restart PipeWire"
                if conf_paths
                else "restart PipeWire to unload stale clean_mic_source node"
            )
            gain_part = (
                f" and restore hardware gain to {restore_gain}%"
                if restore_gain is not None
                else ""
            )
            target_part = f" '{preferred_hw_mic}'" if preferred_hw_mic else ""
            return {
                "ok": True,
                "dry_run": True,
                "removed_paths": path_strs,
                "restored_source": preferred_hw_mic,
                "restored_hw_gain": restore_gain,
                "node_still_active": status.node_active,
                "message": (
                    f"Dry run: would {action_part}, restore default input{target_part}{gain_part}."
                ),
            }

        for path in conf_paths:
            await self._trash_file(path, token=token)
        await self._restart_pipewire_user(token=token)

        node_still_active = False
        restored_source: str | None = preferred_hw_mic
        default_restored = False

        if status.pactl_available:
            node_still_active, live_sources = await self._wait_for_pipewire_reverted(
                preferred_hw_mic,
                token=token,
            )
            live_names = {s.name for s in live_sources}
            if preferred_hw_mic and preferred_hw_mic in live_names:
                restored_source = preferred_hw_mic
            else:
                restored_source = choose_recommended_source(live_sources)

            if restored_source:
                for attempt in range(3):
                    if restore_gain is not None:
                        await self._runner.run(
                            ["pactl", "set-source-volume", restored_source, f"{restore_gain}%"],
                            token=token,
                            timeout_seconds=10.0,
                        )
                    await self._runner.run(
                        ["pactl", "set-default-source", restored_source],
                        token=token,
                        timeout_seconds=10.0,
                    )
                    def_res = await self._runner.run(
                        ["pactl", "get-default-source"],
                        token=token,
                        timeout_seconds=5.0,
                    )
                    if def_res.returncode == 0 and def_res.stdout.strip() == restored_source:
                        default_restored = True
                        break
                    if attempt < 2 and self._settle_interval > 0:
                        await asyncio.sleep(self._settle_interval)

        removed_note = (
            f"Moved {', '.join(p.name for p in conf_paths)} to Trash and restarted PipeWire."
            if conf_paths
            else "Restarted PipeWire to unload stale clean_mic_source node."
        )
        if node_still_active:
            msg = (
                f"{removed_note} Warning: '{CLEAN_MIC_NODE_NAME}' is still active — another custom "
                "PipeWire config file may still define it."
            )
        else:
            gain_note = f" (gain restored to {restore_gain}%)" if restore_gain is not None else ""
            if restored_source and default_restored:
                msg = (
                    f"{removed_note} Restored default hardware mic '{restored_source}'{gain_note}."
                )
            elif restored_source:
                msg = (
                    f"{removed_note} Hardware mic '{restored_source}' is available{gain_note}; "
                    "verify default input in Sound Settings."
                )
            else:
                msg = f"{removed_note} Default hardware microphone restored."

        return {
            "ok": not node_still_active,
            "dry_run": False,
            "removed_paths": path_strs,
            "restored_source": restored_source,
            "restored_hw_gain": restore_gain,
            "default_restored": default_restored,
            "node_still_active": node_still_active,
            "message": msg,
        }
