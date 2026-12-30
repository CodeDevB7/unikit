"""XDG-compliant configuration loader, validator, and saver for UniKit."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from unikit.core.events import CancellationToken

APP_DIR_NAME = "unikit"
CURRENT_SCHEMA_VERSION = 1
MIN_AUDIT_RETENTION_LIMIT = 10
MAX_AUDIT_RETENTION_LIMIT = 100_000

ALLOWED_CHARGING_MODES: frozenset[str] = frozenset({"normal", "conservation", "rapid"})
ALLOWED_PERFORMANCE_PROFILES: frozenset[str] = frozenset(
    {"low-power", "balanced", "performance"}
)

_BOOL_FIELDS: tuple[str, ...] = (
    "trash_first_deep_clean",
    "enable_browser_cache_clean",
    "auto_backup_before_major_ops",
    "persist_battery_charging_mode",
    "default_dry_run",
    "auto_check_updates",
)


class ConfigFormat(str, Enum):
    """Supported on-disk configuration formats."""

    TOML = "toml"
    JSON = "json"


class OutputFormat(str, Enum):
    """Default output format for CLI and Core reporting."""

    TEXT = "text"
    JSON = "json"


class ConfigError(ValueError):
    """Base exception for UniKit configuration errors."""


class ConfigFormatError(ConfigError):
    """Raised when a configuration file uses an unsupported format or extension."""


class ConfigParseError(ConfigError):
    """Raised when a configuration file cannot be decoded or parsed."""

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        super().__init__(message)
        self.path = path


class ConfigValidationError(ConfigError):
    """Raised when configuration data fails schema validation."""

    def __init__(self, errors: list[str] | tuple[str, ...]) -> None:
        self.errors: tuple[str, ...] = tuple(errors)
        joined = "; ".join(self.errors)
        super().__init__(f"Configuration validation failed: {joined}")


@dataclass(frozen=True, slots=True)
class XDGPaths:
    """Resolved FreeDesktop XDG Base Directory paths for UniKit."""

    config_dir: Path
    data_dir: Path
    cache_dir: Path
    state_dir: Path

    def config_file(self, fmt: ConfigFormat = ConfigFormat.TOML) -> Path:
        """Return the default configuration file path for the given format."""
        return self.config_dir / f"config.{fmt.value}"

    @property
    def audit_log_file(self) -> Path:
        """Return the XDG-compliant path to the JSONL audit log."""
        return self.data_dir / "audit.jsonl"

    @property
    def backups_dir(self) -> Path:
        """Return the default directory for configuration and app backups."""
        return self.data_dir / "backups"


def _resolve_xdg_dir(
    env_var: str,
    default_relative: Path,
    *,
    env: Mapping[str, str],
    home: Path,
) -> Path:
    """Resolve an XDG directory, ignoring blank or relative environment overrides."""
    raw = env.get(env_var, "").strip()
    if raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate / APP_DIR_NAME
    return home / default_relative / APP_DIR_NAME


def get_xdg_paths(
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> XDGPaths:
    """Resolve XDG Base Directory paths with FreeDesktop defaults."""
    active_env = os.environ if env is None else env
    active_home = Path.home() if home is None else home
    return XDGPaths(
        config_dir=_resolve_xdg_dir(
            "XDG_CONFIG_HOME", Path(".config"), env=active_env, home=active_home
        ),
        data_dir=_resolve_xdg_dir(
            "XDG_DATA_HOME", Path(".local") / "share", env=active_env, home=active_home
        ),
        cache_dir=_resolve_xdg_dir(
            "XDG_CACHE_HOME", Path(".cache"), env=active_env, home=active_home
        ),
        state_dir=_resolve_xdg_dir(
            "XDG_STATE_HOME", Path(".local") / "state", env=active_env, home=active_home
        ),
    )


def detect_config_format(path: Path) -> ConfigFormat:
    """Infer configuration format from a file path extension."""
    suffix = path.suffix.lower()
    if suffix == ".toml":
        return ConfigFormat.TOML
    if suffix == ".json":
        return ConfigFormat.JSON
    label = path.suffix or "<none>"
    raise ConfigFormatError(
        f"Unsupported configuration file format {label!r} for {path}. "
        "Expected '.toml' or '.json'."
    )


def get_config_path(
    fmt: ConfigFormat = ConfigFormat.TOML,
    *,
    paths: XDGPaths | None = None,
) -> Path:
    """Return the default XDG configuration file path."""
    resolved_paths = paths or get_xdg_paths()
    return resolved_paths.config_file(fmt)


def resolve_config_path(
    path: Path | None = None,
    *,
    paths: XDGPaths | None = None,
) -> tuple[Path, ConfigFormat]:
    """Resolve the target config path and format, preferring TOML with JSON fallback."""
    if path is not None:
        return path, detect_config_format(path)
    resolved_paths = paths or get_xdg_paths()
    toml_path = resolved_paths.config_file(ConfigFormat.TOML)
    if toml_path.exists():
        return toml_path, ConfigFormat.TOML
    json_path = resolved_paths.config_file(ConfigFormat.JSON)
    if json_path.exists():
        return json_path, ConfigFormat.JSON
    return toml_path, ConfigFormat.TOML


@dataclass(slots=True)
class UniKitConfig:
    """Validated user-space configuration for UniKit."""

    schema_version: int = CURRENT_SCHEMA_VERSION
    trash_first_deep_clean: bool = True
    enable_browser_cache_clean: bool = False
    auto_backup_before_major_ops: bool = False
    persist_battery_charging_mode: bool = True
    default_dry_run: bool = False
    auto_check_updates: bool = True
    audit_log_retention_limit: int = 500
    default_output_format: OutputFormat = OutputFormat.TEXT
    preferred_charging_mode: str | None = None
    preferred_performance_profile: str | None = None
    custom_backup_dir: str | None = None

    def to_dict(self, *, omit_none: bool = False) -> dict[str, Any]:
        """Return a plain dictionary representation suitable for serialization."""
        raw: dict[str, Any] = {
            "schema_version": self.schema_version,
            "trash_first_deep_clean": self.trash_first_deep_clean,
            "enable_browser_cache_clean": self.enable_browser_cache_clean,
            "auto_backup_before_major_ops": self.auto_backup_before_major_ops,
            "persist_battery_charging_mode": self.persist_battery_charging_mode,
            "default_dry_run": self.default_dry_run,
            "auto_check_updates": self.auto_check_updates,
            "audit_log_retention_limit": self.audit_log_retention_limit,
            "default_output_format": (
                self.default_output_format.value
                if isinstance(self.default_output_format, Enum)
                else self.default_output_format
            ),
            "preferred_charging_mode": self.preferred_charging_mode,
            "preferred_performance_profile": self.preferred_performance_profile,
            "custom_backup_dir": self.custom_backup_dir,
        }
        if omit_none:
            return {key: val for key, val in raw.items() if val is not None}
        return raw

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        strict: bool = True,
    ) -> UniKitConfig:
        """Validate a mapping and construct a UniKitConfig instance."""
        return validate_config_data(data, strict=strict)

    def resolved_backups_dir(self, paths: XDGPaths | None = None) -> Path:
        """Return the effective backups directory, expanding '~' when configured."""
        if self.custom_backup_dir is not None:
            return Path(self.custom_backup_dir).expanduser()
        resolved_paths = paths or get_xdg_paths()
        return resolved_paths.backups_dir


_KNOWN_FIELDS: frozenset[str] = frozenset(UniKitConfig.__dataclass_fields__)
_ALLOWED_OUTPUT_FORMATS: frozenset[str] = frozenset(fmt.value for fmt in OutputFormat)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_backup_dir(value: Any, errors: list[str]) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        errors.append("Field 'custom_backup_dir' must be a string path or null.")
        return None
    if not value.strip():
        errors.append("Field 'custom_backup_dir' must not be empty.")
        return None
    if "\x00" in value:
        errors.append("Field 'custom_backup_dir' must not contain null bytes.")
        return None
    raw_path = Path(value)
    expanded = raw_path.expanduser()
    if ".." in raw_path.parts or ".." in expanded.parts:
        errors.append("Field 'custom_backup_dir' must not contain '..' traversal segments.")
        return None
    if not expanded.is_absolute():
        errors.append(
            "Field 'custom_backup_dir' must be an absolute path (or start with '~')."
        )
        return None
    return value


def validate_config_data(data: Any, *, strict: bool = True) -> UniKitConfig:
    """Validate raw configuration data against the UniKitConfig schema."""
    if not isinstance(data, Mapping):
        raise ConfigValidationError(["Configuration root must be a key-value mapping."])

    errors: list[str] = []
    unknown_keys = sorted(str(key) for key in data if key not in _KNOWN_FIELDS)
    if strict and unknown_keys:
        errors.append(f"Unknown configuration key(s): {', '.join(unknown_keys)}.")

    validated: dict[str, Any] = {}

    if "schema_version" in data:
        version = data["schema_version"]
        if not _is_strict_int(version):
            errors.append("Field 'schema_version' must be an integer.")
        elif version != CURRENT_SCHEMA_VERSION:
            errors.append(
                f"Unsupported 'schema_version': {version}. Expected {CURRENT_SCHEMA_VERSION}."
            )
        else:
            validated["schema_version"] = version

    for field_name in _BOOL_FIELDS:
        if field_name in data:
            val = data[field_name]
            if not isinstance(val, bool):
                errors.append(f"Field '{field_name}' must be a boolean.")
            else:
                validated[field_name] = val

    if "audit_log_retention_limit" in data:
        limit = data["audit_log_retention_limit"]
        if not _is_strict_int(limit):
            errors.append("Field 'audit_log_retention_limit' must be an integer.")
        elif not (MIN_AUDIT_RETENTION_LIMIT <= limit <= MAX_AUDIT_RETENTION_LIMIT):
            errors.append(
                "Field 'audit_log_retention_limit' must be between "
                f"{MIN_AUDIT_RETENTION_LIMIT} and {MAX_AUDIT_RETENTION_LIMIT}."
            )
        else:
            validated["audit_log_retention_limit"] = limit

    if "default_output_format" in data:
        fmt_val = data["default_output_format"]
        if isinstance(fmt_val, OutputFormat):
            validated["default_output_format"] = fmt_val
        elif isinstance(fmt_val, str) and fmt_val in _ALLOWED_OUTPUT_FORMATS:
            validated["default_output_format"] = OutputFormat(fmt_val)
        else:
            allowed = ", ".join(sorted(_ALLOWED_OUTPUT_FORMATS))
            errors.append(f"Field 'default_output_format' must be one of: {allowed}.")

    if "preferred_charging_mode" in data:
        mode = data["preferred_charging_mode"]
        if mode is None or (isinstance(mode, str) and mode in ALLOWED_CHARGING_MODES):
            validated["preferred_charging_mode"] = mode
        else:
            allowed = ", ".join(sorted(ALLOWED_CHARGING_MODES))
            errors.append(
                f"Field 'preferred_charging_mode' must be null or one of: {allowed}."
            )

    if "preferred_performance_profile" in data:
        profile = data["preferred_performance_profile"]
        if profile is None or (
            isinstance(profile, str) and profile in ALLOWED_PERFORMANCE_PROFILES
        ):
            validated["preferred_performance_profile"] = profile
        else:
            allowed = ", ".join(sorted(ALLOWED_PERFORMANCE_PROFILES))
            errors.append(
                f"Field 'preferred_performance_profile' must be null or one of: {allowed}."
            )

    if "custom_backup_dir" in data:
        validated["custom_backup_dir"] = _validate_backup_dir(
            data["custom_backup_dir"], errors
        )

    if errors:
        raise ConfigValidationError(errors)

    return UniKitConfig(**validated)


def validate_config(config: UniKitConfig) -> UniKitConfig:
    """Validate a UniKitConfig instance and return a normalized copy."""
    if not isinstance(config, UniKitConfig):
        raise ConfigValidationError(["Expected a UniKitConfig instance."])
    return validate_config_data(config.to_dict(omit_none=False), strict=True)


def _format_toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise ConfigFormatError(f"Unsupported TOML value type: {type(value).__name__}.")


def _dumps_toml(data: Mapping[str, Any]) -> str:
    lines = [f"# UniKit configuration file (schema v{CURRENT_SCHEMA_VERSION})"]
    for key, value in data.items():
        if value is None:
            continue
        lines.append(f"{key} = {_format_toml_value(value)}")
    return "\n".join(lines) + "\n"


def parse_config(
    raw: str,
    fmt: ConfigFormat,
    *,
    strict: bool = True,
    source: Path | None = None,
) -> UniKitConfig:
    """Parse and validate a TOML or JSON configuration string."""
    location = f" in {source}" if source is not None else ""
    try:
        if fmt == ConfigFormat.TOML:
            parsed: Any = tomllib.loads(raw)
        elif fmt == ConfigFormat.JSON:
            parsed = json.loads(raw)
        else:
            raise ConfigFormatError(f"Unsupported configuration format: {fmt!r}.")
    except (tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise ConfigParseError(
            f"Failed to parse {fmt.value.upper()} configuration{location}: {exc}",
            path=source,
        ) from exc
    return validate_config_data(parsed, strict=strict)


def serialize_config(
    config: UniKitConfig,
    fmt: ConfigFormat = ConfigFormat.TOML,
) -> str:
    """Validate and serialize a UniKitConfig to TOML or JSON text."""
    validated = validate_config(config)
    if fmt == ConfigFormat.TOML:
        return _dumps_toml(validated.to_dict(omit_none=True))
    if fmt == ConfigFormat.JSON:
        return json.dumps(validated.to_dict(omit_none=False), indent=2) + "\n"
    raise ConfigFormatError(f"Unsupported configuration format: {fmt!r}.")


def _atomic_write_text(target: Path, content: str) -> None:
    """Atomically write UTF-8 text to target via a temporary file in the same directory."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def load_config(
    path: Path | None = None,
    *,
    strict: bool = True,
    strict_missing: bool = False,
    paths: XDGPaths | None = None,
) -> UniKitConfig:
    """Load and validate configuration from TOML or JSON, returning defaults if absent."""
    target, fmt = resolve_config_path(path, paths=paths)
    if not target.exists():
        if strict_missing:
            raise FileNotFoundError(f"Configuration file not found: {target}")
        return UniKitConfig()
    try:
        raw = target.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigParseError(
            f"Configuration file {target} is not valid UTF-8: {exc}",
            path=target,
        ) from exc
    return parse_config(raw, fmt, strict=strict, source=target)


def save_config(
    config: UniKitConfig,
    path: Path | None = None,
    *,
    fmt: ConfigFormat | None = None,
    paths: XDGPaths | None = None,
) -> Path:
    """Validate and atomically save configuration to disk in TOML or JSON format."""
    validated = validate_config(config)
    if path is None:
        effective_fmt = fmt or ConfigFormat.TOML
        target = get_config_path(effective_fmt, paths=paths)
    else:
        target = path
        effective_fmt = fmt or detect_config_format(path)
    rendered = serialize_config(validated, effective_fmt)
    _atomic_write_text(target, rendered)
    return target


class ConfigManager:
    """Async, cancellable configuration manager bound to XDG paths."""

    def __init__(self, paths: XDGPaths | None = None) -> None:
        self.paths = paths or get_xdg_paths()

    def resolve_target(
        self,
        path: Path | None = None,
        *,
        fmt: ConfigFormat | None = None,
    ) -> tuple[Path, ConfigFormat]:
        """Resolve target path and format for configuration write operations."""
        if path is None:
            effective_fmt = fmt or ConfigFormat.TOML
            return get_config_path(effective_fmt, paths=self.paths), effective_fmt
        return path, fmt or detect_config_format(path)

    async def load(
        self,
        path: Path | None = None,
        *,
        strict: bool = True,
        strict_missing: bool = False,
        token: CancellationToken | None = None,
    ) -> UniKitConfig:
        """Load and validate configuration asynchronously."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Configuration load cancelled by user.")
        config = await asyncio.to_thread(
            load_config,
            path,
            strict=strict,
            strict_missing=strict_missing,
            paths=self.paths,
        )
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Configuration load cancelled by user.")
        return config

    async def save(
        self,
        config: UniKitConfig,
        path: Path | None = None,
        *,
        fmt: ConfigFormat | None = None,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> Path:
        """Validate and asynchronously save configuration, honoring cancellation and dry-run."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Configuration save cancelled by user.")
        validated = validate_config(config)
        target, effective_fmt = self.resolve_target(path, fmt=fmt)
        if dry_run:
            serialize_config(validated, effective_fmt)
            return target
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Configuration save cancelled by user.")
        return await asyncio.to_thread(
            save_config,
            validated,
            target,
            fmt=effective_fmt,
            paths=self.paths,
        )

    async def reset(
        self,
        path: Path | None = None,
        *,
        fmt: ConfigFormat | None = None,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> tuple[UniKitConfig, Path]:
        """Reset configuration to schema defaults asynchronously."""
        default_config = UniKitConfig()
        saved_path = await self.save(
            default_config,
            path,
            fmt=fmt,
            dry_run=dry_run,
            token=token,
        )
        return default_config, saved_path
