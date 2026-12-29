"""Unit tests for XDG configuration paths, TOML/JSON schema validation, and Core integration."""

from __future__ import annotations

import asyncio
import json
import tomllib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from unikit.core import (
    AuditLogger,
    CancellationToken,
    ConfigFormat,
    ConfigFormatError,
    ConfigManager,
    ConfigParseError,
    ConfigValidationError,
    JobStatus,
    OutputFormat,
    UniKitConfig,
    UniKitEngine,
    get_config_path,
    get_xdg_paths,
    load_config,
    parse_config,
    save_config,
    serialize_config,
    validate_config_data,
)


def _make_isolated_paths(tmp_path: Path):
    env = {
        "XDG_CONFIG_HOME": str(tmp_path / "xdg_config"),
        "XDG_DATA_HOME": str(tmp_path / "xdg_data"),
        "XDG_CACHE_HOME": str(tmp_path / "xdg_cache"),
        "XDG_STATE_HOME": str(tmp_path / "xdg_state"),
    }
    return get_xdg_paths(env=env, home=tmp_path / "home")


# --- A. XDG Path Defaults & Spec Compliance ---


def test_xdg_paths_default_to_home_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.delenv(var, raising=False)

    paths = get_xdg_paths(home=tmp_path)
    assert paths.config_dir == tmp_path / ".config" / "unikit"
    assert paths.data_dir == tmp_path / ".local" / "share" / "unikit"
    assert paths.cache_dir == tmp_path / ".cache" / "unikit"
    assert paths.state_dir == tmp_path / ".local" / "state" / "unikit"
    assert paths.config_file() == tmp_path / ".config" / "unikit" / "config.toml"
    assert paths.config_file(ConfigFormat.JSON) == tmp_path / ".config" / "unikit" / "config.json"
    assert paths.audit_log_file == tmp_path / ".local" / "share" / "unikit" / "audit.jsonl"
    assert paths.backups_dir == tmp_path / ".local" / "share" / "unikit" / "backups"


def test_xdg_paths_honor_absolute_env_overrides(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    assert paths.config_dir == tmp_path / "xdg_config" / "unikit"
    assert paths.data_dir == tmp_path / "xdg_data" / "unikit"
    assert paths.cache_dir == tmp_path / "xdg_cache" / "unikit"
    assert paths.state_dir == tmp_path / "xdg_state" / "unikit"
    assert get_config_path(paths=paths) == tmp_path / "xdg_config" / "unikit" / "config.toml"


def test_xdg_paths_ignore_relative_or_blank_env_values(tmp_path: Path) -> None:
    env = {
        "XDG_CONFIG_HOME": "relative/config",
        "XDG_DATA_HOME": "   ",
        "XDG_CACHE_HOME": "./cache",
        "XDG_STATE_HOME": "",
    }
    paths = get_xdg_paths(env=env, home=tmp_path)
    assert paths.config_dir == tmp_path / ".config" / "unikit"
    assert paths.data_dir == tmp_path / ".local" / "share" / "unikit"
    assert paths.cache_dir == tmp_path / ".cache" / "unikit"
    assert paths.state_dir == tmp_path / ".local" / "state" / "unikit"


def test_audit_logger_uses_xdg_data_home_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "custom_data"))
    logger = AuditLogger()
    assert logger.log_path == tmp_path / "custom_data" / "unikit" / "audit.jsonl"


# --- B. TOML & JSON Parsing, Serialization, Auto-Detection & Fallback ---


def test_save_and_load_toml_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "config.toml"
    original = UniKitConfig(
        trash_first_deep_clean=False,
        enable_browser_cache_clean=True,
        auto_backup_before_major_ops=False,
        persist_battery_charging_mode=True,
        default_dry_run=True,
        audit_log_retention_limit=1200,
        default_output_format=OutputFormat.JSON,
        preferred_charging_mode="conservation",
        preferred_performance_profile="balanced",
        custom_backup_dir="/mnt/backup/My UniKit Backups — café",
    )

    saved = save_config(original, target)
    assert saved == target
    raw = target.read_text(encoding="utf-8")
    parsed_toml = tomllib.loads(raw)
    assert parsed_toml["default_output_format"] == "json"
    assert parsed_toml["default_dry_run"] is True
    assert load_config(target) == original

    # Ensure None optional fields are cleanly omitted in TOML and round-trip back to None.
    minimal = UniKitConfig()
    minimal_path = tmp_path / "minimal.toml"
    save_config(minimal, minimal_path)
    minimal_toml = tomllib.loads(minimal_path.read_text(encoding="utf-8"))
    assert "preferred_charging_mode" not in minimal_toml
    assert "custom_backup_dir" not in minimal_toml
    assert load_config(minimal_path) == minimal


def test_save_and_load_json_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "config.json"
    original = UniKitConfig(
        enable_browser_cache_clean=True,
        default_dry_run=True,
        default_output_format=OutputFormat.JSON,
        preferred_charging_mode="rapid",
        preferred_performance_profile="performance",
        custom_backup_dir=None,
    )

    saved = save_config(original, target)
    assert saved == target
    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["preferred_charging_mode"] == "rapid"
    assert raw["custom_backup_dir"] is None
    assert load_config(target) == original


def test_default_load_prefers_toml_and_falls_back_to_json(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)

    # Neither file exists -> returns defaults unless strict_missing=True.
    assert load_config(paths=paths) == UniKitConfig()
    with pytest.raises(FileNotFoundError):
        load_config(paths=paths, strict_missing=True)

    # Only config.json exists -> automatically falls back to config.json.
    json_cfg = UniKitConfig(default_dry_run=True, audit_log_retention_limit=250)
    save_config(json_cfg, fmt=ConfigFormat.JSON, paths=paths)
    assert load_config(paths=paths) == json_cfg

    # Both config.toml and config.json exist -> config.toml takes precedence.
    toml_cfg = UniKitConfig(default_dry_run=False, audit_log_retention_limit=750)
    save_config(toml_cfg, fmt=ConfigFormat.TOML, paths=paths)
    assert load_config(paths=paths) == toml_cfg


def test_unsupported_file_extension_raises_format_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigFormatError, match="Unsupported configuration file format"):
        load_config(tmp_path / "config.yaml")

    with pytest.raises(ConfigFormatError, match="Unsupported configuration file format"):
        save_config(UniKitConfig(), tmp_path / "config_without_ext")


# --- C. Schema Validation & Error Handling ---


def test_parse_invalid_toml_and_json_raises_parse_error(tmp_path: Path) -> None:
    bad_toml = tmp_path / "broken.toml"
    bad_toml.write_text("default_dry_run = [unterminated\n", encoding="utf-8")
    with pytest.raises(ConfigParseError, match="Failed to parse TOML") as toml_exc:
        load_config(bad_toml)
    assert toml_exc.value.path == bad_toml

    bad_json = tmp_path / "broken.json"
    bad_json.write_text('{"default_dry_run": true,}', encoding="utf-8")
    with pytest.raises(ConfigParseError, match="Failed to parse JSON") as json_exc:
        load_config(bad_json)
    assert json_exc.value.path == bad_json

    bad_utf8 = tmp_path / "invalid_utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(ConfigParseError, match="not valid UTF-8") as utf8_exc:
        load_config(bad_utf8)
    assert utf8_exc.value.path == bad_utf8


def test_validate_rejects_non_mapping_json_root() -> None:
    with pytest.raises(ConfigValidationError, match="key-value mapping"):
        parse_config("[1, 2, 3]", ConfigFormat.JSON)

    with pytest.raises(ConfigValidationError, match="key-value mapping"):
        parse_config('"just-a-string"', ConfigFormat.JSON)


def test_validate_rejects_unknown_keys_in_strict_mode_and_allows_in_lenient_mode() -> None:
    raw_data = {"default_dry_run": True, "default_dryrun": True}

    with pytest.raises(ConfigValidationError, match="default_dryrun"):
        validate_config_data(raw_data, strict=True)

    loaded = validate_config_data(raw_data, strict=False)
    assert loaded.default_dry_run is True


def test_validate_enforces_strict_types_and_bool_int_distinction() -> None:
    invalid_cases = [
        {"schema_version": True},
        {"schema_version": 0},
        {"schema_version": 99},
        {"trash_first_deep_clean": "true"},
        {"default_dry_run": 1},
        {"audit_log_retention_limit": False},
        {"audit_log_retention_limit": 5},
        {"audit_log_retention_limit": 200_000},
        {"default_output_format": "xml"},
        {"preferred_charging_mode": "turbo"},
        {"preferred_performance_profile": "ultra"},
    ]
    for payload in invalid_cases:
        with pytest.raises(ConfigValidationError):
            validate_config_data(payload)


def test_validate_custom_backup_dir_security_rules_and_tilde_expansion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))

    # Valid absolute path and valid leading '~' path.
    cfg_abs = validate_config_data({"custom_backup_dir": "/var/tmp/unikit-backups"})
    assert cfg_abs.resolved_backups_dir() == Path("/var/tmp/unikit-backups")

    cfg_tilde = validate_config_data({"custom_backup_dir": "~/Backups/unikit"})
    assert cfg_tilde.custom_backup_dir == "~/Backups/unikit"
    assert cfg_tilde.resolved_backups_dir() == tmp_path / "Backups" / "unikit"

    # Invalid paths: relative, blank, traversal (with or without ~), null byte, non-string.
    invalid_paths: list[object] = [
        "backups/local",
        "   ",
        "/tmp/unikit/../etc",
        "~/../etc",
        "/tmp/unikit\x00evil",
        123,
    ]
    for bad_path in invalid_paths:
        with pytest.raises(ConfigValidationError):
            validate_config_data({"custom_backup_dir": bad_path})


def test_validate_aggregates_multiple_errors_at_once() -> None:
    bad_payload = {
        "schema_version": 99,
        "default_dry_run": "yes",
        "audit_log_retention_limit": True,
        "unknown_setting": 42,
    }
    with pytest.raises(ConfigValidationError) as exc_info:
        validate_config_data(bad_payload)

    assert len(exc_info.value.errors) == 4


def test_save_config_validates_before_writing_and_atomic_cleanup_on_failure(
    tmp_path: Path,
) -> None:
    target = tmp_path / "config.toml"

    # Invalid mutated dataclass must fail before touching disk.
    bad_cfg = UniKitConfig()
    bad_cfg.default_dry_run = "invalid"  # type: ignore[assignment]
    with pytest.raises(ConfigValidationError):
        save_config(bad_cfg, target)
    assert not target.exists()

    # Seed valid file, then simulate os.replace failure to verify atomic preservation & cleanup.
    initial_cfg = UniKitConfig(audit_log_retention_limit=100)
    save_config(initial_cfg, target)

    updated_cfg = UniKitConfig(audit_log_retention_limit=900)
    with (
        patch("unikit.core.config.os.replace", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        save_config(updated_cfg, target)

    # Original file remains intact and no stray .tmp files are left behind.
    assert load_config(target) == initial_cfg
    leftover_tmps = [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]
    assert leftover_tmps == []


# --- D. Async ConfigManager & UniKitEngine Integration ---


def test_config_manager_async_load_save_reset_and_dry_run(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    manager = ConfigManager(paths=paths)
    custom_cfg = UniKitConfig(
        default_dry_run=True,
        enable_browser_cache_clean=True,
        preferred_charging_mode="conservation",
    )

    async def run() -> None:
        # Dry run validates without creating any file.
        dry_target = await manager.save(custom_cfg, dry_run=True)
        assert dry_target == paths.config_file(ConfigFormat.TOML)
        assert not dry_target.exists()

        # Real save and load delegate via asyncio.to_thread.
        with patch(
            "unikit.core.config.asyncio.to_thread", wraps=asyncio.to_thread
        ) as to_thread_spy:
            saved_path = await manager.save(custom_cfg)
            loaded_cfg = await manager.load()
            assert saved_path.exists()
            assert loaded_cfg == custom_cfg
            assert to_thread_spy.call_count == 2

        # Reset restores defaults on disk.
        default_cfg, reset_path = await manager.reset()
        assert default_cfg == UniKitConfig()
        assert reset_path == saved_path
        assert await manager.load() == UniKitConfig()

    asyncio.run(run())


def test_config_manager_honors_cancellation_token_before_write(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    manager = ConfigManager(paths=paths)
    token = CancellationToken()
    token.cancel()

    async def run() -> None:
        with pytest.raises(asyncio.CancelledError):
            await manager.save(UniKitConfig(default_dry_run=True), token=token)
        with pytest.raises(asyncio.CancelledError):
            await manager.reset(token=token)
        with pytest.raises(asyncio.CancelledError):
            await manager.load(token=token)

    asyncio.run(run())
    assert not paths.config_file(ConfigFormat.TOML).exists()


def test_engine_uses_config_default_dry_run_when_omitted(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    audit = AuditLogger(log_path=paths.audit_log_file)
    engine = UniKitEngine(
        audit_logger=audit,
        config=UniKitConfig(default_dry_run=True),
        config_manager=ConfigManager(paths=paths),
    )

    async def noop_worker(job_id: str, token: CancellationToken):
        if False:
            yield  # pragma: no cover

    async def run() -> None:
        events_default = [
            ev async for ev in engine.run_job("clean.execute", "apt-cache", noop_worker)
        ]
        assert events_default[0].payload["dry_run"] is True

        events_explicit = [
            ev
            async for ev in engine.run_job(
                "clean.execute", "apt-cache", noop_worker, dry_run=False
            )
        ]
        assert events_explicit[0].payload["dry_run"] is False

    asyncio.run(run())
    records = audit.read_recent()
    assert len(records) == 2
    assert records[0]["dry_run"] is True
    assert records[1]["dry_run"] is False


def test_engine_save_load_reset_config_jobs_emit_progress_and_audit(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    audit = AuditLogger(log_path=paths.audit_log_file)
    manager = ConfigManager(paths=paths)
    engine = UniKitEngine(audit_logger=audit, config_manager=manager)

    new_cfg = UniKitConfig(
        enable_browser_cache_clean=True,
        default_output_format=OutputFormat.JSON,
        preferred_performance_profile="low-power",
    )

    async def run() -> None:
        # 1. Dry-run save does not mutate disk or engine.config.
        dry_events = [ev async for ev in engine.save_config_job(new_cfg, dry_run=True)]
        assert dry_events[0].status == JobStatus.RUNNING
        assert dry_events[-1].status == JobStatus.COMPLETED
        assert not paths.config_file(ConfigFormat.TOML).exists()
        assert engine.config == UniKitConfig()

        # 2. Real save persists config and updates engine.config.
        save_events = [ev async for ev in engine.save_config_job(new_cfg, dry_run=False)]
        assert save_events[-1].status == JobStatus.COMPLETED
        assert save_events[-1].percent == 100.0
        assert engine.config == new_cfg
        assert paths.config_file(ConfigFormat.TOML).exists()

        # 3. Load into a fresh engine populates engine.config from disk.
        mock_audit = MagicMock(spec=AuditLogger)
        second_engine = UniKitEngine(audit_logger=mock_audit, config_manager=manager)
        load_events = [ev async for ev in second_engine.load_config_job()]
        assert load_events[-1].status == JobStatus.COMPLETED
        assert second_engine.config == new_cfg
        mock_audit.record.assert_called_once()
        assert mock_audit.record.call_args.args[0].action == "config.load"

        # 4. Reset restores defaults and records audit entry.
        reset_events = [ev async for ev in engine.reset_config_job(dry_run=False)]
        assert reset_events[-1].status == JobStatus.COMPLETED
        assert engine.config == UniKitConfig()
        assert load_config(paths=paths) == UniKitConfig()

    asyncio.run(run())
    records = audit.read_recent()
    assert [(r["action"], r["status"], r["dry_run"]) for r in records] == [
        ("config.save", "completed", True),
        ("config.save", "completed", False),
        ("config.reset", "completed", False),
    ]


def test_engine_save_config_job_honors_pre_cancelled_token(tmp_path: Path) -> None:
    paths = _make_isolated_paths(tmp_path)
    audit = AuditLogger(log_path=paths.audit_log_file)
    engine = UniKitEngine(audit_logger=audit, config_manager=ConfigManager(paths=paths))
    token = CancellationToken()
    token.cancel()

    async def run():
        return [
            ev
            async for ev in engine.save_config_job(
                UniKitConfig(default_dry_run=True), token=token
            )
        ]

    events = asyncio.run(run())
    assert events[-1].status == JobStatus.CANCELLED
    assert not paths.config_file(ConfigFormat.TOML).exists()
    records = audit.read_recent()
    assert len(records) == 1
    assert records[0]["action"] == "config.save"
    assert records[0]["status"] == "cancelled"


def test_serialize_config_rejects_unknown_format() -> None:
    with pytest.raises(ConfigFormatError, match="Unsupported configuration format"):
        serialize_config(UniKitConfig(), fmt="yaml")  # type: ignore[arg-type]
