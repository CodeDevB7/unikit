"""Lightweight Package/Dotfile Backup & Timeshift/Snapper integration."""

from unikit.modules.backup.manager import (
    ALLOWED_SNAPSHOT_TOOLS,
    BACKUP_SCHEMA_VERSION,
    DEFAULT_DOTFILE_CANDIDATES,
    SUPPORTED_PACKAGE_SOURCES,
    BackupBundle,
    BackupError,
    BackupManager,
    BackupValidationError,
    DotfileRecord,
    RestorePlan,
    SnapshotReadiness,
    SnapshotToolStatus,
)

__all__ = [
    "ALLOWED_SNAPSHOT_TOOLS",
    "BACKUP_SCHEMA_VERSION",
    "DEFAULT_DOTFILE_CANDIDATES",
    "SUPPORTED_PACKAGE_SOURCES",
    "BackupBundle",
    "BackupError",
    "BackupManager",
    "BackupValidationError",
    "DotfileRecord",
    "RestorePlan",
    "SnapshotReadiness",
    "SnapshotToolStatus",
]
