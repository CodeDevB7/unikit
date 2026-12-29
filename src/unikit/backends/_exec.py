"""Shared async subprocess runner and size parsing helpers for package backends."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from unikit.core.events import CancellationToken

MAX_PREVIEW_LENGTH = 128

_POLL_INTERVAL_SECONDS = 0.05

_SIZE_RE = re.compile(r"\A\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)?\s*\Z")
_THOUSANDS_BYTES_RE = re.compile(r"\A\s*([0-9]{1,3}(?:,[0-9]{3})+)\s*(bytes?|b)?\s*\Z", re.IGNORECASE)
_DECIMAL_COMMA_RE = re.compile(r"\A\s*([0-9]+),([0-9]+)\s*([A-Za-z]+)?\s*\Z")

_SIZE_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "byte": 1,
    "bytes": 1,
    "k": 1000,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
}


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured result from executing a command without a shell."""

    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Protocol abstracting subprocess execution so backends stay mockable in unit tests."""

    def which(self, binary: str) -> str | None:
        """Return the resolved path for a binary, or None if unavailable."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        timeout_seconds: float = 30.0,
    ) -> CommandResult:
        """Execute an argv sequence without a shell and return captured output."""


class AsyncSubprocessRunner:
    """Safe async subprocess runner using create_subprocess_exec with LC_ALL=C."""

    def which(self, binary: str) -> str | None:
        """Locate an executable on PATH without spawning a process."""
        return shutil.which(binary)

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        timeout_seconds: float = 30.0,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        """Run a command without a shell, honoring CancellationToken and timeout."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Command execution cancelled by user.")
        if not argv:
            raise ValueError("Command argument list must not be empty.")

        merged_env = {**os.environ, **(env or {}), "LC_ALL": "C"}
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=merged_env,
        )
        comm_task = asyncio.create_task(proc.communicate())
        deadline = asyncio.get_running_loop().time() + timeout_seconds

        try:
            while not comm_task.done():
                if token is not None and token.is_cancelled:
                    await _terminate_process(proc, comm_task)
                    raise asyncio.CancelledError("Command execution cancelled by user.")
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    await _terminate_process(proc, comm_task, force=True)
                    raise TimeoutError(f"Command '{argv[0]}' timed out after {timeout_seconds}s.")
                await asyncio.wait({comm_task}, timeout=min(_POLL_INTERVAL_SECONDS, remaining))

            stdout_bytes, stderr_bytes = comm_task.result()
            return CommandResult(
                returncode=proc.returncode if proc.returncode is not None else -1,
                stdout=stdout_bytes.decode("utf-8", errors="replace"),
                stderr=stderr_bytes.decode("utf-8", errors="replace"),
            )
        except BaseException:
            if not comm_task.done():
                await _terminate_process(proc, comm_task, force=True)
            raise


async def _terminate_process(
    proc: asyncio.subprocess.Process,
    comm_task: asyncio.Task[tuple[bytes, bytes]],
    *,
    force: bool = False,
) -> None:
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            if force:
                proc.kill()
            else:
                proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except TimeoutError:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
    if not comm_task.done():
        comm_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await comm_task


def sanitize_preview(value: Any, *, max_len: int = MAX_PREVIEW_LENGTH) -> str:
    """Return a bounded, printable preview of untrusted input for error messages."""
    raw = value if isinstance(value, str) else repr(value)
    bounded = raw[: max_len + 1]
    cleaned = "".join(ch if ch.isprintable() and ch not in "\r\n\t\x00" else "?" for ch in bounded)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def parse_size_to_bytes(raw: str) -> int:
    """Parse human-readable size strings (SI and IEC units) into integer bytes."""
    if not isinstance(raw, str):
        return 0
    normalized = raw.replace("\xa0", " ").strip()
    if not normalized:
        return 0

    thousands_match = _THOUSANDS_BYTES_RE.match(normalized)
    if thousands_match:
        return int(thousands_match.group(1).replace(",", ""))

    decimal_comma_match = _DECIMAL_COMMA_RE.match(normalized)
    if decimal_comma_match:
        normalized = (
            f"{decimal_comma_match.group(1)}.{decimal_comma_match.group(2)} "
            f"{decimal_comma_match.group(3) or ''}"
        ).strip()

    match = _SIZE_RE.match(normalized)
    if not match:
        return 0

    number = float(match.group(1))
    unit = (match.group(2) or "").lower()
    multiplier = _SIZE_MULTIPLIERS.get(unit)
    if multiplier is None:
        return 0
    return max(0, round(number * multiplier))
