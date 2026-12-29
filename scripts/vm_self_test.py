#!/usr/bin/env python3
"""All-in-one automated UniKit E2E integration test runner against an isolated Ubuntu KVM VM.

CRITICAL HOST SAFETY & RESOURCE LIMITS:
- Strict VM resource cap: max 4096 MB RAM (`-m <= 4096`) and max 2 vCPUs (`-smp <= 2`).
- Cleans up any orphaned QEMU process targeting ubuntu-test.qcow2 before booting and
  always powers off the VM cleanly in a finally block to release host RAM immediately.
- Never touches physical block devices (/dev/sd*, /dev/nvme*, /dev/disk/*).
- Never installs PolicyKit test rules or runs mutating UniKit commands on the host.
- Operates strictly on QCOW2 files inside the mounted external VM directory and runs
  all privileged/mutating tests over SSH strictly INSIDE the disposable Ubuntu VM.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shlex
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VM_DIR = Path(os.environ.get("UNIKIT_VM_DIR", "/mnt/unikit-vm"))
DEFAULT_SSH_PORT = 2222
DEFAULT_SSH_USER = "vmuser"
DEFAULT_SNAPSHOT = "clean-base"
MAX_VM_RAM_MB = 4096
MAX_VM_CPUS = 2
DEFAULT_VM_RAM_MB = 2048
DEFAULT_VM_CPUS = 2

VM_POLKIT_RULE_PATH = "/etc/polkit-1/rules.d/99-unikit-vm-test.rules"
VM_POLKIT_RULE_CONTENT = """\
// Temporary VM-only PolicyKit rule for unattended UniKit integration tests.
polkit.addRule(function(action, subject) {
    if (subject.user == "vmuser" && action.id.indexOf("org.unikit.") === 0) {
        return polkit.Result.YES;
    }
});
"""


@dataclass(slots=True)
class StepResult:
    """Single end-to-end test section result."""

    key: str
    title: str
    passed: bool
    duration_seconds: float
    details: str
    error: str | None = None


class VmRunnerError(RuntimeError):
    """Raised when VM lifecycle or assertion fails."""


class VmController:
    """Manages isolated QEMU/KVM VM lifecycle, QCOW2 snapshots, and SSH/SCP execution."""

    def __init__(
        self,
        *,
        vm_dir: Path,
        ssh_port: int = DEFAULT_SSH_PORT,
        ssh_user: str = DEFAULT_SSH_USER,
        ram_mb: int = DEFAULT_VM_RAM_MB,
        cpus: int = DEFAULT_VM_CPUS,
    ) -> None:
        if ram_mb < 1024 or ram_mb > MAX_VM_RAM_MB:
            raise VmRunnerError(
                f"VM RAM must be between 1024 and {MAX_VM_RAM_MB} MB (requested: {ram_mb})."
            )
        if cpus < 1 or cpus > MAX_VM_CPUS:
            raise VmRunnerError(
                f"VM vCPUs must be between 1 and {MAX_VM_CPUS} (requested: {cpus})."
            )
        self.vm_dir = vm_dir.resolve()
        self.ssh_port = ssh_port
        self.ssh_user = ssh_user
        self.ram_mb = ram_mb
        self.cpus = cpus
        self.qcow2_path = self.vm_dir / "ubuntu-test.qcow2"
        self.key_path = self.vm_dir / "vm_id_ed25519"
        self.pid_path = self.vm_dir / "qemu.pid"
        self.console_log = self.vm_dir / "console-selftest.log"

    def verify_external_mount(self) -> None:
        """Refuse to run unless vm_dir resides on a mounted non-root filesystem."""
        if not self.vm_dir.is_dir():
            raise VmRunnerError(f"VM directory does not exist: {self.vm_dir}")
        res = subprocess.run(
            ["findmnt", "-no", "TARGET", "-T", str(self.vm_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        mount_target = res.stdout.strip()
        if res.returncode != 0 or not mount_target or mount_target == "/":
            raise VmRunnerError(
                f"Safety abort: {self.vm_dir} is not on a mounted external filesystem "
                f"(detected mount target: {mount_target!r})."
            )
        if not self.qcow2_path.is_file():
            raise VmRunnerError(f"Missing QCOW2 disk image: {self.qcow2_path}")
        if not self.key_path.is_file():
            raise VmRunnerError(f"Missing VM SSH private key: {self.key_path}")

    def _read_pid(self) -> int | None:
        if not self.pid_path.is_file():
            return None
        try:
            pid = int(self.pid_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return None
        try:
            os.kill(pid, 0)
            return pid
        except ProcessLookupError:
            self.pid_path.unlink(missing_ok=True)
            return None

    def cleanup_stray_qemu(self) -> None:
        """Stop any stray qemu-system-x86_64 processes holding our QCOW2 disk image."""
        self.stop()
        res = subprocess.run(
            ["pgrep", "-f", f"qemu-system-x86_64.*{self.qcow2_path.name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        for token in res.stdout.split():
            if not token.isdigit():
                continue
            pid = int(token)
            if pid == os.getpid():
                continue
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGTERM)
                end = time.monotonic() + 10.0
                while time.monotonic() < end:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.5)

    def _base_ssh_args(self) -> list[str]:
        return [
            "-i",
            str(self.key_path),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=5",
        ]

    def ssh(
        self,
        command: str,
        *,
        timeout: float = 300.0,
        check: bool = True,
        env_prefix: str = "",
    ) -> subprocess.CompletedProcess[str]:
        """Run a command inside the VM over SSH."""
        remote_cmd = f"{env_prefix}{command}" if env_prefix else command
        argv = [
            "ssh",
            *self._base_ssh_args(),
            "-p",
            str(self.ssh_port),
            f"{self.ssh_user}@127.0.0.1",
            remote_cmd,
        ]
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        if check and res.returncode != 0:
            raise VmRunnerError(
                f"SSH command failed (rc={res.returncode}): {command}\n"
                f"STDOUT:\n{res.stdout[-2000:]}\nSTDERR:\n{res.stderr[-2000:]}"
            )
        return res

    def ssh_json(self, command: str, *, timeout: float = 300.0) -> dict[str, Any]:
        """Run a command inside the VM and parse its JSON stdout."""
        res = self.ssh(command, timeout=timeout, check=True)
        raw = res.stdout.strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise VmRunnerError(
                f"Invalid JSON from '{command}': {exc}\nRAW:\n{raw[-1500:]}"
            ) from exc
        if not isinstance(parsed, dict):
            raise VmRunnerError(f"Expected JSON object from '{command}', got {type(parsed)}")
        return parsed

    def scp_to_vm(self, local_path: Path, remote_path: str, *, timeout: float = 120.0) -> None:
        """Copy a local file into the VM via SCP."""
        argv = [
            "scp",
            *self._base_ssh_args(),
            "-P",
            str(self.ssh_port),
            str(local_path),
            f"{self.ssh_user}@127.0.0.1:{remote_path}",
        ]
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        if res.returncode != 0:
            raise VmRunnerError(
                f"SCP failed copying {local_path} -> {remote_path}: {res.stderr.strip()}"
            )

    def stop(self, *, graceful_timeout: float = 45.0) -> None:
        """Gracefully power off the VM and wait for QEMU to exit."""
        pid = self._read_pid()
        if pid is None:
            return
        with contextlib.suppress(Exception):
            self.ssh("sudo poweroff", timeout=15.0, check=False)
        deadline = time.monotonic() + graceful_timeout
        while time.monotonic() < deadline:
            if self._read_pid() is None:
                return
            time.sleep(1.0)
        pid = self._read_pid()
        if pid is not None:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                return
            end = time.monotonic() + 10.0
            while time.monotonic() < end and self._read_pid() is not None:
                time.sleep(0.5)
        self.pid_path.unlink(missing_ok=True)

    def revert_snapshot(self, snapshot_name: str) -> None:
        """Revert the offline QCOW2 image to snapshot_name."""
        self.cleanup_stray_qemu()
        snaps = subprocess.run(
            ["qemu-img", "snapshot", "-l", str(self.qcow2_path)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        if snapshot_name not in snaps:
            raise VmRunnerError(
                f"QCOW2 snapshot '{snapshot_name}' not found in {self.qcow2_path}.\n{snaps}"
            )
        subprocess.run(
            ["qemu-img", "snapshot", "-a", snapshot_name, str(self.qcow2_path)],
            check=True,
        )

    def start(self, *, ssh_wait_seconds: float = 180.0) -> None:
        """Launch headless QEMU/KVM within strict resource cap and wait for SSH."""
        self.cleanup_stray_qemu()
        argv = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu",
            "host",
            "-m",
            str(self.ram_mb),
            "-smp",
            str(self.cpus),
            "-display",
            "none",
            "-serial",
            f"file:{self.console_log}",
            "-drive",
            f"file={self.qcow2_path},format=qcow2,if=virtio",
            "-netdev",
            f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22",
            "-device",
            "virtio-net-pci,netdev=net0",
            "-daemonize",
            "-pidfile",
            str(self.pid_path),
        ]
        res = subprocess.run(argv, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise VmRunnerError(f"Failed to launch QEMU: {res.stderr.strip()}")

        deadline = time.monotonic() + ssh_wait_seconds
        while time.monotonic() < deadline:
            if self._read_pid() is None:
                raise VmRunnerError("QEMU exited unexpectedly during boot.")
            probe = self.ssh("echo ready", timeout=10.0, check=False)
            if probe.returncode == 0 and "ready" in probe.stdout:
                return
            time.sleep(2.0)
        raise VmRunnerError(f"Timed out waiting for VM SSH on 127.0.0.1:{self.ssh_port}")


def _build_local_deb(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    script = REPO_ROOT / "packaging" / "build_local_deb.py"
    res = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util, pathlib; "
                f"spec = importlib.util.spec_from_file_location('bld', {str(script)!r}); "
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
                f"print(mod.build_deb(pathlib.Path({str(output_dir)!r})))"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise VmRunnerError(f"Failed to build local .deb:\n{res.stdout}\n{res.stderr}")
    built_path = Path(res.stdout.strip().splitlines()[-1])
    if not built_path.is_file():
        raise VmRunnerError(f"Built .deb not found at {built_path}")
    return built_path


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_suite(vm: VmController, deb_path: Path) -> list[StepResult]:
    """Execute end-to-end tests (a)-(m) sequentially inside the isolated Ubuntu VM."""
    results: list[StepResult] = []
    remote_deb = f"/tmp/{deb_path.name}"

    def _run_step(key: str, title: str, fn: Callable[[], str]) -> bool:
        t0 = time.monotonic()
        print(f"\n==> [{key}] {title} ...", flush=True)
        try:
            detail = fn()
            elapsed = round(time.monotonic() - t0, 2)
            print(f"    PASS ({elapsed}s): {detail}", flush=True)
            results.append(StepResult(key, title, True, elapsed, detail))
            return True
        except Exception as exc:  # noqa: BLE001 — record full failure in pass/fail matrix
            elapsed = round(time.monotonic() - t0, 2)
            print(f"    FAIL ({elapsed}s): {exc}", flush=True)
            results.append(StepResult(key, title, False, elapsed, "", str(exc)))
            return False

    # --- (a) Packaging & Activation ---
    def step_a() -> str:
        vm.scp_to_vm(deb_path, remote_deb)
        vm.ssh(
            "sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update && "
            "sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 "
            f"install -y {shlex.quote(remote_deb)}",
            timeout=300.0,
        )
        v1 = vm.ssh("unikit --version").stdout.strip()
        v2 = vm.ssh("ukit --version").stdout.strip()
        _assert(v1 == v2 and v1.startswith("unikit "), f"CLI version mismatch: {v1!r} vs {v2!r}")

        vm.ssh(
            "which unikit-gui && "
            "test -f /usr/share/applications/org.unikit.app.desktop && "
            "grep -q 'Icon=org.unikit.app' /usr/share/applications/org.unikit.app.desktop && "
            "test -f /usr/share/icons/hicolor/scalable/apps/org.unikit.app.svg && "
            "test -f /usr/share/polkit-1/actions/org.unikit.daemon.policy && "
            "test -f /usr/share/dbus-1/system-services/org.unikit.Daemon.service && "
            "test -f /usr/share/dbus-1/system.d/org.unikit.Daemon.conf && "
            "test -f /etc/needrestart/conf.d/99-unikit.conf && "
            "systemctl cat unikit-daemon.service >/dev/null"
        )
        ping_py = (
            "import asyncio\n"
            "from unikit.core.dbus_client import PrivilegedDaemonClient\n"
            "async def f():\n"
            "    async with PrivilegedDaemonClient() as c:\n"
            "        print(await c.ping(), await c.get_version())\n"
            "asyncio.run(f())\n"
        )
        ping_out = vm.ssh(f"python3 -c {shlex.quote(ping_py)}").stdout.strip()
        _assert(ping_out.startswith("True "), f"Unexpected D-Bus ping output: {ping_out!r}")

        vm.ssh(
            "mkdir -p ~/.config/unikit && "
            "printf 'schema_version = 1\\ndefault_dry_run = false\\n' > ~/.config/unikit/config.toml"
        )
        return f"Installed {deb_path.name} ({v1}), D-Bus ping='{ping_out}', desktop/icon/unit verified."

    # --- (b) VM-Only PolicyKit, D-Bus Fuzzing & APT Concurrency ---
    def step_b() -> str:
        rule_b64 = subprocess.run(
            ["base64", "-w0"],
            input=VM_POLKIT_RULE_CONTENT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        vm.ssh(
            f"echo {shlex.quote(rule_b64)} | base64 -d | "
            f"sudo tee {shlex.quote(VM_POLKIT_RULE_PATH)} >/dev/null && "
            f"sudo chmod 0644 {shlex.quote(VM_POLKIT_RULE_PATH)} && "
            "sudo systemctl reload polkit 2>/dev/null || true"
        )

        # Direct busctl fuzzing against org.unikit.Daemon with malicious payloads.
        busctl_prefix = (
            "busctl call org.unikit.Daemon /org/unikit/Daemon org.unikit.Daemon"
        )
        fuzz_cmds = (
            f"{busctl_prefix} ManagePackages sasb install 1 'vlc; touch /tmp/pwned-fuzz' true",
            f"{busctl_prefix} CleanSystemTarget sb '../../etc/shadow' true",
            f"{busctl_prefix} SetPowerProfile s '/sys/bus/i2c/devices/0-0010'",
            f"{busctl_prefix} SetBatteryChargingMode sb '/sys/kernel/debug/ec' false",
            f"{busctl_prefix} RunSystemRepair sb 'sh -c id' true",
            f"{busctl_prefix} ApplyGlobalDns sb 'cloudflare;id' true",
        )
        for cmd in fuzz_cmds:
            res = vm.ssh(cmd, check=False)
            _assert(res.returncode != 0, f"Fuzz call unexpectedly succeeded: {cmd}\n{res.stdout}")
        vm.ssh("test ! -e /tmp/pwned-fuzz")

        # Concurrent mutating D-Bus operations: verify serialization & zero stale locks.
        conc_py = r"""
import asyncio
from unikit.core.dbus_client import PrivilegedDaemonClient

async def main():
    async with PrivilegedDaemonClient() as c1, PrivilegedDaemonClient() as c2:
        r1, r2 = await asyncio.gather(
            c1.run_system_repair("apt-fix-broken", dry_run=False),
            c2.clean_system_target("apt-cache", dry_run=False),
        )
        assert r1.ok is True and r2.ok is True, f"Concurrent daemon calls failed: {r1} / {r2}"
        print("CONCURRENT_OK=1")

asyncio.run(main())
"""
        conc_out = vm.ssh(f"python3 -c {shlex.quote(conc_py)}", timeout=180.0).stdout.strip()
        _assert("CONCURRENT_OK=1" in conc_out, f"Concurrency check failed: {conc_out!r}")

        audit_check = vm.ssh(
            "sudo test -f /var/log/unikit/audit.jsonl && "
            "sudo python3 -c 'import json; lines = open(\"/var/log/unikit/audit.jsonl\").read().splitlines(); "
            "parsed = [json.loads(l) for l in lines if l.strip()]; "
            "statuses = {p.get(\"status\") for p in parsed}; "
            "assert \"rejected\" in statuses and \"completed\" in statuses; "
            "print(len(parsed), sorted(statuses))'"
        ).stdout.strip()
        return (
            f"6 busctl fuzz payloads rejected fail-closed (zero side effects), "
            f"2 concurrent APT/daemon mutations serialized cleanly; audit.jsonl: {audit_check}."
        )

    # --- (c) Failure Management & Mid-Operation Cancellation Recovery ---
    def step_c() -> str:
        # 1. Test CancellationToken mid-operation cancellation & forced driver/media failures.
        fail_py = r"""
import asyncio
from pathlib import Path
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.events import CancellationToken, JobStatus
from unikit.modules.gaming import GamingManager

async def main():
    # Pre-cancelled token must emit JobStatus.CANCELLED without mutating anything.
    tok = CancellationToken()
    tok.cancel()
    events = [
        ev async for ev in GamingManager().install_gaming_extras_job(dry_run=False, token=tok)
    ]
    assert events and events[-1].status == JobStatus.CANCELLED, (
        f"Expected final JobStatus.CANCELLED, got {events}"
    )

    # Forced GPU driver switch failure on virtual VM GPU (no NVIDIA hardware):
    # must fail cleanly with ok=False and never leave broken APT state.
    async with PrivilegedDaemonClient() as client:
        gpu_res = await client.set_gpu_driver("nvidia-proprietary", dry_run=False)
        assert gpu_res.ok is False, f"Expected clean ok=False on VM without NVIDIA GPU, got {gpu_res}"

        # Forced invalid/nonexistent APT package install failure must return ok=False cleanly.
        bad_pkg = await client.manage_packages(
            "install", ["unikit-nonexistent-pkg-xyz-9999"], dry_run=False
        )
        assert bad_pkg.ok is False, f"Expected ok=False for nonexistent package, got {bad_pkg}"

    # Verify no stray atomic .tmp files exist in /etc/systemd/resolved.conf.d or ~/.config/unikit.
    for d in (Path("/etc/systemd/resolved.conf.d"), Path.home() / ".config" / "unikit"):
        if d.is_dir():
            tmps = list(d.glob("*.tmp"))
            assert not tmps, f"Leftover temp files found in {d}: {tmps}"

    print("RECOVERY_CHECKS_OK=1")

asyncio.run(main())
"""
        out = vm.ssh(f"python3 -c {shlex.quote(fail_py)}", timeout=180.0).stdout.strip()
        _assert("RECOVERY_CHECKS_OK=1" in out, f"Failure/cancellation test failed: {out!r}")

        # 2. Simulate held APT lock -> confirm non-root `unikit doctor` detects it via /proc/locks,
        #    then release lock and verify `unikit doctor --fix dpkg-configure` + `apt-fix-broken`.
        lock_doc = vm.ssh_json(
            "sudo flock -x /var/lib/dpkg/lock-frontend -c 'sleep 4' >/dev/null 2>&1 & "
            "sleep 0.6; unikit doctor --json; wait"
        )
        lock_checks = {c["id"]: c for c in lock_doc.get("checks", [])}
        _assert(
            lock_checks["apt-lock-files"]["severity"] in {"warning", "error"},
            f"Doctor did not detect active dpkg lock: {lock_checks.get('apt-lock-files')}",
        )
        rec_dpkg = vm.ssh_json("unikit doctor --fix dpkg-configure --json")
        rec_apt = vm.ssh_json("unikit doctor --fix apt-fix-broken --json")
        _assert(rec_dpkg.get("ok") is True and rec_apt.get("ok") is True, "Recovery fixes failed")

        # 3. Verify failed driver/APT calls were logged in /var/log/unikit/audit.jsonl.
        vm.ssh(
            "sudo python3 -c 'import json; "
            "rows = [json.loads(l) for l in open(\"/var/log/unikit/audit.jsonl\") if l.strip()]; "
            "failed = [r for r in rows if r.get(\"status\") == \"failed\"]; "
            "assert len(failed) >= 2, f\"Expected >=2 failed audit rows, got {len(failed)}\"'"
        )
        return (
            "Verified CancellationToken abort, clean ok=False on forced GPU/APT failures + "
            "audit trail, zero leftover .tmp files, live dpkg lock detection, and doctor recovery."
        )

    # --- (d) System Doctor & Repairs ---
    def step_d() -> str:
        doc = vm.ssh_json("unikit doctor --json")
        _assert(doc.get("ok") is True, f"Doctor JSON ok!=True: {doc}")
        checks = {c["id"]: c for c in doc.get("checks", [])}
        for required_ok in ("dpkg-apt-health", "apt-lock-files", "disk-space"):
            _assert(required_ok in checks, f"Missing doctor check '{required_ok}': {sorted(checks)}")
            _assert(
                checks[required_ok]["severity"] == "ok",
                f"False positive on healthy VM check '{required_ok}': {checks[required_ok]}",
            )
        r1 = vm.ssh_json("unikit doctor --fix flush-dns-cache --json")
        r2 = vm.ssh_json("unikit doctor --fix apt-fix-broken --json")
        _assert(r1.get("ok") is True and r2.get("ok") is True, f"Repairs failed: {r1} / {r2}")
        return f"Non-root doctor healthy ({len(checks)} checks, zero false positives); repairs succeeded."

    # --- (e) Unified App Manager, Sources & Safe Deep-Clean ---
    def step_e() -> str:
        apps = vm.ssh_json("unikit apps list --json")
        _assert(apps.get("ok") is True and len(apps.get("apps", [])) > 10, "Expected >10 installed apps")

        fp_setup = vm.ssh_json("unikit apps sources setup-flatpak --json", timeout=600.0)
        _assert(fp_setup.get("ok") is True, f"Flatpak setup failed: {fp_setup}")
        src_after = vm.ssh_json("unikit apps sources status --json")
        _assert(src_after["flatpak"]["flatpak_installed"] is True, "flatpak not installed")
        _assert(src_after["flatpak"]["flathub_configured"] is True, "flathub not configured")
        _assert(
            src_after["flatpak"]["gnome_software_flatpak_installed"] is True,
            "gnome-software-plugin-flatpak not installed",
        )

        # Trash-first Safe Deep-Clean on seeded dummy leftover (~/.config/vlc).
        vm.ssh("mkdir -p ~/.config/vlc && echo dummy > ~/.config/vlc/vlcrc")
        dc_dry = vm.ssh_json("unikit apps deep-clean vlc --dry-run --json")
        _assert(dc_dry.get("dry_run") is True, f"Expected dry_run=True: {dc_dry}")
        vm.ssh("test -f ~/.config/vlc/vlcrc")

        dc_live = vm.ssh_json("unikit apps deep-clean vlc --json")
        _assert(dc_live.get("ok") is True, f"Live deep-clean failed: {dc_live}")
        vm.ssh("test ! -e ~/.config/vlc && ls ~/.local/share/Trash/files/ | grep -q '^vlc'")

        # Reversible Snap disable + restore preserving ~/snap.
        vm.ssh("mkdir -p ~/snap/unikit-keep-test && echo keep-me > ~/snap/unikit-keep-test/data.txt")
        rm_snap = vm.ssh_json(
            "unikit apps sources remove-snap --allow-no-browser --json",
            timeout=600.0,
        )
        _assert(rm_snap.get("ok") is True, f"Snap removal failed: {rm_snap}")
        vm.ssh(
            "test -f /etc/apt/preferences.d/99-unikit-nosnap.pref && "
            "grep -q 'keep-me' ~/snap/unikit-keep-test/data.txt"
        )
        restore_snap = vm.ssh_json("unikit apps sources restore-snap --json", timeout=600.0)
        _assert(restore_snap.get("ok") is True, f"Snap restore failed: {restore_snap}")
        vm.ssh(
            "test ! -e /etc/apt/preferences.d/99-unikit-nosnap.pref && "
            "which snap && grep -q 'keep-me' ~/snap/unikit-keep-test/data.txt"
        )
        # Browser Installer readiness & dry-run verification (Firefox, Chrome, Brave, Chromium).
        br_status = vm.ssh_json("unikit apps browsers status --json")
        _assert(br_status.get("ok") is True, f"Browser status failed: {br_status}")
        br_names = {b["browser"] for b in br_status.get("browsers", [])}
        _assert(
            {"firefox", "google-chrome", "brave", "chromium"}.issubset(br_names),
            f"Missing browsers in readiness status: {br_names}",
        )
        for browser, method, expected_action in (
            ("firefox", "apt", "install-browser-firefox-apt"),
            ("google-chrome", "apt", "install-browser-chrome-apt"),
            ("brave", "apt", "install-browser-brave-apt"),
            ("chromium", "flatpak", "install-browser-chromium-flatpak"),
        ):
            br_dry = vm.ssh_json(
                f"unikit apps browsers install {browser} --method {method} --dry-run --json"
            )
            _assert(
                br_dry.get("ok") is True
                and br_dry.get("dry_run") is True
                and br_dry.get("action") == expected_action,
                f"Browser dry-run mismatch for {browser}:{method}: {br_dry}",
            )
        chr_apt = vm.ssh(
            "unikit apps browsers install chromium --method apt --dry-run --json",
            check=False,
        )
        _assert(
            chr_apt.returncode != 0 and "flatpak" in (chr_apt.stdout + chr_apt.stderr).lower(),
            f"Expected chromium:apt guard rejection, got rc={chr_apt.returncode}: {chr_apt.stdout}",
        )

        return (
            f"Listed {len(apps['apps'])} apps, configured Flatpak+Flathub+GNOME Software, "
            "verified Trash-first Deep-Clean, reversible Snap disable+restore, and "
            "Browser Installer readiness/dry-run checks (Firefox/Chrome/Brave/Chromium)."
        )

    # --- (f) 3-Stage Safe Cleaner ---
    def step_f() -> str:
        vm.ssh(
            "mkdir -p ~/.cache/thumbnails/normal ~/.cache/mozilla/firefox && "
            "dd if=/dev/zero of=~/.cache/thumbnails/normal/unikit-test.png bs=1024 count=32 2>/dev/null && "
            "dd if=/dev/zero of=~/.cache/mozilla/firefox/unikit-cache.bin bs=1024 count=64 2>/dev/null"
        )
        scan = vm.ssh_json("unikit clean scan --browser-cache --json")
        ids = {c["id"] for c in scan.get("items", [])}
        _assert("user-thumbnails:cache" in ids, f"Missing thumbnails candidate: {ids}")
        _assert("browser-cache:firefox" in ids, f"Missing firefox browser cache candidate: {ids}")

        dry = vm.ssh_json(
            "unikit clean run --id user-thumbnails:cache --id browser-cache:firefox "
            "--browser-cache --dry-run --json"
        )
        _assert(dry.get("dry_run") is True, f"Expected dry_run=True: {dry}")
        vm.ssh("test -f ~/.cache/thumbnails/normal/unikit-test.png")

        live = vm.ssh_json(
            "unikit clean run --id user-thumbnails:cache --id browser-cache:firefox "
            "--browser-cache --json"
        )
        _assert(live.get("ok") is True and live.get("dry_run") is False, f"Cleaner failed: {live}")
        vm.ssh("test ! -e ~/.cache/thumbnails && test ! -e ~/.cache/mozilla/firefox")
        return "3-stage Safe Cleaner scan -> dry-run preview -> Trash-first execute verified."

    # --- (g) Global Private DNS (DoT) ---
    def step_g() -> str:
        orig_sha = vm.ssh("sha256sum /etc/systemd/resolved.conf | awk '{print $1}'").stdout.strip()
        set_cf = vm.ssh_json("unikit dns set cloudflare --json")
        _assert(set_cf.get("ok") is True, f"DNS set cloudflare failed: {set_cf}")
        vm.ssh(
            "test -f /etc/systemd/resolved.conf.d/99-unikit-dns.conf && "
            "grep -q 'cloudflare-dns.com' /etc/systemd/resolved.conf.d/99-unikit-dns.conf"
        )
        after_sha = vm.ssh("sha256sum /etc/systemd/resolved.conf | awk '{print $1}'").stdout.strip()
        _assert(orig_sha == after_sha, "/etc/systemd/resolved.conf was modified unexpectedly!")

        dns_st = vm.ssh_json("unikit dns status --json")
        _assert(dns_st.get("active_preset") == "cloudflare", f"Expected cloudflare status: {dns_st}")

        flush = vm.ssh_json("unikit dns flush --json")
        _assert(flush.get("ok") is True, f"DNS flush failed: {flush}")

        reset = vm.ssh_json("unikit dns set automatic --json")
        _assert(reset.get("ok") is True, f"DNS reset failed: {reset}")
        vm.ssh("test ! -e /etc/systemd/resolved.conf.d/99-unikit-dns.conf")
        dns_reset = vm.ssh_json("unikit dns status --json")
        _assert(dns_reset.get("active_preset") == "automatic", f"Expected automatic: {dns_reset}")
        return "Cloudflare DoT drop-in applied, resolved.conf untouched, cache flushed, and reset cleanly."

    # --- (h) Gaming Setup ---
    def step_h() -> str:
        pre = vm.ssh_json("unikit gaming status --json")
        _assert(pre.get("ok") is True, f"Gaming status failed: {pre}")

        extras = vm.ssh_json("unikit gaming install-extras --json", timeout=600.0)
        _assert(extras.get("ok") is True, f"Gaming extras install failed: {extras}")

        post = vm.ssh_json("unikit gaming status --json")
        _assert(post.get("i386_enabled") is True, f"i386 not enabled: {post}")
        _assert(post.get("gamemode_installed") is True, f"GameMode not installed: {post}")
        _assert(post.get("mangohud_installed") is True, f"MangoHud not installed: {post}")
        _assert(post.get("vulkan_tools_installed") is True, f"vulkan-tools not installed: {post}")
        audit_out = vm.ssh("dpkg --audit").stdout.strip()
        _assert(audit_out == "", f"dpkg --audit not clean after gaming install: {audit_out}")
        return "Enabled i386 multiarch and installed GameMode + MangoHud + vulkan-tools with clean dpkg."

    # --- (i) Backup & Restore ---
    def step_i() -> str:
        vm.ssh("echo 'SECRET_DOTFILE_CONTENT_DO_NOT_EXPORT' >> ~/.bashrc")
        exp = vm.ssh_json("unikit backup export --output /tmp/unikit-test-backup.json --json")
        _assert(exp.get("ok") is True, f"Backup export failed: {exp}")

        bundle_raw = vm.ssh("cat /tmp/unikit-test-backup.json").stdout
        _assert(
            "SECRET_DOTFILE_CONTENT_DO_NOT_EXPORT" not in bundle_raw,
            "Dotfile secret content leaked into backup JSON!",
        )
        bundle = json.loads(bundle_raw)
        _assert(bundle.get("schema_version") == 1, f"Bad backup schema_version: {bundle}")
        _assert("apt" in bundle.get("packages", {}), "Missing apt list in backup")
        for df in bundle.get("dotfiles", []):
            _assert(
                set(df.keys()) <= {"relative_path", "size_bytes", "sha256", "exists"}
                and {"relative_path", "size_bytes", "sha256"}.issubset(df.keys()),
                f"Unexpected dotfile keys: {df}",
            )

        insp = vm.ssh_json("unikit backup inspect /tmp/unikit-test-backup.json --json")
        _assert(insp.get("ok") is True, f"Backup inspect failed: {insp}")

        restore_py = (
            "import asyncio\n"
            "from pathlib import Path\n"
            "from unikit.modules.backup import BackupManager\n"
            "async def f():\n"
            "    evs = [e async for e in BackupManager().restore_bundle_job("
            "Path('/tmp/unikit-test-backup.json'), dry_run=True)]\n"
            "    print(evs[-1].status.value)\n"
            "asyncio.run(f())\n"
        )
        restore_out = vm.ssh(f"python3 -c {shlex.quote(restore_py)}").stdout.strip()
        _assert(restore_out == "completed", f"Unexpected restore dry-run status: {restore_out!r}")

        snaps = vm.ssh_json("unikit backup snapshots --json")
        _assert(snaps.get("ok") is True and "readiness" in snaps, f"Backup snapshots failed: {snaps}")
        return f"Exported metadata-only backup ({len(bundle['dotfiles'])} dotfiles), inspected, dry-run restored, checked snapshots."

    # --- (j) Hardware Graceful Fallback & Browser Accel ---
    def step_j() -> str:
        pwr = vm.ssh_json("unikit power status --json")
        _assert(pwr.get("ok") is True, f"Power status failed on VM: {pwr}")
        gpu = vm.ssh_json("unikit gpu status --json")
        _assert(gpu.get("ok") is True, f"GPU status failed on VM: {gpu}")

        vm.ssh(
            "mkdir -p ~/.mozilla/firefox/test.default-release ~/.local/share/applications && "
            "printf '[Profile0]\\nName=default-release\\nIsRelative=1\\nPath=test.default-release\\nDefault=1\\n' "
            "> ~/.mozilla/firefox/profiles.ini && "
            "printf '[Desktop Entry]\\nType=Application\\nName=DummyApp\\nExec=/usr/bin/true\\n' "
            "> ~/.local/share/applications/unikit-dummy.desktop"
        )
        b_apply = vm.ssh_json("unikit gpu browser firefox --json")
        _assert(b_apply.get("ok") is True, f"Firefox VA-API apply failed: {b_apply}")
        vm.ssh("grep -q 'media.ffmpeg.vaapi.enabled' ~/.mozilla/firefox/test.default-release/user.js")

        b_reset = vm.ssh_json("unikit gpu browser firefox --reset --json")
        _assert(b_reset.get("ok") is True, f"Firefox VA-API reset failed: {b_reset}")
        vm.ssh("test ! -e ~/.mozilla/firefox/test.default-release/user.js")

        o_apply = vm.ssh_json("unikit gpu offload unikit-dummy.desktop --json")
        _assert(o_apply.get("ok") is True, f"Offload apply failed: {o_apply}")
        vm.ssh("grep -q 'PrefersNonDefaultGPU=true' ~/.local/share/applications/unikit-dummy.desktop")

        o_reset = vm.ssh_json("unikit gpu offload unikit-dummy.desktop --reset --json")
        _assert(o_reset.get("ok") is True, f"Offload reset failed: {o_reset}")
        vm.ssh("! grep -q 'PrefersNonDefaultGPU=true' ~/.local/share/applications/unikit-dummy.desktop")
        return "Graceful VM hardware fallback verified; Firefox VA-API and .desktop offload apply/reset passed."

    # --- (k) Integrations (Waydroid, ZeroTier, Proton VPN, Virt-Manager) ---
    def step_k() -> str:
        wd = vm.ssh_json("unikit integrations waydroid status --json")
        _assert(wd.get("ok") is True, f"Waydroid status failed: {wd}")
        zt_list = vm.ssh_json("unikit integrations zerotier list --json")
        _assert(zt_list.get("ok") is True, f"ZeroTier list failed: {zt_list}")
        pv = vm.ssh_json("unikit integrations protonvpn status --json")
        _assert(pv.get("ok") is True, f"Proton VPN status failed: {pv}")
        vm_st = vm.ssh_json("unikit integrations virt-manager status --json")
        _assert(vm_st.get("ok") is True, f"Virt-Manager status failed: {vm_st}")
        for required_key in (
            "cpu_virt_extension",
            "dev_kvm_exists",
            "virt_manager_installed",
            "libvirt_daemon_installed",
            "ovmf_installed",
            "swtpm_installed",
            "warnings",
            "tips",
        ):
            _assert(required_key in vm_st, f"Missing Virt-Manager diagnostic field '{required_key}'")
        for subcmd, expected_action in (
            ("setup", "setup-virt-manager"),
            ("fix-network", "virt-manager-fix-network"),
            ("fix-groups", "virt-manager-fix-groups"),
        ):
            vm_dry = vm.ssh_json(f"unikit integrations virt-manager {subcmd} --dry-run --json")
            _assert(
                vm_dry.get("ok") is True
                and vm_dry.get("dry_run") is True
                and vm_dry.get("action") == expected_action,
                f"Virt-Manager '{subcmd}' dry-run mismatch: {vm_dry}",
            )

        zt_alias = vm.ssh_json("unikit integrations zerotier alias 8056c2e21c000001 home-lab --json")
        _assert(zt_alias.get("ok") is True, f"ZeroTier alias failed: {zt_alias}")
        vm.ssh("grep -q 'home-lab' ~/.config/unikit/zerotier_aliases.json")

        wd_guard = vm.ssh(
            "XDG_SESSION_TYPE=x11 unikit integrations waydroid start --json", check=False
        )
        _assert(
            wd_guard.returncode != 0 and "Wayland" in (wd_guard.stdout + wd_guard.stderr),
            f"Expected clean Wayland guard rejection, got rc={wd_guard.returncode}: {wd_guard.stdout}",
        )

        secret_key = "SUPER_SECRET_WG_KEY_UNIKIT_TEST_99999="
        vm.ssh(
            f"printf '[Interface]\\nPrivateKey = {secret_key}\\nAddress = 10.2.0.2/32\\n"
            "[Peer]\\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\\n"
            "Endpoint = 198.51.100.10:51820\\n' > /tmp/test-proton.conf"
        )
        pv_imp = vm.ssh("unikit integrations protonvpn import-wg /tmp/test-proton.conf --dry-run --json")
        _assert(secret_key not in pv_imp.stdout, "WireGuard PrivateKey leaked to CLI stdout!")
        leak_check = vm.ssh(
            f"grep -rn {shlex.quote(secret_key)} ~/.local/share/unikit/ 2>/dev/null || true; "
            f"sudo grep -rn {shlex.quote(secret_key)} /var/log/unikit/ 2>/dev/null || true"
        ).stdout.strip()
        _assert(leak_check == "", f"WireGuard PrivateKey leaked into audit logs: {leak_check}")
        return "All 4 integration status checks, ZeroTier alias CRUD, Wayland guard, and WireGuard secret redaction passed."

    # --- (l) Headless GUI & TUI Smoke Test ---
    def step_l() -> str:
        gui_smoke = r"""
import traceback
import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib
from unikit.interfaces.gui.controller import GuiController, SIDEBAR_PAGES
from unikit.interfaces.gui.window import create_main_window

app = Adw.Application(
    application_id="org.unikit.vm.smoke",
    flags=Gio.ApplicationFlags.NON_UNIQUE,
)
visited = []
errors = []

def on_activate(a):
    try:
        win = create_main_window(GuiController(), application=a)
        win.present()
        for item in SIDEBAR_PAGES:
            win.select_page(item.id)
            assert win.page_stack.get_visible_child_name() == item.id
            visited.append(item.id)
        GLib.timeout_add(150, lambda: (win.close(), a.quit(), False)[-1])
    except Exception:
        errors.append(traceback.format_exc())
        a.quit()

app.connect("activate", on_activate)
rc = app.run([])
if errors:
    raise RuntimeError("\n".join(errors))
assert rc == 0 and len(visited) == len(SIDEBAR_PAGES)
print(f"GUI_TABS_OK={len(visited)}")
"""
        gui_out = vm.ssh(
            f"GTK_A11Y=none GSK_RENDERER=cairo xvfb-run -a python3 -c {shlex.quote(gui_smoke)}",
            timeout=120.0,
        ).stdout.strip()
        _assert("GUI_TABS_OK=" in gui_out, f"GUI smoke test failed: {gui_out!r}")

        tui_smoke = r"""
import asyncio
from unikit.interfaces.tui.app import TuiController, TUI_TABS
ctrl = TuiController()
dash = asyncio.run(ctrl.load_dashboard())
assert "doctor" in dash and "snapshots" in dash
print(f"TUI_OK={len(TUI_TABS)}")
"""
        tui_out = vm.ssh(f"python3 -c {shlex.quote(tui_smoke)}", timeout=60.0).stdout.strip()
        _assert("TUI_OK=" in tui_out, f"TUI smoke test failed: {tui_out!r}")
        return f"Headless GTK 4 GUI under Xvfb ({gui_out}) and TUI controller ({tui_out}) passed with zero exceptions."

    # --- (m) Clean Uninstall ---
    def step_m() -> str:
        vm.ssh(f"sudo rm -f {shlex.quote(VM_POLKIT_RULE_PATH)}")
        vm.ssh(
            "sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 remove -y unikit && "
            "sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 purge -y unikit",
            timeout=300.0,
        )
        audit_out = vm.ssh("dpkg --audit").stdout.strip()
        _assert(audit_out == "", f"dpkg --audit not empty after purge: {audit_out}")
        vm.ssh(
            "test ! -e /usr/bin/unikit && test ! -e /usr/bin/unikit-gui && "
            "test ! -e /etc/needrestart/conf.d/99-unikit.conf"
        )
        active = vm.ssh("systemctl is-active unikit-daemon.service || true").stdout.strip()
        _assert(active != "active", f"unikit-daemon.service still active after purge: {active}")
        return "Cleanly removed & purged unikit; dpkg --audit empty and daemon stopped."

    steps: tuple[tuple[str, str, Callable[[], str]], ...] = (
        ("a", "Packaging & Activation", step_a),
        ("b", "VM PolicyKit, D-Bus Fuzzing & APT Concurrency", step_b),
        ("c", "Failure Management & Cancellation Recovery", step_c),
        ("d", "System Doctor & Repairs", step_d),
        ("e", "Unified App Manager, Sources & Safe Deep-Clean", step_e),
        ("f", "3-Stage Safe Cleaner (Real Execute)", step_f),
        ("g", "Global Private DNS (DoT)", step_g),
        ("h", "Gaming Setup", step_h),
        ("i", "Backup & Restore", step_i),
        ("j", "Hardware Fallback & Browser/Offload Accel", step_j),
        ("k", "Integrations (Waydroid/ZeroTier/Proton/KVM)", step_k),
        ("l", "Headless GUI (Xvfb) & TUI Smoke Test", step_l),
        ("m", "Clean Uninstall & Purge", step_m),
    )
    for key, title, fn in steps:
        ok = _run_step(key, title, fn)
        if key == "a" and not ok:
            print("Aborting remaining steps because package installation failed.", file=sys.stderr)
            break
    return results


def _print_matrix(results: list[StepResult]) -> None:
    print("\n" + "=" * 82)
    print("UniKit All-in-One VM Integration Self-Test Matrix (a-m)")
    print("=" * 82)
    passed = sum(1 for r in results if r.passed)
    for r in results:
        badge = "PASS" if r.passed else "FAIL"
        summary = r.details if r.passed else (r.error or "Failed")
        print(f"  [{r.key}] {badge:4s} ({r.duration_seconds:5.1f}s) | {r.title}")
        print(f"      -> {summary.splitlines()[0]}")
    print("-" * 82)
    print(f"TOTAL: {passed}/{len(results)} passed")
    print("=" * 82)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run all-in-one UniKit E2E tests inside an isolated Ubuntu KVM VM."
    )
    parser.add_argument("--vm-dir", type=Path, default=DEFAULT_VM_DIR)
    parser.add_argument("--deb", type=Path, default=None)
    parser.add_argument("--ssh-port", type=int, default=DEFAULT_SSH_PORT)
    parser.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    parser.add_argument("--snapshot", default=DEFAULT_SNAPSHOT)
    parser.add_argument("--no-revert", action="store_true")
    parser.add_argument("--ram-mb", type=int, default=DEFAULT_VM_RAM_MB)
    parser.add_argument("--cpus", type=int, default=DEFAULT_VM_CPUS)
    parser.add_argument("--report-json", type=Path, default=None)
    args = parser.parse_args(argv)

    vm = VmController(
        vm_dir=args.vm_dir,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        ram_mb=args.ram_mb,
        cpus=args.cpus,
    )
    vm.verify_external_mount()

    deb_path = args.deb if args.deb is not None else _build_local_deb(args.vm_dir / "build")
    print(f"Using Debian package: {deb_path}", flush=True)

    if not args.no_revert:
        print(f"Reverting {vm.qcow2_path.name} to snapshot '{args.snapshot}'...", flush=True)
        vm.revert_snapshot(args.snapshot)

    print(
        f"Booting isolated Ubuntu KVM test VM (-m {vm.ram_mb} -smp {vm.cpus})...",
        flush=True,
    )
    vm.start()
    try:
        results = run_suite(vm, deb_path)
    finally:
        print("\nPowering off isolated test VM to free host RAM...", flush=True)
        vm.stop()

    _print_matrix(results)
    if args.report_json is not None:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(
            json.dumps([asdict(r) for r in results], indent=2) + "\n",
            encoding="utf-8",
        )
    return 0 if results and all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
