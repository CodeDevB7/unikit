#!/usr/bin/env python3
"""Build a local Debian (.deb) package directly from pyproject.toml and packaging/debian/."""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_changelog_version(changelog_path: Path) -> str:
    first_line = changelog_path.read_text(encoding="utf-8").splitlines()[0]
    match = re.match(r"^unikit \(([^)]+)\)", first_line)
    if not match:
        raise ValueError(f"Could not parse version from {changelog_path}: {first_line!r}")
    return match.group(1)


def _generate_script_wrapper(target: str) -> str:
    module_name, sep, func_name = target.partition(":")
    if not sep or not module_name or not func_name:
        raise ValueError(f"Invalid console script target: {target!r}")
    # Verify entrypoint exists right now before writing to the package.
    mod = importlib.import_module(module_name)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        raise TypeError(f"Console script target {target!r} is not callable.")
    return (
        "#!/usr/bin/python3\n"
        "import sys\n"
        f"from {module_name} import {func_name} as _entry\n"
        'if __name__ == "__main__":\n'
        "    sys.exit(_entry())\n"
    )


def build_deb(output_dir: Path | None = None) -> Path:
    """Stage files, verify every wrapper script, and run dpkg-deb --root-owner-group."""
    src_dir = REPO_ROOT / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts: dict[str, str] = pyproject["project"]["scripts"]
    version = _read_changelog_version(REPO_ROOT / "packaging" / "debian" / "changelog")
    dest_dir = output_dir or REPO_ROOT.parent
    deb_path = dest_dir / f"unikit_{version}_all.deb"

    with tempfile.TemporaryDirectory(prefix="unikit-deb-") as tmp:
        stage = Path(tmp)
        (stage / "DEBIAN").mkdir(parents=True)
        dist_pkgs = stage / "usr" / "lib" / "python3" / "dist-packages"
        dist_pkgs.mkdir(parents=True)
        bin_dir = stage / "usr" / "bin"
        bin_dir.mkdir(parents=True)
        doc_dir = stage / "usr" / "share" / "doc" / "unikit"
        doc_dir.mkdir(parents=True)

        shutil.copytree(
            src_dir / "unikit",
            dist_pkgs / "unikit",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )

        # Generate /usr/bin/* strictly from pyproject.toml [project.scripts].
        for script_name, target in scripts.items():
            wrapper = bin_dir / script_name
            wrapper.write_text(_generate_script_wrapper(target), encoding="utf-8")

        # Install system integration files directly from packaging/debian/unikit.install.
        install_file = REPO_ROOT / "packaging" / "debian" / "unikit.install"
        for line in install_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            src_rel, dst_rel = stripped.split(maxsplit=1)
            dst_dir = stage / dst_rel.lstrip("/")
            dst_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / src_rel, dst_dir / Path(src_rel).name)

        shutil.copy2(REPO_ROOT / "packaging" / "debian" / "copyright", doc_dir / "copyright")
        shutil.copy2(REPO_ROOT / "packaging" / "debian" / "postinst", stage / "DEBIAN" / "postinst")
        shutil.copy2(REPO_ROOT / "packaging" / "debian" / "postrm", stage / "DEBIAN" / "postrm")

        etc_dir = stage / "etc"
        if etc_dir.is_dir():
            conffiles = sorted(
                "/" + p.relative_to(stage).as_posix()
                for p in etc_dir.rglob("*")
                if p.is_file()
            )
            if conffiles:
                (stage / "DEBIAN" / "conffiles").write_text(
                    "\n".join(conffiles) + "\n", encoding="utf-8"
                )

        control_text = (
            "Package: unikit\n"
            f"Version: {version}\n"
            "Architecture: all\n"
            "Maintainer: CodeDevB7 <CodeDevB7@users.noreply.github.com>\n"
            "Depends: python3:any, libglib2.0-bin, policykit-1 | polkitd, "
            "python3-apt, python3-dbus-next\n"
            "Recommends: acl, python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, "
            "switcheroo-control, vainfo\n"
            "Suggests: flatpak, mokutil, network-manager, snapd, timeshift, "
            "ubuntu-drivers-common, waydroid, zerotier-one\n"
            "Section: utils\n"
            "Priority: optional\n"
            "Homepage: https://github.com/CodeDevB7/unikit\n"
            "Description: Native Ubuntu (GNOME / GTK 4) system management suite\n"
            " UniKit brings Windows/macOS-level simplicity exclusively to Ubuntu\n"
            " (GNOME / Wayland-first) without taking control away from Linux users.\n"
            " It provides a unified app manager (APT, Flatpak, Snap, AppImage),\n"
            " 3-stage Safe Cleaner, GPU/media VA-API acceleration wizard, Gaming setup\n"
            " (Steam & Lutris), Lenovo power and battery modes, Global Private DNS\n"
            " (DoT), and Waydroid/ZeroTier/Proton VPN/Virt-Manager helpers powered by\n"
            " a single async Core and a PolicyKit-protected D-Bus daemon.\n"
        )
        (stage / "DEBIAN" / "control").write_text(control_text, encoding="utf-8")

        # Normalize permissions (independent of host umask).
        for root, dirs, files in os.walk(stage):
            os.chmod(root, 0o755)
            for d in dirs:
                os.chmod(Path(root) / d, 0o755)
            for f in files:
                os.chmod(Path(root) / f, 0o644)
        for exe in list(bin_dir.iterdir()) + [
            stage / "DEBIAN" / "postinst",
            stage / "DEBIAN" / "postrm",
        ]:
            os.chmod(exe, 0o755)

        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(stage), str(deb_path)],
            check=True,
        )
    return deb_path


if __name__ == "__main__":
    built = build_deb()
    print(f"Built: {built}")
