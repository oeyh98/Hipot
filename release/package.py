"""Rebuild hipot and Moa ZIPs from an explicit source list, without Git or previous ZIPs."""

import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / "release/files.txt"
REQUIRED = {
    "START-HERE.md",
    ".agents/plugins/marketplace.json",
    ".claude-plugin/marketplace.json",
    "hipot/plugin.json",
    "hipot/.claude-plugin/plugin.json",
    "hipot/scripts/scan.py",
    "hipot/scripts/review.py",
    "Makefile",
    "moa/run.py",
}


def read_files(root, manifest):
    names = manifest.read_text(encoding="utf-8").splitlines()
    if names != sorted(set(names)) or not REQUIRED.issubset(names):
        raise ValueError("Check the sorted release list for missing or repeated entries")
    files = {}
    for name in names:
        path = Path(name)
        if (
            (not name.startswith(("hipot/", "moa/")) and name not in REQUIRED)
            or not re.fullmatch(r"[A-Za-z0-9._/-]+", name)
            or path.as_posix() != name
            or {"..", "node_modules", "runtime", "__pycache__", "outputs", ".git"} & set(path.parts)
            or any(part.startswith(".env") for part in path.parts)
        ):
            raise ValueError("Invalid release path")
        source = root / path
        info = source.lstat()
        if (
            source.resolve(strict=True) != source
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
        ):
            raise ValueError(f"Expected a regular source file: {name}")
        files[name] = source.read_bytes()
    return files


def packages(files):
    codex = json.loads(files["hipot/plugin.json"])
    claude = json.loads(files["hipot/.claude-plugin/plugin.json"])
    version = codex["version"]
    if (
        not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        or codex["name"] != "hipot"
        or any(codex[k] != claude[k] for k in ("name", "version", "description"))
    ):
        raise ValueError("Check Codex and Claude Code metadata")
    return {
        f"hipot-{version}.zip": {
            k: v for k, v in files.items() if k != "Makefile" and not k.startswith("moa/")
        },
        f"moa-hipot-{version}.zip": {"Moa-hipot/" + k: v for k, v in files.items()},
    }


def archive(files):
    stream = BytesIO()
    with ZipFile(stream, "w") as out:
        for name, data in sorted(files.items()):
            # A fixed timestamp, permissions and order make builds independent of checkout times.
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            out.writestr(entry, data, compress_type=ZIP_DEFLATED)
    return stream.getvalue()


def verify(data, files):
    with ZipFile(BytesIO(data)) as package:
        if sorted(package.namelist()) != sorted(files):
            raise ValueError("Package file list differs from release list")
        for entry in package.infolist():
            expected = files[entry.filename]
            if (
                not stat.S_ISREG(entry.external_attr >> 16)
                or entry.file_size != len(expected)
                or package.read(entry) != expected
            ):
                raise ValueError(f"Package differs from source: {entry.filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify existing ZIPs without writing")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs")
    options = parser.parse_args()
    targets = packages(read_files(ROOT, LIST))
    pending = {}
    for name, files in targets.items():
        path = options.output / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("Expected a regular ZIP file")
        if options.check or path.exists():
            verify(path.read_bytes(), files)
        else:
            pending[path] = archive(files)
            verify(pending[path], files)
    if pending:
        options.output.mkdir(parents=True, exist_ok=True)
        for path, data in pending.items():
            with path.open("xb") as handle:
                handle.write(data)
    for name, files in targets.items():
        print(f"{name} · {len(files)} files OK")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (ValueError, OSError, BadZipFile, KeyError, TypeError) as exc:
        raise SystemExit(f"hipot packaging failed: {exc}")
