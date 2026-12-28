"""Local source inventory for scan. Do not follow project links or import project code."""

from collections import Counter
from dataclasses import dataclass, field
from itertools import islice
import os
from pathlib import Path
import re
import stat
from typing import Optional

from hipot_artifacts import Artifacts
from hipot_inputs import parse_json

# A root manifest is required before descending into the working directory.
MANIFESTS = {
    "package.json": "Node.js",
    "pnpm-workspace.yaml": "pnpm",
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "manage.py": "Django",
    "pom.xml": "Maven",
    "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle",
    "settings.gradle": "Gradle",
    "settings.gradle.kts": "Gradle",
    "go.mod": "Go",
    "Cargo.toml": "Rust",
}
JS_PACKAGES = {
    "next": "Next.js",
    "vite": "Vite",
    "nuxt": "Nuxt",
    "react": "React",
    "vue": "Vue",
    "svelte": "Svelte",
}
PY_PACKAGES = {"django": "Django", "fastapi": "FastAPI", "flask": "Flask"}
WEB = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".html"}
EXTENSIONS = WEB | {
    ".py",
    ".java",
    ".kt",
    ".kts",
    ".go",
    ".rs",
    ".gradle",
    ".properties",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".xml",
}
EXCLUDED = {
    "node_modules",
    "vendor",
    "__pycache__",
    "venv",
    "site-packages",
    "build",
    "dist",
    "target",
    "out",
    "coverage",
    "runtime",
    "security-reports",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
}
MAX_FILE = 1024 * 1024
MAX_TOTAL = 32 * MAX_FILE
MAX_FILES = 2000
MAX_ENTRIES = 50000
MAX_DEPTH = 24
MAX_ROOT_ROWS = 20


@dataclass
class Inventory:
    artifacts: Optional[Artifacts] = None
    traversal_limited: bool = False
    subprojects: int = 0
    limited_subprojects: int = 0
    root_paths: Optional[list] = None
    stacks: set = field(default_factory=set)
    paths: list = field(default_factory=list)
    gaps: Counter = field(default_factory=Counter)
    limit_reasons: Counter = field(default_factory=Counter)
    links: Counter = field(default_factory=Counter)
    excluded: Counter = field(default_factory=Counter)
    entries: int = 0
    size: int = 0

    def note_subproject(self, path, limited):
        self.subprojects += 1
        self.limited_subprojects += int(limited)
        rows = self.root_paths
        if rows is None:
            return
        # Stable order within each group, bounded even if every folder has a manifest.
        if limited and self.limited_subprojects <= MAX_ROOT_ROWS:
            rows.insert(self.limited_subprojects - 1, path)
            if len(rows) > MAX_ROOT_ROWS:
                rows.pop()
        elif len(rows) < MAX_ROOT_ROWS:
            rows.append(path)

    def limited(self, reason):
        self.gaps["limit"] += 1
        self.limit_reasons[reason] += 1
        if reason in ("entries", "depth"):
            self.traversal_limited = True

    def linked(self, kind):
        self.gaps["link"] += 1
        self.links[kind] += 1


def regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def identify(inventory, name, content):
    """Return only known labels. Package names, scripts and scripts' output are untrusted."""
    if name not in MANIFESTS:
        return
    inventory.stacks.add(MANIFESTS[name])
    if name == "package.json":
        try:
            manifest = parse_json(content, "package.json")
            if not isinstance(manifest, dict):
                raise ValueError
            for key in (
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ):
                group = manifest.get(key, {})
                if not isinstance(group, dict):
                    raise ValueError
                inventory.stacks.update(label for dep, label in JS_PACKAGES.items() if dep in group)
        except ValueError:
            inventory.gaps["invalid_manifest"] += 1
    elif name == "requirements.txt":
        for row in content.decode("utf-8-sig").splitlines():
            package = re.match(r"^\s*([a-zA-Z0-9._-]+)(?=[\[<>=!~;@\s]|$)", row)
            if package and package[1].lower() in PY_PACKAGES:
                inventory.stacks.add(PY_PACKAGES[package[1].lower()])


def read_regular(directory, name, before, limit):
    if not regular(before) or before.st_size > limit:
        raise OSError
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        current = os.fstat(fd)
        if (
            not regular(current)
            or not os.path.samestat(before, current)
            or before.st_size != current.st_size
        ):
            raise OSError
        data = stream.read(limit + 1)
        if len(data) != current.st_size or current.st_mtime_ns != os.fstat(fd).st_mtime_ns:
            raise OSError
        return data


def read_source(directory, name, before):
    data = read_regular(directory, name, before, MAX_FILE)
    if b"\0" in data:
        raise ValueError
    data.decode("utf-8")
    return data


def sources(inventory, *, preview=False, metadata_only=False):
    """Open only manifests in preview and no project files in metadata-only mode."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def walk(directory, parent, depth):
        remaining = MAX_ENTRIES - inventory.entries
        with os.scandir(directory) as entries:
            names = sorted(e.name for e in islice(entries, remaining + 1))
        if len(names) > remaining:
            inventory.limited("entries")
            inventory.entries = MAX_ENTRIES
            return
        inventory.entries += len(names)
        if not depth:
            roots = set(names).intersection(MANIFESTS)
            has_root = False
            linked_roots = []
            for name in roots:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if regular(info):
                    has_root = True
                    if not metadata_only:
                        break
                    inventory.stacks.add(MANIFESTS[name])
                elif stat.S_ISLNK(info.st_mode):
                    linked_roots.append("symbolic")
                elif stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    linked_roots.append("hard")
            if not has_root:
                inventory.gaps["no_project"] += 1
                if metadata_only:
                    for kind in linked_roots:
                        inventory.linked(kind)
                return
        if inventory.artifacts is not None:
            inventory.artifacts.inspect(directory, names, parent)
        is_subproject = False
        prior_limits = inventory.gaps["limit"]
        for name in names:
            if name.startswith(".") or name.lower() in EXCLUDED:
                inventory.excluded["ignored"] += 1
                continue
            path = parent / name
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    inventory.linked("symbolic")
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if depth >= MAX_DEPTH or inventory.entries >= MAX_ENTRIES:
                        inventory.limited("depth" if depth >= MAX_DEPTH else "entries")
                        continue
                    child = os.open(name, flags, dir_fd=directory)
                    try:
                        if not os.path.samestat(info, os.fstat(child)):
                            raise OSError
                        yield from walk(child, path, depth + 1)
                    finally:
                        os.close(child)
                    continue
                if name not in MANIFESTS and path.suffix.lower() not in EXTENSIONS:
                    inventory.excluded["other"] += 1
                    continue
                if not regular(info):
                    if info.st_nlink > 1:
                        inventory.linked("hard")
                    else:
                        inventory.gaps["unreadable"] += 1
                    continue
                # Reuse this stat even when the file selection budget is already spent.
                if metadata_only and depth and name in MANIFESTS:
                    is_subproject = True
                if info.st_size > MAX_FILE:
                    inventory.limited("file_size")
                    continue
                if inventory.size + info.st_size > MAX_TOTAL:
                    inventory.limited("total_size")
                    continue
                if len(inventory.paths) >= MAX_FILES:
                    inventory.limited("files")
                    continue
                inventory.size += info.st_size
                read = not metadata_only and (
                    not preview or name in ("package.json", "requirements.txt")
                )
                data = read_source(directory, name, info) if read else None
                if name in MANIFESTS:
                    if metadata_only:
                        inventory.stacks.add(MANIFESTS[name])
                    else:
                        identify(inventory, name, data)
                inventory.paths.append(path)
                yield len(inventory.paths), path, data
            except OSError:
                inventory.gaps["unreadable"] += 1
            except ValueError:
                inventory.gaps["encoding"] += 1
        if is_subproject:
            inventory.note_subproject(parent, inventory.gaps["limit"] > prior_limits)

    root = os.open(".", flags)
    try:
        yield from walk(root, Path(), 0)
    finally:
        os.close(root)
