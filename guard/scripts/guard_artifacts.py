"""Bounded metadata for conventional web output directories. Never open a build file."""

from collections import Counter
from dataclasses import dataclass, field
from itertools import islice
import os
import stat

ROOTS = (("dist",), ("build",), ("out",), (".next", "static"), (".output", "public"))
TYPES = {
    "js": "JS",
    "html": "HTML",
    "css": "CSS",
    "json": "JSON",
    "map": "소스맵",
    "compressed": "압축본",
}
EXTENSIONS = {
    **{key: key for key in TYPES if key != "compressed"},
    "cjs": "js",
    "mjs": "js",
    "htm": "html",
    "br": "compressed",
    "gz": "compressed",
}
LIMIT = 10000
DEPTH = 12
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@dataclass
class Artifacts:
    counts: Counter = field(default_factory=Counter)
    entries: int = 0
    projects: int = 0
    directories: int = 0
    partial: bool = False

    def inspect(self, parent, names):
        """Called only inside the manifest-bounded source walk."""
        try:
            for name in ("package.json", "pnpm-workspace.yaml"):
                if name in names:
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        break
            else:
                return
            self.projects += 1
            for parts in ROOTS:
                if parts[0] in names:
                    self.visit(parent, parts[0], parts[1:], 0)
        except OSError:
            self.partial = True

    def visit(self, parent, name, subpath, depth):
        if self.entries >= LIMIT or depth > DEPTH:
            self.partial = True
            return
        try:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(before.st_mode):
                self.partial = True
                return
            fd = os.open(name, FLAGS, dir_fd=parent)
            try:
                if not os.path.samestat(before, os.fstat(fd)):
                    self.partial = True
                    return
                if subpath:
                    try:
                        os.stat(subpath[0], dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        return
                    self.visit(fd, subpath[0], subpath[1:], depth)
                else:
                    self.directories += depth == 0
                    self.walk(fd, depth)
                if os.fstat(fd).st_mtime_ns != before.st_mtime_ns or not os.path.samestat(
                    before, os.stat(name, dir_fd=parent, follow_symlinks=False)
                ):
                    self.partial = True
            finally:
                os.close(fd)
        except OSError:
            self.partial = True

    def walk(self, directory, depth):
        remaining = LIMIT - self.entries
        with os.scandir(directory) as entries:
            names = [entry.name for entry in islice(entries, remaining + 1)]
        if len(names) > remaining:
            self.entries = LIMIT
            self.partial = True
            return
        self.entries += len(names)
        for name in sorted(names):
            if name.startswith(".") or name.lower() in ("node_modules", "vendor"):
                continue
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except OSError:
                self.partial = True
                continue
            if stat.S_ISDIR(info.st_mode):
                self.visit(directory, name, (), depth + 1)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                suffix = name.rpartition(".")[2].lower() if "." in name else ""
                kind = EXTENSIONS.get(suffix)
                if kind:
                    self.counts[kind] += 1
            else:
                self.partial = True

    def report(self, incomplete):
        partial = self.partial or incomplete
        return {
            "status": "partial" if partial else "counted" if self.projects else "skipped",
            "directories": self.directories,
            "counts": dict(self.counts),
            "total": sum(self.counts.values()) if self.projects or partial else None,
        }


def describe(data):
    if data["status"] == "skipped":
        return "웹 산출물 · 집계하지 않음"
    if data["total"]:
        kinds = " · ".join(
            f"{label} {data['counts'][key]}개" for key, label in TYPES.items() if key in data["counts"]
        )
        detail = f"후보 {data['total']}개 ({kinds})"
    elif data["status"] == "partial":
        detail = "발견 여부 미확인"
    else:
        detail = "대상 형식 파일 미발견" if data["directories"] else "기본 출력 폴더 미발견"
    prefix = "부분 집계 · " if data["status"] == "partial" else ""
    return f"웹 산출물 · {prefix}{detail} · 내용과 배포 여부 미확인"
