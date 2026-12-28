"""Bounded metadata for conventional web output directories. Never open a build file."""

from collections import Counter
from dataclasses import dataclass, field
from itertools import islice
import json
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
MAX_ROWS = 200
DISPLAY_ROWS = 8
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@dataclass
class Artifacts:
    counts: Counter = field(default_factory=Counter)
    entries: int = 0
    states: Counter = field(default_factory=Counter)
    rows: list = field(default_factory=list)
    directories: int = 0
    partial: bool = False

    def inspect(self, parent, names, path):
        """Called only inside the manifest-bounded source walk."""
        try:
            for name in ("package.json", "pnpm-workspace.yaml"):
                if name in names:
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        break
            else:
                return
            manifest = path / name
            # Only the traversal budget is shared. Each package owns its output counts and gaps.
            package = Package(entries=self.entries)
            for parts in ROOTS:
                if parts[0] in names:
                    package.visit(parent, parts[0], parts[1:], 0)
            self.entries = package.entries
            self.partial |= package.partial
            self.directories += package.directories
            self.counts.update(package.counts)
            self.states[package.state()] += 1
            if len(self.rows) < MAX_ROWS:
                self.rows.append((manifest, package))
        except OSError:
            self.partial = True

    def report(self, incomplete):
        partial = self.partial or incomplete
        return {
            "status": "partial" if partial else "counted" if self.states else "skipped",
            "directories": self.directories,
            "counts": dict(self.counts),
            "total": sum(self.counts.values()) if self.states or partial else None,
        }

    def packages(self, paths):
        numbers = {path: n for n, path in enumerate(paths, 1)}
        total = sum(self.states.values())
        return dict(
            total=total,
            states=dict(self.states),
            omitted=total - len(self.rows),
            rows=[
                dict(
                    number=n,
                    manifest=numbers.get(path),
                    state=package.state(),
                    directories=package.directories,
                    counts=dict(package.counts),
                    total=sum(package.counts.values()),
                )
                for n, (path, package) in enumerate(self.rows, 1)
            ],
        )


@dataclass
class Package:
    entries: int
    counts: Counter = field(default_factory=Counter)
    directories: int = 0
    partial: bool = False

    def state(self):
        if self.partial:
            return "partial"
        if self.counts:
            return "observed"
        return "empty" if self.directories else "absent"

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


def breakdown(counts):
    return " · ".join(f"{label} {counts[key]}개" for key, label in TYPES.items() if key in counts)


def describe(data):
    if data["status"] == "skipped":
        return "웹 산출물 · 집계하지 않음"
    if data["total"]:
        detail = f"파일 {data['total']}개 ({breakdown(data['counts'])})"
    elif data["status"] == "partial":
        detail = "발견 여부 미확인"
    else:
        detail = "대상 형식 파일 미발견" if data["directories"] else "기본 출력 폴더 미발견"
    prefix = "부분 집계 · " if data["status"] == "partial" else ""
    return f"웹 산출물 · {prefix}{detail} · 내용과 배포 여부 미확인"


def describe_packages(data, paths=None):
    if data["total"] < 2:
        return
    states = data["states"]
    yield (
        f"확인한 패키지 {data['total']}곳 · 대상 파일 집계 완료 {states.get('observed', 0)}곳"
        f" · 대상 형식 없음 {states.get('empty', 0)}곳 · 출력 폴더 없음 {states.get('absent', 0)}곳"
        f" · 부분 집계 {states.get('partial', 0)}곳"
    )
    yield "패키지에는 공통 라이브러리도 포함될 수 있습니다. 배포 앱과의 연결은 미확인입니다."
    rows = data["rows"]
    if paths is None and len(rows) > DISPLAY_ROWS:
        priority = {"partial": 0, "observed": 1, "empty": 2, "absent": 3}
        rows = sorted(rows, key=lambda row: priority[row["state"]])[:DISPLAY_ROWS]
    for row in rows:
        number = row["manifest"]
        location = f"설정 파일 {number}번" if number else "설정 파일 미검사"
        if paths is not None and number:
            location = json.dumps(str(paths[number - 1].parent), ensure_ascii=True)
        detail = breakdown(row["counts"])
        if row["state"] == "partial":
            detail = "부분 집계" + (" · " + detail if detail else " · 발견 여부 미확인")
        elif not detail:
            detail = "대상 형식 없음" if row["directories"] else "기본 출력 폴더 없음"
        yield f"  패키지 {row['number']}번 · {location} · {detail}"
    if data["total"] > len(rows):
        yield f"  상세 생략 {data['total'] - len(rows)}곳 · 위 집계에 포함"
    if paths is None:
        yield "  패키지 경로는 로컬 터미널에서만 --locations로 확인하세요."
