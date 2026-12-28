"""Trace only per-run synthetic markers through an isolated build's declared files."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
from hashlib import sha256
import io
import json
from itertools import islice
import os
from pathlib import Path
import re
import secrets
from tempfile import TemporaryDirectory
import zlib

from hipot_inputs import MAX_SIZE, parse_json, require
from hipot_scope import KINDS, binding_gaps, read_records
from hipot_source import read_regular

MAX_FILES = 512
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
PREFIX = b"HIPOT_PROBE_V1_"
PATTERN = re.compile(PREFIX + rb"([a-f0-9]{32})_([0-9]{2})_END")
GAPS = {
    "input": "테스트 빌드의 배포 목록과 표식 검사 기록을 확인하세요.",
    "binding": "앱·환경·빌드·실행 정보 또는 파일 목록 불일치",
    "dist": "빌드 출력 폴더 확인 불가",
    "extra": "목록 외 항목 발견 · 해당 항목은 열지 않음",
    "unreadable": "파일 누락·링크·읽기 오류 또는 크기 제한",
    "changed": "빌드 이후 파일 내용 변경",
    "format": "미지원 형식 또는 압축 해제 실패",
    "marker": "다른 실행·미등록 번호 또는 불완전한 표식",
    "control": "공개용 대조 표식 미확인",
}
DECISIONS = {
    "block": "전달 경로 확인 · 배포 차단 권고",
    "hold": "검사 미완료",
    "clear": "검사 범위에서 서버용 표식 미발견",
    "preview": "미리보기",
}


@dataclass(frozen=True)
class Probe:
    """Build adapters must only pass test substitutions, in public-then-server order."""

    run: str
    values: tuple

    def receipt(self, identity, observed, outputs, *, control):
        require(tuple(observed) == self.values, "테스트 빌드의 입력이 일치하지 않습니다.")
        require(control in outputs, "대조 표식이 전달될 파일을 지정하세요.")
        require(
            set(identity) == {"project", "app", "environment", "build", "artifact", "source"},
            "빌드 식별 정보 확인",
        )
        return dict(
            identity,
            run=self.run,
            rule_version=1,
            slots=len(self.values) - 1,
            control=control,
            files=[
                dict(id=key, path=path, sha256=sha256(raw).hexdigest())
                for key, (path, raw) in outputs.items()
            ],
        )


def new_probe(slots):
    return probe_for_run("probe-" + secrets.token_hex(16), slots)


def probe_for_run(run, slots):
    require(type(slots) is int and 1 <= slots <= 32, "서버용 표식은 1~32개입니다.")
    require(isinstance(run, str) and re.fullmatch("probe-[a-f0-9]{32}", run), "테스트 실행 번호 오류")
    nonce = run[6:]
    return Probe(
        "probe-" + nonce, tuple(f"HIPOT_PROBE_V1_{nonce}_{i:02d}_END" for i in range(slots + 1))
    )


@contextmanager
def folder(name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def metadata_bytes(directory, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    return read_regular(directory, name, info, MAX_SIZE)


def metadata(directory, name):
    return parse_json(metadata_bytes(directory, name), name)


def plan(root):
    with folder(root / "security-reports") as reports:
        project, targets = read_records(metadata(reports, "deployment.json"), inventory=True)
        raw = metadata_bytes(reports, "build-probe.json")
        receipt = parse_json(raw, "build-probe.json")
    fields = {
        "project",
        "app",
        "environment",
        "build",
        "artifact",
        "source",
        "run",
        "rule_version",
        "slots",
        "control",
        "files",
    }
    require(isinstance(receipt, dict) and receipt.keys() == fields, "input")
    probe = probe_for_run(receipt["run"], receipt["slots"])
    require(type(receipt["rule_version"]) is int and receipt["rule_version"] == 1, "input")
    require(type(receipt["build"]) is int, "input")
    require(len(targets) == 1 and targets[0]["environment"] in ("development", "preview"), "binding")
    target = targets[0]
    require(all(target[k] == receipt[k] for k in ("app", "environment")), "binding")
    require(not binding_gaps(target, receipt, project == receipt["project"]), "binding")
    files = receipt["files"]
    require(isinstance(files, list) and 0 < len(files) == len(target["files"]) <= MAX_FILES, "binding")
    entries = {}
    seen = set()
    for row in files:
        require(isinstance(row, dict) and row.keys() == {"id", "path", "sha256"}, "input")
        path = row["path"]
        require(isinstance(path, str) and len(path) <= 512 and len(path.split("/")) <= 16, "input")
        require(
            all(re.fullmatch(r"[a-zA-Z0-9_@-][a-zA-Z0-9_.@+-]*", part) for part in path.split("/")),
            "input",
        )
        require(isinstance(row["sha256"], str) and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "input")
        require(
            isinstance(row["id"], str) and row["id"] not in entries and path.lower() not in seen, "input"
        )
        entries[row["id"]] = row
        seen.add(path.lower())
    require(entries.keys() == {f["id"] for f in target["files"]}, "binding")
    require(isinstance(receipt["control"], str) and receipt["control"] in entries, "binding")
    tree = {}
    rows = []
    for index, item in enumerate(target["files"], 1):
        record = entries[item["id"]]
        *parts, name = record["path"].split("/")
        node = tree
        for part in parts:
            node = node.setdefault(part, {})
            require(isinstance(node, dict), "input")
        require(name not in node, "input")
        rows.append(
            dict(
                file=index,
                kind=item["kind"],
                control=item["id"] == receipt["control"],
                status="pending",
                public=None,
                server=None,
            )
        )
        node[name] = (record["sha256"], rows[-1])
    return probe.run[6:].encode(), receipt["slots"], tree, rows, sha256(raw).hexdigest()


def inspect_file(directory, name, digest, row, budget):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        raw = read_regular(directory, name, info, min(MAX_FILE, budget))
    except OSError:
        return "unreadable", b"", 0
    if sha256(raw).hexdigest() != digest:
        return "changed", b"", len(raw)
    size = len(raw)
    if row["kind"] == "compressed":
        if not name.lower().endswith(".gz") or not raw.startswith(b"\x1f\x8b"):
            return "format", b"", size
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                raw = stream.read(min(MAX_FILE, budget - size) + 1)
        except (OSError, EOFError, zlib.error):
            return "format", b"", size
        size += len(raw)
        if len(raw) > MAX_FILE or size > budget:
            return "unreadable", b"", size
    elif row["kind"] == "other" or name.lower().endswith((".gz", ".br", ".zip", ".zst")):
        return "format", b"", size
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return "format", b"", size
    if b"\0" in raw:
        return "format", b"", size
    return "checked", raw, size


def inspect(root, tree, nonce, slots, gaps):
    budget = MAX_TOTAL

    def walk(directory, node):
        nonlocal budget
        # Enumerate names only. Never descend into unlisted directories.
        with os.scandir(directory) as entries:
            names = {entry.name for entry in islice(entries, len(node) + 1)}
        if names - node.keys():
            gaps["extra"] += 1
        for name, child in node.items():
            if isinstance(child, dict):
                try:
                    with folder(name, directory) as sub:
                        walk(sub, child)
                except OSError:
                    gaps["dist"] += 1
                continue
            digest, row = child
            status, raw, cost = inspect_file(directory, name, digest, row, max(budget, 0))
            budget -= cost
            row["status"] = status
            if status != "checked":
                gaps[status] += 1
                continue
            seen = set()
            valid = 0
            for match in PATTERN.finditer(raw):
                if match[1] == nonce and int(match[2]) <= slots:
                    seen.add(int(match[2]))
                    valid += 1
            if valid != raw.count(PREFIX):
                gaps["marker"] += 1
                row["status"] = "marker"
            row["public"] = 0 in seen
            row["server"] = sorted(seen - {0})

    try:
        with folder(root / "dist") as directory:
            walk(directory, tree)
    except OSError:
        gaps["dist"] += 1


def check(root=Path("."), *, preview=False):
    return bound_check(root, preview=preview)[0]


def bound_check(root, *, preview=False):
    """Keep the receipt fingerprint private and tied to the same snapshot as the plan."""
    gaps = Counter()
    rows = []
    slots = fingerprint = None
    try:
        nonce, slots, tree, rows, fingerprint = plan(root)
    except (OSError, ValueError) as exc:
        gaps["binding" if str(exc) == "binding" else "input"] += 1
    else:
        if not preview:
            inspect(root, tree, nonce, slots, gaps)
            if not any(row["control"] and row["public"] for row in rows):
                gaps["control"] += 1
    leaks = sorted({slot for row in rows for slot in row["server"] or []})
    decision = "block" if leaks else "hold" if gaps else "preview" if preview else "clear"
    return dict(
        mode="build-preview" if preview else "build",
        synthetic=True,
        decision=decision,
        slots=slots,
        server=leaks if any(row["server"] is not None for row in rows) else None,
        files=rows,
        checked=sum(row["status"] == "checked" for row in rows),
        gaps=dict(gaps),
        exit_code=2 if gaps else 1 if leaks else 0,
    ), fingerprint


def demo():
    with TemporaryDirectory(prefix="hipot-build-") as temp:
        root = Path(temp)
        reports = root / "security-reports"
        reports.mkdir()
        dist = root / "dist"
        dist.mkdir()
        probe = new_probe(1)
        public, server = probe.values
        outputs = {
            "entry": ("main.js", f'const guide = "{public}";'.encode()),
            "lazy": ("lazy.js", b'export const title = "Guide";'),
            "mapping": (
                "main.js.map",
                json.dumps({"version": 3, "sourcesContent": [f"// {server}"]}).encode(),
            ),
        }
        for path, raw in outputs.values():
            (dist / path).write_bytes(raw)
        deployment = dict(
            project="demo",
            targets=[
                dict(
                    app="customer",
                    environment="development",
                    build=1,
                    artifact="example",
                    source="demo-build",
                    run=probe.run,
                    rule_version=1,
                    files=[
                        dict(id="entry", kind="js"),
                        dict(id="lazy", kind="chunk"),
                        dict(id="mapping", kind="map"),
                    ],
                )
            ],
        )
        identity = dict(
            project="demo",
            app="customer",
            environment="development",
            build=1,
            artifact="example",
            source="demo-build",
        )
        receipt = probe.receipt(identity, (public, server), outputs, control="entry")
        (reports / "deployment.json").write_text(json.dumps(deployment), encoding="utf-8")
        (reports / "build-probe.json").write_text(json.dumps(receipt), encoding="utf-8")
        return dict(check(root), mode="build-demo")


def summary(report):
    if report["mode"] == "build-demo":
        yield "[가상 예시] 내장 테스트 파일만 검사했습니다."
    yield "[hipot · 합성 테스트 빌드] " + DECISIONS[report["decision"]]
    rows = report["files"]
    if rows:
        yield f"서버용 표식 {report['slots']}개 · 배포 파일 {report['checked']}/{len(rows)}개 확인"
    if report["mode"] == "build-preview":
        yield "파일 내용은 검사하지 않았습니다."
    else:
        for row in rows:
            notes = []
            if row["control"] and not row["public"]:
                notes.append("공개 대조 표식 미확인")
            elif row["public"]:
                notes.append("공개 대조 표식 확인")
            if row["server"]:
                notes.append("서버용 표식 " + ", ".join(f"{i}번" for i in row["server"]))
            if row["status"] != "checked":
                notes.append("확인 미완료")
            if notes:
                yield f"파일 {row['file']}번 · {KINDS[row['kind']]} · " + " · ".join(notes)
    for gap in report["gaps"]:
        yield "확인 필요 · " + GAPS[gap]
    yield "테스트 표식의 전달만 확인합니다. 실제 키 노출·운영 배포 여부는 미확인입니다."
