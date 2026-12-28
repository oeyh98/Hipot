"""hipot's explicit local source check. No project commands, raw reports or network access."""

import argparse
from contextlib import nullcontext
from functools import partial
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import hipot_build  # noqa: E402
import hipot_browser  # noqa: E402
import hipot_egress  # noqa: E402
import hipot_parallel  # noqa: E402
import hipot_source  # noqa: E402
import hipot_start  # noqa: E402
from hipot_artifacts import Artifacts  # noqa: E402
from hipot_inputs import load, parse_json, require  # noqa: E402
from hipot_source import Inventory, WEB, sources  # noqa: E402

# Never resolve a scanner from the working tree or a package manager's project PATH.
BIN_DIRS = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/home/linuxbrew/.linuxbrew/bin")
TOOL_BUDGET = 90
MAX_HITS = 500
HIT_CODE = 17
PUBLIC_NAME = re.compile(
    rb"\b(?:NEXT_PUBLIC|VITE|NUXT_PUBLIC|REACT_APP)_(?:[A-Z0-9_]*_)?"
    rb"(?:SECRET(?:_KEY)?|PRIVATE_KEY|SIGNING_KEY|SERVICE_ROLE_KEY|PASSWORD)\b",
    re.IGNORECASE,
)
GAPS = {
    "no_project": "현재 폴더에 사용할 수 있는 프로젝트 설정 파일 없음",
    "no_files": "검사 가능한 소스·설정 파일 없음",
    "invalid_manifest": "package.json 형식 확인 필요",
    "link": "링크 제외",
    "unreadable": "읽기 실패·특수 파일 또는 검사 중 변경",
    "encoding": "일반 UTF-8 텍스트 아님",
    "limit": "파일 수·크기 또는 폴더 탐색 한도 초과",
    "tool_missing": "지정된 설치 경로에 Gitleaks 실행 파일 없음",
    "tool_error": "Gitleaks 실행 또는 결과 검증 실패",
    "timeout": "Gitleaks 시간 한도 초과",
    "truncated": "표시 한도 초과로 생략한 후보",
}
KINDS = {
    "public_name": "공개 환경변수에 서버 전용으로 의심되는 이름",
    "generic": "Gitleaks API 키 후보",
    "pattern": "Gitleaks 비밀값 후보",
}
SCOPE_NOTE = (
    "현재 소스·설정만 대상입니다. 배포 파일, 브라우저 전달, 실제 권한·사용 여부는 미확인입니다."
)


def executable():
    project = Path.cwd()
    for folder in BIN_DIRS:
        try:
            path = (Path(folder) / "gitleaks").resolve(strict=True)
            if not path.is_relative_to(project) and path.is_file() and os.access(path, os.X_OK):
                return path
        except (OSError, RuntimeError):
            continue
    return None


def gitleaks(tool, work, content, timeout):
    # stdin has no path and cannot inherit a repository config. Never relay tool output.
    proc = subprocess.run(
        [
            str(tool),
            "stdin",
            "--no-banner",
            "--no-color",
            "--log-level=error",
            "--redact=100",
            "--ignore-gitleaks-allow",
            "--max-decode-depth=0",
            "--report-format=json",
            "--report-path=-",
            f"--exit-code={HIT_CODE}",
        ],
        input=content,
        capture_output=True,
        cwd=work,
        env={},
        timeout=timeout,
    )
    require(not proc.stderr and proc.returncode in (0, HIT_CODE), "tool")
    rows = parse_json(proc.stdout, "tool")
    require(isinstance(rows, list) and bool(rows) == (proc.returncode == HIT_CODE), "tool")
    last = content.count(b"\n") + 1
    findings = []
    for row in rows:
        require(isinstance(row, dict) and row.get("Secret") == "REDACTED", "tool")
        line, rule = row.get("StartLine"), row.get("RuleID")
        require(
            type(line) is int and 1 <= line <= last and isinstance(rule, str) and rule.strip(),
            "tool",
        )
        findings.append((line, "generic" if rule == "generic-api-key" else "pattern"))
    return sorted(findings)


def scan(*, preview=False, first_run=True, metadata_only=False, root_paths=None):
    preview = preview or metadata_only
    inventory = Inventory(
        artifacts=Artifacts() if first_run and not preview else None,
        root_paths=root_paths if metadata_only else None,
    )
    hits = []

    def record(number, line, kind):
        if len(hits) < MAX_HITS:
            hits.append(dict(file=number, line=line, kind=kind))
        else:
            inventory.gaps["truncated"] += 1

    tool = None if preview else executable()
    checked = web_files = names_checked = 0
    deadline = monotonic() + TOOL_BUDGET
    with TemporaryDirectory(prefix="hipot-scan-") if tool else nullcontext() as work:
        for number, path, data in sources(inventory, preview=preview, metadata_only=metadata_only):
            web = path.suffix.lower() in WEB
            web_files += web
            if preview:
                continue
            if web:
                names_checked += 1
                for line, text in enumerate(data.split(b"\n"), 1):
                    if PUBLIC_NAME.search(text):
                        record(number, line, "public_name")
            if tool is None:
                inventory.gaps["tool_missing"] = 1
                continue
            remaining = deadline - monotonic()
            if remaining <= 0:
                inventory.gaps["timeout"] += 1
                continue
            try:
                rows = gitleaks(tool, work, data, min(remaining, 8))
            except subprocess.TimeoutExpired:
                inventory.gaps["timeout"] += 1
            except (OSError, ValueError):
                inventory.gaps["tool_error"] += 1
            else:
                checked += 1
                for line, kind in rows:
                    record(number, line, kind)
    total = len(inventory.paths)
    if not total and not inventory.gaps:
        inventory.gaps["no_files"] += 1
    measured = checked + names_checked > 0
    code = 2 if inventory.gaps else 1 if hits else 0
    report = dict(
        hipot_version=load(ROOT / "plugin.json")["version"],
        mode="preview" if preview else "source",
        stacks=sorted(inventory.stacks),
        files=total,
        excluded=dict(inventory.excluded),
        checks={
            "gitleaks": dict(selected=total, checked=checked),
            "public_names": dict(selected=web_files, checked=names_checked),
        },
        gaps=dict(inventory.gaps),
        candidates=len(hits) + inventory.gaps["truncated"] if measured else None,
        findings=hits if measured else None,
        not_checked=["deployment", "browser", "grants", "usage"],
        exit_code=code,
    )
    if inventory.limit_reasons:
        report["limit_reasons"] = dict(inventory.limit_reasons)
    if inventory.links:
        report["links"] = dict(inventory.links)
    if metadata_only:
        report["metadata_only"] = True
        # Root manifest labels are set before any descent, independently of selection limits.
        partial = inventory.traversal_limited or bool(inventory.gaps.get("unreadable"))
        report["subprojects"] = (
            dict(
                status="partial" if partial else "counted",
                count=inventory.subprojects,
                limited=inventory.limited_subprojects,
            )
            if inventory.stacks
            else dict(status="not_counted", count=None, limited=None)
        )
    if inventory.artifacts is not None:
        report["first_run"] = hipot_start.guidance(report, inventory)
    return report, inventory.paths


def limit_lines(reasons):
    descriptions = {
        "files": f"파일 수 한도 {hipot_source.MAX_FILES:,}개",
        "file_size": f"파일당 크기 한도 {hipot_source.MAX_FILE / 1048576:g} MiB",
        "total_size": f"전체 크기 한도 {hipot_source.MAX_TOTAL / 1048576:g} MiB",
        "entries": f"폴더 항목 한도 {hipot_source.MAX_ENTRIES:,}개",
        "depth": f"폴더 깊이 한도 {hipot_source.MAX_DEPTH}단계",
    }
    for reason, label in descriptions.items():
        if reason in reasons:
            unit = "폴더" if reason in ("entries", "depth") else "파일"
            yield f"확인 필요 · {label} 초과 · {unit} {reasons[reason]:,}개 제외"


def link_line(links):
    return (
        f"확인 필요 · 링크 제외 {sum(links.values()):,}건 · 심볼릭 링크 {links.get('symbolic', 0):,}건"
        f" · 하드 링크 {links.get('hard', 0):,}건"
    )


def root_lines(report, root_paths):
    roots = report["subprojects"]
    count = roots["count"]
    if count is None:
        return
    partial = roots["status"] == "partial"
    if not count and not partial and root_paths is None and not report.get("limit_reasons"):
        return
    scope = "일부만 집계" if partial else "확인한 범위"
    yield f"설정 파일이 있는 하위 폴더 · {scope} {count:,}곳 · 배포 여부 미확인"
    limited = roots["limited"]
    if limited:
        yield f"이 중 한도로 누락된 항목이 있는 곳 · 하위 경로 포함 {limited:,}곳"
    if count and root_paths is None:
        yield "위치는 로컬 터미널에서만 --metadata-only --list-roots로 확인하세요."
    elif count:
        yield "상대 경로 · 표시용이며 명령에 그대로 붙여 넣거나 공유하지 마세요."
        for i, row in enumerate(root_paths):
            if limited and i == 0:
                yield "한도로 누락된 항목이 있는 폴더"
            if limited and i == limited:
                yield "그 외 확인한 폴더"
            name = str(row)
            quoted = json.dumps(name, ensure_ascii=not name.isprintable())
            yield "  " + quoted.replace("$", r"\u0024").replace("`", r"\u0060")
        if count > len(root_paths):
            yield f"표시 생략 · {count - len(root_paths):,}곳"


def summary(report, paths=None, *, root_paths=None):
    preview = report["mode"] == "preview"
    label = "미리보기" if preview else "로컬 소스 검사"
    if report.get("metadata_only"):
        status = "범위 확인 미완료" if report["gaps"] else "범위 집계 완료"
        yield f"[hipot · 범위만] {status} · 보안 검사 미실시"
        yield "프로젝트 파일 내용은 열지 않았습니다."
        no_project = "no_project" in report["gaps"]
        if no_project and report.get("links"):
            yield "링크로 연결된 설정 파일은 사용할 수 없습니다 · 하위 폴더 미집계"
            yield link_line(report["links"])
        elif no_project:
            yield GAPS["no_project"] + " · 하위 폴더 미집계"
        yield "다음 행동 · " + hipot_start.scope_action(report)
        if no_project:
            return
        if report["subprojects"]["status"] == "not_counted":
            yield "루트 설정 확인 전 중단 · 하위 폴더 미집계"
            yield from limit_lines(report.get("limit_reasons", {}))
            return
    elif "first_run" in report:
        yield from hipot_start.introduction(report, paths)
    else:
        yield f"[hipot · {label}]"
    yield f"프로젝트 단서 · {', '.join(report['stacks']) or '미확인'}"
    excluded = report["excluded"]
    yield (
        f"선택 {report['files']:,}개 · 기본 제외 항목 {excluded.get('ignored', 0)}개"
        f" · 그 외 형식 {excluded.get('other', 0)}개"
    )
    if report.get("metadata_only"):
        yield f"선택한 파일 중 웹 형식 {report['checks']['public_names']['selected']:,}개"
        yield from root_lines(report, root_paths)
    for key, title in (("gitleaks", "Gitleaks"), ("public_names", "공개 환경변수 이름")):
        check = report["checks"][key]
        if check["selected"] and not report.get("metadata_only"):
            yield f"{title} · " + (
                f"예정 {check['selected']}개"
                if preview
                else f"실행 {check['checked']}/{check['selected']}개"
            )
    for reason, count in report["gaps"].items():
        if reason == "link" and report.get("links"):
            yield link_line(report["links"])
            continue
        if reason == "limit" and report.get("limit_reasons"):
            yield from limit_lines(report["limit_reasons"])
            continue
        yield f"확인 필요 · {GAPS[reason]}" + (f" {count}건" if count > 1 else "")
    if report.get("metadata_only"):
        return
    if preview:
        yield "검사를 실행하지 않았습니다."
    else:
        hits = report["findings"] or []
        if "first_run" not in report and report["findings"] is None:
            yield "미검사"
        elif "first_run" not in report:
            state = "검사 또는 결과 일부 미완료" if report["gaps"] else "선택 범위 실행 완료"
            yield f"{state} · 확인할 후보 {report['candidates']}건"
        for item in hits if paths is not None else hits[:20]:
            number = item["file"]
            where = (
                json.dumps(str(paths[number - 1]), ensure_ascii=True)
                if paths is not None
                else f"파일 {number}번"
            )
            yield f"{where} · {item['line']}행 · {KINDS[item['kind']]}"
        if len(hits) > 20 and paths is None:
            yield f"추가 후보 {len(hits) - 20}건"
        if hits:
            if "first_run" not in report:
                yield "소유자와 용도를 확인하세요."
            if paths is None:
                yield "상대 경로는 로컬 터미널에서 --locations로 재검사하세요."
    yield SCOPE_NOTE


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "검사 중단 — 옵션을 확인하세요. 사용법은 --help로 확인하세요.\n")


def main():
    parser = Parser(description="로컬 소스 또는 합성 테스트 빌드 검사", allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--metadata-only", action="store_true", help="프로젝트 파일 내용을 열지 않고 범위만 집계"
    )
    mode.add_argument(
        "--demo-parallel", action="store_true", help="내장 가상 기록 네 묶음을 병렬로 검토"
    )
    mode.add_argument(
        "--parallel", action="store_true", help="준비된 소스·빌드·브라우저·기능별 검사 병렬 실행"
    )
    mode.add_argument("--build", action="store_true", help="격리된 테스트 빌드의 표식 전달 검사")
    mode.add_argument("--demo-build", action="store_true", help="내장 가상 빌드의 전달 경로 예시")
    mode.add_argument("--browser", action="store_true", help="브라우저 검사 기록과 테스트 빌드 대조")
    mode.add_argument(
        "--demo-browser", action="store_true", help="내장 가상 앱의 오프라인 Chromium 검사"
    )
    mode.add_argument("--egress", action="store_true", help="합성 요청과 테스트 수신 기록 대조")
    mode.add_argument("--demo-egress", action="store_true", help="내장 합계 화면과 모의 수신기 검사")
    parser.add_argument("--preview", action="store_true", help="대상과 검사 계획만 확인")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="파일명과 원문을 제외한 결과")
    output.add_argument("--locations", action="store_true", help="로컬에서 후보의 상대 경로 표시")
    output.add_argument(
        "--list-roots",
        action="store_true",
        help="--metadata-only와 함께 터미널에서 하위 설정 폴더의 상대 경로 표시",
    )
    args = parser.parse_args()
    if args.metadata_only and args.locations:
        parser.error("")
    if args.list_roots:
        if not args.metadata_only or args.preview:
            parser.error("")
        if not sys.stdout.isatty():
            parser.exit(2, "폴더 경로는 로컬 터미널에서 출력 리디렉션 없이 확인하세요.\n")
    try:
        if os.name != "posix" or Path.cwd() in (Path("/"), Path.home().resolve()):
            parser.exit(2, "검사 중단 — macOS 또는 Linux의 프로젝트 폴더에서 실행하세요.\n")
        if args.parallel or args.demo_parallel:
            if args.locations or (args.demo_parallel and args.preview):
                parser.error("")
            report = (
                hipot_parallel.demo()
                if args.demo_parallel
                else hipot_parallel.run(partial(scan, first_run=False), preview=args.preview)
            )
            report["hipot_version"] = load(ROOT / "plugin.json")["version"]
            lines = hipot_parallel.summary(report, summary)
        elif args.egress or args.demo_egress:
            if args.locations or (args.demo_egress and args.preview):
                parser.error("")
            report = (
                hipot_browser.demo(hipot_egress.check)
                if args.demo_egress
                else hipot_egress.check(preview=args.preview)
            )
            report["hipot_version"] = load(ROOT / "plugin.json")["version"]
            lines = hipot_egress.summary(report)
        elif args.browser or args.demo_browser:
            if args.locations or (args.demo_browser and args.preview):
                parser.error("")
            report = (
                hipot_browser.demo() if args.demo_browser else hipot_browser.check(preview=args.preview)
            )
            report["hipot_version"] = load(ROOT / "plugin.json")["version"]
            lines = hipot_browser.summary(report)
        elif args.build or args.demo_build:
            if args.locations or (args.demo_build and args.preview):
                parser.error("")
            report = hipot_build.demo() if args.demo_build else hipot_build.check(preview=args.preview)
            report["hipot_version"] = load(ROOT / "plugin.json")["version"]
            lines = hipot_build.summary(report)
        else:
            root_paths = [] if args.list_roots else None
            report, paths = scan(
                preview=args.preview, metadata_only=args.metadata_only, root_paths=root_paths
            )
            lines = summary(report, paths if args.locations else None, root_paths=root_paths)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        else:
            print("\n".join(lines))
        return report["exit_code"]
    except (OSError, ValueError, RuntimeError):
        print("검사 중단 — 로컬 작업 폴더와 hipot 설치 상태를 확인하세요.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
