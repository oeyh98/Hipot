"""Summarize previously produced evidence. No subprocesses or network access."""

import argparse
import json
import os
import re
import sys
import tempfile
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {"external.json": "외부 감사", "internal.json": "내부 리뷰", "findings.json": "Cloudflare"}
LEVELS = {
    "critical": "긴급",
    "high": "높음",
    "medium": "보통",
    "low": "낮음",
    "informational": "참고",
    "unknown": "미정",
}
VERDICTS = {"confirmed": "지적", "needs_validation": "확인 필요", "rejected": "기각"}
CHECKS = {"pass": "통과", "fail": "실패", "skip": "미실시"}
MAX_SIZE = 4 * 1024 * 1024


@dataclass(frozen=True)
class Control:
    name: str
    action: str
    checks: dict


CONTROLS = {
    "tenant": Control(
        "고객사별 자료 분리",
        "서버에서 현재 사용자의 소속과 권한에 맞는 자료만 조회하도록 수정하세요.",
        {"isolated": "다른 고객사 자료 차단", "authorized": "권한 있는 사용자의 정상 조회"},
    ),
    "public-build": Control(
        "공개 배포본의 비밀값 관리",
        "서버 전용 값을 공개 파일에서 빼고, 노출된 키를 폐기·교체한 뒤 다시 배포하세요.",
        {
            "clean": "배포본에서 비밀값 제거",
            "revoked": "노출된 키 폐기",
            "functional": "교체 후 서비스 정상 동작",
        },
    ),
    "proxy": Control(
        "접속 주소 기록",
        "신뢰할 프록시를 명시하고, 그 경로에서 확인한 주소만 보안 판단에 사용하세요.",
        {"trusted": "신뢰 경로 밖의 주소 정보 제외", "recorded": "정상 접속 주소 기록"},
    ),
    "dependency": Control(
        "라이브러리 버전",
        "권고된 수정 버전을 적용하고 배포본의 실제 버전과 기존 기능을 확인하세요.",
        {"version": "배포본에 수정 버전 반영", "functional": "기존 기능 정상 동작"},
    ),
    "general": Control(
        "기타 보안 조치",
        "원본 지적의 수정 권고를 검토하고 보호 동작과 기존 기능을 각각 확인하세요.",
        {"protected": "요구된 보호 동작 확인", "functional": "기존 기능 정상 동작"},
    ),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "중복된 JSON 키가 있습니다.")
        result[key] = value
    return result


def load(path):
    # Fixed file names only. Never follow paths supplied inside a report.
    require(not path.is_symlink(), f"{path.name} 심볼릭 링크는 지원하지 않습니다.")
    if not path.exists():
        return None
    require(path.is_file(), f"{path.name} 일반 파일이 필요합니다.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_SIZE + 1)
    require(len(raw) <= MAX_SIZE, f"{path.name} 크기가 4 MiB를 넘습니다.")
    try:
        data = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique_object,
            parse_constant=lambda _: require(False, "유효하지 않은 숫자"),
        )
    except (ValueError, RecursionError):
        raise ValueError(f"{path.name} UTF-8 JSON 문법과 중복 키를 확인하세요.") from None
    require(data is not None, f"{path.name}에 null을 사용할 수 없습니다.")
    return data


def identifier(row, key, where):
    value = row.get(key)
    require(
        isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}", value),
        f"{where}의 {key} 식별자를 확인하세요.",
    )
    return value


def choice(value, options, where):
    require(
        isinstance(value, str) and value in options,
        f"{where} 값은 {', '.join(options)} 중 하나여야 합니다.",
    )
    return value


@dataclass(frozen=True)
class Finding:
    key: str
    origin: str
    title: str
    verdict: str
    level: str
    control: str


def finding(row, filename, number):
    where = f"{filename} {number}번"
    require(isinstance(row, dict), f"{where}에 객체가 필요합니다.")
    cf = filename == "findings.json"
    if not cf:
        require(
            row.keys() <= {"id", "title", "verdict", "severity", "control"},
            f"{where}에 알 수 없는 필드가 있습니다.",
        )
    key = identifier(row, "fingerprint" if cf else "id", where)
    title = row.get("title")
    require(
        isinstance(title, str)
        and title.strip()
        and len(title) <= 512
        and not any(unicodedata.category(c).startswith("C") for c in title),
        f"{where}에 512자 이내의 한 줄 title이 필요합니다.",
    )
    verdict = choice(row.get("verdict"), VERDICTS, f"{where} verdict")
    level = row.get("severity")
    if cf and level is not None:
        require(isinstance(level, dict), f"{where} severity 객체를 확인하세요.")
        level = level.get("overall_severity")
    if level is None and verdict != "confirmed":
        level = "unknown"
    else:
        choice(level, list(LEVELS)[:-1], f"{where} severity")
    control = "general" if cf else choice(row.get("control"), CONTROLS, f"{where} control")
    return Finding(key, f"{SOURCES[filename]} {number}번", title.strip(), verdict, level, control)


def read_checks(data, groups):
    if data is None:
        return None, {}
    require(
        isinstance(data, dict)
        and data.keys() == {"revision", "results"}
        and isinstance(data["results"], list),
        "recheck.json의 revision과 results 배열을 확인하세요.",
    )
    revision = identifier(data, "revision", "recheck.json")
    results = {}
    for n, item in enumerate(data["results"], 1):
        where = f"recheck.json {n}번"
        require(
            isinstance(item, dict) and item.keys() == {"id", "control", "evidence", "checks"},
            f"{where}에 id, control, evidence, checks가 필요합니다.",
        )
        key = identifier(item, "id", where)
        require(key in groups and key not in results, f"{where}의 id가 원본에 없거나 중복됐습니다.")
        identifier(item, "evidence", where)
        control = choice(item["control"], CONTROLS, f"{where} control")
        checks = item["checks"]
        fields = CONTROLS[control].checks
        require(
            isinstance(checks, dict) and checks.keys() <= fields.keys(),
            f"{where}의 checks에는 {', '.join(fields)}만 쓸 수 있습니다.",
        )
        for value in checks.values():
            choice(value, CHECKS, f"{where} checks")
        results[key] = item
    return revision, results


@dataclass
class Issue:
    findings: list
    code: str
    level: str
    status: str
    action: str
    checks: dict
    evidence: str

    @property
    def control(self):
        return CONTROLS[self.code]


def assess(rows, result):
    controls = {r.control for r in rows} - {"general"}
    origin = rows[0].origin
    require(len(controls) <= 1, f"{origin}과 같은 식별자에 서로 다른 control이 있습니다.")
    code = next(iter(controls), "general")
    control = CONTROLS[code]
    require(not result or result["control"] == code, f"{origin}의 재검증 control이 다릅니다.")
    verdicts = {r.verdict for r in rows}
    if verdicts == {"rejected"}:
        require(not result, f"{origin}은 기각된 항목입니다. 재검증 연결을 확인하세요.")
        return None
    level = min((r.level for r in rows if r.verdict != "rejected"), key=list(LEVELS).index)
    values = result["checks"] if result else {}
    checks = {label: CHECKS.get(values.get(field), "미제출") for field, label in control.checks.items()}
    action = control.action
    if "rejected" in verdicts:
        status = "판정 상충"
        action = "같은 문제에 대한 판단이 엇갈립니다. 두 원본의 대상과 검토 버전을 대조하세요."
    elif "confirmed" not in verdicts:
        status = "사실 확인"
        action = "담당자에게 원본에 적힌 조건이 해당 버전에 적용되는지 확인하세요."
    elif not result:
        status = "조치 필요"
    elif "fail" in values.values():
        status = "재검증 실패"
        if code == "tenant" and values.get("isolated") == "pass" and values.get("authorized") == "fail":
            action = "다른 고객사 자료는 차단됐지만 정상 조회도 막혔습니다. 소속 사용자의 조회 권한을 복구하세요."
    elif all(values.get(key) == "pass" for key in control.checks):
        status = "재검증 통과"
        action = "제출한 결과에서는 모두 통과했습니다. 해당 버전의 증빙을 보관하세요."
    else:
        status = "증빙 부족"
        action = "미제출 또는 미실시로 표시된 검증 결과를 보완하세요."
    return Issue(rows, code, level, status, action, checks, result["evidence"] if result else "")


def review(directory):
    groups = defaultdict(list)
    sources = {}
    for filename, source in SOURCES.items():
        data = load(directory / filename)
        if data is None:
            continue
        require(isinstance(data, list), f"{filename} 최상위에 배열이 필요합니다.")
        sources[source] = len(data)
        seen = set()
        for number, row in enumerate(data, 1):
            obs = finding(row, filename, number)
            require(obs.key not in seen, f"{obs.origin}의 식별자가 같은 파일에서 중복됐습니다.")
            seen.add(obs.key)
            groups[obs.key].append(obs)
    require(
        sources,
        "검토할 파일이 없습니다. security-reports/에 external.json, internal.json, "
        "findings.json 중 하나 이상을 넣으세요.",
    )
    revision, results = read_checks(load(directory / "recheck.json"), groups)
    issues = []
    for key, rows in groups.items():
        issue = assess(rows, results.get(key))
        if issue:
            issues.append(issue)
    issues.sort(
        key=lambda item: (
            item.status == "재검증 통과",
            list(LEVELS).index(item.level),
            item.status != "재검증 실패",
            item.findings[0].key,
        )
    )
    return issues, sources, len(groups) - len(issues), revision


def summary(issues, sources, rejected):
    counts = Counter(item.status for item in issues)
    origins = " · ".join(
        f"{name} {sources[name]}건" if name in sources else f"{name} 미제출" for name in SOURCES.values()
    )
    return [
        origins,
        f"중복 통합 후 검토 {len(issues)}건 · 기각 제외 {rejected}건",
        " · ".join(f"{name} {count}건" for name, count in counts.items()) or "판정할 항목이 없습니다.",
    ]


def lab():
    """Evaluate a tiny data-sharing rule in memory. No application or accounts."""
    owners = {"A1": "A", "A2": "A", "B1": "B"}
    expected = {"A": {"A1", "A2"}, "B": {"B1"}, "guest": set()}
    policies = {
        "수정 전": lambda team: set(owners) if team in ("A", "B") else set(),
        "전체 차단": lambda team: set(),
        "소속별 조회": lambda team: {doc for doc, owner in owners.items() if owner == team},
    }
    example = Finding("LAB-01", "가상 실습", "고객사별 자료 분리", "confirmed", "high", "tenant")
    print("[가상 실습] 문서 3개 · 고객사 2곳 · 비회원 1명")
    for stage, visible in policies.items():
        actual = {team: visible(team) for team in expected}
        checks = {
            "isolated": all(actual[t] <= expected[t] for t in expected),
            "authorized": all(expected[t] <= actual[t] for t in expected),
        }
        result = {
            "control": "tenant",
            "evidence": "LAB-01",
            "checks": {key: "pass" if ok else "fail" for key, ok in checks.items()},
        }
        issue = assess([example], result)
        print(f"\n{stage} — {issue.status}")
        print(" · ".join(f"{name} {value}" for name, value in issue.checks.items()))
        print(
            "고객사별 조회 범위와 정상 이용을 모두 확인했습니다."
            if all(checks.values())
            else issue.action
        )


def console(issues, lines, demo):
    # The agent sees controlled vocabulary and row numbers only.
    if demo:
        print("[가상 예시]")
    print(*lines, sep="\n")
    print("제출된 자료에 한정한 판정입니다. 서비스에 접속하거나 테스트를 실행하지 않았습니다.")
    for index, issue in enumerate(issues, 1):
        refs = ", ".join(f"{row.origin}({VERDICTS[row.verdict]})" for row in issue.findings)
        print(f"\n{index}. [{LEVELS[issue.level]} · {issue.status}] {issue.control.name} | {refs}")
        print(issue.action)
        print(" · ".join(f"{name} {value}" for name, value in issue.checks.items()))


def html_report(issues, lines, demo, revision):
    template = Template((ROOT / "scripts" / "report.html").read_text(encoding="utf-8"))
    cards = []
    for i, issue in enumerate(issues, 1):
        first = issue.findings[0]
        color = (
            "done"
            if issue.status == "재검증 통과"
            else (
                "urgent"
                if issue.status == "재검증 실패" or issue.level in ("critical", "high")
                else "pending"
            )
        )
        findings = "".join(
            f"<li>{r.origin} · {VERDICTS[r.verdict]} · {LEVELS[r.level]} — <bdi>{escape(r.title)}</bdi></li>"
            for r in issue.findings
        )
        tones = {"통과": "done", "실패": "urgent"}
        checks = "".join(
            f'<li><span>{label}</span><b class="{tones.get(status, "pending")}">{status}</b></li>'
            for label, status in issue.checks.items()
        )
        proof = f" · 증빙 {escape(issue.evidence)}" if issue.evidence else ""
        cards.append(f"""
          <article class="{color}">
            <header><span>{i:02} / {issue.control.name}</span><strong>{issue.status}</strong></header>
            <h2><bdi>{escape(first.title)}</bdi></h2>
            <small>위험도 {LEVELS[issue.level]} · {escape(first.key)}{proof}</small>
            <p>{issue.action}</p>
            <ul class="checks">{checks}</ul>
            <details><summary>근거 {len(issue.findings)}건</summary><ul>{findings}</ul></details>
          </article>""")
    return template.substitute(
        label="가상 예시" if demo else "제출 자료 검토",
        revision=escape(revision or "미제출"),
        sources=lines[0],
        total=lines[1],
        counts=lines[2],
        cards="\n".join(cards) or "<p>검토할 항목이 없습니다. 점검 범위와 원본을 확인하세요.</p>",
    )


def save_file(path, content):
    with open(path, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(content)


def archive(folder, issues, sources, rejected, revision, demo, document):
    require(
        folder.is_absolute() and not folder.is_symlink(),
        "저장 위치로 일반 폴더의 절대 경로가 필요합니다.",
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    run = Path(tempfile.mkdtemp(prefix=now.strftime("review-%Y%m%d-%H%M%S-"), dir=folder))
    rows = []
    for issue in issues:
        rows.append(
            {
                "id": issue.findings[0].key,
                "control": issue.code,
                "severity": issue.level,
                "status": issue.status,
                "origins": [
                    {"ref": r.origin, "verdict": r.verdict, "severity": r.level} for r in issue.findings
                ],
                "checks": issue.checks,
                "evidence": issue.evidence or None,
            }
        )
    ledger = {
        "version": 1,
        "created": now.isoformat(),
        "demo": demo,
        "revision": revision,
        "sources": sources,
        "rejected": rejected,
        "issues": rows,
    }
    save_file(run / "ledger.json", json.dumps(ledger, indent=2, ensure_ascii=False) + "\n")
    save_file(run / "report.html", document)
    print(f"저장 폴더 — {run.name} (ledger.json, report.html)")


def main():
    parser = argparse.ArgumentParser(
        description="기존 보안 점검 결과와 재검증 자료를 한 번에 정리합니다."
    )
    parser.add_argument("directory", nargs="?", type=Path, help="보고서 폴더 (기본 security-reports)")
    parser.add_argument("--demo", action="store_true", help="내장 가상 예시 사용")
    parser.add_argument("--lab", action="store_true", help="가상 고객사별 자료 분리 규칙 비교")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--html", type=Path, help="새 HTML 파일로 저장 (제목과 식별자 포함)")
    output.add_argument("--save-to", type=Path, help="지정 폴더에 이번 검토의 JSON 원장과 HTML 저장")
    args = parser.parse_args()
    if args.lab:
        if args.directory or args.demo or args.html or args.save_to:
            parser.error("가상 실습은 단독으로 실행하세요.")
        lab()
        return 0
    if args.demo and args.directory:
        parser.error("예시와 실제 보고서를 섞을 수 없습니다.")
    directory = ROOT / "examples" if args.demo else args.directory or Path("security-reports")
    try:
        require(not directory.is_symlink(), "입력 폴더 심볼릭 링크는 지원하지 않습니다.")
        issues, sources, rejected, revision = review(directory)
        lines = summary(issues, sources, rejected)
        if args.save_to:
            archive(
                args.save_to,
                issues,
                sources,
                rejected,
                revision,
                args.demo,
                html_report(issues, lines, args.demo, revision),
            )
        elif args.html:
            require(args.html.suffix.lower() == ".html", "출력 경로는 .html로 끝나야 합니다.")
            document = html_report(issues, lines, args.demo, revision)
            save_file(args.html, document)
        console(issues, lines, args.demo)
    except FileExistsError:
        print("같은 이름의 파일이 있습니다. 다른 출력 파일명을 지정하세요.", file=sys.stderr)
        return 2
    except OSError:
        print("보고서 폴더와 출력 경로의 파일 형식 및 접근 권한을 확인하세요.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"검토 중단 — {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
