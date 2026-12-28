"""Summarize previously produced evidence. No subprocesses or network access."""

import argparse
import json
import os
import sys
import tempfile
import unicodedata
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
# Isolated Python (-I) omits the script directory. Only import our bundled modules.
sys.path.insert(0, str(ROOT / "scripts"))
from guard_accounts import account_lab  # noqa: E402
from guard_admin import result_rows as admin_rows  # noqa: E402
from guard_alerts import drill_rows  # noqa: E402
from guard_apps import AppsReview, STATES, WEB, assess_apps, review_features  # noqa: E402
from guard_ci import AccountGate, account_gate  # noqa: E402
from guard_documents import DocumentReview  # noqa: E402
from guard_downloads import result_rows as download_rows  # noqa: E402
from guard_suspension import result_rows as suspension_rows  # noqa: E402
import guard_exposure  # noqa: E402
import guard_grants  # noqa: E402
import guard_purposes  # noqa: E402
from guard_exports import result_rows as export_rows  # noqa: E402
from guard_evidence import FeatureReview, OUTCOMES, VOLUME_CONTROLS  # noqa: E402
from guard_followup import Followup, assess_followup, previous_secrets, read_incidents  # noqa: E402
from guard_gitleaks import read_scans  # noqa: E402
from guard_history import EVENTS, NOTE, VERSION, History, Tracker, read_previous, read_scope  # noqa: E402
import guard_impact  # noqa: E402
from guard_inputs import choice, identifier, load, require  # noqa: E402
from guard_keys import HEADLINES, KeyReview, assess_web, coverage_lines  # noqa: E402
from guard_project import LABELS, ProjectPlan, read_inventory  # noqa: E402
from guard_revocation import result_rows as revocation_rows  # noqa: E402
from guard_scope import Scope, compare_scope  # noqa: E402
from guard_sessions import result_rows as session_rows  # noqa: E402
from guard_volume import result_rows as volume_rows  # noqa: E402
from guard_web import read_web  # noqa: E402

SOURCES = {
    "external.json": "외부 감사",
    "internal.json": "내부 리뷰",
    "findings.json": "Cloudflare",
}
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
SUBMITTED = "제출 결과 통과 · 독립 확인 대기"
SCOPE_NOTE = "파일 검사 범위는 제출 자료 기준입니다. 키 노출 여부와 실제 배포 상태는 미판정입니다."
WEB_NOTE = "제출 기록 기준입니다. 운영 환경과 증빙의 진위는 직접 확인하지 않았습니다."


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
        status = SUBMITTED
        action = "재검증한 대상과 실행 출처를 별도로 확인하세요. 파일 검사 기록으로 이 지적의 해결을 확인할 수 없습니다."
    else:
        status = "증빙 부족"
        action = "미제출 또는 미실시로 표시된 검증 결과를 보완하세요."
    return Issue(rows, code, level, status, action, checks, result["evidence"] if result else "")


@dataclass
class Review:
    scope: Scope
    keys: Optional[KeyReview]
    followup: Optional[Followup]
    documents: Optional[DocumentReview]
    accounts: Optional[FeatureReview]
    sharing: Optional[FeatureReview]
    operations: Optional[FeatureReview]
    ai: Optional[FeatureReview]
    alerts: Optional[FeatureReview]
    revocation: Optional[FeatureReview]
    sessions: Optional[FeatureReview]
    admin: Optional[FeatureReview]
    exports: Optional[FeatureReview]
    volume: Optional[FeatureReview]
    downloads: Optional[FeatureReview]
    suspension: Optional[FeatureReview]
    project: Optional[ProjectPlan]
    apps: Optional[AppsReview]
    issues: list
    sources: dict
    rejected: int
    revision: Optional[str]
    redacted: bool
    history: Optional[History] = None
    gate: Optional[AccountGate] = None
    coverage_notes: tuple = ()

    def highlights(self):
        if self.gate:
            yield self.gate.describe()
            if self.keys:
                yield "웹 키 검사 · " + HEADLINES[self.keys.decision] + " (계정 CI와 별도)"
        if self.coverage_notes:
            yield from self.coverage_notes
            if self.history and self.history.compared:
                yield "기록 수는 제출 범위를 나타냅니다. 지적의 해결 여부와 산출물의 동일성은 별도 확인이 필요합니다."

    def presentation(self):
        lines, note = self.release_summary()
        if self.apps:
            title = "여러 앱 통합 검토 · " + STATES[self.apps.status]
            if self.apps.status == "block":
                title = lines.pop(0)
            return (
                title,
                self.apps.overview(),
                lines,
                "배포 목록의 앱과 환경을 기준으로 비교했습니다. 기능 목록 연결은 검사 통과를 의미하지 않습니다.",
            )
        if not self.project:
            return lines[0], lines[1:], [], note
        title = "프로젝트 검사 범위"
        if self.keys and self.keys.decision == "block":
            title = lines.pop(0)
        elif self.project.status == "action":
            title += " · 조치 필요"
        elif self.project.status == "review":
            title += " · 확인 필요"
        return title, self.project.overview(), lines, note

    def release_summary(self):
        features = [
            section
            for section in (
                self.accounts,
                self.documents,
                self.sharing,
                self.operations,
                self.ai,
                self.alerts,
                self.revocation,
                self.sessions,
                self.admin,
                self.exports,
                self.volume,
                self.downloads,
                self.suspension,
            )
            if section
        ]
        features.sort(key=lambda section: list(OUTCOMES).index(section.status))
        feature_lines = [line for section in features for line in section.summary()]
        if self.project and not self.followup and not features:
            return [], "기능 목록을 기준으로 검사할 영역을 정했습니다. 검사 결과는 아직 없습니다."
        if features and not self.followup:
            return (
                feature_lines,
                "제출한 기능별 기록만 검토했습니다. 웹 키는 미검사입니다."
                if self.alerts
                or self.revocation
                or self.sessions
                or self.admin
                or self.exports
                or self.volume
                or self.downloads
                or self.suspension
                else "제출한 견적서 관련 기록만 검토했습니다. 웹 키는 미검사입니다.",
            )
        if self.keys is None:
            lines, note = self.scope.summary(), SCOPE_NOTE
        else:
            scope_lines = self.scope.summary(recommend=False)
            lines, note = self.keys.summary(include_surfaces=not self.coverage_notes), WEB_NOTE
            if self.keys.decision == "hold" and self.scope.state != "complete":
                lines[0] = f"배포 보류 · {scope_lines.pop(0)}"
            lines.extend(scope_lines)
        if self.followup:
            headline = self.followup.headline()
            if headline:
                lines.insert(0, headline)
            lines[1:1] = self.followup.summary()
        if features:
            # A favorable key review cannot override a failed feature check.
            if features[0].status not in ("verified", "excluded") and not (
                self.keys and self.keys.decision == "block"
            ):
                lines[0] = "웹 검사 범위에 한정한 결과 · " + lines[0]
                lines = feature_lines + lines
            else:
                lines.extend(feature_lines)
        return lines, note


def review(directory, *, apps_mode=False, previous=None, junit_stream=None):
    project_alias, confirmations = read_scope(directory)
    tracker = Tracker(project_alias)
    deployment = load(directory / "deployment.json")
    coverage = load(directory / "coverage.json")
    scope = compare_scope(deployment, coverage)
    require(
        junit_stream is None or len(scope.targets) <= 1,
        "여러 배포 대상은 표준 입력 대신 앱별 계정 검사 파일을 사용하세요.",
    )
    incidents = read_incidents(load(directory / "incidents.json"))
    rollout = load(directory / "rollout.json")
    prior_keys = previous_secrets(deployment, incidents)
    web = read_web(deployment, coverage, load(directory / "key-policy.json"), read_scans(directory))
    keys = assess_web(scope, web, prior_keys)
    tracker.web(deployment, keys)
    has_scope_input = any(
        value is not None for value in (deployment, coverage, keys, rollout, incidents[0])
    )
    followup = assess_followup(deployment, scope, keys, rollout, incidents) if has_scope_input else None
    if keys:
        keys.impacts = guard_impact.analyze(scope, web, keys, cases=incidents[1], followup=followup)
    project = apps = None
    if apps_mode or (directory / "apps").is_symlink() or (directory / "apps").exists():
        require(junit_stream is None, "여러 앱은 앱별 계정 검사 파일을 사용하세요.")
        apps = assess_apps(directory, deployment, coverage, rollout, scope, keys, followup, tracker)
        reports = {}
    else:
        inventory = read_inventory(load(directory / "project-scope.json"))
        project, reports = review_features(
            directory,
            inventory,
            deployment,
            coverage,
            rollout,
            keys.decision if keys else None,
            tracker,
            junit_stream=junit_stream,
        )
    has_feature_input = project is not None or any(reports.values())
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
        sources or has_scope_input or has_feature_input,
        "검토할 파일이 없습니다. 처음이면 프로젝트 루트에서 scan을 실행하세요. "
        "기존 검사 기록이나 project-scope.json은 security-reports/에 준비하세요.",
    )
    revision, results = read_checks(load(directory / "recheck.json"), groups)
    issues = []
    for key, rows in groups.items():
        issue = assess(rows, results.get(key))
        if issue:
            issues.append(issue)
    issues.sort(
        key=lambda item: (
            item.status == SUBMITTED,
            list(LEVELS).index(item.level),
            item.status != "재검증 실패",
            item.findings[0].key,
        )
    )
    require(
        not project_alias or len(tracker.projects) == 1,
        "history-scope.json과 검토 대상의 프로젝트가 다릅니다.",
    )
    tracker.issues(issues, results, revision, confirmations, SUBMITTED)
    history = tracker.finish(previous)
    # A rejected public-build finding still makes the entire submission sensitive.
    redacted = (
        has_scope_input
        or has_feature_input
        or project_alias is not None
        or previous is not None
        or any(row.control == "public-build" for rows in groups.values() for row in rows)
    )
    if redacted:
        revision = "비공개" if revision else None
        refs = {key: f"재검증 {n}번" for n, key in enumerate(results, 1)}
        for n, issue in enumerate(issues, 1):
            issue.evidence = refs.get(issue.findings[0].key, "")
            issue.findings = [
                replace(row, key=f"ISSUE-{n}", title=issue.control.name) for row in issue.findings
            ]
    return Review(
        scope,
        keys,
        followup,
        reports.get("document"),
        reports.get("account"),
        reports.get("sharing"),
        reports.get("operations"),
        reports.get("ai"),
        reports.get("alerts"),
        reports.get("revocation"),
        reports.get("sessions"),
        reports.get("admin"),
        reports.get("exports"),
        reports.get("volume"),
        reports.get("downloads"),
        reports.get("suspension"),
        project,
        apps,
        issues,
        sources,
        len(groups) - len(issues),
        revision,
        redacted,
        history,
    )


def summary(issues, sources, rejected):
    counts = Counter(item.status for item in issues)
    origins = " · ".join(
        f"{name} {sources[name]}건" if name in sources else f"{name} 미제출"
        for name in SOURCES.values()
    )
    return [
        origins,
        f"중복 통합 후 검토 {len(issues)}건 · 기각 제외 {rejected}건",
        " · ".join(f"{name} {count}건" for name, count in counts.items())
        or "기존 지적 중 판정할 항목이 없습니다.",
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
        status = "재검증 통과" if all(checks.values()) else issue.status
        print(f"\n{stage} — {status}")
        print(" · ".join(f"{name} {value}" for name, value in issue.checks.items()))
        print(
            "고객사별 조회 범위와 정상 이용을 모두 확인했습니다."
            if all(checks.values())
            else issue.action
        )


def console(report, lines, demo):
    # The agent sees controlled vocabulary and row numbers only.
    if demo:
        print("[가상 예시]")
    headline, details, records, note = report.presentation()
    print(headline)
    for item in report.highlights():
        print(item)
    if report.history and report.history.compared:
        print("이전 검사와 비교 · " + report.history.summary())
        print("재검사 안내 · " + report.history.next_step())
        for event, line in report.history.changes():
            print(f"  [{EVENTS[event]}] {line}")
        print(NOTE)
    if details:
        print(*details, sep="\n")
    if report.project:
        print(*report.project.lines(), sep="\n")
    if report.apps:
        print(*report.apps.lines(), sep="\n")
    print(*records, note, sep="\n")
    if report.keys and report.keys.impacts:
        print("\n키별 영향과 조치")
        print(*guard_impact.lines(report.keys.impacts), sep="\n")
    if report.sources:
        print("", *lines, sep="\n")
    print("제출된 자료에 한정한 판정입니다. 서비스에 접속하거나 테스트를 실행하지 않았습니다.")
    for index, issue in enumerate(report.issues, 1):
        refs = ", ".join(f"{row.origin}({VERDICTS[row.verdict]})" for row in issue.findings)
        print(f"\n{index}. [{LEVELS[issue.level]} · {issue.status}] {issue.control.name} | {refs}")
        print(issue.action)
        print(" · ".join(f"{name} {value}" for name, value in issue.checks.items()))


def project_html(plan, records):
    if not plan:
        return ""
    rows = []
    for number, area in plan.areas.items():
        tone = {
            "fix": "urgent",
            "restore": "urgent",
            "conflict": "urgent",
            "verified": "done",
            "excluded": "muted",
        }.get(area.status, "pending")
        notes = "".join(f"<li>{escape(task.describe())}</li>" for task in area.tasks)
        rows.append(
            f'<li class="area {tone}"><span><small>{number}</small> {escape(area.name)}</span>'
            f"<strong>{LABELS[area.status]}</strong><ul>{notes}</ul></li>"
        )
    table = '<ol class="matrix" aria-label="영역별 검사 범위">' + "".join(rows) + "</ol>"
    if records:
        evidence = "".join(f"<li>{escape(line)}</li>" for line in records)
        table += f'<details class="records"><summary>제출한 검사 기록과 조치</summary><ul>{evidence}</ul></details>'
    return table


def apps_html(apps, records):
    cards = []
    for item in apps.targets:
        tone = {"block": "urgent", "action": "urgent", "covered": "done"}.get(item.status, "pending")
        notes = "".join(f"<li>{escape(line)}</li>" for line in item.highlights())
        detail = ""
        if item.project:
            detail = (
                f"<details><summary>apps/{item.folder} · 12개 영역과 검사 기록</summary>"
                f"{project_html(item.project, item.records())}</details>"
            )
        cards.append(
            f'<article class="bundle {tone}"><header><span>{escape(item.title())}</span>'
            f"<strong>{STATES[item.status]}</strong></header>"
            f"<p>{WEB[item.web]}</p><ul>{notes}</ul>{detail}</article>"
        )
    details = "".join(f"<li>{escape(line)}</li>" for line in records)
    return (
        "".join(cards)
        + f'<details class="records"><summary>웹 검사와 배포·사고 기록</summary><ul>{details}</ul></details>'
    )


def history_html(history):
    if not history or not history.compared:
        return ""
    tones = {"new": "urgent", "reopened": "urgent", "ongoing": "pending", "resolved": "done"}
    rows = "".join(
        f'<li class="{tones.get(event, "muted")}"><strong>{EVENTS[event]}</strong><span>{escape(line)}</span></li>'
        for event, line in history.changes()
    )
    return (
        f'<article class="history"><h2>이전 검사와 비교</h2><p>{escape(history.summary())}</p>'
        f"<p>재검사 안내 · {escape(history.next_step())}</p>"
        f"<ul>{rows}</ul><small>{escape(NOTE)}</small></article>"
    )


def evidence_html(title, caption, observations):
    badges = {
        "verified": ("done", "기준 충족"),
        "fix": ("urgent", "조치 필요"),
        "restore": ("urgent", "복구 필요"),
        "missing": ("pending", "미확인"),
        "conflict": ("pending", "기록 충돌"),
    }
    rows = []
    for key, code, label, status, notes in observations:
        tone, badge = badges[status]
        if status == "verified" and key in VOLUME_CONTROLS:
            badge = "오경보 없음"
        elif status == "verified" and key:
            badge = {"collection": "수집 재개", "backfill": "잔여 없음"}.get(key, "기한 내 수신")
        rows.append(
            f'<li class="drill area {tone}"><span><small>{code}</small> {label}</span>'
            f"<strong>{badge}</strong><ul><li>{escape(' · '.join(notes))}</li></ul></li>"
        )
    return f'<h2>{title}</h2><small>{caption}</small><ol class="matrix">' + "".join(rows) + "</ol>"


def html_report(report, lines, demo):
    template = Template((ROOT / "scripts" / "report.html").read_text(encoding="utf-8"))
    headline, details, records, note = report.presentation()
    evidence = ""
    if report.sharing and report.sharing.evidence:
        record = report.sharing.records[report.sharing.evidence - 1]
        if "grant_alert" in record:
            evidence += evidence_html(
                "외부 연동 신규 권한 경보",
                "변경 전후의 권한 차이를 감사 기록과 경보에 대조합니다. 경보와 수신 시간은 권한 부여 시점부터 계산합니다.",
                [guard_grants.result_row(record)],
            )
            shown = guard_grants.detail(record)
            details = [line for line in details if line != shown]
            records = [line for line in records if line != shown]
    if report.documents and report.documents.evidence:
        record = report.documents.records[report.documents.evidence - 1]
        if "purposes" in record:
            evidence += evidence_html(
                "필드 사용 목적과 승인 근거",
                "경로별 허용 목록의 순번을 표시합니다. 목록에서 빠진 재검사 대상은 뒤에 이어집니다.",
                guard_purposes.result_rows(record),
            )
            shown = guard_purposes.details(record)
            details = [line for line in details if line not in shown]
            records = [line for line in records if line not in shown]
        if "exposure" in record:
            evidence += evidence_html(
                "개인정보 노출 후 복구",
                "경로별 인원은 겹칠 수 있습니다. 전체 인원은 제출된 중복 제거 집계로 확인합니다.",
                guard_exposure.result_rows(record),
            )
            shown = guard_exposure.details(record)
            details = [line for line in details if line not in shown]
            records = [line for line in records if line not in shown]
    for section in (
        report.downloads,
        report.suspension,
        report.volume,
        report.exports,
        report.admin,
        report.sessions,
        report.revocation,
        report.alerts,
    ):
        if not section or not section.evidence:
            continue
        record = section.records[section.evidence - 1]
        if section is report.suspension:
            caption = "링크 번호는 승인 목록 순서입니다. 전체 차단은 원본과 등록된 파생본이 모두 막힌 링크만 셉니다."
            title = "파일 일괄 공유 중지"
            if "restore_policy" in record["areas"]:
                title += "와 접근 정책 복원"
                caption += (
                    " 복원 권한은 승인 목록의 파일별로, 복원 후 열람은 링크별 파일 유형마다 확인합니다."
                )
            evidence += evidence_html(
                title,
                caption,
                ((None, "06", *row) for row in suspension_rows(record)),
            )
        elif section is report.downloads:
            evidence += evidence_html(
                "비정상 다운로드 경보",
                "전송이 완료된 요청만 셉니다. 경보와 수신 시간은 각 시험에서 기준을 처음 넘은 시점부터 계산합니다.",
                download_rows(record),
            )
        elif section is report.volume:
            caption = "경보와 수신 시간은 누적 조회량이 기준을 처음 넘은 시점부터 계산합니다."
            if "controls" in record:
                caption = "기준 초과 시험은 최초 초과 시점부터, 오탐 대조 시험은 각 시험 시작부터 시간을 표시합니다."
            evidence += evidence_html(
                "개인정보 대량 조회 경보",
                caption,
                volume_rows(record),
            )
        elif section is report.exports:
            evidence += evidence_html(
                "개인정보 내보내기 권한과 한도",
                "고객사 한 곳의 역할별 승인 한도와 1회 요청에 대한 파일 발급·전달 행 수를 대조했습니다.",
                ((None, "05", *row) for row in export_rows(record)),
            )
        elif section is report.admin:
            evidence += evidence_html(
                "관리자 인증 정책",
                "승인된 관리자 한 명의 설정과 조건별 시험 기록을 대조했습니다.",
                ((None, "02", *row) for row in admin_rows(record)),
            )
        elif section is report.sessions:
            evidence += evidence_html(
                "다중 기기 세션 회수와 로그인 복구",
                "기기는 승인 목록에 처음 나온 순서로, 세션은 목록 전체에서의 순서로 표시합니다.",
                ((None, "02", *row) for row in session_rows(record)),
            )
        elif section is report.revocation:
            evidence += evidence_html(
                "초대 취소와 권한 회수",
                "대상 번호는 승인한 회수 목록의 순서입니다.",
                ((None, "03", *row) for row in revocation_rows(record)),
            )
        else:
            title = (
                "모의 경보 전달과 감사 로그 복구" if "recovery" in record else "모의 사건별 경보 전달"
            )
            evidence += evidence_html(
                title,
                "시간은 모의 사건 발생 또는 수집 중단 시작부터 계산합니다.",
                drill_rows(record),
            )
        details = [line for line in details if line not in record["details"]]
        records = [line for line in records if line not in record["details"]]
    details = [*report.highlights(), *details]
    cards = []
    for i, issue in enumerate(report.issues, 1):
        first = issue.findings[0]
        color = (
            "pending"
            if issue.status == SUBMITTED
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
    legacy = ""
    if report.sources:
        legacy = (
            "<div>기존 보안 지적과 제출된 조치 결과</div>"
            f"<p>{escape(lines[0])}<br>{escape(lines[1])}</p><div>{escape(lines[2])}</div>"
        )
    detail_list = "<ul>" + "".join(f"<li>{escape(line)}</li>" for line in details) + "</ul>"
    # Keep all existing checks visible on combined reports. In a key-only report
    # show the actionable cards first, with the original evidence one click away.
    if (
        report.keys
        and report.keys.impacts
        and not report.coverage_notes
        and not any(
            (
                report.project,
                report.apps,
                report.accounts,
                report.documents,
                report.sharing,
                report.operations,
                report.ai,
                report.alerts,
                report.revocation,
                report.sessions,
                report.admin,
                report.exports,
                report.volume,
                report.downloads,
                report.suspension,
                report.sources,
                report.gate,
            )
        )
    ):
        impact_count = len(report.keys.impacts)
        open_count = sum(row.state == "open" for row in report.followup.incidents)
        incidents = (
            f"제출된 사고 중 미종결 {open_count}건"
            if report.followup.incidents
            else "기존 사고 기록 미제출"
        )
        overview = f"키 검토 {impact_count}건 · 파일 검사 완료 {report.scope.checked}/{len(report.scope.targets)}곳 · {incidents}"
        detail_list = f"<p>{overview}</p><details><summary>배포 대상과 검사 근거 보기</summary>{detail_list}</details>"
    return template.substitute(
        label="가상 예시" if demo else "제출 자료 검토",
        revision=f"재검증 버전 &nbsp; {escape(report.revision or '미제출')}" if report.sources else "",
        headline=escape(headline),
        details=detail_list,
        scope_note=note,
        history=history_html(report.history),
        evidence=evidence,
        impacts=guard_impact.render(report.keys.impacts) if report.keys else "",
        project=apps_html(report.apps, records)
        if report.apps
        else project_html(report.project, records),
        legacy=legacy,
        cards="\n".join(cards),
    )


def save_file(path, content):
    with open(path, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(content)


def output_folder(folder, prefix, now):
    require(
        folder.is_absolute() and not folder.is_symlink(),
        "저장 위치로 일반 폴더의 절대 경로가 필요합니다.",
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=now.strftime(prefix + "-%Y%m%d-%H%M%S-"), dir=folder))


def ledger_data(report, demo, now):
    rows = []
    for issue in report.issues:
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
    return {
        "version": VERSION,
        "history": asdict(report.history) if report.history else None,
        "account_gate": asdict(report.gate) if report.gate else None,
        "created": now.isoformat(),
        "demo": demo,
        "revision": None if report.redacted else report.revision,
        "redacted": report.redacted,
        "scope": None
        if any(
            (
                report.documents,
                report.accounts,
                report.sharing,
                report.operations,
                report.ai,
                report.alerts,
                report.revocation,
                report.sessions,
                report.admin,
                report.exports,
                report.volume,
                report.downloads,
                report.suspension,
                report.project,
            )
        )
        and not report.followup
        else {
            **asdict(report.scope),
            "checked": report.scope.checked,
            "total": len(report.scope.targets) or None,
            "summary": report.scope.summary(recommend=report.keys is None),
            "note": WEB_NOTE if report.keys else SCOPE_NOTE,
        },
        "keys": asdict(report.keys) if report.keys else None,
        "followup": asdict(report.followup) if report.followup else None,
        "documents": asdict(report.documents) if report.documents else None,
        "accounts": asdict(report.accounts) if report.accounts else None,
        "sharing": asdict(report.sharing) if report.sharing else None,
        "operations": asdict(report.operations) if report.operations else None,
        "ai": asdict(report.ai) if report.ai else None,
        **({"alerts": asdict(report.alerts)} if report.alerts else {}),
        **({"revocation": asdict(report.revocation)} if report.revocation else {}),
        **({"sessions": asdict(report.sessions)} if report.sessions else {}),
        **({"admin": asdict(report.admin)} if report.admin else {}),
        **({"exports": asdict(report.exports)} if report.exports else {}),
        **({"volume": asdict(report.volume)} if report.volume else {}),
        **({"downloads": asdict(report.downloads)} if report.downloads else {}),
        **({"suspension": asdict(report.suspension)} if report.suspension else {}),
        "project": asdict(report.project) if report.project else None,
        "apps": asdict(report.apps) if report.apps else None,
        "recommendation": report.presentation()[0],
        "sources": report.sources,
        "rejected": report.rejected,
        "issues": rows,
    }


def archive(folder, report, demo, document):
    now = datetime.now(timezone.utc)
    run = output_folder(folder, "review", now)
    ledger = ledger_data(report, demo, now)
    save_file(run / "ledger.json", json.dumps(ledger, indent=2, ensure_ascii=False) + "\n")
    save_file(run / "report.html", document)
    print(f"저장 폴더 — {run.name} (ledger.json, report.html)")


def evaluation_trial(directory, previous):
    from contextlib import redirect_stdout
    from io import StringIO

    from guard_cases import MARKER

    report = review(directory, previous=previous)
    record = ledger_data(report, True, datetime.now(timezone.utc))
    lines = summary(report.issues, report.sources, report.rejected)
    with redirect_stdout(StringIO()) as out:
        console(report, lines, True)
    surfaces = (out.getvalue(), json.dumps(record), html_report(report, lines, True))
    return record, any(MARKER in text for text in surfaces)


def evaluate_plugin(args):
    from guard_evaluation import evaluate, render, summary_lines

    result = evaluate(evaluation_trial)
    if args.save_to:
        folder = output_folder(args.save_to, "evaluation", datetime.now(timezone.utc))
        save_file(folder / "evaluation.json", json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        save_file(folder / "evaluation.html", render(result))
        print(f"저장 폴더 — {folder.name} (evaluation.json, evaluation.html)")
    elif args.html:
        require(args.html.suffix.lower() == ".html", "출력 경로는 .html로 끝나야 합니다.")
        save_file(args.html, render(result))
    print(*summary_lines(result), sep="\n")
    return 0 if result["matched"] == result["total"] else 1


def benchmark_plugin(args):
    from guard_benchmark import benchmark, console as print_benchmark, render

    def run(directory):
        data = ledger_data(review(directory), True, datetime.now(timezone.utc))
        return json.loads(json.dumps(data))

    result = benchmark(run)
    if args.benchmark_baseline is not None:
        from guard_benchmark_compare import compare_file

        result["comparison"] = compare_file(result, args.benchmark_baseline)
    if args.save_to:
        folder = output_folder(args.save_to, "benchmark", datetime.now(timezone.utc))
        save_file(folder / "benchmark.json", json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        save_file(folder / "benchmark.html", render(result))
        print(f"저장 폴더 — {folder.name} (benchmark.json, benchmark.html)")
    elif args.html:
        require(args.html.suffix.lower() == ".html", "출력 경로는 .html로 끝나야 합니다.")
        save_file(args.html, render(result))
    print_benchmark(result)
    return 0 if result["passed"] else 1


def main():
    parser = argparse.ArgumentParser(
        description="여러 앱의 검사 범위와 조치 순서를 비교하고 가입·로그인, 견적서 조회·공유·운영, AI 요약·발송, 외부 연동, 웹 키와 사고 조치 증빙을 검토합니다."
    )
    parser.add_argument("directory", nargs="?", type=Path, help="보고서 폴더 (기본 security-reports)")
    parser.add_argument(
        "--previous",
        type=Path,
        help="비교할 이전 검사 원장 파일 (기본 입력 폴더의 previous-ledger.json)",
    )
    parser.add_argument(
        "--benchmark-baseline", type=Path, help="솔빛 평가와 비교할 이전 benchmark.json 파일"
    )
    demos = parser.add_mutually_exclusive_group()
    demos.add_argument(
        "--benchmark", action="store_true", help="솔빛 가상 프로젝트에서 12개 영역의 탐지 품질 평가"
    )
    demos.add_argument(
        "--evaluate", action="store_true", help="가상 기록으로 12개 영역의 Guard 판정 평가"
    )
    demos.add_argument("--apps", action="store_true", help="배포 목록 전체의 앱별 자료 비교")
    for name, label in {
        "": "웹 키 검사",
        "fix": "수정 배포와 기존 사고 조치",
        "impact": "공유 키의 영향 범위와 담당자별 조치",
        "document": "견적서 조회와 전달 필드",
        "purposes": "화면·API 응답·분석 이벤트별 필드 사용 목적과 승인 근거",
        "exposure": "개인정보 노출 기간과 경로별 영향 집계 및 수정본 재검사",
        "accounts": "회원 가입·로그인과 고객사 관리자 격리",
        "invite": "팀 초대 거절 뒤 저장과 승인 뒤 복수 생성",
        "sharing": "공개 입력·파일 공유·외부 연동",
        "grants": "외부 연동 신규 권한 경보와 담당자 수신",
        "operations": "PDF 배포·공급망·사용량·보안 알림",
        "alerts": "비정상 로그인·권한 변경·감사 로그 수집 중단 모의 경보",
        "recovery": "감사 로그 수집 재개와 중단 구간 복구",
        "revocation": "팀 초대 취소와 부여 권한 회수",
        "sessions": "여러 기기 세션 일괄 회수와 로그인 복구",
        "admin": "관리자 인증 정책과 필수 조건별 권한 차단",
        "exports": "개인정보 내보내기 권한과 한도",
        "volume": "개인정보 대량 조회 경보와 담당자 수신",
        "downloads": "같은 파일 반복·여러 파일 연속 다운로드 경보와 담당자 수신",
        "suspension": "파일 일괄 공유 중지와 정상 열람 유지",
        "restoration": "파일 접근 정책 복원과 철회된 링크 재검사",
        "noise": "대량 조회 경보의 정상 조회·고객사별·사용자별 오탐 검증",
        "ai": "AI 견적서 요약과 외부 발송 승인",
        "project": "프로젝트 기능별 검사 범위와 누락 자료",
        "apps": "여러 앱의 검사 범위와 조치 우선순위",
        "gitleaks": "Gitleaks 소스·빌드 보고서와 키별 권한 대조",
        "ci": "JUnit 계정 회귀 검사와 시험 오류·누락",
        "history": "세 차례 검사 결과의 신규 발견·해결·재발 비교",
    }.items():
        flag = f"--demo-{name}" if name else "--demo"
        demos.add_argument(flag, dest="example", action="store_const", const=name, help=f"{label} 예시")
    parser.add_argument("--lab", action="store_true", help="가상 가입·로그인과 고객사별 자료 분리 실습")
    parser.add_argument("--ci-accounts", action="store_true", help="계정 회귀 검사 전용 종료 코드 사용")
    parser.add_argument(
        "--junit-stdin",
        action="store_true",
        help="단일 앱의 --ci-accounts에 전용 JUnit을 표준 입력으로 전달",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--html", type=Path, help="새 HTML 파일로 저장")
    output.add_argument("--save-to", type=Path, help="지정 폴더에 이번 검토의 JSON 원장과 HTML 저장")
    args = parser.parse_args()
    if args.benchmark_baseline is not None and not args.benchmark:
        parser.error("--benchmark-baseline은 --benchmark와 함께 사용하세요.")
    if args.junit_stdin and (not args.ci_accounts or args.apps):
        parser.error("--junit-stdin은 단일 앱의 --ci-accounts와 함께 사용하세요.")
    if args.benchmark and (args.directory or args.previous or args.ci_accounts or args.lab):
        parser.error("탐지 품질 평가는 실제 자료·이전 원장·계정 CI·실습과 섞을 수 없습니다.")
    if args.evaluate and (args.directory or args.previous or args.ci_accounts or args.lab):
        parser.error("Guard 자체 평가는 실제 자료·이전 원장·계정 CI·실습과 섞을 수 없습니다.")
    demo = args.example is not None
    if args.previous is not None and (demo or args.lab):
        parser.error("이전 원장을 예시·실습과 함께 사용할 수 없습니다.")
    if args.ci_accounts and (demo or args.lab):
        parser.error(
            "CI 판정에는 실제 제출한 계정 검사 결과가 필요합니다. 예시나 실습과 섞을 수 없습니다."
        )
    if args.lab:
        if args.directory or demo or args.html or args.save_to:
            parser.error("가상 실습은 단독으로 실행하세요.")
        lab()
        account_lab()
        return 0
    if demo and args.directory:
        parser.error("예시와 실제 보고서를 섞을 수 없습니다.")
    directory = args.directory or Path("security-reports")
    if demo:
        folder = {"apps": "multi", "gitleaks": "scanner"}.get(args.example, args.example)
        directory = ROOT / "examples" / folder
    try:
        if args.benchmark:
            return benchmark_plugin(args)
        if args.evaluate:
            return evaluate_plugin(args)
        require(not directory.is_symlink(), "입력 폴더 심볼릭 링크는 지원하지 않습니다.")
        baseline = None
        if args.example == "history":
            first = review(directory / "first")
            second = review(directory / "second", previous=asdict(first.history))
            previous = asdict(second.history)
        else:
            previous, baseline = read_previous(directory, args.previous)
        junit_stream = getattr(sys.stdin, "buffer", None) if args.junit_stdin else None
        require(
            not args.junit_stdin or junit_stream is not None,
            "계정 전용 JUnit 표준 입력을 연결하세요.",
        )
        report = review(
            directory,
            apps_mode=args.apps or args.example == "apps",
            previous=previous,
            junit_stream=junit_stream,
        )
        if args.ci_accounts:
            report.gate = account_gate(report)
        if report.keys and (report.gate or baseline):
            report.coverage_notes = tuple(coverage_lines(report.scope, report.keys, baseline))
        lines = summary(report.issues, report.sources, report.rejected)
        if args.save_to:
            archive(args.save_to, report, demo, html_report(report, lines, demo))
        elif args.html:
            require(args.html.suffix.lower() == ".html", "출력 경로는 .html로 끝나야 합니다.")
            document = html_report(report, lines, demo)
            save_file(args.html, document)
        console(report, lines, demo)
        if args.junit_stdin:
            print("계정 시험 입력 · 표준 입력에서 account-junit.xml 형식으로 읽었습니다.")
        if args.save_to and not demo and report.history:
            print("다음 비교 · 이번 ledger.json을 보관하고 다음 review에서 --previous로 지정하세요.")
    except FileExistsError:
        print("같은 이름의 파일이 있습니다. 다른 출력 파일명을 지정하세요.", file=sys.stderr)
        return 2
    except OSError:
        print("보고서 폴더와 출력 경로의 파일 형식 및 접근 권한을 확인하세요.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"검토 중단 — {error}", file=sys.stderr)
        return 2
    return report.gate.code if report.gate else 0


if __name__ == "__main__":
    sys.exit(main())
