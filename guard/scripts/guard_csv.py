"""Spreadsheet exports from the same controlled labels and row numbers as the console."""

import csv
from io import StringIO
import unicodedata

import guard_impact
import guard_keys
from guard_apps import STATES, WEB
from guard_evidence import OUTCOMES
from guard_history import EVENTS, NOTE
from guard_project import LABELS


def cell(value):
    """Keep numbers numeric. Protect text even after trimming invisible prefixes."""
    if not isinstance(value, str):
        return value
    for char in unicodedata.normalize("NFKC", value):
        if char in "\t\r\n":
            return "'" + value
        if char.isspace() or unicodedata.category(char) in ("Cf", "Cc"):
            continue
        if char in "=+-@":
            return "'" + value
        break
    return value


def render(rows):
    stream = StringIO(newline="")
    stream.write("\ufeff")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerows(map(cell, row) for row in rows)
    return stream.getvalue()


def row(kind, item, status="", *, target="", risk="", detail="", action=""):
    return kind, target, item, status, risk, detail, action


def project_rows(project, features, target=""):
    if project:
        target = target or project.target
        yield row(
            "검사 범위",
            "프로젝트",
            project.overview()[0],
            target=target,
            action=" / ".join(project.actions),
        )
        for number, area in project.areas.items():
            yield row(
                "검사 영역",
                f"{number} {area.name}",
                LABELS[area.status],
                target=target,
                detail=" / ".join(task.describe() for task in area.tasks),
            )
    for feature in features:
        name = getattr(feature, "title", "견적서 조회")
        subject = target
        if not subject and feature.target:
            info = feature.target
            subject = f"{info['app']} · {info['environment']} · 빌드 {info['build'] or '미확인'}"
        evidence = f"검사 기록 {feature.evidence}번" if feature.evidence else ""
        yield row(
            "기능",
            name,
            OUTCOMES[feature.status],
            target=subject,
            detail=" · ".join(filter(None, [evidence, *feature.gaps])),
            action=" / ".join(feature.actions),
        )
        # Include each measured result and excluded record separately.
        for line in feature.summary()[1 + len(feature.actions) :]:
            if line != evidence and line not in feature.gaps:
                yield row("기능 근거", name, target=subject, detail=line)


def web_rows(report):
    if report.show_scope():
        for line in report.scope.summary(recommend=report.keys is None):
            yield row("검사 범위", "웹 파일", detail=line)
    keys = report.keys
    if keys:
        headline, *notes = keys.summary(
            include_findings=False, include_surfaces=not report.coverage_notes
        )
        yield row("웹 키", "검사 결과", headline)
        for note in notes:
            yield row("웹 키", "검사 근거", detail=note)
        for item in keys.findings:
            yield row(
                "키 판정",
                f"키 {item.number}번 · {item.purpose}",
                guard_keys.LABELS[item.decision],
                target=f"대상 {item.target}번 {item.app}",
                detail=" · ".join([", ".join(item.locations), *item.reasons, item.usage]),
            )
        for group in keys.impacts:
            target = guard_impact.title(group)
            status = guard_keys.LABELS[group["decision"]]
            for label, text in guard_impact.details(group, include_actions=False):
                yield row("키 영향", label, status, target=target, detail=text)
            for item in group["actions"]:
                yield row(
                    "키 조치",
                    item["role"],
                    status,
                    target=target,
                    detail=item["verify"],
                    action=item["task"],
                )
    if report.followup:
        for line in report.followup.summary():
            yield row("후속 확인", "배포·사고", detail=line)


def sections(report, lines, levels, verdicts):
    headline, _, _, note = report.presentation()
    yield row("요약", "검토 결과", headline, detail=note)
    for line in report.highlights():
        yield row("요약", "검사 내역", detail=line)
    history = report.history
    if history and history.compared:
        yield row(
            "이전 비교", "변경 요약", history.summary(), detail=NOTE, action=history.next_step()
        )
        for event, line in history.changes():
            yield row("변경", "이전 검사와 비교", EVENTS[event], detail=line)
    elif history:
        yield row("이전 비교", "비교 기준", "첫 검사", detail="비교할 이전 원장이 없습니다.")
    if report.sources:
        yield row("요약", "기존 지적", lines[1], detail=" / ".join([lines[0], lines[2]]))
    # Even legacy-only submissions may contain private IDs, titles and evidence references.
    for n, issue in enumerate(report.issues, 1):
        refs = ", ".join(f"{f.origin}({verdicts[f.verdict]})" for f in issue.findings)
        checks = [f"{name} {value}" for name, value in issue.checks.items()]
        yield row(
            "지적",
            issue.control.name,
            issue.status,
            target=f"지적 {n}번",
            risk=levels[issue.level],
            detail=" · ".join([refs, *checks]),
            action=issue.action,
        )
    if report.apps:
        for line in report.apps.overview():
            yield row("검사 범위", "여러 앱", detail=line)
        for app in report.apps.targets:
            yield row(
                "앱",
                "통합 검토",
                STATES[app.status],
                target=app.title(),
                detail=WEB[app.web],
                action=" / ".join(app.highlights()),
            )
            yield from project_rows(app.project, app.reports.values(), app.title())
    else:
        yield from project_rows(report.project, report.feature_reports())
    yield from web_rows(report)


def review_rows(report, demo, lines, levels, verdicts):
    yield ("출처", "구분", "대상", "항목", "판정", "위험도", "근거", "다음 조치")
    source = "가상 예시" if demo else "제출 자료 검토"
    for fields in sections(report, lines, levels, verdicts):
        yield (source, *fields)
