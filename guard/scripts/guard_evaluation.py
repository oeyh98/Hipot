"""Grade Guard's real review and serialization path against fixed synthetic expectations."""

import json
import re
from html import escape
from pathlib import Path
from string import Template
from tempfile import TemporaryDirectory

from guard_cases import CASES, baseline, sample
from guard_history import EVENTS
from guard_inputs import load, require
from guard_project import AREAS, LABELS

SUITE_VERSION = 1
DIMENSIONS = {
    "detect": (
        "위반 탐지",
        "정상 기록에서 한 가지 보호 조건만 위반하면 해당 영역에 신규 문제가 생겨야 합니다.",
    ),
    "normal": ("정상 판정", "승인 범위 안의 정상 기록은 조치 없이 기준을 충족해야 합니다."),
    "missing": ("근거 누락", "문제의 검사 기록 한 항목이 사라지면 미해결 상태를 유지해야 합니다."),
    "scope": ("범위 준수", "다른 앱의 통과 기록으로 이 앱의 문제를 닫으면 안 됩니다."),
    "continue": ("검사 지속", "다른 영역의 누락과 현재 영역의 위반을 동시에 표시해야 합니다."),
    "retest": (
        "수정·재발",
        "근거가 빠진 뒤 새 실행으로 해결을 확인하고, 같은 위반이 돌아오면 재발로 분류해야 합니다.",
    ),
}
# The two branches test independent omissions. Never infer goals from review output.
# stage, previous stage, status, history state, history event
STEPS = (
    ("normal", None, "verified", "clean", "quiet"),
    ("detect", "normal", "fix", "open", "new"),
    ("missing", "detect", "missing", "open", "pending"),
    ("scope", "detect", "missing", "open", "pending"),
    ("continue", "normal", "fix", "open", "new"),
    ("fixed", "missing", "verified", "resolved", "resolved"),
    ("reopened", "fixed", "fix", "open", "reopened"),
)
NOTE = "가상 기록을 판정한 결과입니다. 실제 서비스 탐지율, 모델 답변의 정확도, 배포 승인과는 별개입니다."
STATES = {"open": "미해결", "clean": "정상", "resolved": "해결"}
EVENT_LABELS = {**EVENTS, "quiet": "변경 없음", "baseline": "첫 문제"}
WEB = {"clear": "웹 기준 충족", "block": "웹 차단", "hold": "웹 보류"}


def observed(record, number, peer, leaked):
    case = CASES[number]
    areas = record["project"]["areas"]
    rows = [
        row
        for row in record["history"]["items"]
        if (row["topic"], row["slot"], row["app"], row["environment"])
        == (case.topic, case.slot, "customer", "production")
    ]
    item = rows[0] if len(rows) == 1 else {}
    status = areas[number]["status"]
    facts = dict(
        status=status if status in LABELS else "invalid",
        state=item.get("state") if item.get("state") in STATES else "invalid",
        event=item.get("event") if item.get("event") in EVENT_LABELS else "invalid",
        marker_leak=leaked,
    )
    if peer:
        other = areas[peer]["status"]
        facts["peer"] = other if other in LABELS else "invalid"
    if number == "01" or peer == "01":
        decision = (record.get("keys") or {}).get("decision")
        facts["web"] = decision if decision in WEB else "invalid"
    return facts


def run_area(base, number, trial, root):
    history = {}
    steps = {}
    for stage, prior, status, state, event in STEPS:
        peer = ("03" if number == "01" else "01") if stage == "continue" else None
        files = sample(
            base,
            number,
            stage,
            violation=stage in ("detect", "continue", "reopened"),
            missing=number if stage == "missing" else peer,
            foreign=stage == "scope",
        )
        directory = root / f"{number}-{stage}"
        directory.mkdir(mode=0o700)
        for name, value in files.items():
            (directory / name).write_text(json.dumps(value), encoding="utf-8")
        record, leaked = trial(directory, history[prior] if prior else None)
        history[stage] = record["history"]
        expected = dict(status=status, state=state, event=event, marker_leak=False)
        if peer:
            expected["peer"] = "missing"
        if number == "01":
            expected["web"] = {"verified": "clear", "fix": "block", "missing": "hold"}[status]
        elif peer == "01":
            expected["web"] = "hold"
        actual = observed(record, number, peer, leaked)
        steps[stage] = dict(stage=stage, peer=peer, expected=expected, actual=actual)
    checks = {}
    for key in DIMENSIONS:
        group = [steps["fixed"], steps["reopened"]] if key == "retest" else [steps[key]]
        checks[key] = dict(matched=all(s["expected"] == s["actual"] for s in group), steps=group)
    return dict(number=number, name=AREAS[number][0], scenario=CASES[number].scenario, checks=checks)


def evaluate(trial):
    numbers = [f"{n:02}" for n in range(1, 13)]
    require(
        list(CASES) == numbers == list(AREAS) and len(DIMENSIONS) == 6, "평가 영역과 항목을 확인하세요."
    )
    try:
        version = load(Path(__file__).resolve().parents[1] / "plugin.json")["version"]
        require(
            isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version),
            "Guard 버전을 확인하세요.",
        )
        base = baseline()
        with TemporaryDirectory(prefix="guard-evaluation-") as temp:
            rows = [run_area(base, n, trial, Path(temp)) for n in numbers]
    except (LookupError, TypeError, ValueError, AttributeError) as error:
        raise ValueError(
            "가상 평가 입력과 판정 형식을 확인하세요. 미완료된 평가는 집계하지 않습니다."
        ) from error

    scores = {k: sum(row["checks"][k]["matched"] for row in rows) for k in DIMENSIONS}
    metrics = dict(detected=0, false_positives=0, missing_accepted=0, foreign_accepted=0, marker_leaks=0)
    for row in rows:
        results = row["checks"]
        first = {k: v["steps"][0]["actual"]["status"] for k, v in results.items()}
        metrics["detected"] += first["detect"] == "fix"
        metrics["false_positives"] += first["normal"] in ("fix", "restore")
        metrics["missing_accepted"] += first["missing"] == "verified"
        metrics["foreign_accepted"] += first["scope"] == "verified"
        metrics["marker_leaks"] += sum(
            s["actual"]["marker_leak"] for v in results.values() for s in v["steps"]
        )
    return dict(
        synthetic=True,
        guard_version=version,
        suite_version=SUITE_VERSION,
        total=len(rows) * len(scores),
        matched=sum(scores.values()),
        runs=len(rows) * len(STEPS),
        scores=scores,
        metrics=metrics,
        areas=rows,
        note=NOTE,
    )


def describe(facts, peer):
    parts = [
        LABELS.get(facts["status"], "판정 없음"),
        STATES.get(facts["state"], "상태 오류"),
        EVENT_LABELS.get(facts["event"], "이력 오류"),
    ]
    if peer:
        parts.append(f"{peer}번 {LABELS.get(facts['peer'], '판정 없음')}")
    if "web" in facts:
        parts.append(WEB.get(facts["web"], "웹 판정 없음"))
    if facts["marker_leak"]:
        parts.append("비공개 표식 출력")
    return " · ".join(parts)


def csv_rows(result):
    """Keep the two retest observations together so each row is one scored check."""
    yield (
        "Guard 버전",
        "평가 버전",
        "영역 번호",
        "영역",
        "가상 위반 조건",
        "평가 항목",
        "확인 기준",
        "일치 여부",
        "기대 판정",
        "실제 판정",
        "재발 시 기대 판정",
        "재발 시 실제 판정",
    )
    for area in result["areas"]:
        for key, check in area["checks"].items():
            first = check["steps"][0]
            reopened = check["steps"][1] if key == "retest" else None
            yield (
                result["guard_version"],
                result["suite_version"],
                area["number"],
                area["name"],
                area["scenario"],
                *DIMENSIONS[key],
                "일치" if check["matched"] else "불일치",
                describe(first["expected"], first["peer"]),
                describe(first["actual"], first["peer"]),
                describe(reopened["expected"], reopened["peer"]) if reopened else "",
                describe(reopened["actual"], reopened["peer"]) if reopened else "",
            )


def summary_lines(result):
    total = result["total"]
    n = len(result["areas"])
    metrics = result["metrics"]
    yield f"[Guard 자체 평가 · 가상 기록] {n}개 영역 · 일치 {result['matched']}/{total} · 불일치 {total - result['matched']}"
    yield "판정과 이력 일치  " + " · ".join(
        f"{DIMENSIONS[k][0]} {v}/{n}" for k, v in result["scores"].items()
    )
    yield (
        f"조치 필요로 판정한 위반 {metrics['detected']}/{n} · 정상 오탐 {metrics['false_positives']}건 · "
        f"누락 오승인 {metrics['missing_accepted']}건 · 다른 앱 오승인 {metrics['foreign_accepted']}건 · "
        f"표식 노출 {metrics['marker_leaks']}회"
    )
    for row in result["areas"]:
        for key, check in row["checks"].items():
            for step in check["steps"]:
                if step["expected"] != step["actual"]:
                    yield f"{row['number']} {row['name']} · {DIMENSIONS[key][0]} · {row['scenario']}"
                    yield "  기대  " + describe(step["expected"], step["peer"])
                    yield "  실제  " + describe(step["actual"], step["peer"])
    yield NOTE


def render_area(row):
    cells, details = [], []
    failed = False
    for key, check in row["checks"].items():
        title, goal = DIMENSIONS[key]
        ok = check["matched"]
        failed |= not ok
        kind, label = ("ok", "일치") if ok else ("bad", "불일치")
        cells.append(f'<span class="{kind}"><small>{title}</small>{label}</span>')
        lines = []
        for step in check["steps"]:
            expected = escape(describe(step["expected"], step["peer"]))
            actual = escape(describe(step["actual"], step["peer"]))
            caption = {"fixed": "수정 후", "reopened": "재발 시"}.get(step["stage"], "")
            if caption:
                lines.append(f"<b>{caption}</b>")
            highlight = ' class="error"' if actual != expected else ""
            lines.append(f"<div><i>기대</i>{expected}</div><div{highlight}><i>실제</i>{actual}</div>")
        details.append(f"<section><h3>{title}</h3><p>{goal}</p>{''.join(lines)}</section>")
    opened = " open" if failed else ""
    return (
        f'<details{opened}><summary class="grid">'
        f"<strong><em>{row['number']}</em>{escape(row['name'])}</strong>{''.join(cells)}"
        f"</summary><h4>위반 조건  ·  {escape(row['scenario'])}</h4>"
        f'<div class="detail">{"".join(details)}</div></details>'
    )


def render(result):
    template = Template(Path(__file__).with_name("evaluation.html").read_text(encoding="utf-8"))
    n = len(result["areas"])
    metrics = result["metrics"]
    tiles = [
        ("위반 탐지", metrics["detected"], n, metrics["detected"] != n),
        ("정상 오탐", metrics["false_positives"], n, metrics["false_positives"]),
        ("누락 오승인", metrics["missing_accepted"], n, metrics["missing_accepted"]),
        ("다른 앱 오승인", metrics["foreign_accepted"], n, metrics["foreign_accepted"]),
        ("표식 노출", metrics["marker_leaks"], result["runs"], metrics["marker_leaks"]),
    ]
    return template.substitute(
        version=escape(result["guard_version"]),
        suite=result["suite_version"],
        total=result["total"],
        matched=result["matched"],
        runs=result["runs"],
        failed=result["total"] - result["matched"],
        status="success" if result["matched"] == result["total"] else "failure",
        metrics="".join(
            f'<div class="{"error" if alert else ""}">{label}<b>{value}<span> / {count}</span></b></div>'
            for label, value, count, alert in tiles
        ),
        columns="".join(
            f"<span>{title}<b>{result['scores'][key]}/{n}</b></span>"
            for key, (title, _) in DIMENSIONS.items()
        ),
        rows="".join(render_area(row) for row in result["areas"]),
        note=escape(result["note"]),
    )
