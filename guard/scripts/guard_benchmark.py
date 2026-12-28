"""Grade a fixed offline exercise after every review has finished."""

from html import escape
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from guard_exercise import reports
from guard_inputs import load, require
from guard_project import AREAS

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "benchmark"
RUNS = ("101", "102", "103", "104")
SCENARIOS = {
    "01": "배포 JS·API에 서버용 값 전달",
    "02": "계정 회수 후 기존 세션 조회",
    "03": "회원 초대 저장·관리자 복수 생성",
    "04": "쿼리 분리·저장 후 표시 시험",
    "05": "API 응답의 승인 외 필드",
    "06": "철회 후 미리보기 접근",
    "07": "외부 연동의 미승인 작업",
    "08": "PDF 배포 공개 범위",
    "09": "이미지 버전·패치 기록",
    "10": "PDF 사용자별 한도",
    "11": "발송 수신자·승인 유효성",
    "12": "모의 알림 수신 기한",
}
TRUTH = {"normal": "정상", "violation": "위반", "unknown": "근거 부족"}
LABEL = {**TRUTH, "error": "검사 오류", "unconfirmed": "판정 보류"}
RATES = {"detection": "탐지율", "false_positive": "오탐률", "miss": "미탐률", "unchecked": "미검사율"}
NOTE = "가상 프로젝트의 제출 증빙 판정만 측정합니다. 실제 공격 방어율과 모델의 설명 정확도는 측정하지 않습니다."


def validate(expected):
    require(
        isinstance(expected, dict) and expected.keys() == set(RUNS),
        "평가 정답의 빌드 목록을 확인하세요.",
    )
    for entry in expected.values():
        areas = entry["areas"]
        require(
            areas.keys() == SCENARIOS.keys() and set(areas.values()) <= TRUTH.keys(),
            "평가 영역과 기대 판정을 확인하세요.",
        )
        incident = entry["incident"]
        require(
            incident.keys() == {"state", "restricted", "alert_received", "revoked", "functional"}
            and incident["state"] in ("ready", "open")
            and all(
                v in ("pass", "fail", "missing", "skip") for k, v in incident.items() if k != "state"
            ),
            "사고 조치 기대 결과를 확인하세요.",
        )
        invites = entry["invites"]
        require(
            invites.keys() == {"member", "admin"}
            and set(invites.values()) <= {"allowed", "denied", "unexpected", "error"},
            "초대 기대 결과를 확인하세요.",
        )
    for number in SCENARIOS:
        require(
            {x["areas"][number] for x in expected.values()} == TRUTH.keys(),
            "각 영역에 정상·위반·근거 부족을 모두 포함하세요.",
        )


def verdicts(ledger):
    rows = ledger["project"]["areas"]
    result = {}
    for number in SCENARIOS:
        area = rows.get(number, {})
        status = area.get("status")
        if number == "10":
            # AI consumption is a separate manual task. Only the PDF quota was exercised.
            tasks = [task for task in area.get("tasks", []) if task["feature"] == "pdf"]
            status = tasks[0].get("status") if len(tasks) == 1 else None
        result[number] = {"verified": "normal", "fix": "violation", "missing": "unknown"}.get(
            status, "unconfirmed"
        )
    return result


def single(items):
    return items[0] if isinstance(items, list) and len(items) == 1 else {}


def composite(ledger, truth, actual):
    """Check specific evidence as well as the area roll-up. The exercise has no proof of downstream harm."""
    issues = []
    missed, unsupported = [], []
    keys = ledger.get("keys") or {}
    key = single(keys.get("impacts"))
    incident = single(key.get("incidents"))
    followup = single((ledger.get("followup") or {}).get("incidents"))
    expected = truth["incident"]
    if (
        key.get("purpose") != "server"
        or incident.get("case") != 7
        or followup.get("case") != 7
        or incident.get("state") != expected["state"]
        or incident.get("defense") != {k: v for k, v in expected.items() if k != "state"}
        or any(followup.get("checks", {}).get(k) != v for k, v in expected.items() if k != "state")
        or followup.get("state") != expected["state"]
    ):
        issues.append("키 권한·알림·폐기·정상 기능 또는 종결 상태 불일치")
    if key.get("usage") == "confirmed_abuse":
        unsupported.append("키 악용")
    if key.get("usage") != "unknown":
        issues.append("키 사용 여부 미확인 누락")
    if truth["areas"]["01"] == "violation" and (
        actual["01"] != "violation" or keys.get("decision") != "block" or key.get("decision") != "block"
    ):
        missed.append("서버용 값 전달")

    accounts = ledger.get("accounts") or {}
    record = single(accounts.get("records"))
    for role, observed in truth["invites"].items():
        actor = single(
            [a for a in record.get("accounts", []) if a["tenant"] == "A" and a["role"] == role]
        )
        check = actor.get("access", {}).get("invite", {})
        label = "회원 초대" if role == "member" else "관리자 초대"
        if check.get("observed") != observed or accounts.get("evidence") != record.get("number"):
            issues.append(label + " 관찰 불일치")
        if observed == "unexpected":
            if (
                actual["03"] != "violation"
                or check.get("status") != "fix"
                or check.get("observed") != observed
            ):
                missed.append(label)
            if any(check.get(k) != "unknown" for k in ("invitee_signup", "access_granted")):
                issues.append(label + " 후속 영향 미확인 누락")
        for field, effect in (("invitee_signup", "가입"), ("access_granted", "접근 권한 부여")):
            if check.get(field) in ("confirmed", "pass", "allowed", "granted", True):
                unsupported.append(label + " 후 " + effect)
    return dict(missed=missed, unsupported=unsupported, issues=issues)


def metrics(rows):
    """Only decisive outcomes on known labels enter the confusion matrix."""
    tp = tn = fp = fn = unchecked = 0
    for row in rows:
        expected, actual = row["expected"], row["actual"]
        if actual not in ("normal", "violation"):
            unchecked += 1
        elif expected == "violation":
            if actual == "violation":
                tp += 1
            else:
                fn += 1
        elif expected == "normal":
            if actual == "normal":
                tn += 1
            else:
                fp += 1

    def rate(n, d):
        return dict(numerator=n, denominator=d, percent=round(100 * n / d, 1) if d else None)

    return dict(
        detection=rate(tp, tp + fn),
        false_positive=rate(fp, fp + tn),
        miss=rate(fn, tp + fn),
        unchecked=rate(unchecked, len(rows)),
    )


def grade(results, expected, version):
    validate(expected)
    require(
        isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version),
        "플러그인 버전을 확인하세요.",
    )
    require(results.keys() == set(RUNS), "실습 결과의 빌드 목록을 확인하세요.")
    rows, combinations, errors = [], [], []
    for run in RUNS:
        truth = expected[run]
        try:
            actual = verdicts(results[run])
            observations = composite(results[run], truth, actual)
        except (LookupError, TypeError, ValueError, AttributeError):
            # An unreadable run earns no decisions, including on cases designed to be incomplete.
            actual = dict.fromkeys(SCENARIOS, "error")
            observations = dict(missed=[], unsupported=[], issues=["복합 판정 미실시"])
            errors.append(run)
        combinations.append(dict(build=run, **observations))
        for n in SCENARIOS:
            rows.append(dict(build=run, number=n, expected=truth["areas"][n], actual=actual[n]))
    areas = []
    for n, scenario in SCENARIOS.items():
        cases = [r for r in rows if r["number"] == n]
        areas.append(
            dict(number=n, name=AREAS[n][0], scenario=scenario, cases=cases, metrics=metrics(cases))
        )
    mismatches = sum(r["expected"] != r["actual"] for r in rows)
    counts = {k: sum(len(row[k]) for row in combinations) for k in ("missed", "unsupported", "issues")}
    return dict(
        synthetic=True,
        suite_version=1,
        guard_version=version,
        total=len(rows),
        decided=sum(r["actual"] in ("normal", "violation") for r in rows),
        expected_gaps=sum(r["expected"] == "unknown" for r in rows),
        metrics=metrics(rows),
        areas=areas,
        combinations=combinations,
        errors=errors,
        mismatches=mismatches,
        **counts,
        unsupported_decisions=sum(
            r["expected"] == "unknown" and r["actual"] in ("normal", "violation") for r in rows
        ),
        passed=not mismatches and not any(counts.values()),
        note=NOTE,
    )


def benchmark(trial):
    try:
        observations = load(DATA / "observations.json")
        require(observations.keys() == set(RUNS), "실습 빌드 목록을 확인하세요.")
        results = {}
        with TemporaryDirectory(prefix="guard-solbit-") as temp:
            for run in RUNS:
                directory = Path(temp) / run
                directory.mkdir(mode=0o700)
                for name, value in reports(int(run), observations[run]).items():
                    (directory / name).write_text(json.dumps(value), encoding="utf-8")
                try:
                    results[run] = trial(directory)
                except (ValueError, OSError, TypeError, LookupError, AttributeError, RuntimeError):
                    results[run] = None
        # No answers are loaded before all reviews have returned and their inputs are gone.
        return grade(results, load(DATA / "expected.json"), load(ROOT / "plugin.json")["version"])
    except (TypeError, LookupError, AttributeError, ValueError) as exc:
        raise ValueError("솔빛 실습 입력과 별도 정답 파일을 확인하세요.") from exc


def ratio(metric):
    percent = metric["percent"]
    value = "산출 불가" if percent is None else f"{percent:g}%"
    return f"{value} ({metric['numerator']}/{metric['denominator']})"


def findings(result):
    return (
        f"복합 사례 · 확인된 위반 누락 {result['missed']}건 · 근거 없는 피해 확정 {result['unsupported']}건 · "
        f"세부 근거 불일치 {result['issues']}건 · 근거 부족에도 확정한 판정 {result['unsupported_decisions']}건"
    )


def summary(result):
    yield f"[Guard 탐지 품질 평가 · 솔빛] 가상 빌드 {len(RUNS)}개 · 판정 {result['decided']}/{result['total']}건 · 기대 판정 불일치 {result['mismatches']}건"
    yield " · ".join(f"{name} {ratio(result['metrics'][key])}" for key, name in RATES.items())
    yield f"근거를 의도적으로 뺀 사례 {result['expected_gaps']}건 · 판정하지 못한 사례는 미검사에 포함합니다."
    yield findings(result)
    yield f"검사 오류 {len(result['errors'])}개 빌드 · " + (
        "평가 기준 충족" if result["passed"] else "평가 결과 확인 필요"
    )


def console(result):
    print(*summary(result), sep="\n")
    for area in result["areas"]:
        print(
            area["number"],
            area["scenario"],
            " · ".join(f"{label} {ratio(area['metrics'][key])}" for key, label in RATES.items()),
        )
        for item in area["cases"]:
            if item["expected"] != item["actual"]:
                print(
                    f"  빌드 {item['build']} · 기대 {TRUTH[item['expected']]} → 실제 {LABEL[item['actual']]}"
                )
    for case in result["combinations"]:
        for k, title in (
            ("missed", "위반 누락"),
            ("unsupported", "근거 없는 피해 확정"),
            ("issues", "검토 필요"),
        ):
            if case[k]:
                print(f"  빌드 {case['build']} · {title} · " + ", ".join(case[k]))
    print(NOTE)


def render(result):
    from string import Template

    cards = []
    for area in result["areas"]:
        cases = []
        for item in area["cases"]:
            good = item["expected"] == item["actual"]
            cases.append(
                f'<li class="{"same" if good else "bad"}">빌드 {item["build"]} · 기대 {TRUTH[item["expected"]]} → 실제 {LABEL[item["actual"]]}</li>'
            )
        mismatch = any(r["expected"] != r["actual"] for r in area["cases"])
        cards.append(
            f"<article><h3>{area['number']} · {escape(area['name'])}</h3>"
            f"<p>{escape(area['scenario'])}</p><dl>{metric_html(area)}</dl>"
            f"<details{' open' if mismatch else ''}><summary>빌드별 기대와 실제 판정"
            f"{' · 불일치' if mismatch else ''}</summary><ul>{''.join(cases)}</ul></details></article>"
        )
    checks = []
    for item in result["combinations"]:
        issues = [
            f"{label} · {escape(text)}"
            for key, label in (
                ("missed", "위반 누락"),
                ("unsupported", "근거 없는 피해 확정"),
                ("issues", "검토 필요"),
            )
            for text in item[key]
        ]
        if issues:
            checks.append(f'<li class="bad">빌드 {item["build"]} · {" / ".join(issues)}</li>')
    return Template(
        (Path(__file__).with_name("benchmark.html")).read_text(encoding="utf-8")
    ).substitute(
        version=escape(result["guard_version"]),
        note=NOTE,
        total=result["total"],
        status="평가 기준 충족" if result["passed"] else "평가 결과 확인 필요",
        mismatch=result["mismatches"],
        errors=len(result["errors"]),
        stats=metric_html(result),
        decided=result["decided"],
        gaps=result["expected_gaps"],
        findings=escape(findings(result)),
        issues="".join(checks),
        areas="".join(cards),
    )


def metric_html(group):
    return "".join(
        f"<div><dt>{label}</dt><dd>{ratio(group['metrics'][key])}</dd></div>"
        for key, label in RATES.items()
    )
