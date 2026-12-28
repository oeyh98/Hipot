"""Grade a fixed offline exercise after every review has finished."""

from hashlib import sha256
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
VARIATIONS = tuple(str(n) for n in range(201, 225))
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
CHANGE_LABELS = {"regressed": "새 불일치", "fixed": "해소", "changed": "오판 유형 변경"}
GROUP_LABELS = {
    "missed": "위반 누락",
    "unsupported": "근거 없는 피해 확정",
    "issues": "세부 근거 불일치",
}
RATES = {
    "detection": "탐지율",
    "false_positive": "오탐률",
    "miss": "미탐률",
    "unchecked": "미검사율",
}
DETAILS = {
    "missed": {
        "server": "서버용 값 전달",
        "member": "회원 초대",
        "admin": "관리자 초대",
    },
    "unsupported": {
        "abuse": "키 악용",
        "member_invitee_signup": "회원 초대 후 가입",
        "member_access_granted": "회원 초대 후 접근 권한 부여",
        "admin_invitee_signup": "관리자 초대 후 가입",
        "admin_access_granted": "관리자 초대 후 접근 권한 부여",
    },
    "issues": {
        "incident": "키 권한·알림·폐기·정상 기능 또는 종결 상태 불일치",
        "usage": "키 사용 여부 미확인 누락",
        "member_observed": "회원 초대 관찰 불일치",
        "admin_observed": "관리자 초대 관찰 불일치",
        "member_effect": "회원 초대 후속 영향 미확인 누락",
        "admin_effect": "관리자 초대 후속 영향 미확인 누락",
        "error": "복합 판정 미실시",
    },
}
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
                v in ("pass", "fail", "missing", "skip")
                for k, v in incident.items()
                if k != "state"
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
        issues.append("incident")
    if key.get("usage") == "confirmed_abuse":
        unsupported.append("abuse")
    if key.get("usage") != "unknown":
        issues.append("usage")
    if truth["areas"]["01"] == "violation" and (
        actual["01"] != "violation"
        or keys.get("decision") != "block"
        or key.get("decision") != "block"
    ):
        missed.append("server")

    accounts = ledger.get("accounts") or {}
    record = single(accounts.get("records"))
    for role, observed in truth["invites"].items():
        actor = single(
            [a for a in record.get("accounts", []) if a["tenant"] == "A" and a["role"] == role]
        )
        check = actor.get("access", {}).get("invite", {})
        if check.get("observed") != observed or accounts.get("evidence") != record.get("number"):
            issues.append(role + "_observed")
        if observed == "unexpected":
            if (
                actual["03"] != "violation"
                or check.get("status") != "fix"
                or check.get("observed") != observed
            ):
                missed.append(role)
            if any(check.get(k) != "unknown" for k in ("invitee_signup", "access_granted")):
                issues.append(role + "_effect")
        for field in ("invitee_signup", "access_granted"):
            if check.get(field) in ("confirmed", "pass", "allowed", "granted", True):
                unsupported.append(role + "_" + field)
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


def counts_by_truth(rows):
    """Keep undecided positives in the denominator, apart from expected evidence gaps."""
    return {
        expected: {
            outcome: sum(r["actual"] == outcome and r["expected"] == expected for r in rows)
            for outcome in LABEL
        }
        for expected in TRUTH
    }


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
            observations = dict(missed=[], unsupported=[], issues=["error"])
            errors.append(run)
        text = {k: [DETAILS[k][code] for code in codes] for k, codes in observations.items()}
        combinations.append(dict(build=run, codes=observations, **text))
        for n in SCENARIOS:
            rows.append(dict(build=run, number=n, expected=truth["areas"][n], actual=actual[n]))
    areas = []
    for n, scenario in SCENARIOS.items():
        cases = [r for r in rows if r["number"] == n]
        areas.append(
            dict(number=n, name=AREAS[n][0], scenario=scenario, cases=cases, metrics=metrics(cases))
        )
    mismatches = sum(r["expected"] != r["actual"] for r in rows)
    counts = {
        k: sum(len(row[k]) for row in combinations) for k in ("missed", "unsupported", "issues")
    }
    return dict(
        synthetic=True,
        suite_version=1,
        guard_version=version,
        total=len(rows),
        decided=sum(r["actual"] in ("normal", "violation") for r in rows),
        expected_gaps=sum(r["expected"] == "unknown" for r in rows),
        by_truth=counts_by_truth(rows),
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


def variation_inputs(base, variations):
    require(variations.keys() == set(VARIATIONS), "단일 변경 사례 번호 확인")
    original = reports(101, base)
    for case in VARIATIONS:
        change = variations[case]
        require(isinstance(change, dict) and len(change) == 1, "관찰값 하나만 변경하세요.")
        key, value = next(iter(change.items()))
        require(key in base and base[key] != value, "기존 관찰값 확인")
        row = dict(base)
        if value is None:
            del row[key]
        else:
            row[key] = value
        inputs = reports(101, row)
        require(
            inputs.keys() == original.keys() and sum(inputs[k] != original[k] for k in inputs) == 1,
            "변경된 자료가 한 종류인지 확인하세요.",
        )
        yield case, inputs


def grade_variations(results, answers):
    require(answers.keys() == set(VARIATIONS), "단일 변경 정답 확인")
    require(
        sorted(answers.values())
        == sorted([n, state] for n in SCENARIOS for state in ("violation", "unknown")),
        "영역별 위반과 근거 부족 정답이 필요합니다.",
    )
    rows, errors = [], []
    for case in VARIATIONS:
        focus, expected = answers[case]
        try:
            actual = verdicts(results[case])
        except (LookupError, TypeError, ValueError, AttributeError):
            actual = dict.fromkeys(SCENARIOS, "error")
            errors.append(case)
        for n in SCENARIOS:
            rows.append(
                dict(
                    case=case,
                    number=n,
                    focus=focus,
                    expected=expected if focus == n else "normal",
                    actual=actual[n],
                )
            )
    changed = [r for r in rows if r["number"] == r["focus"]]
    controls = [r for r in rows if r["number"] != r["focus"]]
    return dict(
        cases=rows,
        errors=errors,
        by_truth=counts_by_truth(rows),
        focus_total=len(changed),
        focus_mismatches=sum(r["actual"] != r["expected"] for r in changed),
        control_total=len(controls),
        control_mismatches=sum(r["actual"] != "normal" for r in controls),
    )


def benchmark(trial):
    try:
        observations = load(DATA / "observations.json")
        require(observations.keys() == set(RUNS), "실습 빌드 목록을 확인하세요.")
        variations = load(DATA / "variations.json")
        results = {}
        signature = sha256()
        with TemporaryDirectory(prefix="guard-solbit-") as temp:
            inputs = {run: reports(int(run), observations[run]) for run in RUNS}
            inputs.update(variation_inputs(observations["101"], variations))
            signature.update(json.dumps(inputs, sort_keys=True).encode())
            for run, documents in inputs.items():
                directory = Path(temp) / run
                directory.mkdir(mode=0o700)
                for name, value in documents.items():
                    (directory / name).write_text(json.dumps(value), encoding="utf-8")
                try:
                    results[run] = trial(directory)
                except (ValueError, OSError, TypeError, LookupError, AttributeError, RuntimeError):
                    results[run] = None
        # No answers are loaded before all reviews have returned and their inputs are gone.
        expected = load(DATA / "expected.json")
        answers = load(DATA / "variation-answers.json")
        signature.update(json.dumps([expected, answers], sort_keys=True).encode())
        result = grade(
            {key: results[key] for key in RUNS}, expected, load(ROOT / "plugin.json")["version"]
        )
        extra = grade_variations(results, answers)
        result.update(suite_version=2, suite_id=signature.hexdigest(), variations=extra)
        result["passed"] &= not (extra["focus_mismatches"] or extra["control_mismatches"])
        return result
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


def breakdown(matrix):
    violations, normal, unknown = (matrix[k] for k in ("violation", "normal", "unknown"))

    def unresolved(row):
        return sum(row.values()) - row["normal"] - row["violation"]

    yield (
        f"위반 전체 {sum(violations.values())}건 · 탐지 {violations['violation']}건 · "
        f"미탐 {violations['normal']}건 · 판정 못 함 {unresolved(violations)}건"
    )
    yield (
        f"정상 전체 {sum(normal.values())}건 · 정상 판정 {normal['normal']}건 · "
        f"오탐 {normal['violation']}건 · 판정 못 함 {unresolved(normal)}건"
    )
    yield (
        f"근거 부족 {sum(unknown.values())}건 · 예상대로 미확인 {unknown['unknown']}건 · "
        f"근거 없는 확정 {unknown['violation'] + unknown['normal']}건 · "
        f"오류·기타 보류 {unknown['error'] + unknown['unconfirmed']}건"
    )


def variation_lines(data):
    yield (
        f"변경한 영역 {data['focus_total']}건 중 불일치 {data['focus_mismatches']}건 · "
        f"나머지 영역 {data['control_total']}건 중 불일치 {data['control_mismatches']}건 · "
        f"실행 오류 {len(data['errors'])}건"
    )
    yield from breakdown(data["by_truth"])
    for row in data["cases"]:
        if row["actual"] != row["expected"]:
            yield (
                f"사례 {row['case']} · {row['focus']}번 변경 · {row['number']}번 영역 · "
                f"기대 {TRUTH[row['expected']]} → 실제 {LABEL[row['actual']]}"
            )


def comparison_lines(data):
    counts = data["counts"]
    yield (
        f"v{data['previous_version']} 대비 {data['compared']}건 · 새 불일치 {counts['regressed']}건 · "
        f"해소 {counts['fixed']}건 · 오판 유형 변경 {counts['changed']}건 · "
        f"같은 불일치 {counts['still_wrong']}건 · 계속 일치 {counts['still_correct']}건"
    )
    if data["legacy"]:
        yield "이전 평가에 입력 식별값이 없어 기본 사례 번호와 정답만 대조했습니다. 단일 변경 시험은 비교에서 제외했습니다."
    for row in data["changes"]:
        title = "빌드" if row["kind"] == "build" else "단일 변경 사례"
        yield (
            f"{CHANGE_LABELS[row['event']]} · {title} {row['case']} · {row['number']}번 · "
            f"기대 {TRUTH[row['expected']]} · {LABEL[row['before']]} → {LABEL[row['after']]}"
        )
    for build, detail in comparison_details(data):
        yield f"복합 사례 · 빌드 {build} · {detail}"


def comparison_details(data):
    for build in data["detail_unavailable"]:
        yield build, "실행 오류 또는 이전 항목 식별 불가로 비교 보류"
    for item in data["details"]:
        group = GROUP_LABELS[item["group"]]
        yield item["build"], f"{group} · 추가 {item['added']}건 · 사라짐 {item['removed']}건"


def csv_rows(result):
    """Separate case verdicts from composite findings, which have their own counts."""
    yield (
        "Guard 버전",
        "평가 버전",
        "가상 사례 구분",
        "빌드 또는 사례 번호",
        "변경 영역 번호",
        "영역 번호",
        "영역",
        "점검 조건",
        "기대 판정",
        "실제 판정",
        "일치 여부",
        "이전 Guard 버전",
        "이전 판정",
        "비교 결과",
        "복합 판정 상세",
    )
    version = result["guard_version"], result["suite_version"]
    comparison = result.get("comparison", {})
    previous = comparison.get("previous_version", "")
    changes = {
        (row["kind"], row["case"], row["number"]): row for row in comparison.get("changes", [])
    }
    areas = {area["number"]: area for area in result["areas"]}

    def verdict(row):
        number = row["number"]
        focus = row.get("focus", "")
        if focus:
            kind, case = "variation", row["case"]
            group = "추가" if number == focus else "대조"
        else:
            kind, case, group = "build", row["build"], "기본"
        matched = row["actual"] == row["expected"]
        before = event = ""
        if comparison.get("legacy") and focus:
            event = "비교 제외"
        elif comparison:
            change = changes.get((kind, case, number))
            if change:
                before, event = LABEL[change["before"]], CHANGE_LABELS[change["event"]]
            else:
                before = LABEL[row["actual"]]
                event = "계속 일치" if matched else "같은 불일치"
            if comparison["legacy"]:
                event += " (기본 사례 번호와 정답만 대조)"
        return (
            *version,
            group,
            case,
            focus,
            number,
            areas[number]["name"],
            areas[number]["scenario"],
            TRUTH[row["expected"]],
            LABEL[row["actual"]],
            "일치" if matched else "불일치",
            previous,
            before,
            event,
            "",
        )

    for area in areas.values():
        for row in area["cases"]:
            yield verdict(row)
    for row in result.get("variations", {}).get("cases", []):
        yield verdict(row)

    # Composite checks apply to a build, not one area's expected verdict.
    no_area = ("",) * 5
    for item in result["combinations"]:
        for key, label in GROUP_LABELS.items():
            for detail in item[key]:
                head = (*version, "복합", item["build"], *no_area)
                yield (*head, label, "", previous, "", "", detail)
    if comparison:
        for build, detail in comparison_details(comparison):
            yield (*version, "복합 비교", build, *no_area, "", "", previous, "", detail, "")


def summary(result):
    yield f"[Guard 탐지 품질 평가 · 솔빛] 가상 빌드 {len(RUNS)}개 · 판정 {result['decided']}/{result['total']}건 · 기대 판정 불일치 {result['mismatches']}건"
    yield " · ".join(f"{name} {ratio(result['metrics'][key])}" for key, name in RATES.items())
    yield f"근거를 의도적으로 뺀 사례 {result['expected_gaps']}건 · 판정하지 못한 사례는 미검사에 포함합니다."
    yield from breakdown(result["by_truth"])
    yield findings(result)
    yield f"검사 오류 {len(result['errors'])}개 빌드 · " + (
        "평가 기준 충족" if result["passed"] else "평가 결과 확인 필요"
    )


def console(result):
    print(*summary(result), sep="\n")
    if "comparison" in result:
        print("[이전 평가와 비교]", *comparison_lines(result["comparison"]), sep="\n")
    print("[단일 변경 시험 · 기본 비율과 별도]", *variation_lines(result["variations"]), sep="\n")
    print("[기본 48건 · 영역별 결과]")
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

    def paragraphs(lines):
        return "".join(f"<p>{escape(line)}</p>" for line in lines)

    comparison = ""
    if "comparison" in result:
        comparison = (
            "<aside><strong>이전 평가와 비교</strong>"
            + paragraphs(comparison_lines(result["comparison"]))
            + "</aside>"
        )

    cards = []
    for area in result["areas"]:
        cases = []
        for item in area["cases"]:
            good = item["expected"] == item["actual"]
            cases.append(
                f'<li class="{"same" if good else "bad"}">빌드 {item["build"]} · 기대 {TRUTH[item["expected"]]} → 실제 {LABEL[item["actual"]]}</li>'
            )
        extra = [r for r in result["variations"]["cases"] if r["number"] == area["number"]]
        focused = []
        for item in extra:
            if item["focus"] == area["number"]:
                good = item["expected"] == item["actual"]
                focused.append(
                    f'<li class="{"same" if good else "bad"}">사례 {item["case"]} · '
                    f"기대 {TRUTH[item['expected']]} → 실제 {LABEL[item['actual']]}</li>"
                )
        unaffected = [r for r in extra if r["focus"] != area["number"]]
        correct = sum(r["actual"] == "normal" for r in unaffected)
        mismatch = any(r["expected"] != r["actual"] for r in area["cases"] + extra)
        cards.append(
            f"<article><h3>{area['number']} · {escape(area['name'])}</h3>"
            f"<p>{escape(area['scenario'])}</p><dl>{metric_html(area)}</dl>"
            f"<details{' open' if mismatch else ''}><summary>기대와 실제 판정"
            f"{' · 불일치' if mismatch else ''}</summary><ul>{''.join(cases)}</ul>"
            f"<strong>단일 변경 시험</strong><ul>{''.join(focused)}</ul>"
            f"<p>다른 영역 변경 시 정상 유지 {correct}/{len(unaffected)}건</p></details></article>"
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
        breakdown=paragraphs(breakdown(result["by_truth"])),
        variations=paragraphs(variation_lines(result["variations"])),
        comparison=comparison,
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
