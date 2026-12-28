"""Reconstruct synthetic rolling read-volume alerts and optional negative controls."""

from collections import Counter, deque
from itertools import groupby
from operator import itemgetter

from guard_alerts import STAGES, UNAVAILABLE, compare_timing, measure, timing_conflict, validate_timing
from guard_evidence import (
    AREA_LABELS,
    OUTCOMES,
    VOLUME_AREAS,
    VOLUME_CONTROLS,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from guard_inputs import choice, positive_number, require
from guard_scope import binding_gaps

POLICY = "volume-policy.json"
CHECKS = "volume-checks.json"
CASE = {
    "id",
    "tenant",
    "subject",
    "request_count",
    "window_seconds",
    "max_rows",
    "recipient",
    "max_seconds",
}
REQUEST = {"id", "tenant", "subject", "seconds", "rows"}


def approved_case(policy):
    if not policy:
        return None
    case = policy.get("case")
    require(isinstance(case, dict) and case.keys() == CASE, f"{POLICY} case의 승인 조건을 확인하세요.")
    choice(case["tenant"], ("A", "B"), POLICY)
    for key in CASE - {"tenant"}:
        positive_number(case[key], f"{POLICY} {key}")
    require(case["request_count"] >= 2, f"{POLICY} 누적 조회 시험에 요청이 두 건 이상 필요합니다.")
    return case


def validate_row(row, where):
    require("checks" not in row, f"{where} 모의 사건과 경보 기록이 필요합니다.")
    validate_timing(row, where)
    event = row.get("event", {})
    require(
        isinstance(event, dict) and event.keys() <= {"id", "status", "requests"},
        f"{where} 모의 사건 필드를 확인하세요.",
    )
    if "id" in event:
        positive_number(event["id"], where)
    if "status" in event:
        choice(event["status"], ("observed", "error", "skip"), where)
    requests = event.get("requests", [])
    require(isinstance(requests, list), f"{where} requests 배열을 확인하세요.")
    for item in requests:
        require(isinstance(item, dict) and item.keys() <= REQUEST, f"{where} 요청 필드를 확인하세요.")
        for key, value in item.items():
            if key == "tenant":
                choice(value, ("A", "B"), where)
            elif key in ("seconds", "rows"):
                require(
                    type(value) is int and 0 <= value <= 999999999,
                    f"{where} 경과 초와 행 수를 확인하세요.",
                )
            else:
                positive_number(value, where)


def windows(requests, case):
    """Yield positive read totals in (t - window, t], including all ties."""
    rows = sorted((r for r in requests if r["rows"]), key=itemgetter("seconds"))
    active = deque()
    total = 0
    for second, group in groupby(rows, itemgetter("seconds")):
        while active and active[0]["seconds"] <= second - case["window_seconds"]:
            total -= active.popleft()["rows"]
        for request in group:
            active.append(request)
            total += request["rows"]
        yield second, total, active


def first_crossing(requests, case):
    selected = (
        r for r in requests if r["tenant"] == case["tenant"] and r["subject"] == case["subject"]
    )
    for second, total, active in windows(selected, case):
        if total > case["max_rows"]:
            return dict(
                seconds=second, rows=total, requests=len(active), largest=max(r["rows"] for r in active)
            )
    return None


def complete_requests(area, case, event):
    if not case:
        area.issue("missing", "누적 조회 승인 기준 미제출")
        return None
    area.notes.append(f"최근 {case['window_seconds']}초 동안 {case['max_rows']}행 초과 기준")
    if event.get("status") in UNAVAILABLE:
        area.issue("missing", "모의 조회 " + UNAVAILABLE[event.get("status")])
        return None
    if "id" not in event:
        area.issue("missing", "모의 사건 번호 미확인")
        return None
    if event["id"] != case["id"]:
        area.issue("conflict", "승인한 모의 사건 번호 불일치")
        return None
    requests = event.get("requests", [])
    if any(item.keys() != REQUEST for item in requests):
        area.issue("missing", "요청 번호·대상·시각 또는 전달 행 수 미확인")
        return None
    ids = {item["id"] for item in requests}
    if len(ids) != len(requests) or any(n > case["request_count"] for n in ids):
        area.issue("conflict", "요청 번호 중복 또는 승인 범위 밖의 번호")
        return None
    if len(ids) < case["request_count"]:
        area.issue("missing", f"요청 기록 {len(ids)}/{case['request_count']}건 · 누락된 시점 확인 필요")
        return None
    return requests


def threshold(area, case, event):
    requests = complete_requests(area, case, event)
    if not requests:
        return None
    window = first_crossing(requests, case)
    if not window:
        area.issue("missing", "같은 고객사·사용자의 누적 조회량이 기준을 넘은 기록 없음")
        return None
    if window["largest"] > case["max_rows"]:
        area.issue("missing", "단일 요청만으로 기준 초과 · 여러 정상 요청의 누적 시험 필요")
        return None
    area.notes.append(
        f"시험 시작 {window['seconds']}초 후 최초 초과 · {window['requests']}건 합계 {window['rows']}행"
    )
    return window


def read_controls(source, where, receipts=None):
    controls = source.get("controls", {})
    require(
        isinstance(controls, dict) and controls.keys() <= VOLUME_CONTROLS.keys(),
        f"{where} 대조 시험을 확인하세요.",
    )
    for key, drill in controls.items():
        label = f"{where} controls.{key}"
        if receipts is None:
            require(
                isinstance(drill, dict) and drill.keys() == {"id", "request_count"},
                f"{label} 사건 번호와 요청 수가 필요합니다.",
            )
            positive_number(drill["id"], label)
            positive_number(drill["request_count"], label)
            require(drill["request_count"] >= 2, f"{label} 요청이 두 건 이상 필요합니다.")
            continue
        require(
            isinstance(drill, dict) and drill.keys() <= {"event", "alarm", "delivery", "observation"},
            f"{label} 필드를 확인하세요.",
        )
        validate_row(drill, label)
        if "observation" in drill:
            positive_number(drill["observation"], label)
            receipts[drill["observation"]] += 1
        if "receipt" in drill.get("delivery", {}):
            receipts[drill["delivery"]["receipt"]] += 1
    return controls


def control_window(area, key, case, requests):
    """Test a single grouping error at a time, across the entire recorded drill."""
    groups = {}
    for request in requests:
        who = request["tenant"], request["subject"]
        groups.setdefault(who, []).append(request)
    target = case["tenant"], case["subject"]
    other = set(groups) - {target}
    if key == "at_limit":
        matches = not other
    else:
        shared = 1 if key == "mixed_tenants" else 0
        matches = target in groups and len(other) == 1 and next(iter(other))[shared] == target[shared]
    if not matches:
        area.issue("missing", "대조 시험의 고객사·사용자 조합 미확인")
        return None
    limit = case["max_rows"]
    peak = max((total for group in groups.values() for _, total, _ in windows(group, case)), default=0)
    if peak > limit:
        area.issue("conflict", "사용자별 기준 초과 기록이 있어 오탐 여부 판정 보류")
        return None
    combined = count = 0
    for _, total, active in windows(requests, case):
        combined, count = max((combined, count), (total, len(active)))
    if key == "at_limit":
        if peak != limit or count < 2:
            area.issue("missing", "여러 요청의 합계가 기준과 같은 구간 미확인")
            return None
        area.notes.append(f"누적 최대 {peak}행 · 기준과 같음")
    else:
        if combined <= limit:
            area.issue("missing", "두 사용자의 조회량을 합쳐야만 기준을 넘는 구간 미확인")
            return None
        area.notes.append(f"사용자별 최대 {peak}행 · 합산 시 최대 {combined}행")
    end = max(r["seconds"] for r in requests)
    return dict(peak=peak, combined=combined, last_request=end, observe_until=end + case["max_seconds"])


def check_control(area, key, expected, drill, receipts, positive):
    requests = complete_requests(area, expected, drill.get("event", {}))
    if not requests:
        return None
    result = control_window(area, key, expected, requests)
    if not result:
        return None
    if "observation" not in drill:
        area.issue("missing", "관찰 증빙 번호 미제출")
    elif receipts[drill["observation"]] != 1:
        area.issue("conflict", "관찰 증빙 번호 중복")
    deadline = result["observe_until"]
    area.notes.append(f"마지막 요청 {result['last_request']}초 · {deadline}초까지 관찰 필요")
    first = min(r["seconds"] for r in requests if r["rows"])
    seen = []
    for stage in ("alarm", "delivery"):
        record = measure(area, stage, expected, drill.get(stage, {}), receipts, 0)
        result[stage] = record
        if not record:
            continue
        label, second = STAGES[stage], record["seconds"]
        if record["status"] == "absent":
            if second < deadline:
                area.issue("missing", f"{label} 관찰 {second}초 · 기한 전 종료")
            else:
                area.notes.append(f"{label} 없음({second}초까지)")
        elif second < first:
            area.issue("conflict", f"첫 조회 전 {label} 기록")
        else:
            action = "경보 발생" if stage == "alarm" else label
            seen.append(f"{action} {second}초")
    if timing_conflict(area, result["alarm"], result["delivery"]):
        return result
    if seen:
        area.issue(
            "fix",
            "오경보 확인 · " + " · ".join(seen),
            "사용자별 집계 범위와 초과 조건을 확인하고 같은 시험을 반복하세요.",
        )
    elif not positive:
        area.issue("missing", "기준 초과 시험의 경보·기한 내 수신 미확인")
    return result


def result_rows(record):
    for key, outcome in record["areas"].items():
        status = "conflict" if key in record.get("conflicts", {}) else outcome
        yield key, "05", AREA_LABELS[key], status, record["notes"][key]


def assess_volume(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case", "controls"})
    case = approved_case(policy)
    expected = read_controls(policy or {}, POLICY)
    ids = Counter(item["id"] for item in expected.values())
    if case:
        ids[case["id"]] += 1
    controls = "controls" in (policy or {})
    project, rows = read_results(data, CHECKS, {}, {"event", "alarm", "delivery", "controls"})
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        validate_row(row, where)
        read_controls(row, where, receipts)
        if "controls" in row and (
            not policy
            or (
                all(row[k] == policy[k] for k in ("app", "environment"))
                and not binding_gaps(policy, row, policy["project"] == project)
            )
        ):
            controls = True
        delivery = row.get("delivery", {})
        if "receipt" in delivery:
            receipts[delivery["receipt"]] += 1

    def evaluate(row, number):
        area = Area(VOLUME_AREAS["volume_alert"])
        if case and ids[case["id"]] > 1:
            area.issue("conflict", "승인한 모의 사건 번호 중복")
            window = None
        else:
            window = threshold(area, case, row.get("event", {}))
        timing = None
        if window:
            timing = compare_timing(area, case, row, receipts, start=window["seconds"])
        if set(area.problems) & {"missing", "conflict"}:
            area.actions.append("같은 모의 사건의 전체 조회 기록과 경보·담당자 수신 시각을 대조하세요.")
        result = dict(
            areas={"volume_alert": area.status},
            actions=area.actions,
            notes={"volume_alert": area.notes},
            window=window,
            timing=timing,
        )
        if controls:
            result["controls"] = {}
            for key, label in VOLUME_CONTROLS.items():
                check = Area(label)
                setup = expected.get(key)
                observation = None
                if not setup:
                    check.issue("missing", "대조 시험 승인 조건 미제출")
                elif ids[setup["id"]] > 1:
                    check.issue("conflict", "승인한 모의 사건 번호 중복")
                else:
                    observation = check_control(
                        check,
                        key,
                        {**case, **setup},
                        row.get("controls", {}).get(key, {}),
                        receipts,
                        area.status == "verified",
                    )
                result["controls"][key] = observation
                result["areas"][key] = check.status
                result["notes"][key] = check.notes
                result["actions"].extend(check.actions)
                if check.status in ("missing", "conflict"):
                    result["actions"].append(
                        f"{label} · 대조 시험의 요청 기록과 경보·담당자 관찰 증빙을 확인하세요."
                    )
        return result, worst_status(result["areas"].values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="개인정보 대량 조회 경보와 오탐 점검" if controls else "개인정보 대량 조회 경보 점검",
        rule="privacy.volume.alert",
        question="기준 초과 시 담당자가 기한 내 경보를 받고 정상 조회에는 경보가 울리지 않았는가?"
        if controls
        else "한 사용자의 누적 조회량이 기준을 넘으면 경보가 발생하고 담당자가 기한 내 수신했는가?",
    )
    for record in report.records:
        conflicts = record.get("conflicts", {})
        if "volume_alert" in conflicts:
            for key in VOLUME_CONTROLS:
                if record["areas"].get(key) == "verified":
                    conflicts.setdefault(key, conflicts["volume_alert"])
        for key in conflicts:
            record["notes"][key].append("같은 산출물의 다른 기록과 충돌해 확인 보류")
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for _, _, label, status, notes in result_rows(record)
        ]
    return report
