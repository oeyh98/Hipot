"""Reconstruct one synthetic rolling read-volume alert from redacted request counts."""

from collections import Counter, deque
from itertools import groupby
from operator import itemgetter

from guard_alerts import UNAVAILABLE, compare_timing, validate_timing
from guard_evidence import OUTCOMES, VOLUME_AREAS, Area, feature_review, read_policy, read_results
from guard_inputs import choice, positive_number, require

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


def validate_row(row, number):
    where = f"{CHECKS} {number}번"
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


def first_crossing(requests, case):
    """At time t count positive reads in (t - window, t], including all ties."""
    rows = sorted(
        (
            r
            for r in requests
            if r["tenant"] == case["tenant"] and r["subject"] == case["subject"] and r["rows"]
        ),
        key=itemgetter("seconds"),
    )
    active = deque()
    total = 0
    for second, group in groupby(rows, itemgetter("seconds")):
        while active and active[0]["seconds"] <= second - case["window_seconds"]:
            total -= active.popleft()["rows"]
        for request in group:
            active.append(request)
            total += request["rows"]
        if total > case["max_rows"]:
            return dict(
                seconds=second, rows=total, requests=len(active), largest=max(r["rows"] for r in active)
            )
    return None


def threshold(area, case, event):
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


def assess_volume(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case"})
    case = approved_case(policy)
    project, rows = read_results(data, CHECKS, {}, {"event", "alarm", "delivery"})
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        validate_row(row, n)
        delivery = row.get("delivery", {})
        if "receipt" in delivery:
            receipts[delivery["receipt"]] += 1

    def evaluate(row, number):
        area = Area(VOLUME_AREAS["volume_alert"])
        window = threshold(area, case, row.get("event", {}))
        timing = None
        if window:
            timing = compare_timing(area, case, row, receipts, start=window["seconds"])
        if set(area.problems) & {"missing", "conflict"}:
            area.actions.append("같은 모의 사건의 전체 조회 기록과 경보·담당자 수신 시각을 대조하세요.")
        return dict(
            areas={"volume_alert": area.status},
            actions=area.actions,
            notes={"volume_alert": area.notes},
            window=window,
            timing=timing,
        ), area.status

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="개인정보 대량 조회 경보 점검",
        rule="privacy.volume.alert",
        question="한 사용자의 누적 조회량이 기준을 넘으면 경보가 발생하고 담당자가 기한 내 수신했는가?",
    )
    for record in report.records:
        status = record["outcome"]
        if "volume_alert" in record.get("conflicts", {}):
            status = "conflict"
            record["notes"]["volume_alert"].append("같은 산출물의 다른 기록과 충돌해 확인 보류")
        record["details"] = [
            " · ".join(
                [VOLUME_AREAS["volume_alert"], OUTCOMES[status], *record["notes"]["volume_alert"]]
            )
        ]
    return report
