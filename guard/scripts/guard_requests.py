"""Validate redacted request sequences shared by the rolling alert drills."""

from guard_alerts import UNAVAILABLE, validate_timing
from guard_inputs import choice, positive_number, require


def validate_sequence(row, where, fields):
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
        require(isinstance(item, dict) and item.keys() <= fields, f"{where} 요청 필드를 확인하세요.")
        for key, value in item.items():
            if key == "tenant":
                choice(value, ("A", "B"), where)
            elif key == "result":
                choice(value, ("delivered", "denied", "skip", "error"), where)
            elif key in ("seconds", "rows"):
                require(
                    type(value) is int and 0 <= value <= 999999999,
                    f"{where} {key}에 0~999999999 사이의 정수가 필요합니다.",
                )
            else:
                positive_number(value, where)


def complete_sequence(area, case, event, fields, *, label, missing):
    """Require a permutation of 1..request_count without allocating the declared range."""
    if event.get("status") in UNAVAILABLE:
        area.issue("missing", label + " " + UNAVAILABLE[event.get("status")])
        return None
    if "id" not in event:
        area.issue("missing", "모의 사건 번호 미확인")
        return None
    if event["id"] != case["id"]:
        area.issue("conflict", "승인한 모의 사건 번호 불일치")
        return None
    requests = event.get("requests", [])
    if any(item.keys() != fields for item in requests):
        area.issue("missing", missing)
        return None
    ids = {item["id"] for item in requests}
    if len(ids) != len(requests) or any(n > case["request_count"] for n in ids):
        area.issue("conflict", "요청 번호 중복 또는 승인 범위 밖의 번호")
        return None
    if len(ids) < case["request_count"]:
        area.issue("missing", f"요청 기록 {len(ids)}/{case['request_count']}건 · 누락된 시점 확인 필요")
        return None
    return requests
