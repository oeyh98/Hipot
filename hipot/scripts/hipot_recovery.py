"""Compare redacted receipts for restored collection and one bounded audit gap."""

from hipot_evidence import Area, RECOVERY_AREAS
from hipot_inputs import choice, positive_number, require

POLICY = {"gap_seconds", "probe", "wait_seconds", "expected"}
BINDING = {"id", "stream", "status", "receipt"}
FIELDS = {
    "collection": BINDING | {"probe", "sent_seconds", "seconds"},
    "backfill": BINDING | {"gap_seconds", "before", "after", "unrecoverable"},
}
STATES = {"collection": ("received", "absent"), "backfill": ("complete", "partial")}
UNKNOWN = {None: "기록 미제출", "skip": "미실시", "error": "시험 오류", "partial": "일부 기록만 확인"}


def validate_fields(item, fields, where, part=None):
    require(isinstance(item, dict) and item.keys() <= fields, f"{where} 필드를 확인하세요.")
    for key, value in item.items():
        if key == "status":
            choice(value, (*STATES[part], "skip", "error"), where)
        elif key in ("expected", "before", "after", "unrecoverable"):
            require(isinstance(value, list), f"{where} {key}에 시험 기록 번호 배열이 필요합니다.")
            for number in value:
                positive_number(number, f"{where} {key}")
        else:
            positive_number(value, f"{where} {key}")


def read_baseline(policy, where):
    settings = policy.get("recovery", {})
    validate_fields(settings, POLICY, where + " recovery")
    expected = settings.get("expected")
    if expected is None:
        return None
    require(len(set(expected)) == len(expected), f"{where} recovery.expected 번호가 중복됐습니다.")
    return frozenset(expected)


def read_receipts(row, where, receipts):
    recovery = row.get("recovery", {})
    require(
        isinstance(recovery, dict) and recovery.keys() <= FIELDS.keys(),
        f"{where} recovery를 확인하세요.",
    )
    for part, item in recovery.items():
        validate_fields(item, FIELDS[part], f"{where} recovery.{part}", part)
        if "receipt" in item:
            receipts[item["receipt"]] += 1


def matches(area, gap, event, settings, item, receipts, ids):
    if not {"id", "stream"} <= gap.keys() or "gap_seconds" not in settings:
        area.issue("missing", "승인한 중단 사건·수집원·구간 미확인")
        return False
    if event.get("status") != "observed" or not {"id", "stream", "gap_seconds"} <= event.keys():
        area.issue("missing", "수집 중단 관찰 기록 미확인")
        return False
    if (
        ids[gap["id"]] != 1
        or event["gap_seconds"] != settings["gap_seconds"]
        or any(event[k] != gap[k] for k in ("id", "stream"))
    ):
        area.issue("conflict", "중단 사건·수집원·구간 불일치 또는 중복")
        return False
    if item.get("status") in UNKNOWN:
        area.issue("missing", UNKNOWN[item.get("status")])
        return False
    if not BINDING <= item.keys():
        area.issue("missing", "복구 시험의 사건·수집원·증빙 번호 미확인")
        return False
    if any(item[k] != gap[k] for k in ("id", "stream")) or receipts[item["receipt"]] != 1:
        area.issue("conflict", "사건·수집원 불일치 또는 증빙 번호 재사용")
        return False
    return True


def collection(area, settings, item, expected):
    if (
        not {"probe", "wait_seconds"} <= settings.keys()
        or not {"probe", "sent_seconds", "seconds"} <= item.keys()
    ):
        area.issue("missing", "재개 시험 번호·관찰 기준·시각 미확인")
        return {}
    if item["probe"] != settings["probe"] or (expected is not None and item["probe"] in expected):
        area.issue("conflict", "새 시험 로그 번호 불일치 또는 중단 구간 기록과 중복")
        return {}
    sent, end = item["sent_seconds"], item["seconds"]
    if sent < settings["gap_seconds"] or end < sent:
        area.issue("conflict", "중단 구간과 시험 로그 발행·관찰 시각 충돌")
        return {}
    received = item["status"] == "received"
    area.notes.append(f"시험 로그 발행 {sent}초")
    if received:
        area.notes.append(f"수집 확인 {end}초")
    elif end - sent < settings["wait_seconds"]:
        area.issue("missing", f"관찰 {end - sent}초 · 최소 {settings['wait_seconds']}초 필요")
    else:
        area.issue(
            "restore",
            f"{end - sent}초간 시험 로그 미도착",
            "수집 경로를 복원하고 새 시험 로그의 도착을 확인하세요.",
        )
    return dict(
        sent_seconds=sent,
        observed_seconds=end,
        wait_seconds=settings["wait_seconds"],
        status=item["status"],
    )


def backfill(area, settings, item, expected):
    if expected is None or not {"gap_seconds", "before", "after"} <= item.keys():
        area.issue("missing", "중단 구간의 원본 또는 복구 전후 목록 미제출")
        return {}
    if item["gap_seconds"] != settings["gap_seconds"]:
        area.issue("conflict", "대조한 중단 구간 불일치")
        return {}
    before, after = set(item["before"]), set(item["after"])
    if len(before) != len(item["before"]) or len(after) != len(item["after"]):
        area.issue("conflict", "복구 전후 목록 안에 중복된 기록 번호")
        return {}
    if not before <= after <= expected:
        area.issue("conflict", "원본 밖의 번호 또는 기존 기록 누락")
        return {}
    missing = len(expected) - len(before)
    restored = len(after) - len(before)
    remaining = missing - restored
    area.notes.extend(
        [
            f"중단 구간 0~{settings['gap_seconds']}초",
            f"원본 {len(expected)}건",
            f"누락 {missing}건",
            f"보충 {restored}건",
            f"잔여 {remaining}건",
        ]
    )
    lost = None
    if "unrecoverable" in item:
        values = item["unrecoverable"]
        if len(set(values)) != len(values) or any(n not in expected or n in after for n in values):
            area.issue("conflict", "복구 불가 목록과 잔여 기록 충돌")
        else:
            lost = len(values)
            area.notes.append(f"복구 불가로 보고된 기록 {lost}건")
    if remaining:
        if lost is None:
            area.notes.append("복구 가능 여부 미확인")
        action = "남은 기록의 보충 가능 여부를 확인하고 같은 구간을 다시 대조하세요."
        if lost:
            action = (
                "복구 불가로 보고된 기록의 영향과 대체 근거를 확인하고 남은 기록을 다시 대조하세요."
            )
        area.issue("restore", "누락 기록 복구 미완료", action)
    return dict(
        gap_seconds=settings["gap_seconds"],
        expected=len(expected),
        initial_missing=missing,
        restored=restored,
        remaining=remaining,
        unrecoverable=lost,
    )


def assess_recovery(policy, row, expected, receipts, ids):
    gap = policy.get("drills", {}).get("audit_gap", {})
    event = row.get("drills", {}).get("audit_gap", {}).get("event", {})
    settings = policy.get("recovery", {})
    for part, check in (("collection", collection), ("backfill", backfill)):
        item = row.get("recovery", {}).get(part, {})
        area = Area("12 " + RECOVERY_AREAS[part])
        measurements = {}
        if matches(area, gap, event, settings, item, receipts, ids):
            measurements = check(area, settings, item, expected)
        yield part, area, dict(measurements, notes=area.notes)
