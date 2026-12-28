"""Verify synthetic event, alarm and recipient records without accessing a live service."""

from collections import Counter

from guard_evidence import (
    ALERT_AREAS,
    RECOVERY_AREAS,
    OUTCOMES,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from guard_inputs import choice, positive_number, require
from guard_recovery import assess_recovery, read_baseline, read_receipts
from guard_scope import binding_gaps

CONTEXT = {
    "unusual_login": set(),
    "role_change": {"actor", "target", "result"},
    "audit_gap": {"stream"},
}
STAGES = {"event": "사건", "alarm": "경보", "delivery": "담당자 수신"}
STATES = {"event": ("observed",), "alarm": ("raised", "absent"), "delivery": ("received", "absent")}
UNAVAILABLE = {"skip": "시험 미실시", "error": "시험 오류", None: "기록 미제출"}


def validate(item, fields, where, stage=None):
    require(isinstance(item, dict) and item.keys() <= fields, f"{where} 필드를 확인하세요.")
    for key, value in item.items():
        if key == "status":
            choice(value, (*STATES[stage], "skip", "error"), where)
        elif key == "result":
            choice(value, ("granted", "revoked"), where)
        elif key == "seconds":
            require(type(value) is int and 0 <= value <= 999999999, f"{where} 경과 초를 확인하세요.")
        else:
            positive_number(value, f"{where} {key}")


def validate_timing(drill, where):
    alarm = {"id", "status", "seconds"}
    validate(drill.get("alarm", {}), alarm, f"{where}.alarm", "alarm")
    validate(
        drill.get("delivery", {}), alarm | {"recipient", "receipt"}, f"{where}.delivery", "delivery"
    )


def read_drills(data, where, *, policy=False):
    drills = data.get("drills", {})
    require(
        isinstance(drills, dict) and drills.keys() <= ALERT_AREAS.keys(),
        f"{where} drills를 확인하세요.",
    )
    for key, drill in drills.items():
        label = f"{where} drills.{key}"
        if policy:
            fields = {"id", "recipient", "max_seconds"} | CONTEXT[key]
            if key == "audit_gap":
                fields.add("min_gap_seconds")
            validate(drill, fields, label)
            if "min_gap_seconds" in drill and "max_seconds" in drill:
                require(
                    drill["min_gap_seconds"] <= drill["max_seconds"],
                    f"{label} 중단 기준과 기한을 확인하세요.",
                )
            continue
        require(
            isinstance(drill, dict) and drill.keys() <= STAGES.keys(),
            f"{label} 단계별 기록을 확인하세요.",
        )
        event = {"id", "status"} | CONTEXT[key]
        if key == "audit_gap":
            event.add("gap_seconds")
        validate(drill.get("event", {}), event, f"{label}.event", "event")
        validate_timing(drill, label)
    return drills


def event_matches(area, key, expected, event):
    if not expected:
        area.issue("missing", "모의 시험 승인 기준 미제출")
        return False
    required = {"id", *CONTEXT[key]}
    if not required <= expected.keys() or not {"recipient", "max_seconds"} <= expected.keys():
        area.issue("missing", "승인한 사건 조건·담당자·기한 미확인")
        return False
    if event.get("status") in UNAVAILABLE:
        area.issue("missing", "모의 사건 " + UNAVAILABLE[event.get("status")])
        return False
    if not required <= event.keys():
        area.issue("missing", "사건 번호 또는 감사 기록 미확인")
        return False
    if any(event[field] != expected[field] for field in required):
        area.issue("conflict", "승인한 사건 번호 또는 감사 기록 불일치")
        return False
    if key == "audit_gap":
        if "min_gap_seconds" not in expected or "gap_seconds" not in event:
            area.issue("missing", "수집 중단 시간 또는 기준 미확인")
            return False
        if event["gap_seconds"] < expected["min_gap_seconds"]:
            area.issue("missing", "경보 기준에 도달하기 전에 수집 중단 시험 종료")
            return False
        area.notes.append(f"수집 중단 {event['gap_seconds']}초 확인")
    elif key == "role_change":
        area.notes.append("감사 기록의 주체·대상·변경 결과 일치")
    else:
        area.notes.append("모의 사건 확인")
    return True


def measure(area, stage, expected, record, receipts, start, origin="기준 초과"):
    label, state = STAGES[stage], record.get("status")
    if state in UNAVAILABLE:
        area.issue("missing", label + " " + UNAVAILABLE[state])
        return None
    required = {"id", "seconds"}
    if stage == "delivery":
        required.add("recipient")
        if state == "received":
            required.add("receipt")
    if not required <= record.keys():
        area.issue("missing", f"{label} 증빙 또는 경과 시간 미확인")
        return None
    if record["id"] != expected["id"]:
        area.issue("conflict", label + " 사건 번호 불일치")
        return None
    if stage == "delivery":
        if record["recipient"] != expected["recipient"]:
            area.issue("conflict", "승인한 수신 담당자 불일치")
            return None
        if "receipt" in record and (state != "received" or receipts[record["receipt"]] != 1):
            area.issue("conflict", "수신 증빙 번호 중복 또는 미수신 기록과 충돌")
            return None
    seconds = record["seconds"] - start
    if seconds < 0:
        if state == "absent":
            area.issue("missing", f"{origin} 전 {label} 관찰 종료")
        else:
            area.issue("conflict", f"{origin} 전 {label} 기록")
        return None
    if state in ("raised", "received") and seconds < expected.get("min_gap_seconds", 0):
        area.issue("conflict", f"수집 중단 기준 도달 전 {label} 기록")
        return None
    return {"status": state, "seconds": seconds}


def compare_drill(area, key, expected, drill, ids, receipts):
    if ids[expected.get("id")] > 1:
        area.issue("conflict", "승인한 사건 번호 중복")
        return {}
    if not event_matches(area, key, expected, drill.get("event", {})):
        return {}
    return compare_timing(area, expected, drill, receipts)


def timing_conflict(area, alarm, delivery):
    if not alarm or not delivery or delivery["status"] != "received":
        return False
    if delivery["seconds"] < alarm["seconds"] or (
        alarm["status"] == "absent" and delivery["seconds"] == alarm["seconds"]
    ):
        area.issue("conflict", "경보 발생과 수신 시간 순서 충돌")
        return True
    return False


def compare_timing(area, expected, drill, receipts, *, start=0, origin="기준 초과"):
    """Measure alarm and delivery from the same event origin, in elapsed seconds."""
    deadline = expected["max_seconds"]
    alarm = measure(area, "alarm", expected, drill.get("alarm", {}), receipts, start, origin)
    delivery = measure(area, "delivery", expected, drill.get("delivery", {}), receipts, start, origin)
    result = {"max_seconds": deadline, "alarm": alarm, "delivery": delivery}
    if timing_conflict(area, alarm, delivery):
        return result
    area.notes.append(f"기한 {deadline}초")
    for stage, record in (("alarm", alarm), ("delivery", delivery)):
        if not record:
            continue
        seconds = record["seconds"]
        if record["status"] == "absent":
            if seconds < deadline:
                area.issue("missing", f"{STAGES[stage]} 관찰 {seconds}초 · 기한 전 종료")
                continue
            area.notes.append(f"{STAGES[stage]} 관찰 {seconds}초")
            failure = "기한 내 경보 미발생" if stage == "alarm" else "담당자 기한 내 미수신"
        else:
            area.notes.append(f"{STAGES[stage]} {seconds}초")
            if seconds <= deadline:
                continue
            failure = STAGES[stage] + " 기한 초과"
        action = "경보 발생 조건을" if stage == "alarm" else "담당자 전달 경로를"
        area.issue("fix", failure, f"{action} 확인하고 같은 조건으로 재시험하세요.")
    return result


def assess_alerts(policy, data, deployment):
    if policy is None and data is None:
        return None
    filename = "alerts-policy.json"
    read_policy(policy, filename, {"drills", "recovery"})
    expected = read_drills(policy or {}, filename, policy=True)
    ids = Counter(item["id"] for item in expected.values() if "id" in item)
    baseline = read_baseline(policy or {}, filename)
    project, rows = read_results(data, "alerts-checks.json", {}, {"drills", "recovery"})
    recovery = "recovery" in (policy or {})
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"alerts-checks.json {n}번"
        require("checks" not in row, f"{where}에는 drills를 사용하세요.")
        read_receipts(row, where, receipts)
        # A foreign run cannot expand the approved scope of an alert-only review.
        if "recovery" in row and (
            not policy
            or (
                all(row[k] == policy[k] for k in ("app", "environment"))
                and not binding_gaps(policy, row, policy["project"] == project)
            )
        ):
            recovery = True
        for item in read_drills(row, where).values():
            delivery = item.get("delivery", {})
            if "receipt" in delivery:
                receipts[delivery["receipt"]] += 1

    def evaluate(row, number):
        areas, actions, drills = {}, [], {}
        for key, (code, label) in ALERT_AREAS.items():
            area = Area(f"{code} {label}")
            drills[key] = compare_drill(
                area, key, expected.get(key, {}), row.get("drills", {}).get(key, {}), ids, receipts
            )
            areas[key] = area.status
            drills[key]["notes"] = area.notes
            actions.extend(area.actions)
        if any(status in ("missing", "conflict") for status in areas.values()):
            actions.append("같은 모의 사건의 발생·경보·담당자 수신 기록과 관찰 시간을 대조하세요.")
        result = dict(areas=areas, actions=actions, drills=drills)
        if recovery:
            result["recovery"] = {}
            for part, area, measurement in assess_recovery(policy or {}, row, baseline, receipts, ids):
                areas[part] = area.status
                result["recovery"][part] = measurement
                actions.extend(area.actions)
                if area.status in ("missing", "conflict"):
                    actions.append(f"{area.name} · 같은 중단 사건과 수집원의 복구 증빙을 대조하세요.")
        return result, worst_status(areas.values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        filename,
        evaluate,
        title="모의 경보 전달과 감사 로그 복구 점검" if recovery else "모의 경보 전달 점검",
        rule="security.alerts",
        question="모의 경보가 기한 안에 도착하고 중단 이후 수집과 누락 기록이 복구됐는가?"
        if recovery
        else "모의 사건별로 경보가 발생하고 지정 담당자에게 기한 내 도착했는가?",
    )
    # Cross-run conflicts are known only after matching. Keep the observations but never display a disputed pass.
    for record in report.records:
        record["details"] = [
            " · ".join([f"{code} {label}", OUTCOMES[status], *notes])
            for _, code, label, status, notes in drill_rows(record)
        ]
    return report


def drill_rows(record):
    for key, outcome in record["areas"].items():
        code, label = ("12", RECOVERY_AREAS[key]) if key in RECOVERY_AREAS else ALERT_AREAS[key]
        group = "recovery" if key in RECOVERY_AREAS else "drills"
        status = "conflict" if key in record.get("conflicts", {}) else outcome
        yield key, code, label, status, record[group][key]["notes"]
