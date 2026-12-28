"""Match one synthetic grant change, alarm contents and receipt against the same run."""

from collections import Counter

from guard_alerts import UNAVAILABLE, compare_timing, validate
from guard_evidence import AREA_LABELS, OUTCOMES, Area
from guard_inputs import identifier, require
from guard_scope import binding_gaps

KEY = "grant_alert"
LABEL = AREA_LABELS[KEY]
GRANT_FIELDS = ("tenant", "service", "operation")


def grants(rows, where):
    require(isinstance(rows, list), f"{where} grants 배열을 확인하세요.")
    result = set()
    for index, row in enumerate(rows, 1):
        location = f"{where} 권한 {index}번"
        require(
            isinstance(row, dict) and row.keys() == set(GRANT_FIELDS),
            f"{location}에 tenant, service, operation이 필요합니다.",
        )
        grant = tuple(identifier(row, key, location) for key in GRANT_FIELDS)
        require(grant not in result, f"{location} 권한 조합이 중복됐습니다.")
        result.add(grant)
    return result


def validate_drill(drill, where):
    require(
        isinstance(drill, dict) and drill.keys() <= {"before", "event", "alarm", "delivery"},
        f"{where} 권한 변경 시험 필드를 확인하세요.",
    )
    if "before" in drill:
        grants(drill["before"], where + ".before")
    for stage in ("event", "alarm"):
        item = drill.get(stage, {})
        label = f"{where}.{stage}"
        require(isinstance(item, dict), f"{label} 기록을 확인하세요.")
        fields = dict(item)
        if "grants" in fields:
            grants(fields.pop("grants"), label)
        validate(fields, {"id", "status", "seconds"}, label, stage)
    validate(
        drill.get("delivery", {}),
        {"id", "status", "seconds", "recipient", "receipt"},
        where + ".delivery",
        "delivery",
    )


def read_alert(policy, project, rows):
    enabled = KEY in (policy or {})
    plan = (policy or {}).get(KEY, {})
    if enabled:
        where = "sharing-policy.json grant_alert"
        require(isinstance(plan, dict), f"{where} 기준을 확인하세요.")
        fields = dict(plan)
        added = grants(fields.pop("added", []), where)
        require(added, f"{where} added에 새 권한을 한 건 이상 지정하세요.")
        validate(fields, {"id", "recipient", "max_seconds"}, where)
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        if KEY not in row:
            continue
        drill = row[KEY]
        validate_drill(drill, f"sharing-checks.json {n}번 grant_alert")
        delivery = drill.get("delivery", {})
        if "receipt" in delivery:
            receipts[delivery["receipt"]] += 1
        # A report for a different run cannot expand an existing sharing-only review.
        if not policy or (
            all(row[k] == policy[k] for k in ("app", "environment"))
            and not binding_gaps(policy, row, policy["project"] == project)
        ):
            enabled = True
    if enabled:
        return plan, receipts, (policy or {}).get("features", {}).get("integration")


def check_event(area, plan, drill, current):
    event = drill.get("event", {})
    if not {"id", "recipient", "max_seconds", "added"} <= plan.keys():
        area.issue("missing", "신규 권한 시험의 승인 범위·사건 번호·담당자·기한 미확인")
    elif current is None or "before" not in drill:
        area.issue("missing", "권한 변경 전후 목록 미확인")
    elif event.get("status") in UNAVAILABLE:
        area.issue("missing", "권한 부여 사건 " + UNAVAILABLE[event.get("status")])
    elif not {"id", "seconds", "grants"} <= event.keys():
        area.issue("missing", "권한 부여 사건 번호·시각·감사 기록 미확인")
    elif event["id"] != plan["id"]:
        area.issue("conflict", "승인한 권한 부여 사건 번호 불일치")
    else:
        before = grants(drill["before"], "변경 전")
        added = current - before
        if not added:
            area.issue("missing", "전후 목록에서 신규 권한을 확인하지 못함")
        elif before - current or added != grants(plan["added"], "시험 기준"):
            area.issue("conflict", "승인한 추가 범위와 전후 권한 변경 내역 불일치")
        elif added != grants(event["grants"], "감사 기록"):
            area.issue("conflict", "신규 권한과 감사 기록의 고객사·서비스·작업 불일치")
        else:
            area.notes.append(f"신규 권한 {len(added)}건 · 감사 기록 일치")
            return added


def check_contents(area, added, alarm, measurement, expected):
    if alarm.get("status") == "absent" and "grants" in alarm:
        area.issue("conflict", "경보 미발생 기록에 권한 목록이 있음")
    if not measurement or measurement["status"] != "raised":
        return None
    if "grants" not in alarm:
        area.issue("missing", "경보에 표시된 권한 목록 미제출")
        return None
    shown = grants(alarm["grants"], "경보 내용")
    matched = len(added & shown)
    missing, extra = added - shown, shown - added
    omitted, unexpected = len(missing), len(extra)
    area.notes.append(f"경보 내용 일치 {matched}건 · 누락 {omitted}건 · 잘못 표시 {unexpected}건")
    if omitted or unexpected:
        if omitted:
            positions = [
                str(n)
                for n, item in enumerate(expected, 1)
                if tuple(item[k] for k in GRANT_FIELDS) in missing
            ]
            area.notes.append("누락된 시험 권한 " + ", ".join(positions[:5]) + "번")
        if omitted == unexpected == 1:
            # Only a unique pair permits a field-by-field difference without guessing.
            left, right = next(iter(missing)), next(iter(extra))
            fields = [label for label, a, b in zip(("고객사", "서비스", "작업"), left, right) if a != b]
            area.notes.append("두 권한의 차이 · " + "·".join(fields))
        area.issue(
            "fix",
            "경보의 고객사·서비스·작업 조합 불일치",
            "경보에 새로 부여한 권한이 빠짐없이 정확히 표시되도록 수정하세요.",
        )
    return dict(added=len(added), matched=matched, omitted=omitted, unexpected=unexpected)


def assess(record, row, granted, alert):
    plan, receipts, usage = alert
    drill = row.get(KEY, {})
    area = Area(LABEL)
    if usage != "used":
        area.issue(
            "conflict" if usage == "unused" else "missing", "외부 연동 사용 선언과 시험 기준 대조 필요"
        )
    added = check_event(area, plan, drill, granted if "grants" in row else None)
    counts = timing = None
    if added:
        timing = compare_timing(
            area, plan, drill, receipts, start=drill["event"]["seconds"], origin="권한 부여"
        )
        counts = check_contents(area, added, drill.get("alarm", {}), timing["alarm"], plan["added"])
    incomplete = bool({"missing", "conflict"} & set(area.problems))
    if incomplete:
        area.actions.append(
            "같은 권한 부여 사건의 전후 목록과 감사 기록, 경보 내용과 담당자 수신 증빙을 대조하세요."
        )
    record["areas"][KEY] = area.status
    record["actions"].extend(area.actions)
    record[KEY] = dict(counts=counts, timing=timing, notes=area.notes, incomplete=incomplete)


def result_row(record):
    status = "conflict" if KEY in record.get("conflicts", {}) else record["areas"][KEY]
    return KEY, "07", LABEL, status, record[KEY]["notes"]


def detail(record):
    _, code, label, status, notes = result_row(record)
    return " · ".join([f"{code} {label}", OUTCOMES[status], *notes])


def summarize(record):
    if KEY in record.get("conflicts", {}):
        record[KEY].update(
            counts=None,
            timing=None,
            incomplete=True,
            notes=["같은 산출물의 다른 기록과 충돌해 집계 보류"],
        )
    record["details"].append(detail(record))
