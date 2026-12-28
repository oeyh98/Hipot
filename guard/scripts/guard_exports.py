"""Compare approved per-export limits with redacted role, file and row-count evidence."""

from collections import Counter

from guard_accounts import ROLES
from guard_evidence import (
    EXPORT_AREAS,
    OUTCOMES,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from guard_inputs import choice, positive_number, require

POLICY = "exports-policy.json"
CHECKS = "exports-checks.json"
BUNDLE = {"case_id", "tenant", "receipt"}
SUBJECT = {"tenant", "role", "subject"}
TRIAL = SUBJECT | {"id", "requested", "result", "reason", "file_issued", "delivered"}


def count(value, where, maximum=999999999):
    require(type(value) is int and 0 <= value <= maximum, f"{where} 행 수를 확인하세요.")


def validate_target(policy):
    if not policy:
        return None
    target = policy.get("case")
    require(
        isinstance(target, dict) and target.keys() == {"id", "tenant", "roles"},
        f"{POLICY} case를 확인하세요.",
    )
    positive_number(target["id"], POLICY)
    choice(target["tenant"], ("A", "B"), POLICY)
    roles = target["roles"]
    require(
        isinstance(roles, dict) and roles.keys() == ROLES.keys(),
        f"{POLICY} 회원과 관리자의 승인 기준이 필요합니다.",
    )
    for item in roles.values():
        require(
            isinstance(item, dict) and item.keys() == {"subject", "max_rows"},
            f"{POLICY} 역할별 시험 사용자와 한도가 필요합니다.",
        )
        positive_number(item["subject"], POLICY)
        count(item["max_rows"], POLICY, 999999998)  # Leave room for the first disallowed size.
    require(roles["admin"]["subject"] != roles["member"]["subject"], f"{POLICY} 사용자 번호 중복")
    return target


def validate_trial(item, where):
    require(isinstance(item, dict) and item.keys() <= TRIAL, f"{where} 시험 필드를 확인하세요.")
    for key in ("id", "subject", "requested"):
        if key in item:
            positive_number(item[key], where)
    for key, options in (
        ("tenant", ("A", "B")),
        ("role", ROLES),
        ("result", ("allowed", "denied", "error", "skip")),
        ("reason", ("granted", "role", "limit", "other")),
    ):
        if key in item:
            choice(item[key], options, where)
    if "delivered" in item:
        count(item["delivered"], where)
    if "file_issued" in item:
        require(type(item["file_issued"]) is bool, f"{where} 파일 발급 여부를 확인하세요.")


def validate_row(row, number):
    where = f"{CHECKS} {number}번"
    require("checks" not in row, f"{where} 역할별 시험 기록이 필요합니다.")
    for key in ("case_id", "receipt"):
        if key in row:
            positive_number(row[key], where)
    if "tenant" in row:
        choice(row["tenant"], ("A", "B"), where)
    for key in ("effective", "normal", "denials"):
        group = row.get(key, {})
        require(isinstance(group, dict) and group.keys() <= ROLES.keys(), f"{where} 역할을 확인하세요.")
        for value in group.values():
            if key == "effective":
                count(value, where)
            else:
                validate_trial(value, where)


def permission(limit):
    return f"1회 {limit}행" if limit else "권한 없음"


def settings(area, label, limit, actual):
    note = f"{label} 승인 기준 {permission(limit)}"
    if actual is None:
        area.issue("missing", f"{note} · 설정 미확인")
        return
    note += f" → 적용 {permission(actual)}"
    if actual > limit:
        area.issue("fix", note, f"{label}의 내보내기 권한과 한도를 승인 범위로 줄이세요.")
    elif actual < limit:
        area.issue("restore", note, f"{label}의 승인된 내보내기 한도를 복구하세요.")
    else:
        area.notes.append(note)


def trial(area, item, role, target, ids, expected):
    label = ROLES[role]
    if not SUBJECT <= item.keys():
        area.issue("missing", f"{label} 시험 대상 미확인")
    elif (item["tenant"], item["role"], item["subject"]) != (
        target["tenant"],
        role,
        target["roles"][role]["subject"],
    ):
        area.issue("conflict", f"{label} 시험의 고객사·역할·사용자 불일치")
    elif "id" not in item or "requested" not in item:
        area.issue("missing", f"{label} 시험 번호 또는 요청 행 수 미확인")
    elif ids[item["id"]] != 1:
        area.issue("conflict", f"{label} 시험 번호 중복")
    elif item["requested"] != expected:
        area.issue("conflict", f"{label} {expected}행 시험 필요 · 실제 {item['requested']}행 요청")
    else:
        return True
    return False


def excess(area, item, target):
    """Keep affirmative evidence of an unauthorized export even in a partial test bundle."""
    if not SUBJECT <= item.keys() or item["tenant"] != target["tenant"]:
        return
    role = item["role"]
    approved = target["roles"][role]
    if item["subject"] != approved["subject"]:
        return
    limit = approved["max_rows"]
    requested, delivered = item.get("requested"), item.get("delivered")
    forbidden = not limit or (requested is not None and requested > limit)
    if not (forbidden or (delivered is not None and delivered > limit)):
        return
    signals = []
    if item.get("result") == "allowed":
        signals.append("요청 허용")
    if item.get("file_issued"):
        signals.append("파일 발급")
    if delivered:
        signals.append(f"{delivered}행 전달")
    if signals:
        request = f"{requested}행 요청" if requested else "요청량 미확인"
        if item.get("result") == "denied":
            request += " 거부 기록"
        area.issue(
            "fix",
            f"{ROLES[role]} {request} · {' · '.join(signals)}",
            "승인 범위를 벗어나면 파일 발급과 데이터 전달을 모두 차단하세요.",
        )


def normal(area, item, label, limit):
    result, reason = item.get("result"), item.get("reason")
    issued, delivered = item.get("file_issued"), item.get("delivered")
    if result == "denied":
        if issued or delivered or reason == "granted":
            area.issue("conflict", f"{label} 정상 요청의 거부와 발급·전달 기록 충돌")
        else:
            area.issue("restore", f"{label} 정상 요청 거부", "승인된 사용자의 내보내기를 복구하세요.")
    elif result != "allowed" or reason is None or issued is None or delivered is None:
        area.issue("missing", f"{label} 정상 요청의 허용·파일 발급·전달 행 수 미확인")
    elif reason != "granted" or delivered > limit:
        area.issue("conflict", f"{label} 정상 요청의 허용 사유 또는 전달 행 수 불일치")
    elif not issued or delivered != limit:
        area.issue(
            "restore",
            f"{label} 정상 요청 {limit}행 중 {delivered}행 전달 · 파일 발급 또는 전달 미완료",
            "정상 요청의 파일 발급과 전체 행 전달을 복구하세요.",
        )
    else:
        area.notes.append(f"{label} {limit}행 요청 · 파일 발급 · {delivered}행 전달")


def denial(area, item, label, limit, healthy):
    if item.get("result") == "allowed" or item.get("file_issued") or item.get("delivered"):
        return  # excess() already reported the violation.
    cause = "한도 초과" if limit else "권한 없음"
    reason = item.get("reason")
    if (
        item.get("result") != "denied"
        or reason in (None, "other")
        or item.get("file_issued") is not False
        or item.get("delivered") != 0
    ):
        area.issue("missing", f"{label} {cause} 시 거부 사유·파일 미발급·0행 전달 미확인")
    elif reason != ("limit" if limit else "role"):
        area.issue("conflict", f"{label} {cause} 시험의 거부 사유 불일치")
    elif not healthy:
        area.issue("missing", f"{label} 요청 거부 · 정상 내보내기 확인 필요")
    else:
        area.notes.append(f"{label} {limit + 1}행 요청 거부({cause}) · 파일 미발급 · 0행 전달")


def compare(areas, row, target):
    control, protected = areas["export_normal"], areas["export_denial"]
    controls, denials = row.get("normal", {}), row.get("denials", {})
    trials = [*controls.values(), *denials.values()]
    ids = Counter(item.get("id") for item in trials)
    for item in trials:
        excess(protected, item, target)
    roles = target["roles"]
    if not any(item["max_rows"] for item in roles.values()):
        control.issue("missing", "두 역할 모두 권한이 없어 정상 내보내기 확인 불가")
    for role, label in ROLES.items():
        limit = roles[role]["max_rows"]
        settings(areas["export_settings"], label, limit, row.get("effective", {}).get(role))
        if limit:
            baseline = controls.get(role, {})
            if trial(control, baseline, role, target, ids, limit):
                normal(control, baseline, label, limit)
        elif role in controls:
            control.issue("conflict", f"{label}은 정상 내보내기 승인 대상에 없음")
    for role, label in ROLES.items():
        limit = roles[role]["max_rows"]
        item = denials.get(role, {})
        if trial(protected, item, role, target, ids, limit + 1):
            denial(protected, item, label, limit, control.status == "verified")


def assess_exports(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case"})
    target = validate_target(policy)
    project, rows = read_results(data, CHECKS, {}, BUNDLE | {"effective", "normal", "denials"})
    for n, row in enumerate(rows, 1):
        validate_row(row, n)
    receipts = Counter(row.get("receipt") for row in rows)

    def evaluate(row, number):
        areas = {key: Area(label) for key, label in EXPORT_AREAS.items()}
        if not target or not BUNDLE <= row.keys():
            for area in areas.values():
                area.issue("missing", "승인 기준·시험 대상·증빙 번호 미확인")
        elif (
            row["case_id"] != target["id"]
            or row["tenant"] != target["tenant"]
            or receipts[row["receipt"]] != 1
        ):
            for area in areas.values():
                area.issue("conflict", "승인 대상 불일치 또는 증빙 번호 재사용")
        else:
            compare(areas, row, target)
        states = {key: area.status for key, area in areas.items()}
        actions = [action for area in areas.values() for action in area.actions]
        if any(set(area.problems) & {"missing", "conflict"} for area in areas.values()):
            actions.append(
                "같은 고객사의 역할별 설정과 정상·거부 시험의 발급 및 전달 결과를 대조하세요."
            )
        return dict(
            areas=states,
            actions=actions,
            notes={key: area.notes for key, area in areas.items()},
        ), worst_status(states.values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="개인정보 내보내기 점검",
        rule="privacy.exports.limit",
        question="권한이 없거나 1회 한도를 넘으면 파일 발급과 데이터 전달을 모두 차단했는가?",
    )
    for record in report.records:
        conflicts = record.get("conflicts", {})
        if "export_normal" in conflicts and record["areas"]["export_denial"] == "verified":
            conflicts.setdefault("export_denial", conflicts["export_normal"])
        for key in conflicts:
            record["notes"][key] = ["같은 산출물의 다른 기록과 충돌해 확인 보류"]
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for label, status, notes in result_rows(record)
        ]
    return report


def result_rows(record):
    for key, label in EXPORT_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield label, status, record["notes"][key]
