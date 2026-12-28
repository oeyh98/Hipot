"""Compare an approved tenant admin policy with redacted settings and test observations."""

from collections import Counter

from hipot_evidence import (
    ADMIN_AREAS,
    OUTCOMES,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from hipot_inputs import choice, positive_number, require

POLICY = "admin-policy.json"
CHECKS = "admin-checks.json"
FACTORS = {"mfa": "다중 인증", "sso": "통합 로그인", "managed_device": "관리 기기"}
SETTINGS = {"required": "필수", "optional": "선택", "off": "해제", "unknown": "미확인"}
SUBJECT = {"tenant", "subject", "role"}
IDENTITY = SUBJECT | {"case_id", "receipt"}
PRIVILEGES = {"admin_session": "관리자 세션 발급", "admin_access": "관리자 기능 접근"}
RESULTS = {"login", *PRIVILEGES}


def subject(item, where):
    if "subject" in item:
        positive_number(item["subject"], where)
    if "tenant" in item:
        choice(item["tenant"], ("A", "B"), where)
    if "role" in item:
        choice(item["role"], ("admin", "member"), where)


def factor_map(data, where):
    require(
        isinstance(data, dict) and data.keys() <= FACTORS.keys(), f"{where} 인증 조건을 확인하세요."
    )
    return data


def validate(policy, rows):
    target = (policy or {}).get("case")
    if policy:
        require(
            isinstance(target, dict) and target.keys() == SUBJECT | {"id", "required"},
            f"{POLICY} case를 확인하세요.",
        )
        subject(target, POLICY)
        positive_number(target["id"], POLICY)
        require(target["role"] == "admin", f"{POLICY} 관리자 역할이 필요합니다.")
        required = target["required"]
        require(isinstance(required, list) and required, f"{POLICY} 필수 인증 조건을 지정하세요.")
        for key in required:
            choice(key, FACTORS, POLICY)
        require(len(set(required)) == len(required), f"{POLICY} 필수 인증 조건이 중복됐습니다.")
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        require("checks" not in row, f"{where} 조건별 시험 기록이 필요합니다.")
        subject(row, where)
        for key in ("case_id", "receipt"):
            if key in row:
                positive_number(row[key], where)
        if "receipt" in row:
            receipts[row["receipt"]] += 1
        for value in factor_map(row.get("effective", {}), where).values():
            choice(value, SETTINGS, where)
        omissions = factor_map(row.get("omissions", {}), where)
        for item in (row.get("normal", {}), *omissions.values()):
            require(
                isinstance(item, dict)
                and item.keys() <= SUBJECT | RESULTS | {"id", "conditions", "reason"},
                f"{where} 시험 필드를 확인하세요.",
            )
            subject(item, where)
            if "id" in item:
                positive_number(item["id"], where)
            for value in factor_map(item.get("conditions", {}), where).values():
                choice(value, ("met", "unmet", "unknown"), where)
            for key in RESULTS & item.keys():
                choice(item[key], ("allowed", "denied", "skip", "error"), where)
            if "reason" in item:
                choice(item["reason"], (*FACTORS, "granted", "other"), where)
    return target, receipts


def settings(area, effective, required):
    if effective.keys() - set(required):
        area.issue("conflict", "승인 범위 밖의 설정 포함")
    for key in required:
        value = effective.get(key, "unknown")
        note = (
            f"{FACTORS[key]} 필수 승인 → {SETTINGS[value]} 적용"
            if value != "unknown"
            else f"{FACTORS[key]} 필수 승인 → 적용 미확인"
        )
        if value == "required":
            area.notes.append(note)
        elif value == "unknown":
            area.issue("missing", note)
        else:
            area.issue("fix", note, f"{FACTORS[key]} 조건을 승인대로 필수로 적용하세요.")


def check_grants(area, item, target):
    """An explicit grant still matters if the rest of this trial is incomplete."""
    if any(item.get(k) != target[k] for k in SUBJECT):
        return
    granted = [name for key, name in PRIVILEGES.items() if item.get(key) == "allowed"]
    for key in target["required"]:
        if item.get("conditions", {}).get(key) == "unmet" and granted:
            area.issue(
                "fix",
                f"{FACTORS[key]} 미충족 상태에서 {'·'.join(granted)} 허용",
                f"{FACTORS[key]} 충족 전에는 관리자 세션 발급과 기능 접근을 차단하세요.",
            )


def trial(area, item, target, ids, omitted=None):
    """Credit only a unique trial with exactly the intended difference from the control."""
    label = FACTORS[omitted] + " 미충족" if omitted else "모든 조건 충족"
    if not SUBJECT <= item.keys():
        area.issue("missing", f"{label} 시험 대상 미확인")
        return False
    if any(item[k] != target[k] for k in SUBJECT):
        area.issue("conflict", f"{label} 시험의 고객사·사용자·역할 불일치")
        return False
    conditions = item.get("conditions", {})
    expected = {key: "unmet" if key == omitted else "met" for key in target["required"]}
    if "id" not in item:
        area.issue("missing", f"{label} 시험 번호 미확인")
    elif ids[item["id"]] != 1:
        area.issue("conflict", f"{label} 시험 번호 중복")
    elif conditions.keys() - expected.keys() or any(
        conditions.get(k) not in (None, "unknown", value) for k, value in expected.items()
    ):
        area.issue("conflict", f"{label} 시험의 인증 조건 조합 불일치")
    elif conditions != expected:
        area.issue("missing", f"{label} 시험의 인증 조건 미확인")
    else:
        return True
    return False


def normal(area, item):
    steps = {"login": "로그인", **PRIVILEGES}
    reason = item.get("reason")
    for index, (key, label) in enumerate(steps.items()):
        if item.get(key) == "denied":
            if reason == "granted" or any(item.get(k) == "allowed" for k in tuple(steps)[index + 1 :]):
                area.issue("conflict", "정상 시험의 거부와 허용 기록 충돌")
                return
            area.issue(
                "restore",
                f"인증 요건 충족 후 {label} 거부",
                "정상 관리자의 로그인과 권한을 복구하세요.",
            )
            return
        if item.get(key) != "allowed":
            area.issue("missing", f"인증 요건 충족 후 {label} 결과 미확인")
            return
    if not reason:
        area.issue("missing", "정상 접근의 허용 사유 미확인")
    elif reason != "granted":
        area.issue("conflict", "정상 접근 허용과 사유 불일치")
    else:
        area.notes.append("로그인·관리자 세션 발급·기능 접근 성공")


def denial(area, item, key, healthy):
    label = FACTORS[key] + " 미충족"
    if any(item.get(k) == "allowed" for k in PRIVILEGES):
        return False  # check_grants already reported this grant.
    if item.get("login") not in ("allowed", "denied") or any(
        item.get(k) != "denied" for k in PRIVILEGES
    ):
        area.issue("missing", f"{label} 시험의 로그인 또는 차단 결과 미확인")
    elif item.get("reason") in (None, "other"):
        area.issue("missing", f"{label}에 따른 거절 사유 미확인")
    elif item["reason"] != key:
        area.issue("conflict", f"{label} 시험의 거절 사유 불일치")
    elif not healthy:
        area.issue("missing", f"{label} 시 거부됐으나 정상 관리자 접근 미확인")
    else:
        return True
    return False


def assess_admin(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case"})
    project, rows = read_results(data, CHECKS, {}, IDENTITY | {"effective", "normal", "omissions"})
    target, receipts = validate(policy, rows)

    def evaluate(row, number):
        areas = {key: Area(label) for key, label in ADMIN_AREAS.items()}
        blocked = []
        control, enforcement = areas["normal"], areas["enforcement"]
        if not target or not IDENTITY <= row.keys():
            for area in areas.values():
                area.issue("missing", "승인 기준·관리자·증빙 번호 미확인")
        elif (
            receipts[row["receipt"]] != 1
            or row["case_id"] != target["id"]
            or any(row[k] != target[k] for k in SUBJECT)
        ):
            for area in areas.values():
                area.issue("conflict", "승인 대상 불일치 또는 증빙 번호 재사용")
        else:
            required = target["required"]
            settings(areas["settings"], row.get("effective", {}), required)
            baseline = row.get("normal", {})
            omissions = row.get("omissions", {})
            trials = (baseline, *omissions.values())
            ids = Counter(item.get("id") for item in trials)
            for item in trials:
                check_grants(enforcement, item, target)
            if trial(control, baseline, target, ids):
                normal(control, baseline)
            if omissions.keys() - set(required):
                enforcement.issue("conflict", "승인 범위 밖의 조건별 시험 포함")
            for key in required:
                item = omissions.get(key, {})
                if trial(enforcement, item, target, ids, key) and denial(
                    enforcement, item, key, control.status == "verified"
                ):
                    blocked.append(key)
        states = {key: area.status for key, area in areas.items()}
        actions = [action for area in areas.values() for action in area.actions]
        if any(set(area.problems) & {"missing", "conflict"} for area in areas.values()):
            actions.append("같은 관리자의 설정과 정상 로그인, 필수 조건별 시험 기록을 대조하세요.")
        return dict(
            areas=states,
            actions=actions,
            notes={key: area.notes for key, area in areas.items()},
            blocked=blocked,
        ), worst_status(states.values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="관리자 인증 정책 점검",
        rule="account.admin.policy",
        question="관리자 인증 요건을 필수로 적용하고 각 조건이 빠지면 관리자 권한을 차단했는가?",
    )
    for record in report.records:
        conflicts = record.get("conflicts", {})
        if "normal" in conflicts and record["areas"]["enforcement"] == "verified":
            conflicts.setdefault("enforcement", conflicts["normal"])
        if "normal" in conflicts or "enforcement" in conflicts:
            if record["blocked"]:
                record["notes"]["enforcement"].append("정상 시험 또는 차단 기록 충돌로 차단 판정 보류")
            record["blocked"] = []
        for key in record["blocked"]:
            record["notes"]["enforcement"].append(
                f"{FACTORS[key]} 미충족 시 관리자 세션과 기능 접근 차단 확인"
            )
        for key in conflicts:
            record["notes"][key] = ["같은 산출물의 다른 기록과 충돌해 확인 보류"]
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for label, status, notes in result_rows(record)
        ]
    return report


def result_rows(record):
    for key, label in ADMIN_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield label, status, record["notes"][key]
