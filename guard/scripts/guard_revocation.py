"""Review one synthetic invitation, its derived grants and a separate retained permission."""

from collections import Counter

from guard_evidence import (
    Area,
    OUTCOMES,
    REVOCATION_AREAS,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from guard_inputs import choice, positive_number, require

POLICY = "revocation-policy.json"
CHECKS = "revocation-checks.json"
READ = ("allowed", "denied", "error", "skip")
TARGET = {"tenant", "subject", "invitation"}
BIND = {
    "ticket": {"tenant", "invitation"},
    "grants": TARGET,
    "control": {"tenant", "subject", "control"},
}
OBSERVED = {
    "ticket": {"state": ("revoked", "active", "used", "expired", "unknown"), "reuse": READ},
    "grants": {"status": ("complete", "partial", "skip", "error")},
    "control": {"before": READ, "after": READ},
}
GRANT = {"state": ("revoked", "active", "unknown"), "access": READ}


def validate(data, fields, enums, where):
    require(
        isinstance(data, dict) and data.keys() <= fields | enums.keys(), f"{where} 필드를 확인하세요."
    )
    for name, value in data.items():
        if name in enums:
            choice(value, enums[name], f"{where} {name}")
        elif name == "tenant":
            choice(value, ("A", "B"), f"{where} tenant")
        elif name not in ("items", "grants"):
            positive_number(value, f"{where} {name}")


def validate_inputs(policy, rows):
    target = policy.get("case", {})
    validate(target, TARGET | {"id", "control", "grants"}, {}, POLICY)
    if "grants" in target:
        grants = target["grants"]
        require(isinstance(grants, list), f"{POLICY} case.grants 배열이 필요합니다.")
        for value in grants:
            positive_number(value, f"{POLICY} case.grants")
        require(
            len(set(grants)) == len(grants) and target.get("control") not in grants,
            f"{POLICY} 회수 대상과 별도 유지할 권한 번호가 중복됐습니다.",
        )
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        require("checks" not in row, f"{where} 단계별 관찰 기록이 필요합니다.")
        if "case_id" in row:
            positive_number(row["case_id"], f"{where} case_id")
        for part, fields in BIND.items():
            data = row.get(part, {})
            validate(
                data,
                fields | {"receipt"} | ({"items"} if part == "grants" else set()),
                OBSERVED[part],
                f"{where} {part}",
            )
            if "receipt" in data:
                receipts[data["receipt"]] += 1
            if "items" in data:
                require(isinstance(data["items"], list), f"{where} grants.items 배열이 필요합니다.")
                for item in data["items"]:
                    validate(item, {"id"}, GRANT, f"{where} grants.items")
    return target, receipts


def bound(area, part, target, row, receipts):
    data = row.get(part, {})
    if not target.get("id") or not row.get("case_id"):
        area.issue("missing", "승인한 사건 또는 검사 사건 번호 미확인")
    elif target["id"] != row["case_id"]:
        area.issue("conflict", "사건 번호 불일치")
    elif not BIND[part] <= target.keys() or not BIND[part] | {"receipt"} <= data.keys():
        area.issue("missing", "승인 대상 또는 증빙 번호 미확인")
    elif any(data[k] != target[k] for k in BIND[part]):
        area.issue("conflict", "승인 대상과 검사 대상 불일치")
    elif receipts[data["receipt"]] != 1:
        area.issue("conflict", "증빙 번호 재사용")
    else:
        return True
    return False


def check_ticket(area, item):
    state, reuse = item.get("state"), item.get("reuse")
    if state == "active" or reuse == "allowed":
        area.issue(
            "fix",
            "초대 재사용 허용" if reuse == "allowed" else "초대 활성 상태 유지",
            "해당 초대를 취소하고 재사용 차단을 확인하세요.",
        )
    elif state != "revoked":
        area.issue(
            "missing",
            "사용·만료 기록만으로 취소 미확인"
            if state in ("used", "expired")
            else "초대 취소 상태 미확인",
        )
    elif reuse != "denied":
        area.issue("missing", "취소 기록 확인 · 재사용 차단 미확인")
    else:
        area.notes.append("취소 기록과 재사용 차단 확인")


def check_control(area, item):
    if item.get("before") != "allowed":
        area.issue("missing", "회수 전 정상 접근 미확인")
    elif item.get("after") == "denied":
        area.issue(
            "restore",
            "기존 정상 권한까지 차단됨",
            "계정 전체 차단 여부를 확인하고 독립된 정상 권한을 복구하세요.",
        )
    elif item.get("after") != "allowed":
        area.issue("missing", "회수 후 정상 접근 미확인")
    else:
        area.notes.append("같은 사용자의 별도 권한으로 회수 전후 접근 성공")


def check_grants(area, item, positions, control):
    if positions is None or "items" not in item or item.get("status") not in ("complete", "partial"):
        area.issue("missing", "초대에서 파생된 권한 목록 또는 감사 결과 미확인")
        return None
    expected = positions.keys()
    items = item["items"]
    counts = Counter(entry.get("id") for entry in items)
    if None in counts or any(count != 1 for count in counts.values()) or counts.keys() - expected:
        area.issue("conflict", "권한 번호 중복·미지정 또는 승인 목록 밖의 권한")
    if item["status"] != "complete" or counts.keys() != expected:
        area.issue("missing", "파생 권한 전체 대조 미완료")
    if not expected and area.problems:
        return None
    revoked = remaining = 0
    residual = []
    for entry in items:
        key = entry.get("id")
        if key not in expected or counts[key] != 1:
            continue
        state, access = entry.get("state"), entry.get("access")
        if state == "active" or access == "allowed":
            remaining += 1
            residual.append(
                (positions[key], "회수 후 접근 허용" if access == "allowed" else "활성 상태 유지")
            )
        elif state == "revoked" and access == "denied" and control.status == "verified":
            revoked += 1
    unknown = len(expected) - revoked - remaining
    if not expected and area.status == "verified":
        area.notes.append("감사 기록에서 파생 권한 0건 확인")
    if remaining:
        area.notes.extend(f"대상 {number}번 {reason}" for number, reason in sorted(residual)[:5])
        area.issue(
            "fix",
            "파생 권한 회수 미완료",
            "초대에서 파생된 잔여 권한을 회수하고 같은 사용자의 접근 차단을 재검증하세요.",
        )
    if unknown:
        area.issue("missing", "회수 상태·접근 차단·정상 권한 대조 필요")
    return dict(required=len(expected), revoked=revoked, remaining=remaining, unknown=unknown)


def assess_revocation(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case"})
    project, rows = read_results(data, CHECKS, {}, {"case_id", *BIND})
    target, receipts = validate_inputs(policy or {}, rows)
    positions = None
    if "grants" in target:
        positions = {key: index for index, key in enumerate(target["grants"], 1)}

    def evaluate(row, number):
        areas = {key: Area(label) for key, label in REVOCATION_AREAS.items()}
        counts = None
        for key, check in (("ticket", check_ticket), ("control", check_control)):
            if bound(areas[key], key, target, row, receipts):
                check(areas[key], row[key])
        if bound(areas["grants"], "grants", target, row, receipts):
            counts = check_grants(areas["grants"], row["grants"], positions, areas["control"])
        states = {k: a.status for k, a in areas.items()}
        actions = [action for a in areas.values() for action in a.actions]
        if any(status in ("missing", "conflict") for status in states.values()):
            actions.append("같은 사건의 초대·권한 목록과 정상 접근 전후 기록을 대조하세요.")
        return dict(
            areas=states,
            grant_counts=counts,
            actions=actions,
            notes={k: a.notes for k, a in areas.items()},
        ), worst_status(states.values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="초대와 부여 권한 회수 점검",
        rule="tenant.invitation.revocation",
        question="초대를 취소하고 파생 권한을 회수하면서 기존 정상 권한을 유지했는가?",
    )
    for record in report.records:
        counts = record["grant_counts"]
        notes = record["notes"]["grants"]
        if "control" in record.get("conflicts", {}) and counts and counts["revoked"]:
            notes.append("정상 권한 대조 기록 충돌로 회수 확인 보류")
            if record["areas"]["grants"] == "verified":
                record["conflicts"].setdefault("grants", record["conflicts"]["control"])
                counts = record["grant_counts"] = None
            else:
                counts["unknown"] += counts["revoked"]
                counts["revoked"] = 0
        if counts and counts["required"]:
            notes.insert(
                0,
                "회수 대상 {required}건 · 회수 확인 {revoked}건 · 잔존 확인 {remaining}건 · 미확인 {unknown}건".format(
                    **counts
                ),
            )
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for label, status, notes in result_rows(record)
        ]
    return report


def result_rows(record):
    for key, label in REVOCATION_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield label, status, record["notes"][key]
