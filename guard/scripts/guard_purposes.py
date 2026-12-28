"""Compare each allowed document field with the channel's approved purpose and review."""

from collections import Counter

from guard_evidence import CHANNELS, OUTCOMES, PURPOSE_AREAS, Area, worst_status
from guard_inputs import choice, identifier, positive_number, require
from guard_scope import binding_gaps

USES = {
    "display": "표시",
    "calculation": "계산",
    "contact": "연락",
    "measurement": "이용 분석",
    "billing": "청구",
    "support": "고객 지원",
}
DECISIONS = {
    "approved": "승인",
    "pending": "승인 대기",
    "denied": "거절",
    "revoked": "철회",
    "expired": "만료",
}
NEEDS = ("required", "unneeded", "unknown")
LIMIT = 5


def validate_channels(channels, where, *, policy):
    require(
        isinstance(channels, dict) and channels.keys() <= CHANNELS.keys(), f"{where} 경로를 확인하세요."
    )
    keys = {"purpose", "approval"}
    if not policy:
        keys.update(("decision", "necessity"))
    for channel, fields in channels.items():
        label = f"{where} {CHANNELS[channel]}"
        require(isinstance(fields, dict), f"{label} 필드별 기록을 확인하세요.")
        for field, entry in fields.items():
            identifier({"field": field}, "field", label)
            require(
                isinstance(entry, dict) and entry.keys() <= keys, f"{label} 필드별 근거를 확인하세요."
            )
            if "approval" in entry:
                positive_number(entry["approval"], label)
            for key, values in (("purpose", USES), ("decision", DECISIONS), ("necessity", NEEDS)):
                if key in entry:
                    choice(entry[key], values, label)


def prepare(policy, project, rows):
    requested = "purposes" in (policy or {})
    if requested:
        validate_channels(policy["purposes"], "document-policy.json purposes", policy=True)
    receipts = Counter()
    for number, row in enumerate(rows, 1):
        if "purposes" not in row:
            continue
        where = f"document-checks.json {number}번 purposes"
        record = row["purposes"]
        require(
            isinstance(record, dict) and record.keys() <= {"receipt", "channels"},
            f"{where} 필드를 확인하세요.",
        )
        if "receipt" in record:
            positive_number(record["receipt"], where)
            receipts[record["receipt"]] += 1
        validate_channels(record.get("channels", {}), where, policy=False)
        if not policy or (
            all(policy[k] == row[k] for k in ("app", "environment"))
            and not binding_gaps(policy, row, policy["project"] == project)
        ):
            requested = True
    return requested, receipts


def compare(approved, actual, permitted, delivered, normal):
    """A field can leave the allowlist without erasing it from the approved audit scope."""
    if approved is None:
        return "missing", "목적 승인 기준 미제출"
    if actual is None:
        return "missing", "필요성 검토 기록 미제출"
    if not approved.get("approval") or not actual.get("approval"):
        return "missing", "승인 번호 미확인"
    if approved["approval"] != actual["approval"]:
        return "conflict", "승인 번호 불일치"
    reason, used = approved.get("purpose"), actual.get("purpose")
    decision, need = actual.get("decision"), actual.get("necessity")
    if not permitted:
        if delivered:
            return "fix", "허용 목록에서 빠졌지만 계속 전달"
        if delivered is None or not normal:
            return "missing", "정상 조회에서 제거 여부 미확인"
        if need != "unneeded":
            return "missing", "허용 목록에서 제외한 근거 미확인"
        if not reason or not used:
            return "missing", "기존 사용 목적 미확인"
        if reason != used:
            return "conflict", "제거 대상의 기존 사용 목적 불일치"
        return "verified", "불필요한 허용 항목 삭제·미전달 확인"
    problems = []
    if decision in ("denied", "revoked", "expired"):
        problems.append("승인 " + DECISIONS[decision])
    if need == "unneeded":
        problems.append("불필요한 필드 허용")
    if reason and used and reason != used:
        problems.append(f"승인 목적 {USES[reason]} · 검토 목적 {USES[used]}")
    if problems:
        return "fix", " · ".join(problems)
    if not reason or not used:
        return "missing", "필드 사용 목적 미확인"
    if decision != "approved":
        return "missing", "승인 상태 미확인"
    if need != "required":
        return "missing", "필요성 미확인"
    return "verified", f"{USES[reason]} 목적·승인·필요성 일치"


def assess(policy, receipts, row, result, field_labels):
    approved = policy.get("purposes", {})
    record = row.get("purposes", {})
    submitted = record.get("channels", {})
    normal = all(result["checks"][key] == "pass" for key in ("active", "authorized"))
    output = result["purposes"] = {}
    for channel in CHANNELS:
        part = f"purpose_{channel}"
        area = Area(PURPOSE_AREAS[part])
        items = []
        fields = policy.get("allowed", {}).get(channel)
        baseline = approved.get(channel, {})
        reviews = submitted.get(channel, {})
        if fields is None or channel not in approved:
            area.issue("missing", "허용 목록 또는 목적 승인 기준 미제출")
        elif "receipt" not in record or channel not in submitted:
            area.issue("missing", "해당 경로의 검토 증빙 미제출")
        elif receipts[record["receipt"]] != 1:
            area.issue("conflict", "필드 검토 증빙 번호 중복")
        else:
            permitted = set(fields)
            observed = row.get("observed", {}).get(channel)
            seen = set(observed or [])
            if reviews.keys() - baseline.keys() - permitted:
                area.issue("conflict", "검토 대상에 없는 필드 기록")
            # The displayed ordinal follows the allowlist, then retained removal checks.
            for index, field in enumerate([*fields, *sorted(baseline.keys() - permitted)], 1):
                delivered = field in seen if observed is not None else None
                status, reason = compare(
                    baseline.get(field), reviews.get(field), field in permitted, delivered, normal
                )
                items.append(
                    dict(
                        number=index,
                        field=field_labels.get(field, "기타 필드"),
                        allowed=field in permitted,
                        delivered=delivered,
                        status=status,
                        reason=reason,
                    )
                )
            if items:
                totals = Counter(item["status"] for item in items)
                area.notes.append(f"검토 대상 {len(items)}개 · 기준 충족 {totals['verified']}개")
                ordered = sorted(items, key=lambda item: list(OUTCOMES).index(item["status"]))
                for item in ordered[:LIMIT]:
                    delivery = {True: "전달 확인", False: "이번 응답 미포함", None: "전달 미확인"}[
                        item["delivered"]
                    ]
                    area.notes.append(
                        f"{item['number']}번 {item['field']} · {item['reason']} · {delivery}"
                    )
                if len(items) > LIMIT:
                    area.notes.append(f"나머지 {len(items) - LIMIT}개는 원장에서 확인")
            else:
                area.notes.append("허용 필드 없음")
        statuses = {area.status, *(item["status"] for item in items)}
        result["areas"][part] = worst_status(statuses)
        output[part] = dict(
            items=items, notes=area.notes, incomplete=bool(statuses & {"missing", "conflict"})
        )


def result_rows(record):
    for key, label in PURPOSE_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield None, "05", label, status, record["purposes"][key]["notes"]


def details(record):
    return [
        " · ".join([label, OUTCOMES[status], *notes])
        for _, _, label, status, notes in result_rows(record)
    ]


def finalize(record):
    """Reflect cross-run disputes once evidence selection is complete."""
    actions = []
    for part, label in PURPOSE_AREAS.items():
        info = record["purposes"][part]
        if part in record.get("conflicts", {}):
            info["incomplete"] = True
            info["notes"].append("다른 실행의 기록과 충돌해 확인 보류")
        if record["areas"][part] == "fix":
            actions.append(
                f"{label} · 승인 범위를 벗어나거나 불필요한 필드를 허용 목록과 전달 경로에서 제거하세요."
            )
        if info["incomplete"]:
            actions.append(f"{label} · 필드별 승인 번호와 검토 근거를 대조하세요.")
    return actions
