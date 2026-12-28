"""Compare redacted, multi-device session observations for one approved recovery drill."""

from collections import Counter

from hipot_evidence import (
    Area,
    OUTCOMES,
    SESSION_AREAS,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from hipot_inputs import choice, positive_number, require

POLICY = "sessions-policy.json"
CHECKS = "sessions-checks.json"
CASE = {"id", "tenant", "subject", "approval", "control_subject", "control_session", "sessions"}
IDENTITY = {"case_id", "tenant", "subject", "receipt"}
TIMES = {"before_at", "revoked_at", "after_at", "recheck_at"}
SECTIONS = {
    "control": {"subject", "id", "before", "after"},
    "approval": {"id", "at"},
    "login": {"subject", "id", "at", "result", "access"},
}
ACCESS = {"before", "after", "recheck", "access", "result"}


def fields(item, allowed, where):
    require(isinstance(item, dict) and item.keys() <= allowed, f"{where} 필드를 확인하세요.")
    for key, value in item.items():
        if key in ACCESS:
            choice(value, ("allowed", "denied", "skip", "error"), where)
        elif key == "tenant":
            choice(value, ("A", "B"), where)
        elif key == "status":
            choice(value, ("complete", "partial", "skip", "error"), where)
        else:
            positive_number(value, where)


def validate_inputs(policy, rows):
    target = (policy or {}).get("case")
    approved = {}
    if policy:
        require(isinstance(target, dict) and target.keys() == CASE, f"{POLICY} case를 확인하세요.")
        fields({k: target[k] for k in CASE - {"sessions"}}, CASE, POLICY)
        require(isinstance(target["sessions"], list), f"{POLICY} sessions 배열이 필요합니다.")
        devices = {}
        for pos, entry in enumerate(target["sessions"], 1):
            fields(entry, {"device", "id"}, POLICY)
            require(
                len(entry) == 2 and entry["id"] not in approved,
                f"{POLICY} 기기와 세션 번호를 확인하세요.",
            )
            device = entry["device"]
            devices.setdefault(device, len(devices) + 1)
            approved[entry["id"]] = (device, devices[device], pos)
        require(len(devices) >= 2, f"{POLICY} 서로 다른 두 기기 이상이 필요합니다.")
        require(
            target["control_subject"] != target["subject"]
            and target["control_session"] not in approved,
            f"{POLICY} 별도 사용자의 독립된 세션이 필요합니다.",
        )
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        require("checks" not in row, f"{where} 세션별 관찰값이 필요합니다.")
        simple = IDENTITY | TIMES | {"status"}
        fields({key: row[key] for key in simple & row.keys()}, simple, where)
        for name, keys in SECTIONS.items():
            fields(row.get(name, {}), keys, f"{where} {name}")
        items = row.get("sessions", [])
        require(isinstance(items, list), f"{where} sessions 배열이 필요합니다.")
        for item in items:
            fields(item, {"device", "id", "before", "after", "recheck"}, f"{where} sessions")
        if "receipt" in row:
            receipts[row["receipt"]] += 1
    return target, approved, receipts


def ordered(area, *times):
    if None in times:
        area.issue("missing", "시험 시각 미확인")
    elif any(a >= b for a, b in zip(times, times[1:])):
        area.issue("conflict", "시험 시각 순서 불일치")
    else:
        return True
    return False


def check_control(area, row, target):
    item = row.get("control", {})
    if not {"subject", "id"} <= item.keys() or item.get("before") != "allowed":
        area.issue("missing", "다른 사용자의 회수 전 정상 접근 미확인")
    elif item["subject"] != target["control_subject"] or item["id"] != target["control_session"]:
        area.issue("conflict", "대조 사용자 또는 세션 불일치")
    elif item.get("after") == "denied":
        area.issue(
            "restore",
            "다른 사용자 세션도 차단됨",
            "회수 범위를 확인하고 다른 사용자의 정상 접근을 복구하세요.",
        )
    elif item.get("after") != "allowed":
        area.issue("missing", "다른 사용자의 회수 후 접근 미확인")
    else:
        area.notes.append("다른 사용자의 같은 세션으로 회수 전후 접근 성공")


def check_login(area, row, target, approved):
    """Return the new login time even if ordinary access subsequently fails."""
    approval = row.get("approval", {})
    login = row.get("login", {})
    if "id" not in approval or "subject" not in login:
        area.issue("missing", "복구 승인 또는 로그인 사용자 미확인")
    elif approval["id"] != target["approval"] or login["subject"] != target["subject"]:
        area.issue("conflict", "복구 승인 또는 로그인 사용자 불일치")
    elif ordered(area, row.get("revoked_at"), approval.get("at"), login.get("at")):
        if login.get("result") == "denied" and login.get("access") == "allowed":
            area.issue("conflict", "로그인 거부와 새 세션 접근 허용 기록 충돌")
        elif login.get("result") == "denied":
            area.issue("restore", "승인 후 로그인 거부", "정상 사용자의 로그인 기능을 복구하세요.")
        elif login.get("result") != "allowed" or "id" not in login:
            area.issue("missing", "로그인 성공 또는 새 세션 미확인")
        elif (
            login["id"] in approved
            or login["id"] == target["control_session"]
            or any(item.get("id") == login["id"] for item in row.get("sessions", []))
        ):
            area.issue("conflict", "기존 세션 번호를 새 세션으로 제출")
        else:
            if login.get("access") == "denied":
                area.issue(
                    "restore", "로그인 성공 후 정상 접근 거부", "새 세션의 정상 접근을 복구하세요."
                )
            elif login.get("access") != "allowed":
                area.issue("missing", "새 세션의 정상 접근 미확인")
            else:
                area.notes.append("승인 후 새 세션으로 로그인과 정상 접근 성공")
            return login["at"]
    return None


def count_note(counts):
    sessions = (
        "대상 {required}건 · 차단 {blocked}건 · 접근 허용 {remaining}건 · 미확인 {unknown}건".format(
            **counts
        )
    )
    devices = "기기 {required}대 중 전체 차단 {blocked}대 · 접근 허용 {remaining}대 · 미확인 {unknown}대".format(
        **counts["devices"]
    )
    return f"{sessions} · {devices}"


def check_old(area, row, approved, sizes, phase, *, healthy=True):
    if "sessions" not in row or row.get("status") not in ("complete", "partial"):
        area.issue("missing", "기존 세션별 대조 기록 미확인")
        return None
    items = row["sessions"]
    counts = Counter(item.get("id") for item in items)
    if row["status"] != "complete" or counts.keys() != approved.keys():
        area.issue("missing", "기존 세션 전체 대조 미완료")
    blocked_by_device, remaining = Counter(), []
    conflict = False
    for item in items:
        key = item.get("id")
        if key not in approved or counts[key] != 1 or item.get("device") != approved[key][0]:
            conflict = True
            continue
        _, device, pos = approved[key]
        if item.get(phase) == "allowed":
            remaining.append((pos, device))
        elif healthy and item.get(phase) == "denied" and item.get("before") == "allowed":
            blocked_by_device[device] += 1
    if conflict:
        area.issue("conflict", "세션 번호 중복·누락 또는 승인한 기기·세션 불일치")
    blocked = sum(blocked_by_device.values())
    unknown = len(approved) - blocked - len(remaining)
    if unknown:
        area.issue("missing", "세션별 회수 전 정상 접근과 이후 차단 증빙 필요")
    if remaining:
        area.issue(
            "fix",
            "기존 세션으로 접근 가능",
            "접근 가능한 기존 세션을 회수하고 재로그인 뒤에도 차단되는지 확인하세요.",
        )
        for pos, device in sorted(remaining)[:5]:
            area.notes.append(f"기기 {device}번 · 세션 {pos}번 접근 허용")
    # Every approved session on a device must be blocked to count the device as clear.
    clear = sum(value == sizes[device] for device, value in blocked_by_device.items())
    exposed = len({device for _, device in remaining})
    devices = dict(
        required=len(sizes), blocked=clear, remaining=exposed, unknown=len(sizes) - clear - exposed
    )
    return dict(
        required=len(approved),
        blocked=blocked,
        remaining=len(remaining),
        unknown=unknown,
        devices=devices,
    )


def assess_sessions(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case"})
    project, rows = read_results(
        data, CHECKS, {}, IDENTITY | TIMES | SECTIONS.keys() | {"sessions", "status"}
    )
    target, approved, receipts = validate_inputs(policy, rows)
    sizes = Counter(device for _, device, _ in approved.values())

    def evaluate(row, number):
        areas = {key: Area(label) for key, label in SESSION_AREAS.items()}
        counts = {"cutoff": None, "recheck": None}
        if not target or not IDENTITY <= row.keys():
            for area in areas.values():
                area.issue("missing", "사건·대상·증빙 번호 미확인")
        elif receipts[row["receipt"]] != 1 or (row["case_id"], row["tenant"], row["subject"]) != (
            target["id"],
            target["tenant"],
            target["subject"],
        ):
            for area in areas.values():
                area.issue("conflict", "사건·대상 불일치 또는 증빙 번호 재사용")
        else:
            before, revoked, after = (row.get(k) for k in ("before_at", "revoked_at", "after_at"))
            approval = row.get("approval", {}).get("at")
            times = (before, revoked, after)
            if (
                approval is not None
                and revoked
                and approval > revoked
                and row["approval"].get("id") == target["approval"]
            ):
                times += (approval,)
            if ordered(areas["cutoff"], *times):
                counts["cutoff"] = check_old(areas["cutoff"], row, approved, sizes, "after")
            if ordered(areas["unaffected"], *times):
                check_control(areas["unaffected"], row, target)
            logged_in = check_login(areas["login"], row, target, approved)
            healthy = areas["login"].status == "verified"
            if logged_in is None:
                areas["recheck"].issue("missing", "승인 후 새 로그인을 먼저 확인하세요.")
            elif ordered(areas["recheck"], before, revoked, logged_in, row.get("recheck_at")):
                counts["recheck"] = check_old(
                    areas["recheck"], row, approved, sizes, "recheck", healthy=healthy
                )
        states = {key: area.status for key, area in areas.items()}
        actions = [action for area in areas.values() for action in area.actions]
        if any(set(area.problems) & {"missing", "conflict"} for area in areas.values()):
            actions.append("같은 사건의 세션 목록과 회수·복구 승인·로그인 시각을 대조하세요.")
        return dict(
            areas=states,
            session_counts=counts,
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
        title="다중 기기 세션 회수와 로그인 복구 점검",
        rule="account.sessions.recovery",
        question="여러 기기에서 기존 세션을 회수하고 정상 로그인 복구 후에도 기존 세션을 차단했는가?",
    )
    for record in report.records:
        conflicts = record.get("conflicts", {})
        if "login" in conflicts and record["areas"]["recheck"] == "verified":
            conflicts.setdefault("recheck", conflicts["login"])
        for key in ("login", "unaffected"):
            if key in conflicts:
                record["notes"][key] = ["같은 산출물의 다른 기록과 충돌해 정상 접근 확인 보류"]
        for key, counts in record["session_counts"].items():
            if key in conflicts:
                record["session_counts"][key] = None
                record["notes"][key] = ["같은 산출물의 다른 기록과 충돌해 차단 집계 보류"]
            elif counts:
                if key == "recheck" and "login" in conflicts:
                    for totals in (counts, counts["devices"]):
                        totals["unknown"] += totals["blocked"]
                        totals["blocked"] = 0
                    record["notes"][key].append("새 로그인 기록 충돌로 차단 집계 보류")
                record["notes"][key].insert(0, count_note(counts))
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for label, status, notes in result_rows(record)
        ]
    return report


def result_rows(record):
    for key, label in SESSION_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield label, status, record["notes"][key]
