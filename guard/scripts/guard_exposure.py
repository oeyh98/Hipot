"""Reconcile an incident's aggregate counts with a later document field review."""

from collections import Counter
from datetime import date

from guard_evidence import OUTCOMES, Area
from guard_inputs import identifier, positive_number, require
from guard_scope import binding_gaps

CHANNELS = {"screen": "화면", "api": "API 응답", "analytics": "분석 이벤트"}
PARTS = {"affected": "과거 영향 대상 집계", "data": "수정본 전달 필드 재검사"}
INCIDENT = {"id", "build", "artifact"}


def day(value, where):
    try:
        if isinstance(value, str) and len(value) == 10:
            parsed = date.fromisoformat(value)
            if parsed.isoformat() == value:
                return parsed
    except ValueError:
        pass
    raise ValueError(f"{where} 날짜는 YYYY-MM-DD 형식으로 입력하세요.")


def count(value, where):
    require(type(value) is int and 0 <= value <= 999999999, f"{where} 인원수를 확인하세요.")


def read_exposure(source, where, receipts=None):
    """Read the independently approved scope or a partial, aggregate-only observation."""
    if "exposure" not in source:
        return None
    entry = source["exposure"]
    policy = receipts is None
    fields = INCIDENT | {"channels"}
    require(isinstance(entry, dict), f"{where} exposure를 확인하세요.")
    if policy:
        require(entry.keys() == fields and entry["channels"], f"{where} 노출 사건과 경로가 필요합니다.")
    else:
        require(entry.keys() <= fields | {"receipt", "distinct"}, f"{where} 집계 필드를 확인하세요.")
        if "distinct" in entry:
            count(entry["distinct"], where)
    for key in ("id", "build", "receipt"):
        if key in entry:
            positive_number(entry[key], where)
    if "artifact" in entry:
        identifier(entry, "artifact", where)
    if "receipt" in entry:
        receipts[entry["receipt"]] += 1
    channels = entry.get("channels", {})
    require(
        isinstance(channels, dict) and channels.keys() <= CHANNELS.keys(),
        f"{where} 노출 경로를 확인하세요.",
    )
    for name, item in channels.items():
        label = f"{where} {CHANNELS[name]}"
        require(isinstance(item, dict), f"{label} 기록을 확인하세요.")
        if policy:
            require(
                item.keys() == {"start", "end", "fields", "required"},
                f"{label} 기간과 필드 목록이 필요합니다.",
            )
            require(
                day(item["start"], label) <= day(item["end"], label),
                f"{label} 시작일과 종료일을 확인하세요.",
            )
            for key in ("fields", "required"):
                values = item[key]
                require(isinstance(values, list) and values, f"{label} {key} 필드 목록이 필요합니다.")
                for value in values:
                    identifier({"field": value}, "field", label)
                require(len(values) == len(set(values)), f"{label} 중복 필드를 확인하세요.")
            require(
                not set(item["fields"]).intersection(item["required"]),
                f"{label} 제거·유지 필드가 겹칩니다.",
            )
        else:
            days = item.get("days", {})
            require(
                item.keys() <= {"days", "distinct"} and isinstance(days, dict),
                f"{label} 일별 집계를 확인하세요.",
            )
            if "distinct" in item:
                count(item["distinct"], label)
            for key, value in days.items():
                day(key, label)
                count(value, label)
    return entry


def prepare(policy, project, rows):
    expected = read_exposure(policy or {}, "document-policy.json")
    requested = expected is not None
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        actual = read_exposure(row, f"document-checks.json {n}번", receipts)
        if actual is not None and (
            not policy
            or (
                all(row[k] == policy[k] for k in ("app", "environment"))
                and not binding_gaps(policy, row, policy["project"] == project)
            )
        ):
            requested = True
    return requested, receipts


def binding_issue(policy, record, receipts):
    expected = (policy or {}).get("exposure")
    if not expected:
        return "missing", "과거 노출 사건의 승인 기준 미제출"
    if not INCIDENT <= record.keys() or "receipt" not in record:
        return "missing", "과거 사건·빌드 또는 재검사 증빙 번호 미제출"
    if any(record[key] != expected[key] for key in INCIDENT):
        return "conflict", "과거 사건 번호·빌드·산출물 불일치"
    if receipts[record["receipt"]] != 1:
        return "conflict", "재검사 증빙 번호 중복"
    if policy.get("build", 0) <= expected["build"] or policy.get("artifact") == expected["artifact"]:
        return "conflict", "과거 노출 빌드보다 새로운 빌드와 별도 산출물 필요"
    return None


def distinct_count(area, label, item, counts):
    """Validate the union bounds. Never substitute a sum for an absent distinct count."""
    total = item.get("distinct")
    if total is None:
        area.issue("missing", f"{label} 중복 제거 인원 미제출")
    elif not max(counts) <= total <= sum(counts):
        area.issue("conflict", f"{label} 중복 제거 인원과 세부 집계 불일치")
    else:
        return total
    return None


def affected_counts(area, expected, record):
    submitted = record.get("channels", {})
    if submitted.keys() - expected.keys():
        area.issue("conflict", "승인 범위 밖의 노출 경로가 있어 사건 범위 확인 필요")
    channels = {}
    totals = []
    for key, label in CHANNELS.items():
        if key not in expected:
            continue
        scope = expected[key]
        start, end = scope["start"], scope["end"]
        length = (date.fromisoformat(end) - date.fromisoformat(start)).days + 1
        item = submitted.get(key, {})
        days = item.get("days", {})
        seen = sum(start <= d <= end for d in days)
        info = dict(start=start, end=end, expected=length, covered=seen, distinct=None)
        channels[key] = info
        period = f"{label} {start}~{end} · {seen}/{length}일"
        if seen != len(days):
            area.issue("conflict", f"{period} · 기간 밖 기록")
        elif seen != length:
            area.issue("missing", f"{period} · 일별 집계 누락")
        else:
            total = distinct_count(area, period, item, days.values())
            if total is not None:
                info["distinct"] = total
                totals.append(total)
                area.notes.append(f"{period} · 중복 제거 {total}명")
    overall = None
    if not area.problems:
        overall = distinct_count(area, "전체 경로", record, totals)
    if overall is not None:
        area.notes.append(f"전체 경로 중복 제거 {overall}명")
    else:
        area.notes.append("전체 영향 인원 미확인")
    return channels, overall


def recheck(area, expected, allowed, row, checks):
    normal = all(checks[key] == "pass" for key in ("active", "authorized"))
    if not normal:
        area.issue("missing", "정상 로그인·문서 조회 성공 미확인")
    observed = row.get("observed", {})
    for key, label in CHANNELS.items():
        if key not in expected:
            continue
        removed = set(expected[key]["fields"])
        required = set(expected[key]["required"])
        seen = set(observed.get(key, []))
        remaining = seen & removed
        if remaining:
            area.issue("fix", f"{label} · 기존 노출 필드 {len(remaining)}개 잔존")
            if key not in allowed or seen <= allowed[key]:
                area.actions.append(f"{label}에서 기존 노출 필드를 제거하고 허용 목록을 확인하세요.")
        if key not in allowed or key not in observed:
            area.issue("missing", f"{label} · 허용 목록 또는 수정본 기록 미제출")
        elif removed & allowed[key] or not required <= allowed[key]:
            area.issue("conflict", f"{label} · 노출 사건의 제거·유지 조건과 허용 목록 충돌")
        elif not required <= seen:
            area.issue("missing", f"{label} · 정상 응답의 필수 필드 미확인")
        elif not remaining:
            if seen - allowed[key]:
                area.issue("fix", f"{label} · 다른 미승인 필드 전달")
            elif normal:
                area.notes.append(f"{label} · 기존 노출 필드 {len(removed)}개 제거 · 필수 필드 유지")


def assess(policy, receipts, row, allowed, result):
    impact, fields = Area(PARTS["affected"]), Area(PARTS["data"])
    record = row.get("exposure", {})
    issue = binding_issue(policy, record, receipts)
    channels, distinct = {}, None
    if issue:
        for area in (impact, fields):
            area.issue(*issue)
    else:
        expected = policy["exposure"]["channels"]
        channels, distinct = affected_counts(impact, expected, record)
        recheck(fields, expected, allowed, row, result["checks"])
    areas = result["areas"]
    areas["affected"] = impact.status
    if areas["data"] != "verified" and areas["data"] not in fields.problems:
        fields.issue(areas["data"], "전체 경로의 허용 필드 대조 필요")
    areas["data"] = fields.status
    actions = fields.actions
    if impact.problems:
        actions.append("승인 기간의 경로별 일별 집계와 중복 제거 인원을 대조하세요.")
    if fields.status in ("missing", "conflict"):
        actions.append("같은 사건의 수정본과 필수 필드를 확인할 수 있는 정상 조회 증빙을 연결하세요.")
    result["exposure"] = dict(
        channels=channels,
        distinct=distinct,
        bound=not issue,
        actions=actions,
        notes={"affected": impact.notes, "data": fields.notes},
    )


def disputes(record, others, rows, conflicts):
    """Two plausible counts for the same incident can still contradict each other."""
    if record["areas"]["affected"] != "verified":
        return
    current = rows[record["number"] - 1]["exposure"]
    for other in others:
        if other["areas"]["affected"] != "verified":
            continue
        alternate = rows[other["number"] - 1]["exposure"]
        if any(current[key] != alternate[key] for key in ("distinct", "channels")):
            conflicts.setdefault("affected", []).append(other["number"])


def result_rows(record):
    for key, label in PARTS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield None, "05", label, status, record["exposure"]["notes"][key]


def details(record):
    return [
        " · ".join([label, OUTCOMES[status], *notes])
        for _, _, label, status, notes in result_rows(record)
    ]
