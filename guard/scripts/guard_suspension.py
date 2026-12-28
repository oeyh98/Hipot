"""Compare redacted before/after access observations with one approved sharing suspension."""

from collections import Counter

import guard_restoration as restoration
from guard_evidence import (
    AREA_LABELS,
    OUTCOMES,
    SUSPENSION_AREAS,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from guard_inputs import choice, positive_number, require
from guard_sharing import VARIANTS

POLICY = "suspension-policy.json"
CHECKS = "suspension-checks.json"
TIMES = ("before_at", "stopped_at", "after_at")
IDENTITY = {"case_id", "tenant", "receipt"}
LINK = {"id", "file", "owner"}
ACCESS = {"before", "after", "owner_before", "owner_after"} | restoration.PROBES
ORIGINAL, COPIES = "suspend_links", "suspend_copies"
CONTROL, OWNER = "suspend_unaffected", "suspend_owner"
ACTIONS = {
    ORIGINAL: "중지 대상 링크로 원본을 열 수 없도록 공유 권한을 회수하세요.",
    COPIES: "남아 있는 파생본의 공유 권한을 회수하고 같은 링크로 다시 확인하세요.",
    CONTROL: "중지 범위를 대조하고 무관한 파일의 정상 공유를 복구하세요.",
    OWNER: "공유를 다시 열지 않고 소유자의 정상 열람 권한을 복구하세요.",
    restoration.REVOKED: "복원한 설정에서 중지 대상의 공유 권한을 회수하고 모든 유형을 재확인하세요.",
    restoration.CONTROL: "무관한 파일의 정상 공유를 복구하고 유지 대상 링크를 재확인하세요.",
    restoration.OWNER: "철회한 링크의 차단을 유지하면서 소유자의 열람을 복구하세요.",
}


def approved_links(policy):
    if policy is None:
        return {}, {}
    case = policy.get("case")
    require(
        isinstance(case, dict)
        and case.keys() == {"id", "tenant", "links"}
        and isinstance(case["links"], list),
        f"{POLICY} case와 links를 확인하세요.",
    )
    positive_number(case["id"], POLICY)
    choice(case["tenant"], ("A", "B"), POLICY)
    links, files, required = {}, {}, Counter()
    for pos, link in enumerate(case["links"], 1):
        where = f"{POLICY} 링크 {pos}번"
        require(
            isinstance(link, dict)
            and link.keys() == LINK | {"action", "variants"}
            and isinstance(link["variants"], list),
            f"{where} 필드를 확인하세요.",
        )
        for key in LINK:
            positive_number(link[key], where)
        action = choice(link["action"], ("stop", "keep"), where)
        variants = link["variants"]
        for name in variants:
            choice(name, VARIANTS, where)
        require(
            "original" in variants and len(set(variants)) == len(variants),
            f"{where} 원본 누락 또는 유형 중복을 확인하세요.",
        )
        require(link["id"] not in links, f"{where} 번호가 중복됐습니다.")
        binding = (action, link["owner"])
        require(
            files.setdefault(link["file"], binding) == binding,
            f"{where} 같은 파일의 소유자와 중지 범위를 확인하세요.",
        )
        links[link["id"]] = (pos, link)
        if action == "stop":
            required[ORIGINAL] += 1
            required[COPIES] += len(variants) - 1
        else:
            required[CONTROL] += len(variants)
        required[OWNER] += len(variants)
    require(
        required[ORIGINAL] >= 2 and required[COPIES] and required[CONTROL],
        f"{POLICY} 중지 링크 두 개 이상, 대상 파생본과 별도 파일의 유지 링크가 필요합니다.",
    )
    required["all_links"] = required[ORIGINAL]
    return links, required


def validate_rows(rows):
    receipts = Counter()
    has_probes = False
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        require(
            "checks" not in row and isinstance(row.get("links", []), list),
            f"{where} links 배열을 확인하세요.",
        )
        for key in ("case_id", "receipt", *TIMES):
            if key in row:
                positive_number(row[key], where)
        if "tenant" in row:
            choice(row["tenant"], ("A", "B"), where)
        if "receipt" in row:
            receipts[row["receipt"]] += 1
        for item in row.get("links", []):
            require(
                isinstance(item, dict) and item.keys() <= LINK | {"copies"},
                f"{where} 링크 필드를 확인하세요.",
            )
            for key in LINK & item.keys():
                positive_number(item[key], where)
            copies = item.get("copies", {})
            require(
                isinstance(copies, dict) and copies.keys() <= VARIANTS.keys(),
                f"{where} 파일 유형을 확인하세요.",
            )
            for probe in copies.values():
                require(
                    isinstance(probe, dict) and probe.keys() <= ACCESS,
                    f"{where} 열람 기록 필드를 확인하세요.",
                )
                if restoration.PROBES & probe.keys():
                    has_probes = True
                for value in probe.values():
                    choice(value, ("allowed", "denied", "skip", "error"), where)
    return receipts, has_probes


def observation(probe, part):
    prefix = "owner_" if part == OWNER else ""
    before, after = probe.get(prefix + "before"), probe.get(prefix + "after")
    if part in (ORIGINAL, COPIES) and after == "allowed":
        return "failed"
    if before != "allowed" or after not in ("allowed", "denied"):
        return "unknown"
    if part in (CONTROL, OWNER) and after == "denied":
        return "failed"
    return "passed"


def compare_links(areas, items, approved, required, *, restored=False):
    if restored:
        original = copies_area = restoration.REVOKED
        control, owner = restoration.CONTROL, restoration.OWNER
        required = {
            original: required[ORIGINAL] + required[COPIES],
            control: required[CONTROL],
            owner: required[OWNER],
        }
    else:
        original, copies_area, control, owner = ORIGINAL, COPIES, CONTROL, OWNER
    observe = restoration.observation if restored else observation
    frequencies = Counter(item.get("id") for item in items)
    tally = {key: Counter() for key in required}
    failures = {key: [] for key in required}
    conflicts = set()
    for item in items:
        key = item.get("id")
        if key not in approved or frequencies[key] != 1:
            conflicts.update(required)
            continue
        pos, link = approved[key]
        stop = link["action"] == "stop"
        if item.get("file") != link["file"]:
            conflicts.update((original, copies_area, owner) if stop else (control, owner))
            continue
        owner_matches = item.get("owner") == link["owner"]
        if "owner" in item and not owner_matches:
            conflicts.add(owner)
        copies = item.get("copies", {})
        if copies.keys() - set(link["variants"]):
            conflicts.update((copies_area if stop else control, owner))
        outcomes = []
        for variant in link["variants"]:
            probe = copies.get(variant, {})
            part = original if variant == "original" else copies_area
            if not stop:
                part = control
            for area in (part, owner):
                if area == owner and not owner_matches:
                    continue
                result = observe(probe, area)
                tally[area][result] += 1
                if area == part:
                    outcomes.append(result)
                if result == "failed" and len(failures[area]) < 5:
                    reason = "중지 후 열람 허용" if area in (ORIGINAL, COPIES) else "정상 열람 차단"
                    if restored:
                        reason = (
                            "복원 후 열람 허용"
                            if area == restoration.REVOKED
                            else "복원 후 정상 열람 차단"
                        )
                    failures[area].append((pos, f"링크 {pos}번 · {VARIANTS[variant]} {reason}"))
        if stop and not restored:
            # Count each target link once, even when several derivatives still open.
            if "failed" in outcomes:
                tally["all_links"]["failed"] += 1
            elif "unknown" not in outcomes:
                tally["all_links"]["passed"] += 1

    counts = {}
    for key, total in required.items():
        passed, failed = tally[key]["passed"], tally[key]["failed"]
        unknown = total - passed - failed
        counts[key] = dict(required=total, passed=passed, failed=failed, unknown=unknown)
        if key == "all_links":
            continue
        area = areas[key]
        if key in conflicts:
            area.issue("conflict", "링크 중복 또는 승인 목록과 시험 대상 불일치")
            counts.pop(key)
        if unknown:
            area.issue(
                "missing",
                "중지 전후 기록과 복원 후 열람 대조 필요"
                if restored
                else "중지 전 정상 열람과 중지 후 결과 대조 필요",
            )
        if failed:
            notes = [note for _, note in sorted(failures[key])]
            area.issue("fix" if key in (original, copies_area) else "restore", notes[0], ACTIONS[key])
            area.notes.extend(notes[1:])
    if conflicts & {ORIGINAL, COPIES}:
        counts.pop("all_links")
    return counts


def evaluate(row, policy, approved, required, receipts, used):
    case = policy.get("case")
    areas = {key: Area(label) for key, label in SUSPENSION_AREAS.items()}
    counts = {}
    baseline_error = None
    if not case or not IDENTITY <= row.keys() or not all(k in row for k in TIMES):
        baseline_error = "missing"
        for area in areas.values():
            area.issue("missing", "사건·고객사·증빙 번호 또는 중지 전후 시각 미확인")
    elif (
        row["case_id"] != case["id"]
        or row["tenant"] != case["tenant"]
        or receipts[row["receipt"]] != 1
        or not row["before_at"] < row["stopped_at"] < row["after_at"]
    ):
        baseline_error = "conflict"
        for area in areas.values():
            area.issue("conflict", "사건·고객사 불일치, 증빙 재사용 또는 중지 전후 순서 오류")
    else:
        counts = compare_links(areas, row.get("links", []), approved, required)
    if used is not None and restoration.prepare(
        areas, counts, policy.get("restoration"), row, used, baseline_error
    ):
        counts.update(compare_links(areas, row.get("links", []), approved, required, restored=True))
    states = {key: area.status for key, area in areas.items()}
    actions = [action for area in areas.values() for action in area.actions]
    incomplete = any(set(area.problems) & {"missing", "conflict"} for area in areas.values())
    if incomplete:
        actions.append("같은 사건의 승인 목록과 링크별 공유·소유자 열람 기록을 대조하세요.")
        if used is not None:
            actions.append("복원 승인본과 파일별 열람 권한, 복원 시각과 재확인 증빙을 대조하세요.")
    return dict(
        areas=states,
        counts=counts,
        actions=actions,
        incomplete=incomplete,
        notes={key: area.notes for key, area in areas.items()},
    ), worst_status(states.values())


def result_rows(record):
    for key in record["areas"]:
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield AREA_LABELS[key], status, record["notes"][key]


def summarize(record):
    counts = record["counts"]
    conflicts = set(record.get("conflicts", {}))
    if conflicts:
        record["incomplete"] = True
    for key in record["areas"]:
        if key in conflicts:
            record["notes"][key] = ["같은 산출물의 다른 기록과 충돌해 집계 보류"]
            counts.pop(key, None)
            if key in (ORIGINAL, COPIES):
                counts.pop("all_links", None)
        if key in counts:
            text = (
                "대상 {required}건 · 차단 {passed}건 · 열람 허용 {failed}건 · 미확인 {unknown}건"
                if key in (ORIGINAL, COPIES, restoration.REVOKED)
                else "대상 {required}건 · 유지 {passed}건 · 차단 {failed}건 · 미확인 {unknown}건"
            )
            if key == restoration.POLICY:
                text = "파일 {required}개 · 일치 {passed}개 · 불일치 {failed}개 · 미확인 {unknown}개"
            elif key in (restoration.CONTROL, restoration.OWNER):
                text = "대상 {required}건 · 열람 성공 {passed}건 · 차단 {failed}건 · 미확인 {unknown}건"
            record["notes"][key].insert(0, text.format(**counts[key]))
    if "all_links" in counts:
        text = "중지 대상 링크 {required}개 · 전체 차단 {passed}개 · 열람 가능 {failed}개 · 미확인 {unknown}개"
        record["notes"][ORIGINAL].insert(0, text.format(**counts["all_links"]))
    record["details"] = [
        " · ".join([label, OUTCOMES[status], *notes]) for label, status, notes in result_rows(record)
    ]


def disputes(record, others, rows, conflicts):
    # A confirmed cutoff is a prerequisite for claiming that a link stayed blocked.
    if record["areas"].get(restoration.REVOKED) == "verified" and (
        ORIGINAL in conflicts or COPIES in conflicts
    ):
        conflicts[restoration.REVOKED] = sorted(
            {
                number
                for key in (ORIGINAL, COPIES, restoration.REVOKED)
                for number in conflicts.get(key, [])
            }
        )


def assess_suspension(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"case", "restoration"})
    approved, required = approved_links(policy)
    project, rows = read_results(data, CHECKS, {}, IDENTITY | set(TIMES) | {"links", "restoration"})
    receipts, has_probes = validate_rows(rows)
    used = restoration.validate(policy or {}, rows, approved, receipts, has_probes)
    title = "파일 일괄 공유 중지와 정상 열람 점검"
    question = (
        "일괄 중지한 링크의 원본과 파생본이 모두 차단되고 무관한 공유와 소유자 열람은 유지되는가?"
    )
    if used is not None:
        title = "파일 일괄 공유 중지와 접근 정책 복원 점검"
        question += " 복원된 열람 권한은 승인본과 일치하고 차단과 정상 열람이 유지되는가?"
    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        lambda row, n: evaluate(row, policy or {}, approved, required, receipts, used),
        title=title,
        rule="files.sharing.suspension",
        question=question,
        disputes=disputes,
    )
    for record in report.records:
        summarize(record)
    return report
