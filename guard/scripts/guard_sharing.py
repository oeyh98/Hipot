"""Interpret locally submitted form, attachment and integration test evidence."""

from guard_evidence import STATUS, feature_review, read_policy, read_results, worst_status
from guard_inputs import choice, identifier, require

AREAS = {"input": "04 공개 입력", "files": "06 파일 공유", "integration": "07 외부 연동"}
TESTS = {
    "input": {
        "accepted": "정상 입력 저장·표시",
        "validated": "서버 입력 검증",
        "bound": "데이터와 쿼리 분리",
        "rendered": "저장한 입력의 안전한 표시",
    },
    "files": {"private": "기본 비공개", "upload": "허용 파일 업로드", "restricted": "비허용 형식 차단"},
    "integration": {
        "sync": "승인된 연동 정상 처리",
        "sender": "웹훅 발신자·내용 검증",
        "tenant": "고객사 범위 적용",
        "destination": "허용 목적지만 연결",
        "replay": "중복 이벤트 차단",
        "disconnected": "OAuth 해제 후 접근 차단",
    },
}
CHECKS = {key: label for tests in TESTS.values() for key, label in tests.items()}
NORMAL = {"accepted", "upload", "sync", "shared", "owner"}
VARIANTS = {"original": "원본", "preview": "미리보기", "thumbnail": "썸네일", "download": "다운로드본"}
ACCESS = {"shared": "철회 전 정상 열람", "revoked": "철회 후 공유 차단", "owner": "소유자 정상 열람"}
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


def read_settings(policy):
    where = "sharing-policy.json"
    features = policy.get("features", {})
    exclusions = policy.get("exclusions", {})
    require(
        isinstance(features, dict)
        and features.keys() <= AREAS.keys()
        and isinstance(exclusions, dict)
        and exclusions.keys() <= AREAS.keys(),
        f"{where}의 features와 exclusions를 확인하세요.",
    )
    for name, state in features.items():
        choice(state, ("used", "unused", "unknown"), f"{where} {name}")
    for name in exclusions:
        identifier(exclusions, name, where)
        require(features.get(name) == "unused", f"{where}의 제외 근거는 미사용 기능에만 지정하세요.")
    variants = policy.get("variants", [])
    require(isinstance(variants, list), f"{where}의 variants 배열을 확인하세요.")
    for name in variants:
        choice(name, VARIANTS, f"{where} variants")
    require(len(set(variants)) == len(variants), f"{where} variants가 중복됐습니다.")
    return features, exclusions, set(variants), grants(policy.get("grants", []), where)


def read_copies(data, where):
    require(isinstance(data, dict) and data.keys() <= VARIANTS.keys(), f"{where} copies를 확인하세요.")
    for name, record in data.items():
        require(
            isinstance(record, dict) and record.keys() <= ACCESS.keys(),
            f"{where} {name} 검사를 확인하세요.",
        )
        for value in record.values():
            choice(value, ("pass", "fail", "skip"), f"{where} {name}")
    return {name: {key: record.get(key, "missing") for key in ACCESS} for name, record in data.items()}


def check_outcomes(results):
    return [
        "restore" if key in NORMAL else "fix" for key, value in results.items() if value == "fail"
    ] + ["missing" for value in results.values() if value in ("missing", "skip")]


def evaluate_sharing(row, number, settings):
    features, exclusions, variants, allowed = settings
    where = f"sharing-checks.json {number}번"
    checks = row.get("checks", {})
    copies = read_copies(row.get("copies", {}), where)
    granted = grants(row.get("grants", []), where)
    details, actions, areas = [], [], {}
    for name, label in AREAS.items():
        state = features.get(name, "unknown")
        submitted = bool(checks.keys() & TESTS[name].keys())
        if name == "files":
            submitted |= "copies" in row or bool(variants)
        elif name == "integration":
            submitted |= "grants" in row or bool(allowed)
        if state == "unused" and not submitted and name in exclusions:
            areas[name] = "excluded"
            details.append(f"{label} · 미사용 근거 제출 · 적용 제외")
            continue
        problems = []
        if state == "unused" and submitted:
            problems.append("conflict")
            details.append(f"{label} · 미사용 선언과 제출 기록 충돌")
        elif state != "used":
            problems.append("missing")
            actions.append(f"{label}의 사용 여부와 제외 근거를 확인하세요.")
            if not submitted:
                areas[name] = "missing"
                continue
        values = {key: checks.get(key, "missing") for key in TESTS[name]}
        problems.extend(check_outcomes(values))
        details.append(
            label
            + " · "
            + " · ".join(f"{TESTS[name][key]} {STATUS[value]}" for key, value in values.items())
        )
        if name == "files":
            if "original" not in variants:
                problems.append("missing")
                actions.append("보관하는 원본과 파생 파일 목록을 확인하세요.")
            if copies.keys() - variants:
                problems.append("conflict")
                details.append("승인된 파일 목록 밖의 파생본 또는 원본 기록이 있습니다.")
            for variant, title in VARIANTS.items():
                if variant not in variants and variant not in copies:
                    continue
                results = copies.get(variant)
                if results is None:
                    problems.append("missing")
                    details.append(f"{title} · 검사 미제출")
                    continue
                problems.extend(check_outcomes(results))
                details.append(
                    title
                    + " · "
                    + " · ".join(f"{ACCESS[key]} {STATUS[value]}" for key, value in results.items())
                )
                if results["revoked"] == "fail":
                    actions.append(f"공유 철회 시 {title}의 공유 권한도 회수하세요.")
        if name == "integration":
            if not allowed or not granted:
                problems.append("missing")
                details.append("고객사·외부 서비스·작업별 승인 또는 부여 권한 미확인")
            elif not granted <= allowed:
                problems.append("fix")
                details.append(f"미승인 연동 권한 {len(granted - allowed)}건")
                actions.append("해당 고객사가 승인한 서비스와 작업으로 권한을 제한하세요.")
            else:
                details.append(f"연동 권한 {len(granted)}건 · 승인 범위 내")
        for key, value in values.items():
            if value == "fail" and key not in NORMAL:
                actions.append(f"{label}의 ‘{TESTS[name][key]}’ 조건을 수정하세요.")
        if "restore" in problems:
            actions.append(f"{label}의 정상 이용을 복구하고 보호 조건을 다시 확인하세요.")
        areas[name] = worst_status(problems) if problems else "verified"
    outcome = worst_status(areas.values())
    return {
        "areas": areas,
        "checks": checks,
        "copies": copies,
        "details": details,
        "actions": actions,
    }, outcome


def assess_sharing(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, "sharing-policy.json", {"features", "exclusions", "variants", "grants"})
    settings = read_settings(policy or {})
    project, rows = read_results(data, "sharing-checks.json", CHECKS, {"copies", "grants"})
    return feature_review(
        policy,
        project,
        rows,
        deployment,
        "sharing-policy.json",
        lambda row, n: evaluate_sharing(row, n, settings),
        title="견적서 입력·공유·연동",
        rule="tenant.document.share",
        question="입력을 안전하게 표시하고 공유 철회와 외부 연동 해제를 모든 대상에 반영하는가?",
    )
