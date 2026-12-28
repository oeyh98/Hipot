"""Owner-bound explanations for redacted evidence. Never serialize a reference or a raw grant."""

from collections import defaultdict
from html import escape

from hipot_followup import DEFENSE, REMEDIES, describe_defense
from hipot_keys import LABELS, PRIORITY, PURPOSE, USAGE

OPERATIONS = {"read": "읽기", "write": "쓰기", "delete": "삭제", "send": "발송"}
DATA = {"public": "공개 자료", "private": "비공개 자료"}
RISK = {
    "read": "열람할 수 있는 범위가 넓어질 수 있습니다.",
    "write": "설정상 변경할 수 있습니다. 실제 변경 여부는 미확인입니다.",
    "delete": "설정상 삭제할 수 있습니다. 실제 삭제 여부는 미확인입니다.",
    "send": "발송 범위가 넓어질 수 있습니다.",
}
ACTIONS = {
    "owner": (
        "키 관리자",
        "발급 용도와 앱별 사용 범위를 확인하세요.",
        "소유자 목록과 해당 앱의 참조 대조",
    ),
    "snapshot": (
        "키 관리자",
        "최신 승인 기준과 실제 권한 설정을 제출하세요.",
        "앱·환경·작업별 설정 대조",
    ),
    "restrict": (
        "키 관리자",
        "승인 범위를 넘는 권한 조합을 제거하세요.",
        "갱신된 권한과 승인 목록 대조",
    ),
    "functional": (
        "앱 담당자",
        "수정한 설정으로 정상 기능을 확인하세요.",
        "해당 앱별로 승인된 작업의 성공 기록",
    ),
    "remove": (
        "앱 담당자",
        "서버 전용 값의 공개 경로를 제거하세요.",
        "새 빌드의 파일과 브라우저 전달 기록",
    ),
    "settings": (
        "앱 담당자",
        "서버 전용 값의 설정과 유입 경로를 확인하세요.",
        "이번 빌드와 브라우저 전달 기록",
    ),
    "inventory": (
        "배포 담당자",
        "목록 밖 파일의 배포 여부를 확인하세요.",
        "배포 파일 목록과 검사 기록 대조",
    ),
    "coverage": (
        "검사 담당자",
        "누락되거나 중복된 검사 기록을 확인하세요.",
        "같은 배포 대상의 일치하는 검사 기록",
    ),
    "abuse": (
        "사고 담당자",
        "악용된 키의 사용 중단과 영향 범위를 확인하세요.",
        "관련 사용·사고 기록과 조치 결과",
    ),
    "restricted": (
        "키 관리자",
        "교체한 키가 승인된 작업만 허용하는지 확인하세요.",
        "교체 후 권한과 승인 범위를 대조한 기록",
    ),
    "alert_received": (
        "운영 담당자",
        "이상 사용 모의 알림이 담당자에게 전달되는지 확인하세요.",
        "해당 사고의 알림 시험과 수신 기록",
    ),
    "identity": (
        "키 관리자",
        "과거 서버 전용 키와 현재 공개용 키의 참조 충돌을 해결하세요.",
        "발급 기록과 사고 기록의 참조 대조",
    ),
    "history": (
        "사고 담당자",
        "저장소 이력에 있는 값의 과거 공개 여부를 확인하세요.",
        "당시 배포 기록과 이번 빌드의 제거 근거",
    ),
}


def permissions(policy, bindings):
    """Only compare exact five-part grants. Describe them using a controlled vocabulary."""
    if not policy or policy.purpose == "unknown":
        return "unknown", []
    if policy.purpose == "server":
        return "server", []
    if not policy.comparable:
        return "unverified", []
    allowed = defaultdict(set)
    for app, env, api, operation, data in policy.allowed:
        allowed[app, env, api, data].add(operation)
    groups = defaultdict(int)
    for app, env, api, operation, data in policy.granted - policy.allowed:
        resource = (
            "공개 목록" if (api, data) == ("catalog", "public") else DATA.get(data, "자료 분류 미확인")
        )
        read_only = allowed[app, env, api, data] == {"read"}
        action = operation if operation in OPERATIONS else "other"
        groups[bindings.get((app, env), 0), resource, action, read_only] += 1
    excess = [
        dict(
            target=target or None,
            resource=resource,
            operation=action,
            read_only=read_only,
            count=count,
            effect=RISK.get(action, "작업의 범위와 영향을 담당자가 확인해야 합니다."),
        )
        for (target, resource, action, read_only), count in sorted(groups.items())
    ]
    return ("excess" if excess else "within"), excess


def impact(number, policy, bindings):
    state, excess = permissions(policy, bindings)
    return dict(
        number=number,
        mapped=policy is not None,
        identity_conflict=False,
        purpose=policy.purpose if policy else "unknown",
        usage=policy.usage if policy else "unknown",
        permissions=state,
        excess=excess,
        observations=[],
        incidents=[],
        actions=[],
    )


def link_cases(groups, owners, bindings, cases, followup):
    # The follow-up checker has validated the project, prior artifact, source and receipt.
    # Only an owner's server-key mapping can connect one of these cases to this review.
    assessed = {item.case: item for item in followup.incidents}
    for case in cases:
        item = assessed[case["case"]]
        owner = owners.get(case["ref"])
        if not owner or owner[1].purpose != "server" or not item.target or item.before["gaps"]:
            continue
        if item.exposure != "confirmed":
            continue
        number, policy = owner
        if number not in groups:
            groups[number] = impact(number, policy, bindings)
        groups[number]["incidents"].append(
            dict(
                case=item.case,
                target=item.target,
                build=item.before["build"],
                state=item.state,
                defense={key: item.checks[key] for key in DEFENSE},
                outstanding={name: result for name, result in item.checks.items() if result != "pass"},
            )
        )


def actions(group):
    rows = group["observations"]
    if group["permissions"] == "unknown":
        yield "owner"
    elif group["permissions"] == "server":
        if any(row["delivered"] for row in rows):
            yield "remove"
        if any(row["decision"] == "hold" and not row["history_only"] for row in rows):
            yield "settings"
        if (
            any(row["decision"] == "hold" and row["history_only"] for row in rows)
            and not group["incidents"]
        ):
            yield "history"
    else:
        if group["identity_conflict"]:
            yield "identity"
        if group["excess"]:
            yield "restrict"
            yield "functional"
        if group["permissions"] == "unverified" or any(row["binding_gap"] for row in rows):
            yield "snapshot"
    if any(row["unlisted"] for row in rows):
        yield "inventory"
    if any(row["incomplete"] for row in rows):
        yield "coverage"
    if group["usage"] == "confirmed_abuse":
        yield "abuse"


def analyze(scope, inputs, review, *, cases=(), followup=None):
    """Use only this review's owner index. Unmapped findings are local to one target."""
    targets, policies, _, _ = inputs
    owners = {ref: (n, policy) for n, (ref, policy) in enumerate(policies.items(), 1)}
    bindings = {(t.app, t.environment): t.number for t in targets}
    findings = {(f.target, f.number): f for f in review.findings}
    groups = {}
    for target, ref, observation in (
        (t, ref, item) for t in targets for ref, item in t.observations.items()
    ):
        number = observation.number
        policy = policies.get(ref)
        if number not in groups:
            groups[number] = impact(number, policy, bindings)
        check = scope.targets[target.number - 1]
        finding = findings[target.number, number]
        groups[number]["identity_conflict"] = finding.identity_conflict
        gap = bool(policy and policy.purpose == "public" and not all(policy.binding(target)))
        if gap and groups[number]["permissions"] == "within":
            groups[number]["permissions"] = "unverified"
        groups[number]["observations"].append(
            dict(
                target=target.number,
                app=check.app,
                environment=check.environment,
                build=check.build,
                locations=finding.locations,
                decision=finding.decision,
                delivered=observation.delivered,
                history_only=observation.history_only,
                unlisted=observation.unlisted,
                binding_gap=gap,
                incomplete=bool(check.gaps or target.gaps or not target.matched),
            )
        )
    if followup:
        link_cases(groups, owners, bindings, cases, followup)
    for group in groups.values():
        group["actions"] = [
            dict(role=ACTIONS[key][0], task=ACTIONS[key][1], verify=ACTIONS[key][2])
            for key in actions(group)
        ]
        for incident in group["incidents"]:
            for key in ("restricted", "alert_received"):
                if key in incident["outstanding"]:
                    role, task, verify = ACTIONS[key]
                    group["actions"].append(
                        dict(role=role, task=f"조치 {incident['case']}번 · {task}", verify=verify)
                    )
            missing = ", ".join(REMEDIES[key] for key in incident["outstanding"])
            if missing:
                task = "미완료 항목의 조치 결과와 증빙을 확인하세요."
            elif incident["state"] == "ready":
                task = "원본 증빙을 확인하고 종결 여부를 결정하세요."
            else:
                task = "배포 대조와 미종결 사유를 확인하세요."
            group["actions"].append(
                dict(
                    role="사고 담당자",
                    task=f"조치 {incident['case']}번 · {task}",
                    verify=missing or "배포 기록과 사고 조치 증빙",
                )
            )
        group["decision"] = min(
            (row["decision"] for row in group["observations"]), key=PRIORITY.index, default="history"
        )
    return sorted(groups.values(), key=lambda g: (PRIORITY.index(g["decision"]), g["number"]))


def title(group):
    n = len(group["observations"])
    label = f"키 {group['number']}번 · " + PURPOSE[group["purpose"]]
    if not group["mapped"]:
        return label + " · 소유자 연결 미확인"
    if n > 1:
        return label + f" · 앱·환경 {n}곳에서 같은 키 확인"
    return label


def details(group, *, include_actions=True):
    for row in group["observations"]:
        title = f"대상 {row['target']}번 {row['app']} · {row['environment']} · 빌드 {row['build']}"
        state = "배포 후보에서 확인" if row["delivered"] else "이번 배포 후보의 전달 여부 미확인"
        detail = f"{title} · {state} · " + ", ".join(row["locations"])
        if row["history_only"]:
            detail = f"{title} · 저장소 이력에서만 확인"
        if row["binding_gap"]:
            detail += " · 이 앱의 승인 또는 설정 확인 필요"
        if row["incomplete"]:
            detail += " · 검사 범위 미완료"
        yield "관찰", detail
    if group["permissions"] == "unverified":
        yield "권한", "최신 승인 범위와 설정을 대조할 자료가 부족합니다."
    elif group["permissions"] == "within" and all(
        row["decision"] == "allowed" for row in group["observations"]
    ):
        yield "권한", "제출된 설정이 승인 범위 안에 있습니다."
    names = {row["target"]: row["app"] for row in group["observations"]}
    for grant in group["excess"]:
        target = grant["target"]
        where = f"대상 {target}번" if target else "배포 목록 밖의 앱·환경"
        if target in names:
            where += " " + names[target]
        elif target:
            where += " (권한 설정만 확인)"
        approved = "읽기만 승인" if grant["read_only"] else "해당 조합 미승인"
        action = OPERATIONS.get(grant["operation"], "기타 작업")
        yield (
            "권한",
            f"{where} · {grant['resource']} · {approved} · {action} 권한 초과 {grant['count']}건",
        )
        yield "가능한 영향", f"{grant['resource']} · {grant['effect']}"
    if group["purpose"] == "server" and any(r["delivered"] for r in group["observations"]):
        yield (
            "영향",
            "서버 전용 값이 배포 후보에 포함됐습니다. 실제 공개 여부와 권한은 별도로 확인하세요.",
        )
    yield "사용 기록", USAGE[group["usage"]]
    for incident in group["incidents"]:
        text = f"조치 {incident['case']}번 · 대상 {incident['target']}번 · 빌드 {incident['build']}에서 과거 공개 확인"
        text += " · 종결 검토 가능" if incident["state"] == "ready" else " · 미종결"
        yield "사고 기록", text
        yield "수정 후 검증", describe_defense(incident["defense"])
    if include_actions:
        for item in group["actions"]:
            yield item["role"], item["task"] + " 확인할 근거 · " + item["verify"]


def lines(groups):
    for group in groups:
        yield title(group) + " · " + LABELS[group["decision"]]
        for label, text in details(group):
            yield f"  {label} · {text}"


def render(groups):
    if not groups:
        return ""
    tones = {"block": "urgent", "hold": "pending", "history": "muted", "allowed": "done"}
    cards = ["<h2>키별 영향과 조치</h2>"]
    for group in groups:
        state = group["decision"]
        rows = "".join(
            f"<div><dt>{escape(k)}</dt><dd>{escape(v)}</dd></div>" for k, v in details(group)
        )
        cards.append(
            f'<article class="impact {tones[state]}"><header><span>{escape(title(group))}</span>'
            f"<strong>{LABELS[state]}</strong></header><dl>{rows}</dl></article>"
        )
    return "".join(cards)
