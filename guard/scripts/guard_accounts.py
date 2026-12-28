"""Evaluate synthetic account lifecycle and both directions of tenant isolation."""

from collections import Counter
from guard_access import (
    CHANGE_FIELDS,
    FIELDS,
    MEASUREMENTS,
    RESPONSES,
    RESULTS as ACCESS_RESULTS,
    SESSION_FIELDS,
    classify_change,
    describe_change,
)
from guard_ci import JUNIT, RESULTS
from guard_evidence import STATUS, feature_review, read_policy, read_results, worst_status
from guard_inputs import choice, positive_number, require

TENANTS = ("A", "B")
ROLES = {"member": "회원", "admin": "관리자"}
READS = {"allowed": "허용", "denied": "차단", "error": "시험 오류", "skip": "미실시"}
STEPS = ("pass", "fail", "skip")
IDENTITY = {"subject": "주체", "tenant": "소속", "role": "역할"}
SLOTS = {(tenant, role) for tenant in TENANTS for role in ROLES}


def read_accounts(rows):
    require(isinstance(rows, list), "account-policy.json의 accounts 배열을 확인하세요.")
    accounts = {}
    slots = set()
    for index, row in enumerate(rows, 1):
        where = f"account-policy.json 계정 {index}번"
        require(
            isinstance(row, dict) and row.keys() == {"account", "tenant", "role", "setup"},
            f"{where}에 account, tenant, role, setup이 필요합니다.",
        )
        positive_number(row["account"], f"{where} account")
        role = choice(row["role"], ROLES, f"{where} role")
        tenant = choice(row["tenant"], TENANTS, f"{where} tenant")
        choice(row["setup"], ("signup", "existing"), f"{where} setup")
        require(
            role != "admin" or row["setup"] == "existing",
            f"{where} 관리자는 기존 테스트 계정으로 지정하세요.",
        )
        require(
            row["account"] not in accounts and (tenant, role) not in slots,
            f"{where} 계정 번호 또는 소속·역할이 중복됐습니다.",
        )
        accounts[row["account"]] = row
        slots.add((tenant, role))
    return accounts


def read_permissions(policy):
    if not policy or "permissions" not in policy:
        return {}
    rules = policy["permissions"]
    require(
        isinstance(rules, dict) and bool(rules) and rules.keys() <= {"invite", "write"},
        "account-policy.json permissions에 invite 또는 write의 허용 역할을 지정하세요.",
    )
    for name, roles in rules.items():
        require(
            isinstance(roles, list)
            and all(isinstance(role, str) and role in ROLES for role in roles)
            and 0 < len(roles) == len(set(roles)),
            f"account-policy.json permissions.{name}에 중복 없이 허용 역할을 지정하세요.",
        )
    return rules


def expected_access(rules, tenant, role):
    expected = {}
    if "invite" in rules:
        expected["invite"] = "allowed" if role in rules["invite"] else "denied"
    if "write" in rules:
        for owner in TENANTS:
            allow = tenant == owner and role in rules["write"]
            expected["write_" + owner] = "allowed" if allow else "denied"
    if rules:
        expected.update(after_logout="denied", after_revoke="denied")
    return expected


def read_sessions(rows, where):
    require(isinstance(rows, list), f"{where} sessions 배열을 확인하세요.")
    sessions = {}
    for index, row in enumerate(rows, 1):
        location = f"{where} 세션 기록 {index}번"
        require(
            isinstance(row, dict)
            and row.keys()
            <= {"account", "subject", "signup", "login", "tenant", "role", "reads", "access"},
            f"{location}에 알 수 없는 필드가 있습니다.",
        )
        positive_number(row.get("account"), f"{location} account")
        require(row["account"] not in sessions, f"{location} 계정 번호가 중복됐습니다.")
        if "subject" in row:
            positive_number(row["subject"], f"{location} subject")
        for field, options in (
            ("signup", STEPS),
            ("login", STEPS),
            ("tenant", TENANTS),
            ("role", ROLES),
        ):
            if field in row:
                choice(row[field], options, f"{location} {field}")
        reads = row.get("reads", {})
        require(
            isinstance(reads, dict) and reads.keys() <= set(TENANTS), f"{location} reads를 확인하세요."
        )
        for value in reads.values():
            choice(value, READS, f"{location} reads")
        access = row.get("access", {})
        require(
            isinstance(access, dict) and access.keys() <= FIELDS.keys(),
            f"{location} access를 확인하세요.",
        )
        for field, value in access.items():
            if field in CHANGE_FIELDS and isinstance(value, dict):
                label = f"{location} access.{field}"
                require(value.keys() == set(MEASUREMENTS), f"{label}의 응답과 두 건수를 확인하세요.")
                choice(value["response"], RESPONSES, f"{label} response")
                created, matched = value["created"], value["matched"]
                require(
                    type(created) is int
                    and type(matched) is int
                    and 0 <= matched <= created <= 999999999,
                    f"{label}의 생성 건수와 기대 대상 일치 건수를 확인하세요.",
                )
                continue
            choice(
                value,
                READS if field in SESSION_FIELDS else ACCESS_RESULTS,
                f"{location} access.{field}",
            )
        sessions[row["account"]] = row
    return sessions


def compare_access(expected, actual, own_read):
    """A session denial needs a successful control read. Preserve confirmed violations."""
    access = {}
    for field, target in expected.items():
        value = actual.get(field)
        measurement = value if isinstance(value, dict) else None
        if measurement is not None:
            value = classify_change(measurement)
        if value not in ("allowed", "denied", "unexpected"):
            status = "missing"
        elif field in SESSION_FIELDS and value == "denied" and own_read != "allowed":
            status = "missing"
        elif value == target:
            status = "verified"
        else:
            status = "restore" if value == "denied" else "fix"
        access[field] = dict(expected=target, observed=value, status=status)
        if measurement is not None:
            access[field]["measurement"] = measurement
        if field == "invite" and status == "fix":
            access[field].update(invitee_signup="unknown", access_granted="unknown")
    return access


def access_action(check):
    if check["status"] == "restore":
        return "정상 동작을 복구하세요."
    measurement = check.get("measurement")
    if not measurement:
        return "보호 조치를 수정하세요."
    if check["expected"] == "denied" or measurement["response"] == "rejected":
        return "저장 전에 권한을 확인하고 거절 시 생성 건수가 0건인지 재검증하세요."
    if measurement["created"] > 1:
        return "중복 저장을 막고 승인한 대상에 한 건만 생성되는지 확인하세요."
    if measurement["matched"] != measurement["created"]:
        return "저장 대상과 소속을 확인하고 승인한 대상에만 생성되도록 수정하세요."
    return "응답을 판별하지 못한 요청에서 저장된 경위를 확인하세요."


def compare_accounts(accounts, sessions, junit=None, permissions=None):
    """A login or signup failure cannot count as evidence of an access denial."""
    subjects = Counter(
        row["subject"]
        for account, row in sessions.items()
        if "subject" in row and (junit or {}).get(account) not in ("skipped", "error")
    )
    details, actions, outcomes, comparisons = [], [], [], []
    if len(accounts) != len(SLOTS):
        outcomes.append("missing")
        details.append("A·B 고객사 각각 회원과 관리자가 필요합니다.")
    if sessions.keys() - accounts.keys():
        outcomes.append("conflict")
        details.append("승인 목록에 없는 계정 기록이 있습니다.")
    authentication = outcomes.copy()
    isolation = outcomes.copy()
    covered = 0
    required = sum(len(expected_access(permissions or {}, *slot)) for slot in SLOTS)
    for account, expected in accounts.items():
        tenant, role = expected["tenant"], expected["role"]
        other = "B" if tenant == "A" else "A"
        observed = sessions.get(account, {})
        signup = expected["setup"] == "signup"
        parts = [f"{tenant}사 {ROLES[role]} · 계정 {account}번"]
        outcome = (junit or {}).get(account)
        if outcome:
            parts.append("JUnit " + RESULTS[outcome])
        if outcome in ("skipped", "error"):
            # A broken or skipped test cannot prove either an allowed or a denied read.
            observed = {}
        problems = []
        if signup:
            parts.append("가입 " + STATUS[observed.get("signup", "missing")])
        elif "signup" in observed:
            problems.append("conflict")
            parts.append("기존 계정에 가입 결과 제출")
        parts.append("로그인 " + STATUS[observed.get("login", "missing")])
        steps = ("signup", "login") if signup else ("login",)
        if any(observed.get(step) == "fail" for step in steps):
            problems.append("restore")
            actions.append("테스트 회원 가입과 정상 로그인을 복구한 후 소속별 조회를 다시 확인하세요.")
        elif any(observed.get(step) != "pass" for step in steps):
            problems.append("missing")
        if not problems:
            missing = [label for key, label in IDENTITY.items() if key not in observed]
            if missing:
                problems.append("missing")
                parts.append(f"로그인 {'·'.join(missing)} 미확인")
            if "subject" in observed and subjects[observed["subject"]] > 1:
                problems.append("conflict")
                parts.append("다른 계정과 동일한 로그인 주체")
            if any(key in observed and observed[key] != expected[key] for key in ("tenant", "role")):
                problems.append("fix")
                parts.append("로그인 소속·역할 불일치")
                actions.append(
                    "가입 및 로그인 후 실제 소속과 역할이 승인된 계정과 일치하도록 수정하세요."
                )
        reads = observed.get("reads", {})
        eligible = not problems
        auth = worst_status(problems) if problems else "verified"
        access = {}
        session_status = [auth]
        access_status = []
        if not eligible:
            parts.append("조회 결과 판정 제외")
        else:
            for owner in (tenant, other):
                read = reads.get(owner)
                parts.append(f"{owner}사 견적서 " + READS.get(read, "미제출"))
                if read not in ("allowed", "denied"):
                    problems.append("missing")
                elif owner == other and read == "allowed":
                    problems.append("fix")
                    actions.append(f"{tenant}사 {ROLES[role]}의 {other}사 견적서 접근을 차단하세요.")
                elif owner == tenant and read == "denied":
                    problems.append("restore")
                    actions.append(f"{tenant}사 {ROLES[role]}의 소속 견적서 조회를 복구하세요.")
            expected_fields = expected_access(permissions or {}, tenant, role)
            actual = observed.get("access", {})
            if actual.keys() - expected_fields.keys():
                access_status.append("conflict")
                parts.append("승인 기준에 없는 권한 검사 기록")
            access = compare_access(expected_fields, actual, reads.get(tenant))
            for field, check in access.items():
                value, target, status = check["observed"], check["expected"], check["status"]
                label = FIELDS[field]
                detail = f"{label} {ACCESS_RESULTS.get(value, '미제출')}"
                parts.append(detail if status == "verified" else f"{detail} (기대 {READS[target]})")
                if "measurement" in check:
                    parts.append(describe_change(check["measurement"]))
                elif value == "unexpected":
                    parts.append("응답과 생성 건수 미확인")
                if field == "invite" and status == "fix":
                    parts.append("이 초대를 통한 가입·접근 권한 부여 여부 미확인")
                if status == "missing" and value == "denied":
                    parts.append("정상 조회 대조 필요")
                elif status in ("restore", "fix"):
                    actions.append(f"{tenant}사 {ROLES[role]} · {label} · {access_action(check)}")
                covered += status != "missing"
                (session_status if field in SESSION_FIELDS else access_status).append(status)
        auth_result = worst_status(session_status)
        role_result = worst_status([*problems, *access_status, "verified"]) if eligible else "missing"
        result = worst_status([auth_result, role_result]) if eligible else auth
        if outcome == "failure" and result not in ("fix", "restore"):
            auth = auth_result = role_result = result = "conflict"
            parts.append("JUnit 실패 원인과 관찰 기록 대조 필요")
        authentication.append(auth_result)
        isolation.append(role_result)
        outcomes.append(result)
        details.append(" · ".join(parts))
        comparisons.append(
            {
                "account": account,
                **({"junit": outcome} if junit is not None else {}),
                "tenant": tenant,
                "role": role,
                "setup": expected["setup"],
                "signup": observed.get("signup"),
                "login": observed.get("login"),
                "assessed": eligible,
                "authentication": auth,
                "reads": reads if eligible else {},
                **({"access": access} if permissions else {}),
                "status": result,
            }
        )
    areas = {"authentication": worst_status(authentication), "isolation": worst_status(isolation)}
    if required:
        details.insert(0, f"추가 권한·세션 검사 · 판정 가능 {covered}/{required}건")
    pairs = {}
    if permissions and permissions.get("invite") == ["admin"]:
        for tenant in TENANTS:
            roles = {
                row["role"]
                for row in comparisons
                if row["tenant"] == tenant
                and row["status"] != "conflict"
                and row["access"].get("invite", {}).get("status") == "verified"
            }
            pairs[tenant] = roles == ROLES.keys()
            if not pairs[tenant]:
                actions.append(
                    f"{tenant}사 · 같은 실행에서 회원 초대 차단과 관리자 정상 초대 1건을 함께 재검증하세요."
                )
    return {
        **({"invite_pair_verified": pairs} if pairs else {}),
        **({"access_coverage": dict(checked=covered, required=required)} if required else {}),
        "details": details,
        "actions": actions,
        "accounts": comparisons,
        "areas": areas,
    }, worst_status(outcomes)


def assess_accounts(policy, data, deployment, junit=None):
    if policy is None and data is None:
        return None
    read_policy(policy, "account-policy.json", {"accounts", "permissions"})
    permissions = read_permissions(policy)
    accounts = read_accounts((policy or {}).get("accounts", []))
    filename = JUNIT if junit is not None else "account-checks.json"
    project, rows = read_results(data, filename, {}, {"sessions"})

    def evaluate(row, number):
        sessions = read_sessions(row.get("sessions", []), f"{filename} {number}번")
        record, status = compare_accounts(accounts, sessions, junit, permissions)
        if junit is not None:
            record["format"] = "junit"
            record["details"].insert(0, f"{JUNIT} · 계정 시험 {len(junit)}건")
        return record, status

    review = feature_review(
        policy,
        project,
        rows,
        deployment,
        "account-policy.json",
        evaluate,
        title="회원·관리자 권한과 세션 회수" if permissions else "회원·관리자 고객사 격리",
        rule="tenant.account.access" if permissions else "tenant.account.read",
        question="소속과 역할에 맞는 조회·작업만 허용하며 로그아웃·계정 회수 후 접근이 막히는가?"
        if permissions
        else "가입하거나 로그인한 회원과 고객사 관리자가 자기 회사의 견적서만 조회할 수 있는가?",
    )
    if policy and not rows:
        # A setup checklist is useful before the test run. Never synthesize evidence.
        slots = {(a["tenant"], a["role"]): a for a in accounts.values()}
        for tenant in TENANTS:
            for role, label in ROLES.items():
                prefix = f"계정 준비 · {tenant}사 {label}"
                account = slots.get((tenant, role))
                if account is None:
                    review.actions.append(f"{prefix} · 미지정")
                else:
                    setup = (
                        "신규 가입 후 로그인" if account["setup"] == "signup" else "기존 계정 로그인"
                    )
                    review.actions.append(f"{prefix} · 계정 {account['account']}번 · {setup}")
                    for name, result in expected_access(permissions, tenant, role).items():
                        review.actions.append(f"{prefix} · {FIELDS[name]} · 기대 {READS[result]}")
    return review


def account_lab():
    """Exercise a toy, in-memory registration and session model. No real account I/O."""
    accounts = {}
    directory = {}
    slots = ((tenant, role) for tenant in TENANTS for role in ROLES)
    for number, (tenant, role) in enumerate(slots, 1):
        accounts[number] = {
            "tenant": tenant,
            "role": role,
            "setup": "signup" if role == "member" else "existing",
        }
        if role == "admin":
            directory[number] = (tenant, "admin")

    def register(number, tenant):
        if number in directory:
            return "fail"
        directory[number] = (tenant, "member")
        return "pass"

    def login(number):
        tenant, role = directory[number]
        return {"subject": number, "login": "pass", "tenant": tenant, "role": role}

    sessions = {}
    for number, account in accounts.items():
        if account["setup"] == "signup":
            result = register(number, account["tenant"])
            session = dict(login(number), signup=result)
        else:
            session = login(number)
        session["reads"] = {
            owner: "allowed" if owner == session["tenant"] else "denied" for owner in TENANTS
        }
        sessions[number] = session
    permissions = {"invite": ["admin"], "write": ["member", "admin"]}
    for session in sessions.values():
        session["access"] = {
            "invite": "allowed" if session["role"] == "admin" else "denied",
            "write_A": session["reads"]["A"],
            "write_B": session["reads"]["B"],
            "after_logout": "denied",
            "after_revoke": "denied",
        }
    summary, _ = compare_accounts(accounts, sessions, permissions=permissions)
    print("\n[가상 가입·로그인 실습] 신규 회원 2명 · 기존 고객사 관리자 2명")
    print(*summary["details"], sep="\n")
    print("\n[가상 권한 회귀 사례] 회원 초대 허용 · 관리자 계정 회수 후 접근")
    sessions[1]["access"]["invite"] = "allowed"
    sessions[4]["access"]["after_revoke"] = "allowed"
    changed, _ = compare_accounts(accounts, sessions, permissions=permissions)
    print(*changed["actions"], sep="\n")
