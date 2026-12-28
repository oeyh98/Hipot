"""Evaluate synthetic account lifecycle and both directions of tenant isolation."""

from collections import Counter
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


def read_sessions(rows, where):
    require(isinstance(rows, list), f"{where} sessions 배열을 확인하세요.")
    sessions = {}
    for index, row in enumerate(rows, 1):
        location = f"{where} 세션 기록 {index}번"
        require(
            isinstance(row, dict)
            and row.keys() <= {"account", "subject", "signup", "login", "tenant", "role", "reads"},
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
        sessions[row["account"]] = row
    return sessions


def compare_accounts(accounts, sessions, junit=None):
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
        result = worst_status(problems) if problems else "verified"
        if outcome == "failure" and result not in ("fix", "restore"):
            auth = result = "conflict"
            parts.append("JUnit 실패 원인과 관찰 기록 대조 필요")
        authentication.append(auth)
        isolation.append(result if eligible else "missing")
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
                "status": result,
            }
        )
    areas = {"authentication": worst_status(authentication), "isolation": worst_status(isolation)}
    return {
        "details": details,
        "actions": actions,
        "accounts": comparisons,
        "areas": areas,
    }, worst_status(outcomes)


def assess_accounts(policy, data, deployment, junit=None):
    if policy is None and data is None:
        return None
    read_policy(policy, "account-policy.json", {"accounts"})
    accounts = read_accounts((policy or {}).get("accounts", []))
    filename = JUNIT if junit is not None else "account-checks.json"
    project, rows = read_results(data, filename, {}, {"sessions"})

    def evaluate(row, number):
        sessions = read_sessions(row.get("sessions", []), f"{filename} {number}번")
        record, status = compare_accounts(accounts, sessions, junit)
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
        title="회원·관리자 고객사 격리",
        rule="tenant.account.read",
        question="가입하거나 로그인한 회원과 고객사 관리자가 자기 회사의 견적서만 조회할 수 있는가?",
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
                    setup = "신규 가입 후 로그인" if account["setup"] == "signup" else "기존 계정 로그인"
                    review.actions.append(f"{prefix} · 계정 {account['account']}번 · {setup}")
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
    summary, _ = compare_accounts(accounts, sessions)
    print("\n[가상 가입·로그인 실습] 신규 회원 2명 · 기존 고객사 관리자 2명")
    print(*summary["details"], sep="\n")
