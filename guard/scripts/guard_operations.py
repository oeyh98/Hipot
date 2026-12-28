"""Compare approved release controls with redacted PDF service test records."""

from dataclasses import dataclass, field

from guard_evidence import OUTCOMES, STATUS, feature_review, read_policy, read_results, worst_status
from guard_followup import validate_receipt
from guard_inputs import choice, identifier, positive_number, require
from guard_scope import ENVIRONMENTS

AREAS = {
    "deployment": "08 배포 환경",
    "supply": "09 공급망",
    "limits": "10 자원·비용",
    "detection": "12 탐지·대응",
}
CHECKS = {
    "healthy": ("deployment", "배포 후 정상 동작"),
    "inventory": ("supply", "배포 구성 목록 완전성"),
    "normal_job": ("limits", "정상 PDF 발급"),
    "user_limit": ("limits", "사용자 초과 차단"),
    "tenant_limit": ("limits", "고객사 초과 차단"),
    "concurrency": ("limits", "동시 실행 제한"),
    "budget_alert": ("limits", "예산 경보 수신"),
    "fail_closed": ("detection", "권한 확인 오류 시 접근 차단"),
    "role_audit": ("detection", "권한 변경 기록"),
    "export_audit": ("detection", "대량 내보내기 기록"),
    "redaction": ("detection", "로그 민감값 제거"),
}
LIMITS = {
    "user_per_hour": "사용자 시간당 발급 한도",
    "tenant_per_hour": "고객사 시간당 발급 한도",
    "concurrent": "동시 작업 한도",
    "monthly_krw": "월 예산 경보 기준",
}
VISIBILITY = ("private", "authenticated", "public")
KINDS = {"package": "패키지", "image": "이미지", "action": "빌드 작업"}
COMMON = {"grants", "visibility", "components", "limits", "drill"}
STEPS = ("pass", "fail", "skip")


@dataclass
class Area:
    name: str
    notes: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    actions: list = field(default_factory=list)

    def issue(self, status, detail, action=None):
        self.problems.append(status)
        self.notes.append(detail)
        if action:
            self.actions.append(f"{self.name} · {action}")

    def check(self, label, value, *, normal=False):
        if value == "pass":
            return
        if value == "fail":
            self.issue(
                "restore" if normal else "fix",
                f"{label} 실패",
                f"‘{label}’ 기능을 복구하세요."
                if normal
                else f"‘{label}’ 조건을 수정하고 재확인하세요.",
            )
        else:
            self.issue("missing", f"{label} {STATUS[value or 'missing']}")

    @property
    def status(self):
        return worst_status(self.problems) if self.problems else "verified"


def read_settings(row, where, *, approved):
    if "visibility" in row:
        choice(row["visibility"], VISIBILITY, f"{where} visibility")
    grants = set()
    if "grants" in row:
        require(isinstance(row["grants"], list), f"{where} grants 배열을 확인하세요.")
        for grant in row["grants"]:
            require(
                isinstance(grant, dict) and grant.keys() == {"actor", "environment", "operation"},
                f"{where} 권한에 actor, environment, operation이 필요합니다.",
            )
            key = (
                identifier(grant, "actor", where),
                choice(grant["environment"], ENVIRONMENTS, f"{where} 권한 환경"),
                identifier(grant, "operation", where),
            )
            require(key not in grants, f"{where} 권한 조합이 중복됐습니다.")
            grants.add(key)
    components = {}
    entries = row.get("components", [])
    require(isinstance(entries, list), f"{where} components 배열을 확인하세요.")
    for item in entries:
        fields = {"id", "kind", "version"}
        require(
            isinstance(item, dict) and item.keys() <= (fields if approved else fields | {"patch"}),
            f"{where} 구성요소 필드를 확인하세요.",
        )
        positive_number(item.get("id"), f"{where} 구성요소 id")
        choice(item.get("kind"), KINDS, f"{where} kind")
        identifier(item, "version", where)
        if "patch" in item:
            choice(item["patch"], STEPS, f"{where} patch")
        require(item["id"] not in components, f"{where} 구성요소 번호가 중복됐습니다.")
        components[item["id"]] = item
    limits = row.get("limits", {})
    require(isinstance(limits, dict) and limits.keys() <= LIMITS.keys(), f"{where} limits를 확인하세요.")
    for key, value in limits.items():
        if approved or value != "unlimited":
            positive_number(value, f"{where} {key}")
    drill = row.get("drill", {})
    keys = {"id", "max_seconds"} if approved else {"id", "received", "seconds", "followup"}
    require(isinstance(drill, dict) and drill.keys() <= keys, f"{where} drill을 확인하세요.")
    for key, value in drill.items():
        if key in ("received", "followup"):
            choice(value, STEPS, f"{where} {key}")
        elif key == "seconds":
            require(type(value) is int and 0 <= value <= 999999999, f"{where} 수신 시간을 확인하세요.")
        else:
            positive_number(value, f"{where} {key}")
    return grants, components


def compare_release(area, policy, row, allowed, observed, related):
    receipt = row.get("receipt", {})
    required = {"source", "evidence", "build", "artifact"}
    if not required <= receipt.keys() or not policy.get("deploy_source"):
        area.issue("missing", "배포 출처·기록 번호·빌드·산출물 미확인")
    elif receipt["source"] != policy["deploy_source"]:
        area.issue("unverified", "배포 출처 불일치", "승인한 배포 출처의 기록을 확인하세요.")
    elif any(receipt[key] != row.get(key) for key in ("build", "artifact")):
        area.issue("retest", "검사본과 배포본 불일치")
    else:
        area.notes.append("배포본 일치")
    if len(related) > 1 or any(
        item.get(key) != receipt.get(key) for item in related for key in required
    ):
        area.issue("conflict", "rollout.json의 동일 대상 배포 기록과 충돌")
    if "visibility" not in policy or "visibility" not in row:
        area.issue("missing", "공개 범위 미확인")
    elif VISIBILITY.index(row["visibility"]) > VISIBILITY.index(policy["visibility"]):
        area.issue("fix", "공개 범위 초과", "공개 범위를 승인 수준으로 제한하세요.")
    else:
        area.notes.append("공개 범위 승인 이내")
    if "grants" not in policy or "grants" not in row:
        area.issue("missing", "실행 주체별 권한 목록 미확인")
    elif observed - allowed:
        area.issue(
            "fix",
            f"미승인 권한 {len(observed - allowed)}건",
            "실행 주체·환경·작업별 미승인 권한을 회수하세요.",
        )
    else:
        area.notes.append(f"부여 권한 {len(observed)}건 승인 범위 내")


def compare_components(area, expected, observed):
    if not expected or not observed:
        area.issue("missing", "승인 또는 배포 구성 목록 미확인")
    if expected:
        missing = expected.keys() - observed.keys()
        if missing:
            area.issue("missing", f"승인 구성요소 {len(missing)}건 기록 누락")
        extra = observed.keys() - expected.keys()
        if extra:
            area.issue(
                "fix", f"미승인 구성요소 {len(extra)}건", "배포 구성 목록을 승인 목록과 대조하세요."
            )
    drift = []
    for number, item in observed.items():
        name = f"{KINDS[item['kind']]} {number}번"
        if number in expected and any(item[key] != expected[number][key] for key in ("kind", "version")):
            drift.append(name)
        area.check(f"{name} 보안 패치", item.get("patch"))
    if drift:
        area.issue(
            "fix", f"{', '.join(drift)} 종류·버전 불일치", "승인한 구성요소와 배포 버전을 일치시키세요."
        )
    patched = sum(item.get("patch") == "pass" for item in observed.values())
    area.notes.append(f"승인 {len(expected)}건 · 제출 {len(observed)}건 · 패치 확인 {patched}건")


def compare_limits(area, expected, observed):
    within = 0
    for key, label in LIMITS.items():
        if key not in expected or key not in observed:
            area.issue("missing", f"{label} 미확인")
        elif observed[key] == "unlimited" or observed[key] > expected[key]:
            area.issue("fix", f"{label} 초과", f"‘{label}’ 설정을 승인 상한 이내로 조정하세요.")
        else:
            within += 1
    area.notes.append(f"승인 상한 이내 {within}/{len(LIMITS)}개")


def compare_drill(area, expected, observed):
    if not expected.get("id") or not observed.get("id"):
        area.issue("missing", "알림 시험 번호 미확인")
    elif expected["id"] != observed["id"]:
        area.issue("conflict", "승인한 알림 시험과 번호 불일치")
    else:
        area.check("담당자 알림 수신", observed.get("received"))
        if observed.get("received") == "pass":
            if "max_seconds" not in expected or "seconds" not in observed:
                area.issue("missing", "알림 수신 시간 또는 기준 미확인")
            elif observed["seconds"] > expected["max_seconds"]:
                area.issue(
                    "fix", "알림 수신 기한 초과", "담당자에게 기한 내 전달되도록 알림 경로를 확인하세요."
                )
            else:
                area.notes.append("담당자 기한 내 수신")
        elif "seconds" in observed:
            area.issue("conflict", "수신 여부와 소요 시간 충돌")
        if observed.get("followup") == "pass":
            area.notes.append("담당자 후속 조치 확인")
        else:
            area.check("담당자 후속 조치", observed.get("followup"))


def assess_operations(policy, data, deployment, rollout):
    if policy is None and data is None:
        return None
    filename = "operations-policy.json"
    read_policy(policy, filename, COMMON | {"deploy_source"})
    approved = policy or {}
    if "deploy_source" in approved:
        identifier(approved, "deploy_source", filename)
    allowed, components = read_settings(approved, filename, approved=True)
    project, rows = read_results(data, "operations-checks.json", CHECKS, COMMON | {"receipt"})

    # Both optional web documents have already passed structural validation.
    def same_target(item):
        return all(item[key] == approved.get(key) for key in ("app", "environment"))

    related = [item for item in (rollout or {}).get("results", []) if same_target(item)]
    targets = [item for item in (deployment or {}).get("targets", []) if same_target(item)]

    def evaluate(row, number):
        where = f"operations-checks.json {number}번"
        observed, installed = read_settings(row, where, approved=False)
        validate_receipt(row.get("receipt", {}), f"{where} receipt")
        sections = {key: Area(name) for key, name in AREAS.items()}
        release = sections["deployment"]
        compare_release(release, approved, row, allowed, observed, related)
        if related and rollout["project"] != approved.get("project"):
            release.issue("conflict", "rollout.json 프로젝트 불일치")
        if any(
            t.get("deploy_source", approved.get("deploy_source")) != approved.get("deploy_source")
            for t in targets
        ):
            release.issue("conflict", "배포 목록의 승인 출처와 충돌")
        compare_components(sections["supply"], components, installed)
        compare_limits(sections["limits"], approved.get("limits", {}), row.get("limits", {}))
        compare_drill(sections["detection"], approved.get("drill", {}), row.get("drill", {}))
        checks = row.get("checks", {})
        for key, (section, label) in CHECKS.items():
            sections[section].check(label, checks.get(key), normal=key in ("healthy", "normal_job"))
        statuses = {key: section.status for key, section in sections.items()}
        details = [
            " · ".join([area.name, OUTCOMES[area.status], *area.notes]) for area in sections.values()
        ]
        return {
            "areas": statuses,
            "details": details,
            "checks": checks,
            "actions": [action for area in sections.values() for action in area.actions],
        }, worst_status(statuses.values())

    return feature_review(
        policy,
        project,
        rows,
        deployment,
        filename,
        evaluate,
        title="견적서 PDF 운영 점검",
        rule="quote.pdf.operations",
        question="승인한 구성으로 PDF를 배포하고 사용량을 제한하며 보안 이벤트를 담당자에게 전달하는가?",
    )
