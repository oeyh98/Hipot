"""Read only redacted CI observations and owner-supplied grant snapshots."""

from collections import Counter
from dataclasses import dataclass, field

from guard_gitleaks import attach_scans
from guard_inputs import choice, identifier, require
from guard_scope import ENVIRONMENTS, KINDS, binding_gaps

CHANGE = {
    "source": "프론트 소스",
    "module": "공용 모듈",
    "build_config": "빌드 설정",
    "public_env": "공개 환경변수",
    "history": "저장소 이력",
}
BROWSER = {
    "ssr": "서버 렌더링",
    "initial": "초기 데이터",
    "api": "API 응답",
    "storage": "브라우저 저장소",
    "cache": "캐시",
    "errors": "오류 보고",
    "analytics": "분석 이벤트",
}
SURFACES = {**CHANGE, **BROWSER}
PERMISSION = ("app", "environment", "api", "operation", "data")


@dataclass(frozen=True)
class Policy:
    purpose: str
    state: str
    allowed: frozenset
    granted: frozenset
    usage: str

    @property
    def comparable(self):
        return self.state == "current" and bool(self.allowed and self.granted)

    def binding(self, target):
        identity = target.app, target.environment
        return (
            any(row[:2] == identity for row in self.allowed),
            any(row[:2] == identity for row in self.granted),
        )


def permissions(rows, where):
    require(isinstance(rows, list), f"{where}에 권한 배열이 필요합니다.")
    result = set()
    for number, row in enumerate(rows, 1):
        location = f"{where} {number}번"
        require(
            isinstance(row, dict) and row.keys() == set(PERMISSION),
            f"{location}에 app, environment, api, operation, data가 필요합니다.",
        )
        choice(row["environment"], ENVIRONMENTS, f"{location} environment")
        result.add(tuple(identifier(row, name, location) for name in PERMISSION))
    return frozenset(result)


def read_policies(data):
    if data is None:
        return None, {}
    require(
        isinstance(data, dict) and data.keys() == {"project", "keys"} and isinstance(data["keys"], list),
        "key-policy.json의 project와 keys 배열을 확인하세요.",
    )
    project = identifier(data, "project", "key-policy.json")
    policies = {}
    for n, row in enumerate(data["keys"], 1):
        where = f"key-policy.json {n}번"
        require(
            isinstance(row, dict)
            and row.keys() <= {"ref", "purpose", "state", "allowed", "granted", "usage"},
            f"{where}에 알 수 없는 필드가 있습니다.",
        )
        ref = identifier(row, "ref", where)
        require(ref not in policies, f"{where}의 ref가 중복됐습니다.")
        policies[ref] = Policy(
            choice(row.get("purpose", "unknown"), ("public", "server", "unknown"), f"{where} purpose"),
            choice(row.get("state", "unknown"), ("current", "stale", "unknown"), f"{where} state"),
            permissions(row.get("allowed", []), f"{where} allowed"),
            permissions(row.get("granted", []), f"{where} granted"),
            choice(
                row.get("usage", "unknown"),
                ("public_read", "confirmed_abuse", "unknown"),
                f"{where} usage",
            ),
        )
    return project, policies


@dataclass
class Observation:
    locations: set = field(default_factory=set)
    number: int = 0
    delivered: bool = False
    history_only: bool = True
    unlisted: bool = False


@dataclass
class WebTarget:
    number: int
    app: str
    environment: str
    observations: dict = field(default_factory=dict)
    gaps: list = field(default_factory=list)
    matched: bool = False
    counts: dict = field(default_factory=dict)

    def record(self, refs, label, delivered, *, history=False, unlisted=False):
        for ref in refs:
            item = self.observations.setdefault(ref, Observation())
            item.locations.add(label)
            item.delivered |= delivered
            item.history_only &= history
            item.unlisted |= unlisted


def validate_refs(refs, where):
    require(isinstance(refs, list), f"{where}에 참조 번호 배열이 필요합니다.")
    for ref in refs:
        identifier({"ref": ref}, "ref", where)


def read_web(deployment, coverage, policy_data, scans=()):
    """Bind observations to the same release as the file coverage, even on partial runs."""
    project = (deployment or {}).get("project")
    owner_project, policies = read_policies(policy_data)
    if owner_project != project:
        policies = {}
    targets = []
    by_app = {}
    for n, row in enumerate((deployment or {}).get("targets", []), 1):
        target = WebTarget(n, row["app"], row["environment"])
        targets.append(target)
        kinds = {item["id"]: KINDS[item["kind"]] for item in row["files"]}
        by_app[target.app, target.environment] = (target, row, kinds)

    enabled = policy_data is not None
    for n, row in enumerate((coverage or {}).get("results", []), 1):
        where = f"coverage.json {n}번"
        web = row.get("web", {})
        require(
            isinstance(web, dict) and web.keys() <= SURFACES.keys(),
            f"{where}의 web 검사 분류를 확인하세요.",
        )
        enabled |= "web" in row
        for name, refs in web.items():
            validate_refs(refs, f"{where} web.{name}")
        for index, item in enumerate(row["files"], 1):
            if "refs" in item:
                enabled = True
                validate_refs(item["refs"], f"{where} 파일 {index}번 refs")

        binding = by_app.get((row["app"], row["environment"]))
        if binding is None:
            continue
        target, expected, kinds = binding
        if binding_gaps(expected, row, project == coverage["project"]):
            continue
        target.matched = True
        for name, label in SURFACES.items():
            if name not in web:
                target.gaps.append(f"{label} 미검사")
            else:
                target.counts[name] = len(set(web[name]))
                target.record(web[name], label, name in BROWSER, history=name == "history")
        missing = Counter()
        for item in row["files"]:
            kind = kinds.get(item["id"])
            if item["status"] != "checked":
                continue
            if kind is None:
                # An observed file outside the inventory is not proof of delivery.
                target.record(item.get("refs", []), "목록 외 파일", delivered=False, unlisted=True)
            elif "refs" not in item:
                missing[kind] += 1
            else:
                target.record(item["refs"], f"배포 파일({kind})", True)
        target.gaps.extend(f"{kind} 키 검사 미제출 {count}건" for kind, count in missing.items())
    if not enabled and not scans:
        return None
    gaps = []
    if policy_data is not None and owner_project != project:
        gaps.append("키 소유자 자료의 프로젝트 불일치")
    summaries = attach_scans(scans, project, by_app)
    # Only the owner index identifies a key across targets. Keep unowned aliases local.
    numbers = {ref: n for n, ref in enumerate(policies, 1)}
    next_number = len(numbers) + 1
    for target in targets:
        for ref, observation in target.observations.items():
            observation.number = numbers.get(ref, next_number)
            if ref not in numbers:
                next_number += 1
    return targets, policies, gaps, summaries
