"""Join independent app profiles to the approved web deployment, never by folder order."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import re
from typing import Optional

from guard_accounts import assess_accounts
from guard_admin import assess_admin
from guard_ai import assess_ai
from guard_alerts import assess_alerts
from guard_ci import JUNIT, read_junit
from guard_documents import assess_documents
from guard_downloads import assess_downloads
from guard_exports import assess_exports
from guard_inputs import load, require
from guard_operations import assess_operations
from guard_revocation import assess_revocation
from guard_sessions import assess_sessions
from guard_project import FILENAME, LABELS, ProjectPlan, plan_project, read_inventory
from guard_sharing import assess_sharing
from guard_suspension import assess_suspension
from guard_volume import assess_volume

NAMES = (
    "account",
    "document",
    "sharing",
    "operations",
    "ai",
    "alerts",
    "revocation",
    "sessions",
    "admin",
    "exports",
    "volume",
    "downloads",
    "suspension",
)
APP_FILES = {FILENAME, JUNIT} | {
    f"{name}-{kind}.json" for name in NAMES for kind in ("policy", "checks")
}
STATES = {
    "block": "배포 차단",
    "action": "조치 필요",
    "conflict": "대상 확인",
    "missing": "기능 목록 누락",
    "review": "확인 필요",
    "covered": "대표 검사 충족",
}
WEB = {"block": "키 차단", "hold": "키 보류", "clear": "키 기준 충족", "missing": "키 미검사"}


def assess_feature(name, policy, checks, deployment, rollout, junit):
    if name == "account":
        return assess_accounts(policy, checks, deployment, junit)
    if name == "operations":
        return assess_operations(policy, checks, deployment, rollout)
    check = {
        "document": assess_documents,
        "sharing": assess_sharing,
        "ai": assess_ai,
        "alerts": assess_alerts,
        "revocation": assess_revocation,
        "sessions": assess_sessions,
        "admin": assess_admin,
        "exports": assess_exports,
        "volume": assess_volume,
        "downloads": assess_downloads,
        "suspension": assess_suspension,
    }[name]
    return check(policy, checks, deployment)


def review_features(
    directory, inventory, deployment, coverage, rollout, key_decision, tracker, *, junit_stream=None
):
    policies = {name: load(directory / f"{name}-policy.json") for name in NAMES}
    checks = {name: load(directory / f"{name}-checks.json") for name in policies}
    xml, junit = read_junit(directory, junit_stream)
    if xml is not None:
        require(checks["account"] is None, f"{JUNIT}과 account-checks.json 중 하나만 제출하세요.")
        checks["account"] = xml
    reports = {
        name: assess_feature(name, policies[name], checks[name], deployment, rollout, junit)
        for name in NAMES
    }
    for key in ("project", "app", "environment", "build", "artifact"):
        targets = {policy[key] for policy in policies.values() if policy and key in policy}
        require(len(targets) <= 1, f"기능별 승인 기준의 {key} 불일치. 대상별로 폴더를 분리하세요.")
        if inventory and targets:
            require(
                inventory[key] in targets,
                f"project-scope.json과 승인 기준의 {key} 불일치. 대상별로 폴더를 분리하세요.",
            )
    plan = plan_project(inventory, policies, checks, reports, deployment, coverage, key_decision)
    tracker.features(inventory, policies, checks, reports)
    return plan, reports


@dataclass
class AppReview:
    number: int
    app: str
    environment: str
    build: Optional[int]
    web: str
    status: str = "review"
    folder: Optional[int] = None
    project: Optional[ProjectPlan] = None
    reports: dict = field(default_factory=dict)
    gaps: list = field(default_factory=list)

    def title(self):
        return f"대상 {self.number}번 {self.app} · {self.environment} · 빌드 {self.build or '미확인'}"

    def highlights(self):
        lines = [*self.gaps]
        if self.web == "block":
            lines.insert(0, "공개 경로에서 서버 전용 값을 제거하고 새 빌드를 검사하세요.")
        elif self.web != "clear":
            lines.append("이 앱의 파일·브라우저 키 검사와 승인 범위를 확인하세요.")
        if self.project:
            lines.extend(self.project.actions)
            for status in (
                "fix",
                "restore",
                "conflict",
                "pending",
                "planned",
                "missing",
                "unknown",
                "manual",
            ):
                numbers = [key for key, area in self.project.areas.items() if area.status == status]
                if numbers:
                    lines.append(f"{LABELS[status]} · {', '.join(numbers)}번")
        return lines

    def records(self):
        return [line for report in self.reports.values() for line in report.summary()]


@dataclass
class AppsReview:
    status: str
    targets: list
    matched: int
    checked: int
    counts: dict
    gaps: list

    def overview(self):
        total = len(self.targets)
        counts = self.counts
        return [
            f"앱·환경 {total}개 · 기능 목록 연결 {self.matched}/{total} · 웹 파일 확인 {self.checked}/{total}",
            f"차단 {counts['block']} · 조치 {counts['action']} · 확인 필요 {total - counts['block'] - counts['action'] - counts['covered']} · 대표 검사 충족 {counts['covered']}",
            *self.gaps,
        ]

    def lines(self):
        for item in self.targets:
            yield f"{item.title()} · {STATES[item.status]} · {WEB[item.web]}"
            if item.folder:
                yield f"기능 목록 apps/{item.folder}"
            yield from item.highlights()
        for item in self.targets:
            if item.project:
                yield f"대상 {item.number}번 · apps/{item.folder} · 12개 영역과 검사 기록"
                yield from item.project.lines()
                yield from item.records()


def read_profiles(directory):
    root = directory / "apps"
    require(not root.is_symlink(), "apps 심볼릭 링크는 지원하지 않습니다.")
    if not root.exists():
        return
    require(root.is_dir(), "apps 폴더를 확인하세요.")
    folders = []
    for path in root.iterdir():
        if path.name == ".DS_Store":
            continue
        require(
            re.fullmatch(r"[1-9][0-9]{0,8}", path.name) and not path.is_symlink() and path.is_dir(),
            "apps 아래에는 1~9자리 양의 정수 이름의 일반 폴더만 사용하세요.",
        )
        folders.append(path)
    for path in sorted(folders, key=lambda item: int(item.name)):
        for child in path.iterdir():
            if child.name == ".DS_Store":
                continue
            require(
                child.name in APP_FILES and not child.is_symlink() and child.is_file(),
                f"apps/{path.name}에는 기능 목록과 기능별 승인·검사 JSON 또는 {JUNIT}만 넣으세요. 웹 자료와 기존 지적은 상위에 둡니다.",
            )
        try:
            yield path, read_inventory(load(path / FILENAME))
        except ValueError as error:
            raise ValueError(f"apps/{path.name} · {error}") from None


def assess_apps(directory, deployment, coverage, rollout, scope, keys, followup, tracker):
    require(scope.targets, "여러 앱을 비교하려면 deployment.json에 배포 대상을 먼저 등록하세요.")
    require(
        not any((directory / name).is_symlink() or (directory / name).exists() for name in APP_FILES),
        "통합 검토에서는 기능 목록과 기능별 검사 자료를 apps 아래 대상별 폴더로 옮기세요.",
    )
    expected = deployment["targets"]
    lookup = {(row["app"], row["environment"]): i for i, row in enumerate(expected)}
    apps = [
        AppReview(
            check.number,
            check.app,
            check.environment,
            check.build,
            keys.targets[check.number - 1] if keys else "missing",
            gaps=list(check.gaps),
        )
        for check in scope.targets
    ]
    submissions, gaps = defaultdict(list), []
    if scope.unmatched:
        gaps.append(f"배포 목록 밖의 웹 검사 기록 {len(scope.unmatched)}건을 대조하세요.")
    if keys and any(scan["target"] is None for scan in keys.scans):
        gaps.append("배포 대상에 연결되지 않은 Gitleaks 보고서를 대조하세요.")
    if followup.rollout.state == "unverified":
        gaps.append("배포 후 기록이 일치하지 않습니다. 배포 대조 결과를 확인하세요.")
    open_cases = sum(item.state == "open" for item in followup.incidents)
    if open_cases:
        gaps.append(f"기존 사고 미종결 {open_cases}건 · 별도 조치가 남아 있습니다.")
    for path, profile in read_profiles(directory):
        label = f"apps/{path.name}"
        if profile is None:
            gaps.append(f"{label} · {FILENAME} 미제출로 연결 불가")
            continue
        index = lookup.get((profile["app"], profile["environment"]))
        if profile["project"] != deployment["project"] or index is None:
            gaps.append(f"{label} · 배포 목록의 프로젝트·앱·환경과 불일치")
            continue
        target = expected[index]
        if any(profile[key] != target.get(key) for key in ("build", "artifact")):
            apps[index].gaps.append(f"{label} · 빌드 또는 산출물 불일치로 제외")
            continue
        submissions[index].append((path, profile))

    for index, item in enumerate(apps):
        candidates = submissions[index]
        if not candidates:
            item.status = "missing"
            item.gaps.append("이번 배포본의 project-scope.json을 제출하세요.")
        elif len(candidates) > 1:
            item.status = "conflict"
            numbers = ", ".join(path.name for path, _ in candidates)
            item.gaps.append(f"기능 목록 중복 · 폴더 {numbers}번의 기준과 결과를 대조하세요.")
        else:
            path, profile = candidates[0]
            item.folder = int(path.name)
            # Keep the single-target rules, but do not inherit a sibling's key decision.
            own = {"project": deployment["project"], "targets": [expected[index]]}
            try:
                item.project, reports = review_features(
                    path, profile, own, coverage, rollout, item.web if keys else None, tracker
                )
            except ValueError as error:
                raise ValueError(f"apps/{item.folder} · {error}") from None
            item.reports = {name: report for name, report in reports.items() if report}
            item.status = item.project.status
            if item.status == "covered" and (item.gaps or item.web != "clear"):
                item.status = "review"
        if item.web == "block":
            item.status = "block"

    apps.sort(key=lambda item: (list(STATES).index(item.status), item.number))
    counts = Counter(item.status for item in apps)
    status = apps[0].status
    if status not in ("block", "action"):
        status = "review" if status != "covered" or gaps else "covered"
    return AppsReview(
        status,
        apps,
        sum(item.folder is not None for item in apps),
        scope.checked,
        {key: counts[key] for key in STATES},
        gaps,
    )
