"""Release recommendations from pre-existing, redacted evidence. No credential use."""

from dataclasses import dataclass, field

from guard_gitleaks import scan_summary
from guard_web import BROWSER, CHANGE

PURPOSE = {"server": "서버 전용", "public": "공개용", "unknown": "용도 미확인"}
USAGE = {
    "unknown": "악용 여부 미확인",
    "public_read": "공개 자료 열람 기록만 확인",
    "confirmed_abuse": "제출된 사고 기록에 악용 확인",
}
HEADLINES = {
    "block": "배포 차단 · 배포 후보에서 서버 전용 값 확인",
    "hold": "배포 보류 · 웹 키 검사 보완 필요",
    "clear": "검사 범위 내 비밀값 노출 미발견",
}
LABELS = {"block": "차단", "hold": "보류", "history": "과거 사고 추적", "allowed": "허용"}
PRIORITY = ("block", "hold", "history", "allowed")


@dataclass
class KeyFinding:
    target: int
    app: str
    number: int
    decision: str
    purpose: str
    locations: list
    reasons: list
    usage: str
    identity_conflict: bool = False

    def describe(self):
        heading = f"대상 {self.target}번 {self.app} · 키 {self.number}번 · {LABELS[self.decision]} · {self.purpose}"
        return " · ".join([heading, ", ".join(self.locations), *self.reasons, self.usage])


@dataclass
class SurfaceCoverage:
    """Only a single matching submission can earn credit. Keep positives separately."""

    target: int
    app: str
    status: str
    browser: dict
    changes: dict

    @classmethod
    def from_target(cls, target, check):
        status = "matched" if target.matched else "missing"
        if len(check.evidence) > 1:
            status = "conflict"
        counts = target.counts if status == "matched" else {}
        return cls(
            target.number,
            check.app,
            status,
            {name: counts.get(name) for name in BROWSER},
            {name: counts.get(name) for name in CHANGE},
        )

    def describe(self):
        label = f"대상 {self.target}번 {self.app}"
        if self.status != "matched":
            reason = "기록 중복" if self.status == "conflict" else "일치하는 기록 없음"
            return f"{label} · 브라우저·변경 검토 범위 미확정 ({reason})"
        browser = sum(n is not None for n in self.browser.values())
        changes = sum(n is not None for n in self.changes.values())
        return (
            f"{label} · 브라우저 기록 {browser}/{len(BROWSER)} · 변경 검토 기록 {changes}/{len(CHANGE)}"
        )


@dataclass
class KeyReview:
    decision: str
    findings: list
    gaps: list
    targets: list
    scans: list
    surfaces: list
    impacts: list = field(default_factory=list)

    def summary(self):
        lines = [HEADLINES[self.decision]]
        if self.decision == "block":
            lines.append(
                "공개 경로에서 서버 전용 값을 제거하고 새 빌드를 검사하세요. 이미 공개했다면 사고 대응을 시작하세요."
            )
        lines.extend(item.describe() for item in self.findings if item.decision != "allowed")
        if self.scans:
            lines.extend(scan_summary(scan) for scan in self.scans)
            lines.append("Gitleaks의 발견 건수만으로 파일·브라우저 검사를 완료할 수 없습니다.")
        lines.extend(item.describe() for item in self.surfaces)
        lines.extend(self.gaps)
        if self.gaps:
            lines.append("누락된 검사 근거를 보완하세요.")
        lines.extend(item.describe() for item in self.findings if item.decision == "allowed")
        return lines


def grant_problems(target, policy):
    if not policy.comparable:
        return ["권한 확인 대기 · 소유자가 승인 범위와 최신 권한 설정을 제공하세요."]
    # Each entry is one indivisible app/environment/API/operation/data grant.
    approved, configured = policy.binding(target)
    reasons = []
    if not approved:
        reasons.append("이 앱·환경의 공개 승인 없음")
    if not configured:
        reasons.append("이 앱·환경의 권한 설정 미확인")
    extra = policy.granted - policy.allowed
    if extra:
        dimensions = ("앱", "환경", "API", "작업", "데이터")
        wider = [
            label
            for i, label in enumerate(dimensions)
            if {p[i] for p in extra} - {p[i] for p in policy.allowed}
        ]
        detail = "·".join(wider) or "미승인 조합"
        reasons.append(f"승인 범위를 넘는 권한({detail}) · 승인된 범위로 제한하세요.")
    return reasons


def assess_key(target, app_label, number, observation, policy, prior_targets):
    purpose = policy.purpose if policy else "unknown"
    usage = policy.usage if policy else "unknown"
    reasons = []
    decision = None
    if purpose == "server":
        if observation.delivered:
            decision = "block"
            reasons.append("이번 배포 후보에 서버 전용 값 포함")
        elif observation.history_only and (target.app, target.environment) in (prior_targets or ()):
            decision = "history"
            reasons.append("저장소 이력에서만 발견 · 기존 노출 사고의 조치 상태를 확인하세요.")
        elif not observation.unlisted:
            reasons.append("변경 검토에서만 발견 · 공개 설정과 유입 경로를 확인하세요.")
    elif purpose == "public":
        if prior_targets is not None:
            reasons.append(
                "기존 서버 전용 키와 공개용 키의 참조 번호가 충돌합니다. 발급 용도를 확인하세요."
            )
        reasons.extend(grant_problems(target, policy))
    else:
        reasons.append("소유자가 키 참조 번호와 발급 용도를 확인하세요.")
    if observation.unlisted:
        reasons.append("배포 파일 연결 미확인 · 실제 배포 포함 여부와 파일 목록을 대조하세요.")
    if usage == "confirmed_abuse":
        if decision != "block":
            decision = "hold"
        reasons.append("사고 담당자가 해당 키의 사용 중단과 영향 범위를 확인하세요.")
    return KeyFinding(
        target.number,
        app_label,
        number,
        decision or ("hold" if reasons else "allowed"),
        PURPOSE[purpose],
        sorted(observation.locations),
        reasons,
        USAGE[usage],
        purpose == "public" and prior_targets is not None,
    )


def decision_for(findings, gaps):
    if any(item.decision == "block" for item in findings):
        return "block"
    if gaps or any(item.decision == "hold" for item in findings):
        return "hold"
    return "clear"


def assess_web(scope, inputs, previous_secrets):
    if inputs is None:
        return None
    targets, policies, input_gaps, scans = inputs
    gaps = list(input_gaps)
    for scan in scans:
        if scan["target"] is None:
            gaps.append(f"Gitleaks 보고서 {scan['report']}번 · 배포 목록과 대조하세요.")
    if scope.state != "complete":
        gaps.append("배포 파일 검사 범위 미확정")
    findings, decisions, surfaces = [], [], []
    for target in targets:
        check = scope.targets[target.number - 1]
        surfaces.append(SurfaceCoverage.from_target(target, check))
        app_label = check.app
        first = len(findings)
        if not target.matched:
            gaps.append(
                f"대상 {target.number}번 {app_label} · 이번 빌드와 일치하는 coverage.json 기록 없음"
            )
        if target.gaps:
            gaps.append(f"대상 {target.number}번 {app_label} · " + ", ".join(target.gaps))
        for ref, observation in target.observations.items():
            findings.append(
                assess_key(
                    target,
                    app_label,
                    observation.number,
                    observation,
                    policies.get(ref),
                    previous_secrets.get(ref),
                )
            )
        # The global decision also accounts for other apps and unmatched records.
        incomplete = input_gaps or check.gaps or target.gaps or not target.matched
        decisions.append(decision_for(findings[first:], incomplete))
    findings.sort(key=lambda item: PRIORITY.index(item.decision))
    return KeyReview(decision_for(findings, gaps), findings, gaps, decisions, scans, surfaces)
