"""Match redacted quote test evidence to one independently approved requirement."""

from dataclasses import dataclass, field
from typing import Optional

from guard_ci import JUNIT
from guard_inputs import choice, identifier, positive_number, require
from guard_scope import APPS, ENVIRONMENTS, MATCH_FIELDS, binding_gaps

BINDING = {"app", "environment", *MATCH_FIELDS}
STATUS = {"pass": "통과", "fail": "실패", "skip": "미실시", "missing": "미제출"}
ALERT_AREAS = {
    "unusual_login": ("02", "비정상 로그인"),
    "role_change": ("03", "권한 변경"),
    "audit_gap": ("12", "감사 로그 수집 중단"),
}
RECOVERY_AREAS = {"collection": "감사 로그 수집 재개", "backfill": "중단 구간 로그 복구"}
REVOCATION_AREAS = {"ticket": "초대 취소", "grants": "부여 권한 회수", "control": "정상 권한 유지"}
SESSION_AREAS = {
    "cutoff": "기존 세션 일괄 회수",
    "unaffected": "다른 사용자 세션 유지",
    "login": "복구 승인 후 새 로그인",
    "recheck": "재로그인 후 기존 세션 차단",
}
ADMIN_AREAS = {
    "settings": "관리자 인증 설정",
    "normal": "요건 충족 시 관리자 로그인",
    "enforcement": "필수 조건별 권한 차단",
}
EXPORT_AREAS = {
    "export_settings": "역할별 내보내기 권한과 한도",
    "export_normal": "한도 내 정상 내보내기",
    "export_denial": "권한 없음·한도 초과 시 차단",
}
VOLUME_AREAS = {"volume_alert": "대량 조회 경보"}
DOWNLOAD_AREAS = {
    "download_repeat": "같은 파일 반복 다운로드",
    "download_distinct": "여러 파일 연속 다운로드",
}
SUSPENSION_AREAS = {
    "suspend_links": "대상 링크의 원본 차단",
    "suspend_copies": "대상 링크의 파생본 차단",
    "suspend_unaffected": "무관한 파일 공유 유지",
    "suspend_owner": "소유자 열람 유지",
}
RESTORATION_AREAS = {
    "restore_policy": "복원한 파일별 열람 권한",
    "restore_revoked": "복원 후 철회된 링크 차단",
    "restore_unaffected": "복원 후 무관한 파일 공유",
    "restore_owner": "복원 후 소유자 열람",
}
VOLUME_CONTROLS = {
    "at_limit": "기준과 같은 조회량",
    "mixed_tenants": "서로 다른 고객사의 조회",
    "mixed_users": "같은 고객사의 다른 사용자 조회",
}
CHANNELS = {"screen": "화면", "api": "API 응답", "analytics": "분석 이벤트"}
PURPOSE_AREAS = {f"purpose_{key}": f"{label} 필드 사용 목적" for key, label in CHANNELS.items()}
AREA_LABELS = {
    **SUSPENSION_AREAS,
    **RESTORATION_AREAS,
    **DOWNLOAD_AREAS,
    **PURPOSE_AREAS,
    **VOLUME_AREAS,
    **VOLUME_CONTROLS,
    **EXPORT_AREAS,
    **ADMIN_AREAS,
    **SESSION_AREAS,
    **REVOCATION_AREAS,
    **RECOVERY_AREAS,
    **{key: label for key, (_, label) in ALERT_AREAS.items()},
    "authentication": "인증·세션",
    "isolation": "고객사 격리",
    "data": "데이터 노출",
    "affected": "과거 영향 대상 집계",
    "input": "공개 입력",
    "files": "파일 공유",
    "integration": "외부 연동",
    "grant_alert": "외부 연동 신규 권한 경보",
    "deployment": "배포 환경",
    "supply": "공급망",
    "limits": "자원·비용",
    "detection": "탐지·대응",
    "read": "문서 열람",
    "send": "외부 발송",
    "assistant": "AI 사용 여부",
}


def validate_binding(row, where):
    identifier(row, "app", where)
    choice(row.get("environment"), ENVIRONMENTS, f"{where} environment")
    for name in ("build", "rule_version"):
        if name in row:
            positive_number(row[name], f"{where} {name}")
    for name in ("artifact", "source", "run"):
        if name in row:
            identifier(row, name, where)


def read_policy(policy, filename, extra_fields):
    if policy is None:
        return
    where = filename
    require(
        isinstance(policy, dict) and policy.keys() <= BINDING | {"project", "question"} | extra_fields,
        f"{where}의 필드를 확인하세요.",
    )
    identifier(policy, "project", where)
    validate_binding(policy, where)
    question = policy.get("question")
    require(
        isinstance(question, dict) and question.keys() == {"id", "version"},
        f"{where}의 question에 id와 version이 필요합니다.",
    )
    for name in ("id", "version"):
        positive_number(question[name], f"{where} question.{name}")


def read_results(data, filename, checks_allowed, extra_fields):
    if data is None:
        return None, []
    require(
        isinstance(data, dict)
        and data.keys() == {"project", "results"}
        and isinstance(data["results"], list),
        f"{filename}의 project와 results 배열을 확인하세요.",
    )
    project = identifier(data, "project", filename)
    for n, row in enumerate(data["results"], 1):
        where = f"{filename} {n}번"
        require(
            isinstance(row, dict) and row.keys() <= BINDING | {"checks"} | extra_fields,
            f"{where}의 필드를 확인하세요.",
        )
        validate_binding(row, where)
        checks = row.get("checks", {})
        require(
            isinstance(checks, dict) and checks.keys() <= checks_allowed.keys(),
            f"{where}의 checks를 확인하세요.",
        )
        for value in checks.values():
            choice(value, ("pass", "fail", "skip"), f"{where} checks")
    return project, data["results"]


def area_conflicts(selected, unverified):
    """Keep original outcomes intact and flag only contradicted passes or exclusions."""
    conflicts = {}
    for part, status in (selected["areas"] or {"assistant": selected["outcome"]}).items():
        if status not in ("verified", "excluded"):
            continue
        numbers = [
            row["number"]
            for row in unverified
            if row["areas"].get(part, row["outcome"]) in ("fix", "restore", "conflict")
        ]
        if numbers:
            conflicts[part] = numbers
    return conflicts


def checks_label(policy_file):
    checks = policy_file.replace("-policy.json", "-checks.json")
    return f"{checks} 또는 {JUNIT}" if policy_file == "account-policy.json" else checks


def select_evidence(policy, project, rows, deployment, filename, version, evaluate, *, disputes=None):
    """Keep historical outcomes but only accept a uniquely matching CI record."""
    target, gaps, records = None, [], []
    if policy:
        subject = {
            "alerts-policy.json": "경보",
            "revocation-policy.json": "초대 회수",
            "sessions-policy.json": "세션 회수",
            "admin-policy.json": "관리자 인증",
            "exports-policy.json": "개인정보 내보내기",
            "volume-policy.json": "대량 조회 경보",
            "downloads-policy.json": "다운로드 경보",
            "suspension-policy.json": "파일 일괄 공유 중지",
        }.get(filename, "견적서")
        target = {
            "app": APPS.get(policy["app"], "웹"),
            "environment": ENVIRONMENTS[policy["environment"]],
            "build": policy.get("build"),
        }
        if policy.get("rule_version") != version:
            gaps.append(f"지원하는 {subject} 검사 기준은 {version}판입니다.")
        if deployment is not None and (
            deployment["project"] != policy["project"]
            or not any(
                all(
                    row.get(key) == policy.get(key)
                    for key in ("app", "environment", "build", "artifact")
                )
                for row in deployment["targets"]
            )
        ):
            gaps.append(f"배포 목록과 {subject} 검토 대상 불일치")
    else:
        gaps.append(f"승인 기준 {filename} 미제출")
    if not rows:
        gaps.append(f"검사 기록 {checks_label(filename)} 미제출")

    matched, unverified = [], []
    for n, row in enumerate(rows, 1):
        reasons = []
        if not policy:
            reasons.append("승인 기준 없음")
        else:
            if (row["app"], row["environment"]) != (policy["app"], policy["environment"]):
                reasons.append("앱·환경 불일치")
            reasons.extend(binding_gaps(policy, row, policy["project"] == project))
        details, outcome = evaluate(row, n)
        record = {
            "number": n,
            "build": row.get("build"),
            "rule_version": row.get("rule_version"),
            **details,
            "outcome": outcome,
            "gaps": reasons,
        }
        records.append(record)
        if not reasons:
            matched.append(record)
        elif (
            policy
            and policy["project"] == project
            and all(
                row.get(field) is not None and row[field] == policy.get(field)
                for field in ("app", "environment", "build", "artifact", "rule_version")
            )
        ):
            unverified.append(record)
    evidence = None
    if not policy or not rows:
        status = "missing"
    elif gaps:
        status = "retest"
    elif len(matched) > 1:
        status = "conflict"
        gaps.append("동일한 빌드와 실행 번호에 여러 기록이 제출됐습니다.")
    elif not matched:
        status = "unverified" if unverified else "retest"
        if len(unverified) == 1 and unverified[0]["outcome"] == "verified":
            gaps.append("제출 결과 통과 · 독립 확인 대기")
    else:
        record = matched[0]
        evidence = record["number"]
        status = record["outcome"]
        conflicts = area_conflicts(record, unverified)
        if disputes:
            disputes(record, unverified, rows, conflicts)
        if conflicts:
            record["conflicts"] = conflicts
            status = worst_status((status, "conflict"))
            for part, numbers in conflicts.items():
                refs = ", ".join(map(str, numbers))
                gaps.append(
                    f"{AREA_LABELS[part]} · 검사 기록 {refs}번과 충돌 · 같은 산출물에 실패 보고 또는 상충하는 기록이 있습니다. 실행 출처와 결과를 대조하세요."
                )
    for record in matched:
        if record["number"] != evidence:
            record["gaps"].append("검토 대상 또는 실행 기록 확인 필요")
    return status, target, records, evidence, gaps


OUTCOMES = {
    "fix": "보호 조치 수정 필요",
    "restore": "정상 기능 복구 필요",
    "conflict": "검사 기록 충돌",
    "missing": "증빙 부족",
    "unverified": "독립 확인 대기",
    "retest": "이번 버전 재검증 필요",
    "verified": "제출된 검사 기준 충족",
    "excluded": "적용 제외",
}
GUIDANCE = {
    "conflict": "기능 사용 여부와 검사 기록의 출처를 대조하세요.",
    "missing": "미확인 항목의 승인 기준과 검사 기록을 보완하세요.",
    "unverified": "승인한 출처와 실제 검사 실행 번호를 대조하세요.",
    "retest": "이번 빌드와 기준에 맞는 검사 기록을 연결하세요.",
}


def worst_status(statuses):
    return next(status for status in OUTCOMES if status in statuses)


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


@dataclass
class FeatureReview:
    title: str
    status: str
    rule: str
    rule_version: int
    question: Optional[dict]
    target: Optional[dict]
    records: list
    evidence: Optional[int]
    gaps: list
    actions: list

    def summary(self):
        lines = [f"{self.title} · {OUTCOMES[self.status]}", *self.actions]
        if self.question:
            lines.append(
                f"고객 요구서 문항 {self.question['id']}번 {self.question['version']}판 · {self.question['text']}"
            )
            target = self.target
            lines.append(
                f"{target['app']} · {target['environment']} · 빌드 {target['build'] or '미확인'} · {self.rule} {self.rule_version}판"
            )
        lines.extend(self.gaps)
        for row in self.records:
            if row["number"] == self.evidence:
                lines.append(f"검사 기록 {self.evidence}번")
                lines.extend(row["details"])
            else:
                lines.append(
                    f"검사 기록 {row['number']}번 · 이번 판정 제외 · " + ", ".join(row["gaps"])
                )
        return lines


def feature_review(
    policy, project, rows, deployment, filename, evaluate, *, title, rule, question, disputes=None
):
    status, target, records, evidence, gaps = select_evidence(
        policy, project, rows, deployment, filename, 1, evaluate, disputes=disputes
    )
    actions = list(records[evidence - 1]["actions"]) if evidence else []
    if status in GUIDANCE:
        actions.append(GUIDANCE[status])
    requirement = dict(policy["question"], text=question) if policy else None
    return FeatureReview(
        title,
        status,
        rule,
        1,
        requirement,
        target,
        records,
        evidence,
        gaps,
        list(dict.fromkeys(actions)),
    )
