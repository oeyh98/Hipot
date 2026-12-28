"""Plan the twelve representative reviews from an independent release inventory."""

from collections import Counter
from dataclasses import dataclass

from guard_ci import JUNIT
from guard_evidence import (
    ADMIN_AREAS,
    ALERT_AREAS,
    DOWNLOAD_AREAS,
    EXPORT_AREAS,
    PURPOSE_AREAS,
    RECOVERY_AREAS,
    RESTORATION_AREAS,
    REVOCATION_AREAS,
    SESSION_AREAS,
    SUSPENSION_AREAS,
    VOLUME_AREAS,
    VOLUME_CONTROLS,
    checks_label,
)
from guard_inputs import choice, identifier, positive_number, require
from guard_scope import APPS, ENVIRONMENTS
from guard_sharing import TESTS as SHARING_TESTS

FILENAME = "project-scope.json"
FEATURES = {
    "web": ("웹", "브라우저에 전달하는 웹 앱이나 공개 페이지가 있나요?"),
    "accounts": ("회원·관리자", "가입·로그인 또는 고객사 관리자 계정을 사용하나요?"),
    "documents": ("문서 조회", "고객사별로 문서 조회와 전달 필드를 제한하나요?"),
    "input": ("공개 입력", "공개 폼·검색·편집기에 사용자 입력을 받나요?"),
    "files": ("파일", "파일 업로드·미리보기·공유 링크를 제공하나요?"),
    "integration": ("외부 연동", "웹훅이나 OAuth 연동을 사용하나요?"),
    "pdf": ("PDF 발급", "이 배포본에서 견적서 PDF를 발급하나요?"),
    "ai": ("AI", "AI 문서 요약이나 도구 실행을 제공하나요?"),
    "metered": ("기타 유료 작업", "PDF·AI 외에 문자·메일 등 비용이 드는 작업이 있나요?"),
}
# A single feature may require several checks. A single area may require multiple records.
AREAS = {
    "01": ("비밀키·자격증명", {"web": "keys"}),
    "02": ("인증·세션", {"accounts": "authentication", "documents": "authentication"}),
    "03": ("권한·고객사 격리", {"accounts": "isolation", "documents": "isolation"}),
    "04": ("입력값 처리", {"input": "input"}),
    "05": ("데이터 노출", {"documents": "data"}),
    "06": ("파일·스토리지", {"files": "files"}),
    "07": ("외부 연동", {"integration": "integration"}),
    "08": ("인프라·배포", {"pdf": "deployment"}),
    "09": ("공급망", {"pdf": "supply"}),
    "10": ("자원·비용", {"pdf": "limits", "ai": "manual", "metered": "manual"}),
    "11": ("AI·에이전트", {"ai": "assistant"}),
    "12": ("탐지·대응", {"pdf": "detection"}),
}
BASELINE = {
    "01": "서버·CI 자격증명 관리 기록",
    "08": "배포 권한과 공개 범위",
    "09": "배포 구성 목록과 패치 기록",
    "12": "감사 로그와 알림 시험 기록",
}
SOURCES = {"accounts": "account", "documents": "document", "pdf": "operations", "ai": "ai"}
EXCLUSIONS = {"absent": "기능 없음", "disabled": "비활성화", "removed": "기능 제거"}
LABELS = {
    "fix": "보호 조치 수정",
    "restore": "정상 기능 복구",
    "conflict": "기록 충돌",
    "unknown": "사용 여부 확인 필요",
    "pending": "미검사",
    "planned": "검사 예정",
    "missing": "증빙 보완",
    "manual": "담당자 검토",
    "verified": "제출 기준 충족",
    "excluded": "적용 제외",
}
FOLLOWUP = {
    "fix": "보호 조치 수정 후 재검증",
    "restore": "정상 이용 복구 후 재검증",
    "missing": "누락·미실시 항목 보완",
    "conflict": "실행 출처와 충돌한 기록 대조",
    "unverified": "승인한 출처와 실행 번호 대조",
    "retest": "이번 빌드와 기준으로 재검증",
    "verified": "제출 기준 충족",
}


def policy_groups(features):
    """One pair of files per used feature group, in the order of the setup questions."""
    groups = (
        SOURCES.get(key, "sharing")
        for key in FEATURES
        if features.get(key) == "used" and key not in ("web", "metered")
    )
    return tuple(dict.fromkeys(groups))


def read_inventory(data):
    if data is None:
        return None
    required = {"project", "app", "environment", "build", "artifact", "features"}
    require(
        isinstance(data, dict) and required <= data.keys() <= required | {"exclusions"},
        f"{FILENAME}의 프로젝트·앱·환경·빌드·산출물과 features를 확인하세요.",
    )
    for key in ("project", "app", "artifact"):
        identifier(data, key, FILENAME)
    positive_number(data["build"], f"{FILENAME} build")
    choice(data["environment"], ENVIRONMENTS, f"{FILENAME} environment")
    features, exclusions = data["features"], data.get("exclusions", {})
    for field, items in (("features", features), ("exclusions", exclusions)):
        require(
            isinstance(items, dict) and items.keys() <= FEATURES.keys(),
            f"{FILENAME} {field}를 확인하세요.",
        )
    for key, state in features.items():
        choice(state, ("used", "unused", "unknown"), f"{FILENAME} {key}")
    for key, entry in exclusions.items():
        where = f"{FILENAME} exclusions.{key}"
        require(
            features.get(key) == "unused"
            and isinstance(entry, dict)
            and entry.keys() == {"reason", "evidence"},
            f"{where}에 미사용 사유와 근거 번호가 필요합니다.",
        )
        choice(entry["reason"], EXCLUSIONS, where)
        identifier(entry, "evidence", where)
    return data


@dataclass
class Task:
    feature: str
    status: str
    note: str

    def describe(self):
        if self.feature == "suspension":
            label = "일괄 공유 중지"
        elif self.feature == "downloads":
            label = "다운로드 경보"
        elif self.feature == "volume":
            label = "누적 조회량"
        elif self.feature == "exports":
            label = "개인정보 내보내기"
        elif self.feature == "admin":
            label = "관리자 인증"
        elif self.feature == "sessions":
            label = "다중 기기"
        elif self.feature == "revocation":
            label = "초대 후속 조치"
        elif self.feature in ("alerts", "recovery"):
            label = "모의 경보" if self.feature == "alerts" else "로그 복구"
        else:
            label = FEATURES[self.feature][0]
        return f"{label} · {self.note}"


@dataclass
class ProjectArea:
    name: str
    status: str
    tasks: list

    def describe(self, number):
        notes = " / ".join(task.describe() for task in self.tasks)
        return f"{number} {self.name} · {LABELS[self.status]} — {notes}"


@dataclass
class ProjectPlan:
    target: str
    status: str
    features: dict
    areas: dict
    counts: dict
    actions: list

    def overview(self):
        counts = self.counts
        issues = counts["fix"] + counts["restore"]
        left = len(self.areas) - issues - counts["verified"] - counts["excluded"]
        return [
            f"12개 영역 · 조치 {issues} · 확인 필요 {left} · 기준 충족 {counts['verified']} · 적용 제외 {counts['excluded']}",
            f"{self.target} · 대표 검사 범위만 집계합니다.",
            *self.actions,
        ]

    def lines(self):
        return [area.describe(number) for number, area in self.areas.items()]


def web_result(inventory, deployment, coverage, key_decision):
    if deployment is None and coverage is None and key_decision is None:
        return "pending", "deployment.json과 coverage.json 준비"
    if deployment is None:
        return "missing", "deployment.json 제출"
    if deployment["project"] != inventory["project"] or not any(
        all(row.get(key) == inventory[key] for key in ("app", "environment", "build", "artifact"))
        for row in deployment["targets"]
    ):
        return "conflict", "기능 목록과 웹 배포 대상 대조"
    if coverage is None and key_decision != "block":
        return "planned", "coverage.json 제출"
    if key_decision is None:
        return "missing", "파일·브라우저 키 검사 기록 보완"
    return {
        "block": ("fix", "웹 배포 목록에 차단 대상 키 확인"),
        "hold": ("missing", "웹 검사 범위와 키별 용도·권한 확인"),
        "clear": ("verified", "배포 목록의 웹 키 검사 기준 충족"),
    }[key_decision]


def feature_result(name, part, report, policy):
    checks = checks_label(f"{name}-policy.json")
    if report is None:
        return "pending", f"{name}-policy.json과 {checks} 준비"
    if not policy:
        return "missing", f"{name}-policy.json 제출"
    if not report.records:
        return "planned", f"{checks} 제출"
    status = report.status
    number = report.evidence
    if number is not None and part != "assistant":
        record = report.records[number - 1]
        status = "conflict" if part in record.get("conflicts", {}) else record["areas"][part]
    if status == "excluded":
        return "excluded", "검사 기준에서 미사용으로 분류"
    reference = JUNIT if report.records[0].get("format") == "junit" else f"{name}-checks.json"
    if number and reference != JUNIT:
        reference += f" {number}번"
    return PENDING_EVIDENCE.get(status, status), f"{reference} · {FOLLOWUP[status]}"


PENDING_EVIDENCE = {"unverified": "missing", "retest": "missing"}


def declared_usage(key, policies, checks, inventory):
    """An exclusion must not erase activity, including a contradictory policy or failed run."""
    name = SOURCES.get(key, "sharing")
    policy = policies[name] or {}
    submitted = checks[name] or {}
    rows = [
        row
        for row in submitted.get("results", [])
        if submitted["project"] == inventory["project"]
        and all(
            row.get(field) == inventory[field] for field in ("app", "environment", "build", "artifact")
        )
    ]
    if key == "ai":
        mode = policy.get("mode")
        if (
            mode in ("send", "summary")
            or "request" in policy
            or any(
                row.get("checks")
                or row.keys() & {"request", "retrieved", "model_input", "answer", "draft", "approved"}
                for row in rows
            )
        ):
            return "used"
        return mode
    if key in SHARING_TESTS:
        declared = policy.get("features", {}).get(key)
        extra = {"files": "copies", "integration": "grants"}.get(key)
        if (key == "files" and policy.get("variants")) or (
            key == "integration"
            and (
                policy.get("grants")
                or "grant_alert" in policy
                or any("grant_alert" in row for row in rows)
            )
        ):
            return "used"
        if any(
            row.get("checks", {}).keys() & SHARING_TESTS[key].keys() or extra in row for row in rows
        ):
            return "used"
        return declared
    return "used" if policy or rows else None


def plan_project(inventory, policies, checks, reports, deployment, coverage, key_decision):
    if inventory is None:
        return None
    usage = {
        key: declared_usage(key, policies, checks, inventory)
        for key in SOURCES.keys() | SHARING_TESTS.keys()
    }
    usage["web"] = "used" if deployment is not None or coverage is not None or key_decision else None
    if any(reports.get(name) and policies[name] for name in ("downloads", "suspension")):
        usage["files"] = "used"

    def task(number, key, part):
        state = inventory["features"].get(key, "unknown")
        reason = inventory.get("exclusions", {}).get(key)
        if part == "manual":
            status, note = "manual", "사용량 한도와 예산 경보 시험을 별도로 확인하세요."
        elif part == "keys":
            status, note = web_result(inventory, deployment, coverage, key_decision)
        else:
            name = SOURCES.get(key, "sharing")
            status, note = feature_result(name, part, reports[name], policies[name])
        if state == "unused" and (usage.get(key) == "used" or status in ("fix", "restore", "conflict")):
            problem = status if status in ("fix", "restore") else "conflict"
            return Task(key, problem, f"미사용 선언과 제출 자료 충돌 · {note}")
        if state == "used" and (usage.get(key) == "unused" or status == "excluded"):
            return Task(key, "conflict", "사용 선언과 미사용 검사 기준 대조")
        if state == "unknown" or (state == "unused" and not reason):
            question = (
                FEATURES[key][1] if state == "unknown" else "미사용 사유와 근거 번호를 제출하세요."
            )
            if status in ("fix", "restore", "conflict"):
                return Task(key, status, f"{note} · {question}")
            return Task(key, "unknown", question)
        if state == "unused":
            explanation = EXCLUSIONS[reason["reason"]] + " 근거 제출"
            if number in BASELINE:
                return Task(key, "manual", f"{explanation} · {BASELINE[number]} 별도 확인")
            return Task(key, "excluded", explanation)
        return Task(key, status, note)

    alerts = reports.get("alerts")
    sharing = reports.get("sharing")
    grant_alert = sharing and (
        "grant_alert" in (policies["sharing"] or {})
        or any("grant_alert" in row for row in sharing.records)
    )
    documents = reports.get("document")
    purposes = documents and (
        "purposes" in (policies["document"] or {})
        or any("purposes" in row for row in documents.records)
    )
    exposure = documents and (
        "exposure" in (policies["document"] or {})
        or any("exposure" in row for row in documents.records)
    )
    volume = reports.get("volume")
    volume_areas = VOLUME_AREAS
    if volume and (
        "controls" in (policies["volume"] or {}) or any("controls" in row for row in volume.records)
    ):
        volume_areas = {**VOLUME_AREAS, **VOLUME_CONTROLS}
    suspension = reports.get("suspension")
    suspension_areas = SUSPENSION_AREAS
    if suspension and (
        "restoration" in (policies["suspension"] or {})
        or any("restore_policy" in row["areas"] for row in suspension.records)
    ):
        suspension_areas = {**SUSPENSION_AREAS, **RESTORATION_AREAS}
    drills = {number: (key, label) for key, (number, label) in ALERT_AREAS.items()}
    areas = {}
    for number, (name, parts) in AREAS.items():
        tasks = []
        for key, part in parts.items():
            current = task(number, key, part)
            tasks.append(current)
            if grant_alert and key == "integration":
                check = task(number, key, "grant_alert")
                check.note = "신규 권한 경보 · " + check.note
                tasks.append(check)
            if purposes and key == "documents" and part == "data":
                for purpose, label in PURPOSE_AREAS.items():
                    check = task(number, key, purpose)
                    check.note = f"{label} · {check.note}"
                    tasks.append(check)
            if exposure and key == "documents" and part == "data":
                current.note = "수정본 전달 필드 재검사 · " + current.note
                impact = task(number, key, "affected")
                impact.note = "과거 영향 대상 집계 · " + impact.note
                tasks.append(impact)
        for code, section, labels in (
            ("02", "admin", ADMIN_AREAS),
            ("02", "sessions", SESSION_AREAS),
            ("03", "revocation", REVOCATION_AREAS),
            ("05", "exports", EXPORT_AREAS),
            ("05", "volume", volume_areas),
            ("06", "downloads", DOWNLOAD_AREAS),
            ("06", "suspension", suspension_areas),
        ):
            if number == code and reports.get(section):
                for key, label in labels.items():
                    status, note = feature_result(section, key, reports[section], policies[section])
                    tasks.append(Task(section, status, f"{label} · {note}"))
        if alerts and number in drills:
            key, label = drills[number]
            status, note = feature_result("alerts", key, alerts, policies["alerts"])
            tasks.append(Task("alerts", status, f"{label} · {note}"))
            if number == "12" and (
                "recovery" in (policies["alerts"] or {})
                or any("recovery" in row for row in alerts.records)
            ):
                for key, label in RECOVERY_AREAS.items():
                    status, note = feature_result("alerts", key, alerts, policies["alerts"])
                    tasks.append(Task("recovery", status, f"{label} · {note}"))
        statuses = {item.status for item in tasks}
        status = next(item for item in LABELS if item in statuses)
        areas[number] = ProjectArea(name, status, tasks)
    counts = Counter(area.status for area in areas.values())
    target = f"{APPS.get(inventory['app'], '앱')} · {ENVIRONMENTS[inventory['environment']]} · 빌드 {inventory['build']}"
    features = {key: inventory["features"].get(key, "unknown") for key in FEATURES}
    status = "review"
    if counts["fix"] or counts["restore"]:
        status = "action"
    elif counts["verified"] + counts["excluded"] == len(areas):
        status = "covered"
    actions = [
        action
        for priority in ("fix", "restore")
        for report in reports.values()
        if report and report.status == priority
        for action in report.actions
    ]
    return ProjectPlan(
        target,
        status,
        features,
        areas,
        {key: counts[key] for key in LABELS},
        list(dict.fromkeys(actions))[:3],
    )
