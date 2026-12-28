"""Compare release receipts and incident evidence without contacting deployment systems."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Optional

from guard_inputs import choice, identifier, positive_number, require
from guard_scope import ENVIRONMENTS

REMEDIES = {
    "restricted": "교체 키 권한 제한",
    "alert_received": "이상 사용 알림 수신",
    "revoked": "노출 키 폐기",
    "replaced": "키 교체",
    "retired": "이전 키 사용 중단",
    "sessions": "관련 세션 검토",
    "impact": "영향 범위 검토",
    "cdn": "CDN 캐시 정리",
    "previous": "과거 공개본 정리",
    "preview": "미리보기 정리",
    "rollback": "롤백 후보 정리",
    "functional": "정상 기능 확인",
}
EXPOSURE = {
    "confirmed": "과거 공개 확인",
    "prevented": "공개 전 차단",
    "unknown": "과거 공개 여부 미확인",
}
RECEIPT = {"build", "artifact", "source", "evidence"}
STATUS = {"pass": "통과", "fail": "실패", "skip": "미실시"}
DEFENSE = ("restricted", "alert_received", "revoked", "functional")
CHECK_LABELS = {**STATUS, "missing": "미확인", "conflict": "증빙 충돌"}


def describe_defense(checks):
    return " · ".join(f"{REMEDIES[key]} {CHECK_LABELS[checks[key]]}" for key in DEFENSE)


def records(data, filename, name):
    if data is None:
        return None, []
    require(
        isinstance(data, dict) and data.keys() == {"project", name} and isinstance(data[name], list),
        f"{filename}의 project와 {name} 배열을 확인하세요.",
    )
    project = identifier(data, "project", filename)
    for n, row in enumerate(data[name], 1):
        where = f"{filename} {n}번"
        require(isinstance(row, dict), f"{where}에 객체가 필요합니다.")
        identifier(row, "app", where)
        choice(row.get("environment"), ENVIRONMENTS, f"{where} environment")
    return project, data[name]


def validate_receipt(row, where, extra=()):
    require(
        isinstance(row, dict) and row.keys() <= RECEIPT.union(extra), f"{where}의 필드를 확인하세요."
    )
    if "build" in row:
        positive_number(row["build"], f"{where} build")
    for name in ("artifact", "source", "evidence"):
        if name in row:
            identifier(row, name, where)


def read_incidents(data):
    project, cases = records(data, "incidents.json", "cases")
    seen = set()
    for n, case in enumerate(cases, 1):
        where = f"incidents.json {n}번"
        require(
            case.keys() <= {"case", "app", "environment", "ref", "exposure", "before", "after"},
            f"{where}의 필드를 확인하세요.",
        )
        positive_number(case.get("case"), f"{where} case")
        require(case["case"] not in seen, f"{where}의 case 번호가 중복됐습니다.")
        seen.add(case["case"])
        identifier(case, "ref", where)
        choice(case.get("exposure"), EXPOSURE, f"{where} exposure")
        validate_receipt(case.get("before"), f"{where} before")
        require(isinstance(case.get("after", []), list), f"{where} after 배열을 확인하세요.")
        for i, row in enumerate(case.get("after", []), 1):
            location = f"{where} after {i}번"
            validate_receipt(row, location, {"checks"})
            checks = row.get("checks")
            require(
                isinstance(checks, dict) and checks.keys() <= REMEDIES.keys(),
                f"{location}의 checks를 확인하세요.",
            )
            for result in checks.values():
                choice(result, STATUS, f"{location} checks")
    return project, cases


def receipt_gaps(row, target, source, *, before=False):
    gaps = []
    if not row.get("source") or row["source"] != target.get(source):
        gaps.append("출처 미확인")
    if not row.get("evidence"):
        gaps.append("증빙 번호 미제출")
    for key, label in (("build", "빌드"), ("artifact", "산출물")):
        if not row.get(key) or not target.get(key):
            gaps.append(f"{label} 미확인")
        elif not before and row[key] != target[key]:
            gaps.append(f"{label} 불일치")
    if before and row.get("artifact") and row["artifact"] == target.get("artifact"):
        gaps.append("수정 전과 동일한 산출물")
    return gaps


def previous_secrets(deployment, incident_data):
    """Index past server credentials. History can be linked only to a verified prior case."""
    project, cases = incident_data
    if not deployment or project != deployment["project"]:
        return {}
    targets = {(row["app"], row["environment"]): row for row in deployment["targets"]}
    previous = defaultdict(set)
    for case in cases:
        binding = (case["app"], case["environment"])
        links = previous[case["ref"]]
        if (
            binding in targets
            and case["exposure"] == "confirmed"
            and not receipt_gaps(case["before"], targets[binding], "incident_source", before=True)
        ):
            links.add(binding)
    return dict(previous)


@dataclass
class Rollout:
    state: str
    matched: int
    total: Optional[int]
    results: list
    gaps: list

    def summary(self):
        label = {
            "pending": "배포 후 확인 대기",
            "matched": "배포 기록 일치",
            "unverified": "배포 기록 확인 필요",
        }
        title = label[self.state]
        if self.total and self.state != "pending":
            title += f" · 산출물 {self.matched}/{self.total}개 일치"
        return [title, *self.gaps]


def compare_rollout(deployment, scope, data):
    project, rows = records(data, "rollout.json", "results")
    expected = (deployment or {}).get("targets", [])
    receipts = defaultdict(list)
    for n, row in enumerate(rows, 1):
        validate_receipt(row, f"rollout.json {n}번", {"app", "environment"})
        receipts[row["app"], row["environment"]].append((n, row))
    results, gaps = [], []
    matched = 0
    same_project = project == (deployment or {}).get("project")
    for check, target in zip(scope.targets, expected):
        entries = receipts.pop((target["app"], target["environment"]), [])
        problems = []
        if not entries:
            problems.append("배포 기록 미제출")
        elif len(entries) != 1:
            problems.append("배포 기록 중복")
        else:
            if not same_project:
                problems.append("프로젝트 불일치")
            if check.gaps:
                problems.append("검사한 산출물 미확인")
            problems.extend(receipt_gaps(entries[0][1], target, "deploy_source"))
        if not problems:
            matched += 1
        elif rows:
            gaps.append(f"대상 {check.number}번 {check.app} · " + ", ".join(problems))
        results.append({"target": check.number, "records": [n for n, _ in entries], "gaps": problems})
    if receipts:
        gaps.append("배포 목록에 없는 앱 또는 환경의 배포 기록")
    state = "pending" if not rows else "unverified" if gaps else "matched"
    return Rollout(state, matched, len(expected) or None, results, gaps)


@dataclass
class Incident:
    case: int
    target: Optional[int]
    exposure: str
    before: dict
    after: list
    checks: dict
    removed: bool
    state: str
    gaps: list

    def describe(self):
        status = "종결 검토 가능" if self.state == "ready" else "미종결"
        destination = f"대상 {self.target}번" if self.target else "대상 미확인"
        build = self.before["build"]
        history = f"수정 전 빌드 {build}에서 발견" if build else "수정 전 빌드 미확인"
        parts = [f"조치 {self.case}번", destination, EXPOSURE[self.exposure], history, status]
        if self.exposure == "confirmed":
            parts.append(describe_defense(self.checks))
        return " · ".join(parts + self.gaps)


def assess_incident(case, match, same_project, clean, rollout):
    number, target = match if same_project and match else (None, {})
    before = case["before"]
    gaps = []
    if not same_project or not target:
        gaps.append("프로젝트·앱·환경 연결 미확인")
    prior = receipt_gaps(before, target, "incident_source", before=True)
    gaps.extend(f"수정 전 {reason}" for reason in prior)
    if not clean:
        gaps.append("이번 배포 후보의 제거 확인 대기")
    removed = not gaps

    exposure = case["exposure"]
    if exposure == "unknown":
        gaps.append("과거 공개 여부 확인 필요")
    if rollout.state != "matched":
        gaps.append("배포 후 대조 필요")

    # Keep every submitted result. Unbound or conflicting rows cannot establish closure.
    evidence = Counter(row.get("evidence") for row in case.get("after", []))
    evidence[before.get("evidence")] += 1
    submitted = defaultdict(set)
    after = []
    for i, row in enumerate(case.get("after", []), 1):
        problems = receipt_gaps(row, target, "incident_source")
        ref = row.get("evidence")
        if ref and evidence[ref] > 1:
            problems.append("증빙 번호 재사용")
        if prior:
            problems.append("수정 전 기록과 연결 미확인")
        if problems:
            gaps.append(f"수정 후 {i}번 " + ", ".join(problems))
        else:
            for key, result in row["checks"].items():
                submitted[key].add(result)
        after.append(
            {"record": i, "build": row.get("build"), "checks": row["checks"], "gaps": problems}
        )

    required = REMEDIES if exposure == "confirmed" else ("functional",)
    checks = {}
    missing = []
    for name in required:
        values = submitted[name]
        if not values:
            checks[name] = "missing"
            missing.append(REMEDIES[name])
        elif len(values) > 1:
            checks[name] = "conflict"
            gaps.append(f"{REMEDIES[name]} 증빙 충돌")
        else:
            value = next(iter(values))
            checks[name] = value
            if value != "pass":
                gaps.append(f"{REMEDIES[name]} {STATUS[value]}")
    if missing:
        gaps.append("증빙 필요 — " + ", ".join(missing))
    history = {"build": before.get("build"), "result": "unverified" if prior else "fail", "gaps": prior}
    return Incident(
        case["case"],
        number,
        exposure,
        history,
        after,
        checks,
        removed,
        "open" if gaps else "ready",
        gaps,
    )


@dataclass
class Followup:
    rollout: Rollout
    incidents: list

    def summary(self):
        lines = self.rollout.summary()
        if not self.incidents:
            lines.append("기존 사고 검토 기록 없음")
        else:
            lines.extend(item.describe() for item in self.incidents)
            if any(item.state == "open" for item in self.incidents):
                lines.append("사고 담당자가 미확인 항목의 증빙을 보완하고 충돌한 기록을 대조하세요.")
            if any(item.state == "ready" for item in self.incidents):
                lines.append("종결 검토가 가능한 건은 담당자가 원본 증빙을 확인하고 승인하세요.")
        return lines

    def headline(self):
        if not self.incidents or not all(item.removed for item in self.incidents):
            return None
        if not any(item.exposure == "confirmed" for item in self.incidents):
            return None
        status = (
            "기존 사고 미종결"
            if any(item.state == "open" for item in self.incidents)
            else "기존 사고 종결 검토 가능"
        )
        return f"수정 배포 가능 · {status}"


def assess_followup(deployment, scope, keys, rollout_data, incident_data):
    rollout = compare_rollout(deployment, scope, rollout_data)
    project, cases = incident_data
    expected = (deployment or {}).get("targets", [])
    targets = {(row["app"], row["environment"]): (n, row) for n, row in enumerate(expected, 1)}
    clean = keys is not None and keys.decision == "clear"
    incidents = [
        assess_incident(
            case,
            targets.get((case["app"], case["environment"])),
            project == (deployment or {}).get("project"),
            clean,
            rollout,
        )
        for case in cases
    ]
    return Followup(rollout, incidents)
