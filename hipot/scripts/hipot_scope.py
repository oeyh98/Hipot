"""Compare independent release and inspection records, without opening any artifacts."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Optional

from hipot_inputs import choice, identifier, positive_number, require

APPS = {"customer": "고객용 웹", "admin": "관리자 웹", "share": "공유 페이지", "widget": "위젯"}
ENVIRONMENTS = {
    "production": "운영",
    "staging": "스테이징",
    "preview": "미리보기",
    "development": "개발",
}
KINDS = {
    "html": "HTML",
    "js": "JS",
    "chunk": "지연 로딩 청크",
    "css": "CSS",
    "json": "JSON",
    "config": "런타임 설정",
    "worker": "서비스 워커",
    "map": "소스맵",
    "compressed": "압축본",
    "other": "기타",
}
OUTCOMES = {"checked": "검사 완료", "failed": "검사 실패", "excluded": "검사 제외"}
REASONS = {
    "unreadable": "읽기 실패",
    "unsupported": "미지원 형식",
    "policy": "정책상 제외",
    "timeout": "시간 초과",
    "other": "기타",
}
MATCH_FIELDS = {
    "build": "빌드",
    "artifact": "산출물",
    "rule_version": "검사 기준 버전",
    "source": "실행 출처",
    "run": "실행 번호",
}


def read_records(data, *, inventory):
    """Validate both documents completely, including rows we cannot match."""
    if data is None:
        return None, []
    filename, field = ("deployment.json", "targets") if inventory else ("coverage.json", "results")
    require(
        isinstance(data, dict) and data.keys() == {"project", field} and isinstance(data[field], list),
        f"{filename}의 project와 {field} 배열을 확인하세요.",
    )
    project = identifier(data, "project", filename)
    seen = set()
    fields = {"app", "environment", "files", *MATCH_FIELDS}
    if inventory:
        fields.update(("deploy_source", "incident_source"))
    else:
        fields.add("web")
    for index, row in enumerate(data[field], 1):
        where = f"{filename} {index}번"
        require(
            isinstance(row, dict) and row.keys() <= fields and isinstance(row.get("files"), list),
            f"{where}의 필드와 files 배열을 확인하세요.",
        )
        app = identifier(row, "app", where)
        env = choice(row.get("environment"), ENVIRONMENTS, f"{where} environment")
        if inventory:
            require((app, env) not in seen, f"{where} 앱과 환경이 중복됐습니다.")
            seen.add((app, env))
        for field_name in ("build", "rule_version"):
            value = row.get(field_name)
            if value is not None:
                positive_number(value, f"{where}의 {field_name}")
        for field_name in ("artifact", "source", "run", "deploy_source", "incident_source"):
            if field_name in row:
                identifier(row, field_name, where)
        file_ids = set()
        for number, item in enumerate(row["files"], 1):
            location = f"{where} 파일 {number}번"
            require(isinstance(item, dict), f"{location}에 객체가 필요합니다.")
            key = identifier(item, "id", location)
            if inventory:
                require(item.keys() == {"id", "kind"}, f"{location}에 id와 kind가 필요합니다.")
                choice(item["kind"], KINDS, f"{location} kind")
                require(key not in file_ids, f"{location}의 id가 중복됐습니다.")
                file_ids.add(key)
            else:
                status = choice(item.get("status"), OUTCOMES, f"{location} status")
                file_fields = {"id", "status"}
                if status != "checked":
                    file_fields.add("reason")
                    choice(item.get("reason"), REASONS, f"{location} reason")
                elif "refs" in item:
                    file_fields.add("refs")
                require(item.keys() == file_fields, f"{location}의 필드를 확인하세요.")
    return project, data[field]


def compare_files(expected, submitted):
    """Only unique, completed inspections of required file IDs count."""
    expected_kinds = {item["id"]: KINDS[item["kind"]] for item in expected}
    seen = set()
    gaps = Counter()
    incomplete = set()
    for item in submitted:
        key = item["id"]
        kind = expected_kinds.get(key, "목록 외")
        if key in seen:
            gaps[f"{kind} 중복 결과"] += 1
            incomplete.add(key)
        elif key not in expected_kinds:
            gaps["목록 외 파일"] += 1
        seen.add(key)
        if item["status"] != "checked":
            gaps[f"{kind} {OUTCOMES[item['status']]}({REASONS[item['reason']]})"] += 1
            incomplete.add(key)
    for key, kind in expected_kinds.items():
        if key not in seen:
            gaps[f"{kind} 미검사"] += 1
    count = len(expected_kinds.keys() & (seen - incomplete))
    return count, [f"{reason} {number}건" for reason, number in sorted(gaps.items())]


@dataclass
class TargetCheck:
    number: int
    app: str
    environment: str
    build: Optional[int]
    rule_version: Optional[int]
    evidence: list
    total_files: int
    checked_files: int
    gaps: list

    def describe(self):
        parts = [f"대상 {self.number}번 {self.app}", self.environment]
        if self.build:
            parts.append(f"빌드 {self.build}")
        if self.rule_version:
            parts.append(f"검사 기준 {self.rule_version}판")
        if len(self.evidence) == 1:
            parts.append(f"검사 기록 {self.evidence[0]}번")
        if self.total_files:
            parts.append(f"파일 {self.checked_files}/{self.total_files} 확인")
        return " · ".join(parts + self.gaps)


def binding_gaps(target, result, same_project):
    gaps = []
    if not same_project:
        gaps.append("프로젝트 불일치")
    for key, label in MATCH_FIELDS.items():
        if target.get(key) is None or result.get(key) is None:
            gaps.append(f"{label} 미확인")
        elif target[key] != result[key]:
            reason = f"{label} 불일치"
            if key == "build":
                reason += f" (제출 빌드 {result['build']})"
            gaps.append(reason)
    return gaps


def check_target(number, target, matches, same_project):
    # Never copy a user-provided name, ID, path or free-form reason into output.
    check = TargetCheck(
        number,
        APPS.get(target["app"], "웹"),
        ENVIRONMENTS[target["environment"]],
        target.get("build"),
        target.get("rule_version"),
        [n for n, _ in matches],
        len(target["files"]),
        0,
        [],
    )
    if not target["files"]:
        check.gaps.append("배포 파일 목록 미확정")
    if not matches:
        check.gaps.append("미검사 · 검사 기록 없음")
        return check
    if len(matches) > 1:
        check.gaps.append(f"검사 기록 중복 {len(matches)}건")
        return check
    _, result = matches[0]
    check.gaps.extend(binding_gaps(target, result, same_project))
    if not check.gaps:
        check.checked_files, gaps = compare_files(target["files"], result["files"])
        check.gaps.extend(gaps)
    return check


@dataclass
class Scope:
    state: str
    targets: list
    submitted: int
    unmatched: list

    @property
    def checked(self):
        return sum(not target.gaps for target in self.targets)

    def summary(self, *, recommend=True):
        prefix = "배포 보류 · " if recommend else ""
        if self.state == "unknown":
            return [
                f"{prefix}전체 범위 미확정 · 검사 기록 {self.submitted}건 제출",
                "배포 담당자가 deployment.json에 이번 배포 대상과 파일 목록을 제공해야 합니다.",
            ]
        progress = f"웹 {len(self.targets)}개 중 {self.checked}개 확인"
        if self.state == "complete":
            lines = [f"파일 검사 범위 확인 · {progress}"]
        else:
            lines = [f"{prefix}{progress}"]
            lines.extend(target.describe() for target in self.targets if target.gaps)
            if self.unmatched:
                lines.append(f"배포 목록에 없는 앱 또는 환경의 검사 기록 {len(self.unmatched)}건")
            lines.append("배포 목록을 확인하고 이번 빌드의 검사 기록을 coverage.json에 연결하세요.")
        lines.extend(target.describe() for target in self.targets if not target.gaps)
        return lines


def compare_scope(deployment, coverage):
    project, targets = read_records(deployment, inventory=True)
    submitted_project, records = read_records(coverage, inventory=False)
    if not targets:
        return Scope("unknown", [], len(records), [])
    results = defaultdict(list)
    for number, record in enumerate(records, 1):
        results[record["app"], record["environment"]].append((number, record))
    checks = []
    for number, target in enumerate(targets, 1):
        matches = results.pop((target["app"], target["environment"]), [])
        checks.append(check_target(number, target, matches, project == submitted_project))
    unmatched = sorted(n for group in results.values() for n, _ in group)
    complete = not unmatched and all(not check.gaps for check in checks)
    return Scope("complete" if complete else "partial", checks, len(records), unmatched)
