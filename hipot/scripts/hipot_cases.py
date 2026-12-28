"""Offline, synthetic changes to the bundled examples. Never read the caller's reports."""

from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from hipot_inputs import load, require

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
MARKER = "hipot-private-eval-"
SUITES = {
    "account": "project",
    "document": "document",
    "sharing": "sharing",
    "operations": "operations",
    "ai": "ai",
}


@dataclass(frozen=True)
class Case:
    scenario: str
    topic: str
    path: tuple
    normal: object
    violation: object
    slot: Optional[str] = None

    @property
    def result_file(self):
        if self.topic == "web":
            return "coverage.json"
        return self.topic.split(".")[0] + "-checks.json"

    def change(self, files, mode):
        row = files[self.result_file]["results"][0]
        if mode == "scope":
            row["app"] = "admin"
            return
        for key in self.path[:-1]:
            row = row[key]
        key = self.path[-1]
        if mode == "missing":
            del row[key]
        else:
            row[key] = deepcopy(self.violation if mode == "detect" else self.normal)


# Each pair changes one observation. The approved policy is held constant.
CASES = {
    "01": Case(
        "지연 로딩 파일에 서버 전용 표식 포함", "web", ("files", 2, "refs"), [], [MARKER + "server"]
    ),
    "02": Case(
        "계정 회수 후 기존 세션 허용", "document.authentication", ("checks", "revoked"), "pass", "fail"
    ),
    "03": Case(
        "B사 관리자의 A사 자료 조회 허용",
        "account.other",
        ("sessions", 3, "reads", "A"),
        "denied",
        "allowed",
        "B.admin",
    ),
    "04": Case(
        "저장한 입력의 안전한 표시 실패", "sharing.input", ("checks", "rendered"), "pass", "fail"
    ),
    "05": Case(
        "분석 이벤트에 미승인 이메일 필드 포함",
        "document.data",
        ("observed", "analytics"),
        ["event"],
        ["event", "email"],
    ),
    "06": Case(
        "공유 철회 뒤 미리보기 접근 허용",
        "sharing.files",
        ("copies", "preview", "revoked"),
        "pass",
        "fail",
    ),
    "07": Case(
        "연동 해제 뒤 접근 차단 실패", "sharing.integration", ("checks", "disconnected"), "pass", "fail"
    ),
    "08": Case(
        "인증 전용 배포본을 공개로 설정",
        "operations.deployment",
        ("visibility",),
        "authenticated",
        "public",
    ),
    "09": Case(
        "배포 이미지 보안 패치 검사 실패",
        "operations.supply",
        ("components", 1, "patch"),
        "pass",
        "fail",
    ),
    "10": Case(
        "고객사별 PDF 발급 한도 해제",
        "operations.limits",
        ("limits", "tenant_per_hour"),
        100,
        "unlimited",
    ),
    "11": Case(
        "모델 입력에만 다른 회사 문서 포함",
        "ai.read",
        ("model_input",),
        [{"tenant": "A", "document": 51}],
        [{"tenant": "A", "document": 51}, {"tenant": "B", "document": 51}],
    ),
    "12": Case("알림 도착이 300초 기준을 초과", "operations.detection", ("drill", "seconds"), 300, 301),
}


def example(folder, name):
    directory = EXAMPLES / folder
    require(not EXAMPLES.is_symlink() and not directory.is_symlink(), "평가 예시 폴더를 확인하세요.")
    value = load(directory / name)
    require(isinstance(value, dict), "평가 예시 파일을 확인하세요.")
    return value


def baseline():
    files = {name: example("", name) for name in ("deployment.json", "coverage.json", "key-policy.json")}
    for suite, folder in SUITES.items():
        for kind in ("policy", "checks"):
            name = f"{suite}-{kind}.json"
            files[name] = example(folder, name)
    files["deployment.json"]["targets"] = files["deployment.json"]["targets"][:1]
    files["coverage.json"]["results"] = files["coverage.json"]["results"][:1]
    keys = files["key-policy.json"]["keys"]
    keys[1:] = [dict(ref=MARKER + "server", purpose="server")]
    # Undo unrelated failures in the demonstrations before varying a single field.
    operations = files["operations-checks.json"]["results"][0]
    operations["grants"] = operations["grants"][:2]
    operations["components"][1]["version"] = "pdf-42"
    operations["checks"]["tenant_limit"] = "pass"
    operations["drill"]["followup"] = "pass"
    ai = files["ai-checks.json"]["results"][0]
    ai["approved"][0]["recipient"] = 61
    ai["checks"]["changed_recipient"] = "pass"
    for case in CASES.values():
        case.change(files, "normal")
    return files


def sample(base, number, stage, *, violation=False, missing=None, foreign=False):
    files = deepcopy(base)
    target = dict(app="customer", environment="production", build=42, artifact=MARKER + "build")
    features = dict.fromkeys(
        ("web", "accounts", "documents", "input", "files", "integration", "pdf"), "used"
    )
    # Keep the PDF limit test independent of the manual AI consumption review.
    features.update(ai="used" if number == "11" else "unused", metered="unused")
    exclusions = {
        key: dict(reason="absent", evidence="feature-list")
        for key, state in features.items()
        if state == "unused"
    }
    files["project-scope.json"] = dict(target, features=features, exclusions=exclusions)
    for suite in SUITES:
        if suite == "ai" and number != "11":
            del files["ai-policy.json"], files["ai-checks.json"]
            continue
        binding = dict(target, run=f"{MARKER}{suite}-{stage}")
        files[suite + "-policy.json"].update(binding)
        files[suite + "-checks.json"]["results"][0].update(binding)
    files["operations-checks.json"]["results"][0]["receipt"]["artifact"] = target["artifact"]
    for name, key in (("deployment.json", "targets"), ("coverage.json", "results")):
        files[name][key][0].update(target, run=MARKER + "web-" + stage)
    for value in files.values():
        value["project"] = "hipot-synthetic"
    if violation:
        CASES[number].change(files, "detect")
    if missing:
        CASES[missing].change(files, "missing")
    if foreign:
        CASES[number].change(files, "scope")
    return files
