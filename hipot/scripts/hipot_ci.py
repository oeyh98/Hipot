"""Read one dedicated account regression suite. Never execute tests or use account credentials."""

from collections import Counter
from dataclasses import dataclass
import re
from xml.etree import ElementTree as ET

from hipot_access import CHANGE_FIELDS, FIELDS, MEASUREMENTS
from hipot_inputs import MAX_SIZE, identifier, read_bytes, require

JUNIT = "account-junit.xml"
SUITE_FIELDS = {
    "project",
    "app",
    "environment",
    "build",
    "artifact",
    "source",
    "run",
    "rule_version",
}
MEASURED = {f"{name}_{part}" for name in CHANGE_FIELDS for part in MEASUREMENTS}
CASE_FIELDS = {
    "account",
    "signup",
    "login",
    "tenant",
    "role",
    "subject",
    "read_A",
    "read_B",
    *FIELDS,
    *MEASURED,
}
RESULTS = {"passed": "통과", "failure": "실패", "error": "시험 오류", "skipped": "미실시"}
COUNTERS = {"failures": "failure", "errors": "error", "skipped": "skipped"}


class SuiteTree(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ValueError(f"{JUNIT}에서 DTD를 사용할 수 없습니다.")


def properties(node, fields, label, prefix):
    groups = node.findall("properties")
    require(len(groups) <= 1, f"{label} properties 중복")
    values = {}
    for entry in groups[0] if groups else ():
        name, value = entry.get("name", ""), entry.get("value")
        require(
            entry.tag == "property" and not len(entry) and name.startswith(prefix),
            f"{label} 전용 property를 확인하세요.",
        )
        key = name[len(prefix):]
        require(
            key in fields and key not in values and value is not None,
            f"{label}의 속성 이름·중복·값을 확인하세요.",
        )
        if key in {"account", "subject", "build", "rule_version"}:
            require(re.fullmatch(r"[1-9][0-9]{0,8}", value), f"{label} {key}에 양의 정수가 필요합니다.")
            value = int(value)
        elif key in MEASURED and key.endswith(("_created", "_matched")):
            require(re.fullmatch(r"0|[1-9][0-9]{0,8}", value), f"{label} {key} 건수를 확인하세요.")
            value = int(value)
        values[key] = value
    return values


def check_totals(node, outcomes, required):
    counts = Counter(outcomes.values())
    expected = {"tests": len(outcomes), **{key: counts[event] for key, event in COUNTERS.items()}}
    for key, number in expected.items():
        if required or key in node.attrib:
            require(node.get(key) == str(number), f"{JUNIT} {key} 집계와 개별 결과를 대조하세요.")


def read_junit(directory, stream=None):
    if stream is None:
        return parse_junit(read_bytes(directory / JUNIT))
    require(
        not any(
            path.exists() or path.is_symlink()
            for path in (directory / JUNIT, directory / "account-checks.json")
        ),
        "계정 시험 결과 파일과 --junit-stdin을 함께 사용할 수 없습니다.",
    )
    require(not stream.isatty(), "CI에서 계정 전용 JUnit을 표준 입력으로 연결하세요.")
    raw = stream.read(MAX_SIZE + 1)
    require(raw, "표준 입력에 계정 전용 JUnit이 없습니다.")
    require(len(raw) <= MAX_SIZE, "계정 전용 JUnit 크기가 4 MiB를 넘습니다.")
    return parse_junit(raw)


def parse_junit(raw):
    if raw is None:
        return None, None
    try:
        text = raw.decode("utf-8-sig")
        require("\0" not in text, f"{JUNIT} UTF-8 XML을 확인하세요.")
        root = ET.fromstring(text, parser=ET.XMLParser(target=SuiteTree()))
    except (ET.ParseError, UnicodeError, LookupError):
        raise ValueError(f"{JUNIT} UTF-8 XML 문법을 확인하세요.") from None
    if root.tag == "testsuites":
        require(len(root) == 1, f"{JUNIT}에는 계정 전용 testsuite 하나가 필요합니다.")
        suite = root[0]
    else:
        suite = root
    allowed = {"properties", "testcase", "system-out", "system-err"}
    require(
        suite.tag == "testsuite" and all(child.tag in allowed for child in suite),
        f"{JUNIT} 계정 전용 testsuite를 확인하세요.",
    )
    # Logs and outcome markers may contain text, never another test or outcome.
    for element in suite.iter():
        if element.tag in {"system-out", "system-err", *COUNTERS.values()}:
            require(not len(element), f"{JUNIT} 실행 결과의 중첩 태그를 확인하세요.")
    # Read legacy reports as a whole. A run cannot mix old and new properties.
    legacy = any(
        prop.get("name", "").startswith("guard.") for prop in suite.findall("properties/property")
    )
    prefix = "guard." if legacy else "hipot."
    row = properties(suite, SUITE_FIELDS, JUNIT, prefix)
    require(
        row,
        "계정 전용 JUnit에 hipot.* 속성이 필요합니다. 일반 시험 결과만으로는 계정 권한을 확인할 수 없습니다.",
    )
    project = identifier(row, "project", JUNIT)
    del row["project"]
    cases = suite.findall("testcase")
    require(len(cases) <= 4, f"{JUNIT} 한 실행에 A·B사의 회원과 관리자 각 한 명만 제출하세요.")
    sessions, outcomes = [], {}
    for n, case in enumerate(cases, 1):
        label = f"{JUNIT} 시험 {n}번"
        require(
            case.get("status", "run") == "run" and "result" not in case.attrib,
            f"{label} 실행 상태를 확인하세요.",
        )
        markers = [
            child.tag for child in case if child.tag not in ("properties", "system-out", "system-err")
        ]
        require(
            not markers or (len(markers) == 1 and markers[0] in COUNTERS.values()),
            f"{label} 실패·오류·미실시 표시를 확인하세요.",
        )
        outcome = markers[0] if markers else "passed"
        session = properties(case, CASE_FIELDS, label, prefix)
        account = session.get("account")
        require(account and account not in outcomes, f"{label} {prefix}account 누락 또는 중복")
        outcomes[account] = outcome
        session["reads"] = {
            tenant: session.pop("read_" + tenant)
            for tenant in ("A", "B")
            if "read_" + tenant in session
        }
        access = {key: session.pop(key) for key in FIELDS if key in session}
        for name in CHANGE_FIELDS:
            measurement = {
                part: session.pop(f"{name}_{part}")
                for part in MEASUREMENTS
                if f"{name}_{part}" in session
            }
            if measurement:
                require(
                    name not in access, f"{label} {name}의 분류와 관찰값을 함께 제출할 수 없습니다."
                )
                access[name] = measurement
        if access:
            session["access"] = access
        sessions.append(session)
    check_totals(suite, outcomes, True)
    if root is not suite:
        check_totals(root, outcomes, False)
    return {"project": project, "results": [dict(row, sessions=sessions)]}, outcomes


@dataclass
class AccountGate:
    code: int
    passed: int
    failed: int
    pending: int
    excluded: int

    def describe(self):
        label = {0: "기준 충족", 1: "조치 필요", 3: "확인 필요"}[self.code]
        total = self.passed + self.failed + self.pending + self.excluded
        return (
            f"CI 계정 회귀 검사 · 앱·환경 {total}개 · {label} · 종료 코드 {self.code} · "
            f"통과 {self.passed} · 조치 {self.failed} · 미확인 {self.pending} · 제외 {self.excluded}"
        )


def account_gate(report):
    """CI opt-in. Missing targets or no applicable, verified account suite must never go green."""
    if report.apps:
        targets = [(item.project, item.reports.get("account")) for item in report.apps.targets]
    else:
        targets = [(report.project, report.accounts)]
    counts = Counter()
    if not report.apps:
        counts["pending"] = max(0, len(report.scope.targets) - 1)
    for project, accounts in targets:
        if accounts and accounts.status in ("fix", "restore"):
            counts["failed"] += 1
        elif project and project.features["accounts"] != "used":
            checks = [task for task in project.areas["02"].tasks if task.feature == "accounts"]
            excluded = not accounts and checks and checks[0].status == "excluded"
            counts["excluded" if excluded else "pending"] += 1
        elif accounts and accounts.status == "verified":
            counts["passed"] += 1
        else:
            counts["pending"] += 1
    code = 1 if counts["failed"] else 3 if counts["pending"] or not counts["passed"] else 0
    return AccountGate(code, counts["passed"], counts["failed"], counts["pending"], counts["excluded"])
