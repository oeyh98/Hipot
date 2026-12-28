"""Check existing setup and evidence filenames. Never open evidence or create records."""

from collections import defaultdict
from itertools import islice
import json
import os
import re
import stat

from guard_apps import APP_FILES, NAMES
from guard_build import folder
from guard_ci import JUNIT
from guard_evidence import checks_label
from guard_inputs import MAX_SIZE, parse_json, require
from guard_project import FEATURES, FILENAME, SOURCES, policy_groups, read_inventory
from guard_scope import APPS, ENVIRONMENTS, MATCH_FIELDS, read_records
from guard_source import read_regular, regular

DEPLOY = "deployment.json"
WEB = {"coverage.json", "key-policy.json"}
TOP = "security-reports/"
MAX_APPS = 100
MAX_TOTAL = 4 * MAX_SIZE
PRIORITY = (
    "invalid",
    "layout",
    "binding",
    "duplicate",
    "deployment",
    "policy",
    "checks",
    "coverage",
    "exclusion",
    "unknown",
)
LIMIT = 20
OWNERS = {
    "account": "인증 담당자",
    "document": "문서 담당자",
    "sharing": "입력·파일·연동 담당자",
    "operations": "배포 담당자",
    "ai": "AI 담당자",
}


def entries(fd, limit):
    with os.scandir(fd) as stream:
        names = [item.name for item in islice(stream, limit + 2) if item.name != ".DS_Store"]
    require(len(names) <= limit, "목록 한도")
    return names


def info(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


class Checklist:
    def __init__(self):
        self.remaining = MAX_TOTAL
        self.issues = []
        self.notes = []
        self.observed = {}
        self.targets = 0
        self.multi = False

    def need(self, kind, where, action):
        self.issues.append(dict(kind=kind, where=where, action=action))

    def config(self, fd, name, before):
        # These are the only two files whose contents are needed. No values become paths.
        require(name in (DEPLOY, FILENAME), "설정 파일")
        raw = read_regular(fd, name, before, min(MAX_SIZE, self.remaining))
        self.remaining -= len(raw)
        data = parse_json(raw, name)
        if name == DEPLOY:
            read_records(data, inventory=True)
        else:
            read_inventory(data)
        return data

    def inspect(self, fd, where, allowed):
        names, settings = set(), {}
        for name in sorted(allowed):
            before = info(fd, name)
            if before is None:
                continue
            names.add(name)
            if not regular(before) or not 0 < before.st_size <= MAX_SIZE:
                self.need(
                    "invalid", where, f"{name}의 링크·형식과 크기(1바이트~4 MiB)를 확인하세요."
                )
                continue
            if name in (DEPLOY, FILENAME):
                try:
                    settings[name] = self.config(fd, name, before)
                except (ValueError, OSError):
                    self.need(
                        "invalid", where, f"{name}의 내용과 읽기 권한, 설정 합계 한도를 확인하세요."
                    )
        self.observed[where] = sorted(names)
        return names, settings

    def evidence(self, where, names, profile):
        features = profile["features"] if profile else {}
        used = policy_groups(features)
        if {JUNIT, "account-checks.json"} <= names:
            self.need("duplicate", where, f"account-checks.json과 {JUNIT} 중 한 형식만 제출하세요.")
        for group in NAMES:
            policy, checks = f"{group}-policy.json", f"{group}-checks.json"
            has_result = checks in names or (group == "account" and JUNIT in names)
            if group not in used and policy not in names and not has_result:
                continue
            owner = OWNERS.get(group, "운영 담당자")
            if policy not in names:
                self.need("policy", where, f"{owner}에게 승인 기준을 요청하세요 · {policy}")
            if not has_result:
                self.need(
                    "checks",
                    where,
                    f"{owner}와 이번 빌드의 검사 기록을 준비하세요 · {checks_label(policy)}",
                )
        if not profile:
            return
        for key in ("accounts", "documents", "pdf"):
            group = SOURCES[key]
            records = {f"{group}-policy.json", f"{group}-checks.json"}
            if key == "accounts":
                records.add(JUNIT)
            if features.get(key) == "unused" and names & records:
                self.need(
                    "binding",
                    where,
                    f"{FEATURES[key][0]} 미사용 선언과 제출 자료가 맞는지 review로 확인하세요.",
                )
        pending = [
            FEATURES[k][0]
            for k in FEATURES
            if features.get(k) == "unused" and k not in profile.get("exclusions", {})
        ]
        if pending:
            self.need(
                "exclusion", where, "미사용 사유와 근거 번호를 확인하세요 · " + ", ".join(pending)
            )
        unknown = [k for k in FEATURES if features.get(k, "unknown") == "unknown"]
        if unknown:
            labels = ", ".join(FEATURES[k][0] for k in unknown)
            self.need("unknown", where, f"{FEATURES[unknown[0]][1]} 미확인 · {labels}")
        if any(features.get(k) == "used" for k in ("metered", "ai")):
            self.notes.append(f"{where} · 유료 작업 한도와 예산 경보 시험은 별도로 확인하세요.")

    def subfolders(self, fd):
        with folder("apps", fd) as apps:
            folders = entries(apps, MAX_APPS)
            require(all(re.fullmatch(r"[1-9][0-9]{0,8}", n) for n in folders), "앱 번호")
            for number in sorted(folders, key=int):
                where = f"apps/{number}/"
                try:
                    with folder(number, apps) as sub:
                        require(set(entries(sub, len(APP_FILES))) <= APP_FILES, "앱 자료")
                        names, settings = self.inspect(sub, where, APP_FILES)
                except (ValueError, OSError):
                    self.need("invalid", where, "일반 폴더에 기능 목록과 기능별 자료만 두세요.")
                    continue
                if FILENAME not in names:
                    self.need("binding", where, f"이번 배포본의 {FILENAME}을 준비하세요.")
                if FILENAME in settings:
                    yield where, names, settings[FILENAME]

    def targets_for(self, deployment):
        targets = deployment["targets"] if deployment else []
        require(len(targets) <= MAX_APPS, "대상 한도")
        self.targets = len(targets)
        lookup = {}
        for i, target in enumerate(targets, 1):
            key = target["app"], target["environment"]
            title = f"대상 {i}번 {APPS.get(key[0], '앱')} · {ENVIRONMENTS[key[1]]}"
            if target.get("build"):
                title += f" · 빌드 {target['build']}"
            lookup[key] = (title, target)
            gaps = [k for k in ("files", *MATCH_FIELDS) if not target.get(k)]
            if gaps:
                labels = {"files": "배포 파일 목록", **MATCH_FIELDS}
                missing = ", ".join(f"{labels[k]}({k})" for k in gaps)
                self.need(
                    "deployment", title, f"최상위 {DEPLOY}에 빠진 항목을 채워 주세요 · {missing}"
                )
        return lookup

    def match(self, fd, deployment, targets):
        matches = defaultdict(list)
        mismatched = set()
        for where, names, profile in self.subfolders(fd):
            key = profile["app"], profile["environment"]
            if key not in targets or profile["project"] != deployment["project"]:
                self.need("binding", where, "배포 목록과 프로젝트·앱·환경을 대조하세요.")
                continue
            title, target = targets[key]
            if any(profile[k] != target.get(k) for k in ("build", "artifact")):
                mismatched.add(key)
                self.need("binding", where, f"{title} · 기능 목록의 빌드·산출물을 대조하세요.")
                continue
            matches[key].append((where, names, profile))
        for key, (title, _) in targets.items():
            rows = matches[key]
            if not rows:
                if key not in mismatched:
                    self.need(
                        "binding", title, f"apps/번호/에 이번 배포본의 {FILENAME}을 준비하세요."
                    )
            elif len(rows) > 1:
                self.need(
                    "duplicate",
                    title,
                    "중복 기능 목록을 대조하세요 · " + ", ".join(row[0] for row in rows),
                )
            else:
                where, names, profile = rows[0]
                self.notes.append(f"{title} · {where}")
                if profile["features"].get("web") == "unused":
                    self.need("binding", where, "웹 미사용 선언과 배포 대상을 대조하세요.")
                self.evidence(where, names, profile)

    def collect(self, fd):
        names, settings = self.inspect(fd, TOP, APP_FILES | WEB | {DEPLOY})
        deployment, profile = settings.get(DEPLOY), settings.get(FILENAME)
        targets = self.targets_for(deployment)
        app_info = info(fd, "apps")
        apps = app_info is not None
        if apps and not stat.S_ISDIR(app_info.st_mode):
            self.need("invalid", TOP, "apps는 링크가 아닌 일반 폴더여야 합니다.")
            return
        # One feature inventory may refer to any one target of a web deployment.
        self.multi = apps or (len(targets) > 1 and FILENAME not in names)
        web = profile and profile["features"].get("web")
        if web == "used" or apps or DEPLOY in names or names & WEB:
            if not targets and (deployment is not None or DEPLOY not in names):
                self.need("deployment", TOP, f"{DEPLOY}에 이번 웹 배포 대상을 등록하세요.")
            if "coverage.json" not in names:
                self.need(
                    "coverage",
                    TOP,
                    "웹 담당자와 파일·브라우저 검사 기록 coverage.json을 준비하세요.",
                )
            if "key-policy.json" not in names:
                self.notes.append(
                    "키가 관찰됐다면 최상위 key-policy.json에 용도와 권한을 준비하세요."
                )
            if web == "unused":
                self.need("binding", TOP, "웹 미사용 선언과 제출 자료를 대조하세요.")
        if self.multi:
            if apps and names & APP_FILES:
                self.need(
                    "layout",
                    TOP,
                    "최상위 기능 자료와 앱별 자료가 섞였습니다. 앱별 위치를 확인하세요.",
                )
            if not apps:
                self.need("layout", TOP, "여러 배포 대상의 기능 목록을 apps/번호/별로 준비하세요.")
            elif targets:
                self.match(fd, deployment, targets)
            return
        if FILENAME not in names:
            self.need(
                "binding",
                TOP,
                f"{FILENAME}을 준비하세요. 기존 기록만 검토하려면 review를 사용하세요.",
            )
        if profile and targets:
            match = targets.get((profile["app"], profile["environment"]))
            if (
                not match
                or profile["project"] != deployment["project"]
                or any(profile[k] != match[1].get(k) for k in ("build", "artifact"))
            ):
                self.need(
                    "binding",
                    TOP,
                    "기능 목록과 배포 목록의 프로젝트·앱·환경·빌드·산출물을 대조하세요.",
                )
                return
            if len(targets) > 1:
                self.notes.append(f"기능 목록 · {match[0]} · 웹 기록은 전체 배포 대상 기준")
        self.evidence(TOP, names, profile)

    def result(self):
        self.issues.sort(key=lambda row: PRIORITY.index(row["kind"]))
        first = self.issues[0] if self.issues else None
        next_action = (
            first["where"] + " · " + first["action"]
            if first
            else ("review apps" if self.multi else "review") + "로 제출한 내용을 검토하세요."
        )
        return dict(
            mode="preparation",
            evidence_reviewed=False,
            multi=self.multi,
            web_targets=self.targets,
            next_action=next_action,
            issues=self.issues,
            observed=self.observed,
            notes=self.notes,
            exit_code=2 if first and first["kind"] == "invalid" else int(bool(first)),
        )


def lines(report):
    issues = report["issues"]
    yield f"[Guard · 검사 준비] 확인할 항목 {len(issues)}건 · 증빙 내용 미검토"
    yield "다음 행동 · " + report["next_action"]
    for item in issues[1:LIMIT]:
        yield f"  {item['where']} · {item['action']}"
    if len(issues) > LIMIT:
        yield f"추가 확인 {len(issues) - LIMIT}건 · --check-inputs --json에서 전체 목록 확인"
    for note in report["notes"][:LIMIT]:
        yield note
    for where, files in list(report["observed"].items())[:LIMIT]:
        yield f"파일명 확인 · {where} · " + (", ".join(files) or "해당 자료 없음")
    if max(len(report["notes"]), len(report["observed"])) > LIMIT:
        yield "일부 안내와 파일명은 생략했습니다. --check-inputs --json에서 전체 목록을 확인하세요."
    yield "준비 확인은 보안 검사와 다릅니다. 검사 결과와 배포 가능 여부는 별도로 확인하세요."


def check_inputs(path, *, as_json=False):
    check = Checklist()
    try:
        if info(None, path) is None:
            check.need("layout", TOP, "init 미리보기로 새 프로젝트의 범위를 정하세요.")
        else:
            with folder(path) as fd:
                check.collect(fd)
    except (OSError, ValueError):
        check.need("invalid", TOP, "입력 폴더와 앱 번호, 대상 수 한도 및 읽기 권한을 확인하세요.")
    report = check.result()
    if as_json:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        print(*lines(report), sep="\n")
    return report["exit_code"]
