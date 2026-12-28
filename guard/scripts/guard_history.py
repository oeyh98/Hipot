"""Compare project-scoped review outcomes, retaining the last conclusive observation across gaps."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import re

from guard_access import FIELDS, SESSION_FIELDS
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
)
from guard_grants import grants
from guard_inputs import identifier, load, parse_json, positive_number, read_bytes, require
from guard_scope import APPS, ENVIRONMENTS

VERSION = 13
DRILLS = ("alerts", "volume", "downloads")
DRILL_PREFIXES = tuple(name + "." for name in DRILLS) + ("sharing.grant_alert",)
SINGLE_RECEIPT = ("sessions", "admin", "exports", "suspension")
RECEIPT_PREFIXES = tuple(name + "." for name in SINGLE_RECEIPT)
PURPOSE_TOPICS = {f"document.{key}": label for key, label in PURPOSE_AREAS.items()}
RECOVERY_TOPICS = {f"alerts.{key}": label for key, label in RECOVERY_AREAS.items()}
PREVIOUS = "previous-ledger.json"
SCOPE = "history-scope.json"
EVENTS = {
    "reopened": "재발",
    "new": "신규 발견",
    "ongoing": "지속",
    "pending": "확인 필요",
    "resolved": "해결",
}
TOPICS = {
    **{f"suspension.{key}": label for key, label in SUSPENSION_AREAS.items()},
    **{f"suspension.{key}": label for key, label in RESTORATION_AREAS.items()},
    **{f"downloads.{key}": label for key, label in DOWNLOAD_AREAS.items()},
    **PURPOSE_TOPICS,
    **{f"volume.{key}": label for key, label in VOLUME_AREAS.items()},
    **{f"volume.{key}": label for key, label in VOLUME_CONTROLS.items()},
    **{f"exports.{key}": label for key, label in EXPORT_AREAS.items()},
    **{f"admin.{key}": label for key, label in ADMIN_AREAS.items()},
    **{f"sessions.{key}": label for key, label in SESSION_AREAS.items()},
    **{f"revocation.{key}": label for key, label in REVOCATION_AREAS.items()},
    **RECOVERY_TOPICS,
    **{f"alerts.{key}": label + " 모의 경보" for key, (_, label) in ALERT_AREAS.items()},
    "web": "공개 배포 후보의 서버 전용 값",
    "account.authentication": "가입·로그인과 소속·역할",
    "account.own": "소속 회사 자료 조회 차단",
    "account.other": "타사 자료 접근 허용",
    **{"account." + key: label for key, label in FIELDS.items()},
    "document.authentication": "견적서 인증·세션",
    "document.isolation": "견적서 고객사 격리",
    "document.data": "견적서 전달 필드",
    "document.field_recheck": "노출 사건의 수정본 전달 필드 재검사",
    "sharing.input": "공개 입력",
    "sharing.files": "파일 공유",
    "sharing.integration": "외부 연동",
    "sharing.grant_alert": "외부 연동 신규 권한 경보",
    "operations.deployment": "배포 권한",
    "operations.supply": "공급망",
    "operations.limits": "사용량 한도",
    "operations.detection": "탐지·대응",
    "ai.read": "AI 문서 열람",
    "ai.send": "AI 발송 승인",
    "issue.tenant": "고객사별 자료 분리",
    "issue.public-build": "공개 배포본의 비밀값 관리",
    "issue.proxy": "접속 주소 기록",
    "issue.dependency": "라이브러리 버전",
    "issue.general": "기타 보안 조치",
}
ROLES = {"member": "회원", "admin": "관리자"}
SLOTS = {f"{t}.{r}": f"{t}사 {label}" for t in ("A", "B") for r, label in ROLES.items()}
NOTE = "해결은 해당 검사의 제출 기준에 한정됩니다. 배포 승인과 사고 종결은 별도로 확인하세요."
REASONS = {
    "missing": "비교 가능한 검사·확인 기록 없음",
    "older": "이전보다 낮은 빌드 번호",
    "artifact": "같은 빌드 번호에 서로 다른 산출물",
    "run": "판정 변경에 필요한 새 실행 증빙 없음",
    "drill": "이전 모의 사건 또는 수신·관찰 증빙 번호 재사용",
    "recovery": "같은 중단 구간의 새 복구 증빙 필요",
    "revocation": "같은 초대 사건의 새 회수·정상 접근 증빙 필요",
    "sessions": "같은 기기와 세션 목록의 새 시험 증빙 필요",
    "suspension": "같은 공유 중지 대상·대조 파일·소유자의 새 시험 증빙 필요",
    "restoration": "같은 파일과 승인 열람자 목록의 새 복원 증빙 필요",
    "admin": "같은 관리자와 인증 요건의 새 시험 증빙 필요",
    "exports": "같은 사용자와 역할별 내보내기 한도의 새 시험 증빙 필요",
    "exposure": "같은 노출 사건에 대한 새 재검사 증빙 필요",
    "purposes": "같은 경로의 필드 사용 목적에 대한 새 검토 증빙 필요",
    "review": "재검증 결과와 독립 확인 기록 대조 필요",
}
INVALID = "이전 원장의 history 형식과 중복 항목을 확인하세요."


def token(*fields):
    # Use only aliases and rule identifiers. No key values, subjects, logs or titles.
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode("utf-8")).hexdigest()


def valid_token(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def read_previous(directory, path):
    """Load one ledger once. Only validated history is passed to the decision engine."""
    default = directory / PREVIOUS
    if path is not None:
        require(
            not default.exists() and not default.is_symlink(),
            f"{PREVIOUS}과 --previous 중 하나만 사용하세요.",
        )
    raw = read_bytes(path if path is not None else default, label=PREVIOUS)
    if raw is None:
        require(path is None, "지정한 이전 원장 파일이 없습니다.")
        return None, None
    data = parse_json(raw, PREVIOUS)
    require(
        isinstance(data, dict) and type(data.get("version")) is int and data["version"] == VERSION,
        f"이전 원장은 {VERSION}판이 필요합니다. 이전 검사 입력으로 원장을 다시 저장하세요.",
    )
    require(data.get("demo") is False, "가상 예시 원장은 실제 검사와 비교할 수 없습니다.")
    history = data.get("history")
    require(
        isinstance(history, dict),
        f"이전 검사에 {SCOPE} 등 프로젝트 기준을 지정하고 다시 저장하세요.",
    )
    require(
        history.keys() == {"project", "items", "compared", "counts"}
        and valid_token(history.get("project"))
        and isinstance(history.get("items"), list)
        and type(history.get("compared")) is bool
        and isinstance(history.get("counts"), dict)
        and history["counts"].keys() == EVENTS.keys(),
        INVALID,
    )
    seen = set()
    for row in history["items"]:
        require(isinstance(row, dict) and isinstance(row.get("topic"), str), INVALID)
        drill = row["topic"].startswith(DRILL_PREFIXES)
        revocation = row["topic"].startswith("revocation.")
        single_receipt = (
            row["topic"].startswith(RECEIPT_PREFIXES)
            or row["topic"] == "document.field_recheck"
            or row["topic"] in PURPOSE_TOPICS
        )
        require(
            row.keys()
            == {
                "id",
                "topic",
                "app",
                "environment",
                "slot",
                "number",
                "build",
                "artifact",
                "run",
                "state",
                "event",
                "before",
                "reason",
            }
            | ({"event_ref", "receipt_ref"} if drill else set())
            | ({"receipt_ref"} if single_receipt else set())
            | ({"receipt_ref", "control_ref"} if revocation else set()),
            INVALID,
        )
        if single_receipt or revocation:
            require(valid_token(row["receipt_ref"]), INVALID)
        if revocation:
            require(row["control_ref"] is None or valid_token(row["control_ref"]), INVALID)
        if drill:
            require(valid_token(row["event_ref"]), INVALID)
            require(
                valid_token(row["receipt_ref"])
                or (row["receipt_ref"] is None and row["state"] == "open"),
                INVALID,
            )
        key, topic = row["id"], row["topic"]
        require(
            valid_token(key) and key not in seen and isinstance(topic, str) and topic in TOPICS,
            INVALID,
        )
        seen.add(key)
        states = {
            "open": ("baseline", "new", "ongoing", "reopened", "pending"),
            "resolved": ("resolved", "quiet", "pending"),
            "clean": ("quiet", "pending"),
        }
        require(isinstance(row["state"], str) and row["event"] in states.get(row["state"], ()), INVALID)
        require(
            row["reason"] in tuple(REASONS) if row["event"] == "pending" else row["reason"] is None,
            INVALID,
        )
        if row["before"] is not None:
            positive_number(row["before"], "과거 빌드")
        require(row["run"] is None or valid_token(row["run"]), INVALID)
        if topic.startswith("issue."):
            positive_number(row["number"], "이전 지적 번호")
            require(
                all(row[k] is None for k in ("app", "environment", "slot", "build", "artifact")),
                INVALID,
            )
            require(
                row["state"] == "open" or (row["state"] == "resolved" and row["run"] is not None),
                INVALID,
            )
        else:
            positive_number(row["build"], "이전 빌드")
            positive_number(row["number"], "이전 문항·대상 번호")
            require(
                row["app"] in (*APPS, "other") and row["environment"] in tuple(ENVIRONMENTS),
                INVALID,
            )
            require(valid_token(row["artifact"]) and valid_token(row["run"]), INVALID)
            require(
                row["slot"] in tuple(SLOTS) if topic.startswith("account.") else row["slot"] is None,
                INVALID,
            )
    totals = Counter(item["event"] for item in history["items"])
    require(all(type(n) is int and totals[k] == n for k, n in history["counts"].items()), INVALID)
    if history["compared"]:
        require(not totals["baseline"], INVALID)
    else:
        require(not sum(history["counts"].values()), INVALID)
    return history, data


def read_scope(directory):
    data = load(directory / SCOPE)
    if data is None:
        return None, {}
    require(
        isinstance(data, dict) and data.keys() <= {"project", "confirmations"},
        f"{SCOPE} 필드를 확인하세요.",
    )
    project = identifier(data, "project", SCOPE)
    rows = data.get("confirmations", [])
    require(isinstance(rows, list), f"{SCOPE} confirmations 배열을 확인하세요.")
    confirmations = {}
    for n, row in enumerate(rows, 1):
        where = f"{SCOPE} 확인 기록 {n}번"
        require(
            isinstance(row, dict) and row.keys() == {"id", "control", "revision", "evidence", "review"},
            f"{where} 필드를 확인하세요.",
        )
        for field in row:
            identifier(row, field, where)
        require(
            row["id"] not in confirmations and row["review"] != row["evidence"],
            f"{where}의 중복 또는 독립 확인 번호를 대조하세요.",
        )
        confirmations[row["id"]] = row
    return project, confirmations


def describe(row):
    topic = row["topic"]
    parts = []
    if topic.startswith("issue."):
        prefix = "마지막 확인 지적" if row["event"] == "pending" else "현재 지적"
        parts.append(f"{prefix} {row['number']}번")
    else:
        build = str(row["build"])
        if row["before"] and row["before"] != row["build"]:
            build = f"{row['before']} → {build}"
        parts.extend(
            [APPS.get(row["app"], "기타 앱"), ENVIRONMENTS[row["environment"]], f"빌드 {build}"]
        )
        label = "대상" if topic == "web" else "문항"
        parts.append(f"{label} {row['number']}번")
        if row["slot"]:
            parts.append(SLOTS[row["slot"]])
    parts.append(TOPICS[topic])
    if row["event"] == "pending":
        parts.append("마지막 판정 유지 · " + REASONS[row["reason"]])
    return " · ".join(parts)


@dataclass
class History:
    project: str
    compared: bool
    items: list
    counts: dict

    def summary(self):
        return " · ".join(f"{label} {self.counts[key]}건" for key, label in EVENTS.items())

    def next_step(self):
        """Prioritize a change without treating silence or missing evidence as a fix."""
        event = next((key for key in EVENTS if self.counts[key]), None)
        if not event:
            return (
                "기록된 지적의 상태 변동은 없습니다. 이번 검사 범위와 미확인 항목은 별도로 확인하세요."
            )
        if event == "pending":
            return (
                "비교에 필요한 자료를 보완하세요. 아래 사유가 해소될 때까지 마지막 판정을 유지합니다."
            )
        if event == "resolved":
            return (
                "해결로 표시된 검사의 적용 범위를 확인하고 이번 원장을 다음 비교 기준으로 보관하세요."
            )
        return f"{EVENTS[event]} 항목부터 수정하고 같은 대상의 새 실행 기록으로 확인하세요."

    def changes(self):
        for row in self.items:
            if row["event"] in EVENTS:
                yield row["event"], describe(row)


def transition(old, current, *, baseline=False):
    # A clean check that has never failed must not generate a reopening on its first failure.
    if old is None:
        if current["state"] == "awaiting":
            return dict(
                current,
                state="open",
                event="baseline" if baseline else "pending",
                before=None,
                reason=None if baseline else "review",
            )
        event = ("baseline" if baseline else "new") if current["state"] == "open" else "quiet"
        return dict(current, event=event, before=None, reason=None)

    def pending(reason):
        return dict(old, event="pending", before=None, reason=reason)

    if current is None:
        return (
            pending("missing")
            if old["state"] == "open"
            else dict(old, event="quiet", before=None, reason=None)
        )
    require(all(old[k] == current[k] for k in ("topic", "app", "environment", "slot")), INVALID)
    if current["state"] == "awaiting":
        return pending("review")
    was_open = old["state"] == "open"
    is_open = current["state"] == "open"
    if old["build"] is not None:
        if current["build"] < old["build"]:
            return pending("older")
        if current["build"] == old["build"] and current["artifact"] != old["artifact"]:
            return pending("artifact")
    if was_open != is_open and (not current["run"] or old["run"] == current["run"]):
        return pending("run")
    if was_open != is_open and current["topic"] in PURPOSE_TOPICS:
        if old["receipt_ref"] == current["receipt_ref"]:
            return pending("purposes")
    elif was_open != is_open and current["topic"] == "document.field_recheck":
        if old["receipt_ref"] == current["receipt_ref"]:
            return pending("exposure")
    elif was_open != is_open and current["topic"].startswith(RECEIPT_PREFIXES):
        if old["receipt_ref"] == current["receipt_ref"]:
            if current["topic"].startswith("suspension.restore_"):
                return pending("restoration")
            return pending(current["topic"].split(".", 1)[0])
    elif was_open != is_open and current["topic"].startswith("revocation."):
        if old["receipt_ref"] == current["receipt_ref"] or (
            current["control_ref"] and old["control_ref"] == current["control_ref"]
        ):
            return pending("revocation")
    elif was_open != is_open and current["topic"] in RECOVERY_TOPICS:
        # The scope already binds the original outage. A live collection retest needs a fresh probe.
        if old["receipt_ref"] == current["receipt_ref"] or (
            current["topic"] == "alerts.collection" and old["event_ref"] == current["event_ref"]
        ):
            return pending("recovery")
    elif was_open != is_open and current["topic"].startswith(DRILL_PREFIXES):
        if old["event_ref"] == current["event_ref"] or (
            old["receipt_ref"] and old["receipt_ref"] == current["receipt_ref"]
        ):
            return pending("drill")
    if is_open:
        event = {"open": "ongoing", "resolved": "reopened", "clean": "new"}[old["state"]]
        if not current["run"]:
            current = dict(current, run=old["run"])
    else:
        event = "resolved" if was_open else "quiet"
        if old["state"] != "clean":
            current = dict(current, state="resolved")
    return dict(current, event=event, before=old["build"], reason=None)


def alert_evidence(policy, row, part):
    """Identify the approved scope separately from the evidence for a particular run."""
    if part == "grant_alert":
        plan, drill = policy[part], row[part]
        setup = (
            plan["recipient"],
            plan["max_seconds"],
            sorted(grants(plan["added"], "시험 기준")),
            sorted(grants(drill["before"], "변경 전")),
        )
        return setup, plan["id"], drill.get("delivery", {}).get("receipt")
    if part in VOLUME_CONTROLS:
        setup = {**policy["case"], **policy["controls"][part]}
        event = setup.pop("id")
        drill = row["controls"][part]
        # Reordering a drill is harmless. A lighter workload cannot resolve a prior false alarm.
        setup["profile"] = sorted(
            (r["tenant"], r["subject"], r["seconds"], r["rows"]) for r in drill["event"]["requests"]
        )
        return setup, event, drill.get("observation")
    if part in VOLUME_AREAS:
        setup = dict(policy["case"])
        event = setup.pop("id")
        return setup, event, row.get("delivery", {}).get("receipt")
    if part not in RECOVERY_AREAS:
        drill = policy["drills"][part]
        setup = {k: v for k, v in drill.items() if k != "id"}
        submitted = row["drills"][part]
        if part in DOWNLOAD_AREAS:
            # Retain the original workload across reruns, independent of request order.
            setup["profile"] = sorted(
                (r["tenant"], r["subject"], r["seconds"], r["file"], r["result"])
                for r in submitted["event"]["requests"]
            )
        return setup, drill["id"], submitted.get("delivery", {}).get("receipt")
    # An unrelated drill or a changed list of expected events cannot repair a past gap.
    gap = policy["drills"]["audit_gap"]
    criteria = policy["recovery"]
    item = row["recovery"][part]
    setup = (gap["id"], gap["stream"], criteria["gap_seconds"], policy["build"], policy["artifact"])
    if part == "backfill":
        setup += (sorted(criteria["expected"]), sorted(item["before"]))
        return setup, gap["id"], item["receipt"]
    return setup + (criteria["wait_seconds"],), item["probe"], item["receipt"]


class Tracker:
    def __init__(self, project=None):
        self.projects = set()
        self.observations = {}
        self.bind(project)

    def bind(self, project):
        if project is not None:
            self.projects.add(token("project", project))

    def add(self, topic, status, policy, number, *, slot=None, identity=None):
        if status not in ("fix", "restore", "verified"):
            return
        app = policy["app"]
        key = token(
            policy["project"],
            app,
            policy["environment"],
            topic,
            slot,
            policy["rule_version"],
            policy["source"],
            identity,
        )
        self.observations[key] = dict(
            id=key,
            topic=topic,
            slot=slot,
            number=number,
            app=app if app in APPS else "other",
            environment=policy["environment"],
            build=policy["build"],
            artifact=token(policy["artifact"]),
            run=token(policy["run"]),
            state="clean" if status == "verified" else "open",
        )
        return self.observations[key]

    def web(self, deployment, keys):
        if deployment is None:
            return
        self.bind(deployment["project"])
        if not keys:
            return
        for n, (target, decision) in enumerate(zip(deployment["targets"], keys.targets), 1):
            if not all(target.get(k) for k in ("build", "artifact", "rule_version", "source", "run")):
                continue
            if decision == "block":
                status = "fix"
            elif decision == "clear" and not any(s["target"] is None for s in keys.scans):
                status = "verified"
            else:
                continue
            self.add("web", status, dict(target, project=deployment["project"]), n)

    def field_recheck(self, policy, receipt, status):
        scope = policy["exposure"]
        channels = {
            key: dict(value, fields=sorted(value["fields"]), required=sorted(value["required"]))
            for key, value in scope["channels"].items()
        }
        allowed = {key: sorted(fields) for key, fields in policy.get("allowed", {}).items()}
        question = policy["question"]
        observation = self.add(
            "document.field_recheck",
            status,
            policy,
            question["id"],
            identity=(question, dict(scope, channels=channels), allowed),
        )
        if observation:
            observation["receipt_ref"] = token(observation["id"], receipt)

    def features(self, inventory, policies, checks, reports):
        self.bind((inventory or {}).get("project"))
        for name, policy in policies.items():
            if not policy:
                continue
            self.bind(policy["project"])
            report = reports[name]
            if report.evidence is None:
                continue
            record = report.records[report.evidence - 1]
            conflicts = record.get("conflicts", {})
            question = policy["question"]

            if name in SINGLE_RECEIPT:
                scope = dict(policy["case"])
                if name == "sessions":
                    scope["sessions"] = sorted(scope["sessions"], key=lambda session: session["id"])
                elif name == "suspension":
                    scope["links"] = [
                        dict(link, variants=sorted(link["variants"]))
                        for link in sorted(scope["links"], key=lambda link: link["id"])
                    ]
                elif name == "admin":
                    scope["required"] = sorted(scope["required"])
                row = checks[name]["results"][report.evidence - 1]
                for part, status in record["areas"].items():
                    if part in conflicts or status not in ("fix", "restore", "verified"):
                        continue
                    if (
                        name == "suspension"
                        and status == "verified"
                        and inventory
                        and inventory["features"].get("files") != "used"
                    ):
                        continue
                    identity = (question, scope)
                    receipt = row["receipt"]
                    if part in RESTORATION_AREAS:
                        plan = policy["restoration"]
                        files = sorted(
                            (item["file"], sorted(item["readers"])) for item in plan["files"]
                        )
                        identity += (plan["approval"], files)
                        receipt = row["restoration"]["receipt"]
                    observation = self.add(
                        f"{name}.{part}", status, policy, question["id"], identity=identity
                    )
                    observation["receipt_ref"] = token(observation["id"], receipt)
                continue
            if name == "revocation":
                case = policy.get("case", {})
                row = checks[name]["results"][report.evidence - 1]
                for part, status in record["areas"].items():
                    if part in conflicts or status not in ("fix", "restore", "verified"):
                        continue
                    scope = dict(case)
                    if "grants" in scope:
                        scope["grants"] = sorted(scope["grants"])
                    observation = self.add(
                        f"revocation.{part}",
                        status,
                        policy,
                        question["id"],
                        identity=(question, scope),
                    )
                    observation["receipt_ref"] = token(observation["id"], row[part]["receipt"])
                    control = row.get("control", {}).get("receipt")
                    observation["control_ref"] = (
                        token(observation["id"], control)
                        if part == "grants" and control and scope.get("grants")
                        else None
                    )
                continue

            def observe(part, status, slot=None, setup=None):
                area = "isolation" if part in ("own", "other") else part
                if name == "account" and part in FIELDS:
                    area = "authentication" if part in SESSION_FIELDS else "isolation"
                if area in conflicts:
                    return
                feature = {
                    "account": "accounts",
                    "document": "documents",
                    "operations": "pdf",
                    "ai": "ai",
                }.get(name, part)
                is_drill = name in DRILLS or (name == "sharing" and part == "grant_alert")
                if is_drill:
                    if status not in ("verified", "restore", "fix"):
                        return
                    required = {"downloads": "files", "sharing": "integration"}.get(name)
                    if (
                        required
                        and status == "verified"
                        and inventory
                        and inventory["features"].get(required) != "used"
                    ):
                        return
                    setup, event, receipt = alert_evidence(
                        policy, checks[name]["results"][report.evidence - 1], part
                    )
                elif (
                    status == "verified" and inventory and inventory["features"].get(feature) != "used"
                ):
                    return
                if name == "document" and part in PURPOSE_AREAS:
                    if status not in ("fix", "verified"):
                        return
                    # Retain the approved inventory even after a field leaves the current allowlist.
                    setup = policy["purposes"][part.split("_", 1)[1]]
                if name == "document" and "exposure" in record:
                    if part == "affected":
                        # A count is supporting evidence, not an issue to close.
                        return
                    if part == "data" and record["exposure"]["bound"]:
                        row = checks[name]["results"][report.evidence - 1]
                        self.field_recheck(policy, row["exposure"]["receipt"], status)
                        return
                observation = self.add(
                    f"{name}.{part}",
                    status,
                    policy,
                    question["id"],
                    slot=slot,
                    identity=(question, setup),
                )
                if observation and name == "document" and part in PURPOSE_AREAS:
                    receipt = checks[name]["results"][report.evidence - 1]["purposes"]["receipt"]
                    observation["receipt_ref"] = token(observation["id"], receipt)
                if observation and is_drill:
                    observation["event_ref"] = token(observation["id"], "event", event)
                    observation["receipt_ref"] = (
                        token(observation["id"], "receipt", receipt) if receipt else None
                    )

            if name != "account":
                for part, status in record["areas"].items():
                    observe(part, status)
                continue
            for row in record["accounts"]:
                slot = f"{row['tenant']}.{row['role']}"
                observe("authentication", row["authentication"], slot, row["setup"])
                if not row["assessed"] or row["status"] == "conflict":
                    continue
                for operation, check in row.get("access", {}).items():
                    if (
                        operation == "invite"
                        and check["status"] == "verified"
                        and not record.get("invite_pair_verified", {}).get(row["tenant"], True)
                    ):
                        # A missing or broken control role must not resolve the other role's finding.
                        continue
                    observe(operation, check["status"], slot, (row["setup"], check["expected"]))
                for owner, read in row["reads"].items():
                    if read not in ("allowed", "denied"):
                        continue
                    own = owner == row["tenant"]
                    expected = "allowed" if own else "denied"
                    observe(
                        "own" if own else "other",
                        "verified" if read == expected else "fix",
                        slot,
                        row["setup"],
                    )

    def issues(self, issues, results, revision, confirmations, submitted):
        for n, issue in enumerate(issues, 1):
            ref = issue.findings[0].key
            confirmation = confirmations.pop(ref, None)
            if confirmation:
                require(
                    issue.status == submitted
                    and confirmation["control"] == issue.code
                    and confirmation["revision"] == revision
                    and confirmation["evidence"] == issue.evidence,
                    f"{SCOPE} 확인 기록과 지적·분류·재검증 버전·통과 증빙을 대조하세요.",
                )
                issue.status = "독립 확인 기록 제출"
                issue.action = "확인 기록의 진위와 실제 배포 여부는 담당자가 최종 검토하세요."
                state = "resolved"
            elif issue.status in (submitted, "증빙 부족"):
                state = "awaiting"
            elif issue.status in ("조치 필요", "재검증 실패"):
                state = "open"
            else:
                continue
            if len(self.projects) != 1:
                continue
            key = token(next(iter(self.projects)), "issue", issue.code, ref)
            self.observations[key] = dict(
                id=key,
                topic="issue." + issue.code,
                slot=None,
                app=None,
                environment=None,
                number=n,
                build=None,
                artifact=None,
                run=token(results[ref]["evidence"])
                if confirmation or issue.status == "재검증 실패"
                else None,
                state=state,
            )
        require(not confirmations, f"{SCOPE} 확인 기록에 대응하는 지적이 없습니다.")

    def finish(self, previous):
        if len(self.projects) != 1:
            require(
                previous is None,
                f"비교할 프로젝트를 하나로 지정하세요. 기존 지적만 있다면 {SCOPE}에 project를 넣으세요.",
            )
            return None
        project = next(iter(self.projects))
        old = {}
        if previous is not None:
            require(project == previous["project"], "이전 원장과 현재 프로젝트가 다릅니다.")
            old = {row["id"]: row for row in previous["items"]}
        items = [
            transition(old.get(key), self.observations.get(key), baseline=previous is None)
            for key in old.keys() | self.observations.keys()
        ]
        order = list(EVENTS) + ["quiet", "baseline"]
        items.sort(key=lambda row: (order.index(row["event"]), row["number"], row["topic"], row["id"]))
        counts = Counter(row["event"] for row in items)
        return History(project, previous is not None, items, {k: counts[k] for k in EVENTS})
