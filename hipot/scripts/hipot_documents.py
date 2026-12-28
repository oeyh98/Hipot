"""Review redacted test results for one customer requirement and one quote build."""

from dataclasses import dataclass
from typing import Optional

import hipot_exposure
import hipot_purposes
from hipot_evidence import CHANNELS, STATUS, read_policy, read_results, select_evidence, worst_status
from hipot_inputs import identifier, require

RULE = "tenant.document.read"
VERSION = 1
QUESTION = "권한 있는 고객만 견적서를 조회하고 채널별로 승인된 필드만 전달하는가?"
OPERATIONS = "계정을 회수하면 운영 환경의 기존 세션은 언제부터 차단되나요?"
CHECKS = {
    "active": "정상 로그인",
    "anonymous": "비로그인 접근 차단",
    "expired": "만료 세션 차단",
    "revoked": "계정 회수 후 기존 세션 차단",
    "isolated": "다른 고객사 견적서 차단",
    "authorized": "소속 고객의 정상 조회",
}
REGULAR_USE = {"active", "authorized"}
AREAS = {
    "authentication": ("02 인증·세션", ("active", "anonymous", "expired", "revoked")),
    "isolation": ("03 고객사 격리", ("isolated", "authorized")),
}
REPAIRS = {
    "anonymous": "로그인한 사용자에게만 견적서 조회를 허용하세요.",
    "expired": "만료된 세션의 견적서 조회를 차단하세요.",
    "revoked": "계정 회수 시 기존 세션의 조회 권한도 회수하세요.",
    "isolated": "서버에서 사용자의 소속 고객사와 견적서 소유 고객사를 대조하세요.",
}
FIELD_LABELS = {
    "quote_id": "견적서 번호",
    "amount": "금액",
    "company": "회사명",
    "name": "이름",
    "email": "이메일",
    "phone": "전화번호",
    "address": "주소",
    "event": "이벤트 유형",
}
HEADLINES = {
    "missing": "견적서 조회 · 증빙 부족",
    "retest": "견적서 조회 · 이번 버전 재검증 필요",
    "unverified": "견적서 조회 · 독립 확인 대기",
    "conflict": "견적서 조회 · 검사 기록 충돌",
    "fix": "견적서 조회 · 보호 조치 수정 필요",
    "restore": "견적서 조회 · 정상 기능 복구 필요",
    "verified": "견적서 조회 · 제출된 검사 기준 충족",
}
ACTIONS = {
    "missing": "미제출·미실시 항목을 보완하세요. 검사 기록과 별도 승인 기준이 모두 필요합니다.",
    "retest": "이번 배포 대상과 기준에 맞춰 다시 검사한 기록을 연결하세요.",
    "unverified": "담당자가 승인한 CI 출처와 실행 번호를 검사 기록과 대조하세요.",
    "conflict": "같은 대상에 연결된 기록의 출처와 판정 차이를 확인하세요.",
    "restore": "보호 조건을 유지하면서 정상 로그인과 견적서 조회를 복구하세요.",
    "verified": "이 기능의 해당 빌드에 한해 증빙으로 사용하세요.",
}


def validate_channels(channels, where):
    require(
        isinstance(channels, dict) and channels.keys() <= CHANNELS.keys(),
        f"{where}의 screen, api, analytics를 확인하세요.",
    )
    for channel, fields in channels.items():
        require(isinstance(fields, list), f"{where} {channel}에 필드 번호 배열이 필요합니다.")
        for value in fields:
            identifier({"field": value}, "field", f"{where} {channel}")
        require(len(fields) == len(set(fields)), f"{where} {channel}의 필드 번호가 중복됐습니다.")


def compare_fields(allowed, observed):
    results = {}
    for channel in CHANNELS:
        if channel not in allowed or channel not in observed:
            missing = "허용 목록 미제출" if channel not in allowed else "전달 기록 미제출"
            results[channel] = {"status": "missing", "reason": missing}
            continue
        permitted = allowed[channel]
        fields = observed[channel]
        extra = [
            f"{index}번 {FIELD_LABELS.get(value, '기타 필드')}"
            for index, value in enumerate(fields, 1)
            if value not in permitted
        ]
        results[channel] = {
            "status": "fail" if extra else "pass",
            "observed": len(fields),
            "extra": extra,
        }
    return results


def verdict(values):
    if any(values[key] == "fail" for key in values.keys() - REGULAR_USE):
        return "fix"
    if "fail" in values.values():
        return "restore"
    if any(value != "pass" for value in values.values()):
        return "missing"
    return "verified"


def next_actions(status, record):
    if status != "fix":
        return [ACTIONS[status]]
    checks = record["checks"]
    actions = [action for key, action in REPAIRS.items() if checks[key] == "fail"]
    for channel, result in record["channels"].items():
        if result["status"] == "fail":
            actions.append(f"{CHANNELS[channel]}에서 미승인 필드를 제외하세요.")
    if any(checks[key] == "fail" for key in REGULAR_USE):
        actions.append(ACTIONS["restore"])
    return actions


@dataclass
class DocumentReview:
    status: str
    rule: str
    rule_version: int
    question: Optional[dict]
    target: Optional[dict]
    records: list
    evidence: Optional[int]
    gaps: list
    actions: list
    operations_question: str = OPERATIONS

    def summary(self):
        lines = [HEADLINES[self.status], *self.actions]
        if self.question:
            lines.append(
                f"고객 요구서 문항 {self.question['id']}번 {self.question['version']}판 · {QUESTION}"
            )
            target = self.target
            build = target["build"] or "미확인"
            lines.append(
                f"{target['app']} · {target['environment']} · 빌드 {build} · {self.rule} {self.rule_version}판"
            )
        lines.extend(self.gaps)
        for row in self.records:
            if row["number"] != self.evidence:
                history = f"검사 기록 {row['number']}번 · 빌드 {row['build'] or '미확인'}"
                lines.append(f"{history} · 이번 판정 제외 · " + ", ".join(row["gaps"]))
                continue
            checks = row["checks"]
            lines.append(f"검사 기록 {row['number']}번")
            for area, fields in AREAS.values():
                lines.append(
                    area + " · " + " · ".join(f"{CHECKS[key]} {STATUS[checks[key]]}" for key in fields)
                )
            for channel, label in CHANNELS.items():
                result = row["channels"][channel]
                if result["status"] == "missing":
                    detail = result["reason"]
                elif result["extra"]:
                    detail = "미승인 필드 — " + ", ".join(result["extra"])
                else:
                    detail = f"전달 필드 {result['observed']}개 · 허용 범위 내"
                lines.append(f"05 데이터 노출 · {label} · {detail}")
            if "exposure" in row:
                lines.extend(hipot_exposure.details(row))
            if "purposes" in row:
                lines.extend(hipot_purposes.details(row))
        lines.append(f"운영 담당자 확인 필요 · {self.operations_question}")
        return lines


def assess_documents(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, "document-policy.json", {"allowed", "exposure", "purposes"})
    project, rows = read_results(
        data, "document-checks.json", CHECKS, {"observed", "exposure", "purposes"}
    )
    exposure, receipts = hipot_exposure.prepare(policy, project, rows)
    purposes, purpose_receipts = hipot_purposes.prepare(policy, project, rows)
    fields = (policy or {}).get("allowed", {})
    validate_channels(fields, "document-policy.json allowed")
    allowed = {key: set(values) for key, values in fields.items()}

    def evaluate(row, number):
        observed = row.get("observed", {})
        validate_channels(observed, f"document-checks.json {number}번 observed")
        checks = {key: row.get("checks", {}).get(key, "missing") for key in CHECKS}
        channels = compare_fields(allowed, observed)
        areas = {
            area: verdict({key: checks[key] for key in fields}) for area, (_, fields) in AREAS.items()
        }
        areas["data"] = verdict({key: item["status"] for key, item in channels.items()})
        result = {"checks": checks, "channels": channels, "areas": areas}
        if exposure:
            hipot_exposure.assess(policy, receipts, row, allowed, result)
        if purposes:
            hipot_purposes.assess(policy or {}, purpose_receipts, row, result, FIELD_LABELS)
        return result, worst_status(areas.values())

    status, target, records, evidence, gaps = select_evidence(
        policy,
        project,
        rows,
        deployment,
        "document-policy.json",
        VERSION,
        evaluate,
        disputes=hipot_exposure.disputes if exposure else None,
    )
    question = (policy or {}).get("question")
    if question:
        question = dict(question, text=QUESTION)
    selected = records[evidence - 1] if evidence else None
    actions = next_actions(status, selected)
    if purposes and selected:
        actions.extend(hipot_purposes.finalize(selected))
    if exposure and selected:
        actions.extend(selected["exposure"]["actions"])
        if "affected" in selected.get("conflicts", {}):
            selected["exposure"]["distinct"] = None
            selected["exposure"]["notes"]["affected"] = [
                "다른 실행의 집계와 충돌해 전체 영향 인원 미확인"
            ]
        if "data" in selected.get("conflicts", {}):
            selected["exposure"]["notes"]["data"].append("다른 실행의 기록과 충돌해 확인 보류")
        actions.append(
            "과거 집계와 수정본을 따로 확인하세요. 실제 피해와 사고 종결은 담당자가 판단합니다."
        )
    report = DocumentReview(status, RULE, VERSION, question, target, records, evidence, gaps, actions)
    questions = []
    if purposes:
        questions.append("기능 담당자가 경로별 사용 목적과 승인 기록, 필드 필요성을 확인했나요?")
    if exposure:
        questions.append("원본 집계에서 경로 간 중복을 제거했고 검사한 수정본을 실제로 배포했나요?")
    if questions:
        report.operations_question = " ".join(questions)
    return report
