"""Small, dependency-free observations for trusted, synthetic application tests."""

FIELDS = {
    "invite": "팀 초대 생성",
    "write_A": "A사 자료 쓰기",
    "write_B": "B사 자료 쓰기",
    "after_logout": "로그아웃 후 조회",
    "after_revoke": "계정 회수 후 조회",
}
SESSION_FIELDS = {"after_logout", "after_revoke"}
CHANGE_FIELDS = tuple(name for name in FIELDS if name not in SESSION_FIELDS)
MEASUREMENTS = ("response", "created", "matched")
RESPONSES = {
    "accepted": "승인 뒤",
    "rejected": "거절 뒤",
    "not_reached": "권한 검사 도달 미확인",
    "unknown": "응답 미확인",
}
RESULTS = {
    "allowed": "허용",
    "denied": "차단",
    "unexpected": "예상 밖 변경",
    "error": "시험 오류",
    "skip": "미실시",
}


def observe_change(*, accepted, rejected, created, matched):
    """Compare the outcome with the actual new rows of an isolated test operation."""
    if type(created) is not int or type(matched) is not int or not 0 <= matched <= created:
        return "error"
    if type(accepted) is not bool or type(rejected) is not bool:
        return "error"
    if created:
        if created == matched == 1 and accepted and not rejected:
            return "allowed"
        # A denial that still wrote data must never count as a clean denial.
        return "unexpected"
    return "denied" if rejected and not accepted else "error"


def classify_change(measurement):
    """Reduce a validated observation using the same rules as the legacy adapter."""
    return observe_change(
        accepted=measurement["response"] == "accepted",
        rejected=measurement["response"] == "rejected",
        created=measurement["created"],
        matched=measurement["matched"],
    )


def describe_change(measurement):
    response = RESPONSES[measurement["response"]]
    created, matched = measurement["created"], measurement["matched"]
    detail = f"{response} {created}건 생성"
    if created:
        detail += f" · 기대 대상 일치 {matched}건"
    if created > 1:
        detail += " · 복수 생성"
    if matched < created:
        detail += f" · 기대 대상 불일치 {created - matched}건"
    return detail


def observe_read(*, visible, rejected):
    """Check the synthetic content itself, including error responses."""
    if type(visible) is not bool or type(rejected) is not bool:
        return "error"
    if visible:
        return "allowed"
    return "denied" if rejected else "error"
