"""Small, dependency-free observations for trusted, synthetic application tests."""

FIELDS = {
    "invite": "팀 초대 생성",
    "write_A": "A사 자료 쓰기",
    "write_B": "B사 자료 쓰기",
    "after_logout": "로그아웃 후 조회",
    "after_revoke": "계정 회수 후 조회",
}
SESSION_FIELDS = {"after_logout", "after_revoke"}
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


def observe_read(*, visible, rejected):
    """Check the synthetic content itself, including error responses."""
    if type(visible) is not bool or type(rejected) is not bool:
        return "error"
    if visible:
        return "allowed"
    return "denied" if rejected else "error"
