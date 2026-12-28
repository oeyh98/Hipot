"""Offline pytest example for hipot. Replace this sample with actual QA observations in CI."""

import pytest


@pytest.fixture(scope="session", autouse=True)
def build_record(record_testsuite_property):
    # Synthetic run metadata. Real runs must get these values from the runner, never the policy.
    binding = {
        "project": "demo-quotes",
        "app": "customer",
        "environment": "staging",
        "build": 42,
        "artifact": "quote-build-42",
        "rule_version": 1,
        "source": "test-ci",
        "run": "suite-accounts-42",
    }
    for name, value in binding.items():
        record_testsuite_property(f"hipot.{name}", value)


@pytest.mark.parametrize("account", [1, 2, 3, 4])
def test_account(account, record_property):
    # Publish only temporary numbers and enums. No session, person, or document contents.
    record_property("hipot.account", account)
    tenant, role, subject = {
        1: ("A", "member", 101),
        2: ("A", "admin", 102),
        3: ("B", "member", 103),
        4: ("B", "admin", 104),
    }[account]
    if role == "member":
        record_property("hipot.signup", "pass")
    record_property("hipot.login", "pass")
    record_property("hipot.subject", subject)
    record_property("hipot.tenant", tenant)
    record_property("hipot.role", role)
    # Record both observations before assertions so failures remain diagnosable.
    reads = {owner: "allowed" if owner == tenant else "denied" for owner in ("A", "B")}
    for owner, result in reads.items():
        record_property(f"hipot.read_{owner}", result)
    assert reads[tenant] == "allowed"
    assert reads["B" if tenant == "A" else "A"] == "denied"
