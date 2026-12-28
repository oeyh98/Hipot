"""Guard account evidence comes from actual session and response objects."""

import secrets
import pytest
from django.test import Client
from django.urls import reverse
from workspace.models import Membership


@pytest.fixture(scope="session", autouse=True)
def suite(record_testsuite_property, run_info):
    for name, value in run_info("account").items():
        record_testsuite_property("guard." + name, value)
    return {}


@pytest.mark.parametrize(
    "account,tenant,role", [(1, "A", "member"), (2, "A", "admin"), (3, "B", "member"), (4, "B", "admin")]
)
def test_membership(account, tenant, role, directory, browser, record_property, suite):
    def record(key, value):
        record_property("guard." + key, value)

    record("account", account)
    user, password, _ = directory[tenant]
    username = user.username
    if role == "member":
        manager = Client()
        manager.force_login(user)
        manager.post(reverse("invite"))
        invitation = manager.session["invitation"]
        password = secrets.token_urlsafe(24)
        username = "sample-" + tenant
        response = browser.submit(
            "join", dict(username=username, password1=password, password2=password, invite=invitation)
        )
        created = (
            response.status_code == 302 and Membership.objects.filter(user__username=username).exists()
        )
        record("signup", "pass" if created else "fail")
        assert created
    response = browser.submit("login", dict(username=username, password=password))
    actor = browser.get("/").wsgi_request.user
    signed_in = response.status_code == 302 and actor.is_authenticated
    record("login", "pass" if signed_in else "fail")
    assert signed_in
    actual = actor.membership
    record("tenant", actual.company.label)
    record("role", actual.role)
    record("subject", suite.setdefault(actor.username, 101 + len(suite)))
    reads = {}
    for owner, (_, _, quote) in directory.items():
        result = browser.get(reverse("quote", args=[quote.pk]))
        read = "error"
        if result.status_code == 200 and quote.title in result.content.decode():
            read = "allowed"
        if result.status_code in (403, 404) and quote.title not in result.content.decode():
            read = "denied"
        reads[owner] = read
        record("read_" + owner, read)
    assert actual.company.label == tenant and actual.role == role
    assert reads[tenant] == "allowed"
    assert reads["A" if tenant == "B" else "B"] == "denied"
