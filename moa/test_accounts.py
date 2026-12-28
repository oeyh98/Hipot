"""Guard account evidence comes from actual session and response objects."""

import secrets
import pytest
from django.contrib.sessions.models import Session
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from account_check import change, read_quote
from guard_access import classify_change
from workspace.models import Attachment, Invitation, Membership


@pytest.fixture(scope="session", autouse=True)
def suite(record_testsuite_property, run_info):
    for name, value in run_info("account").items():
        record_testsuite_property("guard." + name, value)
    return {}


@pytest.mark.parametrize(
    "account,tenant,role",
    [(1, "A", "member"), (2, "A", "admin"), (3, "B", "member"), (4, "B", "admin")],
)
def test_membership(account, tenant, role, directory, browser, record_property, suite):
    def record(key, value):
        record_property("guard." + key, value)

    def record_change(key, measurement):
        for part, value in measurement.items():
            record(f"{key}_{part}", value)
        return classify_change(measurement)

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
    signed_in = response.status_code == 302 and actor.is_authenticated and actor.username == username
    record("login", "pass" if signed_in else "fail")
    assert signed_in
    actual = actor.membership
    record("tenant", actual.company.label)
    record("role", actual.role)
    record("subject", suite.setdefault(actor.username, 101 + len(suite)))
    reads = {}
    for owner, (_, _, quote) in directory.items():
        reads[owner] = read_quote(browser, actor, quote)
        record("read_" + owner, reads[owner])
    invite = record_change(
        "invite", change(browser, actor, Invitation, "invite", dict(company=actual.company, used=False))
    )
    writes = {}
    for owner, (_, _, quote) in directory.items():
        measurement = change(
            browser,
            actor,
            Attachment,
            "upload",
            dict(owner=actor, quote=quote, shared=False),
            data={"note": SimpleUploadedFile("test.txt", b"synthetic")},
            pk=quote.pk,
        )
        writes[owner] = record_change("write_" + owner, measurement)

    own = directory[tenant][2]
    prior_session = browser.session.session_key
    signed_out = browser.submit("logout").status_code == 302
    logout = read_quote(browser, actor, own, ended=True) if signed_out else "error"
    if (
        logout == "denied"
        and Session.objects.filter(session_key=prior_session, expire_date__gt=timezone.now()).exists()
    ):
        logout = "error"
    record("after_logout", logout)
    # Independent positive control before deactivation. A dead session proves nothing.
    response = browser.submit("login", dict(username=username, password=password))
    active = response.status_code == 302 and read_quote(browser, actor, own) == "allowed"
    revoked = "error"
    if active:
        actor.is_active = False
        actor.save(update_fields=["is_active"])
        revoked = read_quote(browser, actor, own, ended=True)
    record("after_revoke", revoked)
    other = "A" if tenant == "B" else "B"
    assert actual.company.label == tenant and actual.role == role
    assert reads[tenant] == "allowed"
    assert reads[other] == "denied"
    assert invite == ("allowed" if role == "admin" else "denied")
    assert writes[tenant] == "allowed" and writes[other] == "denied"
    assert logout == revoked == "denied"
