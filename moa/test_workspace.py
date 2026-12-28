from datetime import timedelta
import json
import secrets
import pytest
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from workspace.models import Attachment, Membership, Invitation
from account_check import change
from pilot import write


@pytest.mark.django_db
def test_served_modules_match_the_inspected_build(browser, report_folder):
    page = browser.get("/")
    assert b'src="/assets/main.js"' in page.content
    assert "script-src 'self'" in page["Content-Security-Policy"]
    assert "connect-src 'self'" in page["Content-Security-Policy"]
    assert b'id="moa-initial" type="application/json"' in page.content
    assert browser.get("/guide.json").json() == {"version": 1, "guide": "MOA_FIXTURE_ONLY_001_END"}
    assert browser.submit("guide").status_code == 405
    assert "script-src" not in browser.get("/join/")["Content-Security-Policy"]
    for name in ("main.js", "chunk.js", "main.js.map"):
        response = browser.get("/assets/" + name)
        assert response.status_code == 200
        assert response.content == (report_folder.parent / "dist" / name).read_bytes()
        if name.endswith(".map"):
            mapping = json.loads(response.content)
            assert mapping["file"] == "main.js" and mapping["version"] == 3
            assert mapping["sourcesContent"][0].startswith("const guideId")
        else:
            assert response["Content-Type"].startswith("text/javascript")
        if name == "main.js":
            assert b'import("./chunk.js")' in response.content
            assert b"sourceMappingURL=main.js.map" in response.content
            assert b"__MOA_GUIDE_ID__" not in response.content
    assert browser.get("/assets/policy.json").status_code == 404
    assert browser.get("/assets/src/main.js").status_code == 404


def publish(folder, run_info, area, checks, **extras):
    metadata = run_info(area)
    project = metadata.pop("project")
    measured = {key: ("pass" if value else "fail") for key, value in checks.items()}
    write(
        folder,
        area + "-checks.json",
        dict(project=project, results=[dict(metadata, checks=measured, **extras)]),
    )


def test_document_sessions(directory, report_folder, run_info):
    manager, _, quote = directory["A"]
    other = directory["B"][2]
    own = reverse("quote", args=[quote.pk])
    client = Client()
    checks = {"anonymous": client.get(own).status_code == 302}
    client.force_login(manager)
    response = client.get(own)
    checks.update(
        active=response.wsgi_request.user.is_authenticated,
        authorized=response.status_code == 200 and quote.title in response.content.decode(),
        isolated=client.get(reverse("quote", args=[other.pk])).status_code == 404,
    )
    Session.objects.filter(session_key=client.session.session_key).update(
        expire_date=timezone.now() - timedelta(minutes=1)
    )
    checks["expired"] = client.get(own).status_code == 302
    client.force_login(manager)
    manager.is_active = False
    manager.save(update_fields=["is_active"])
    checks["revoked"] = client.get(own).status_code == 302
    publish(report_folder, run_info, "document", checks)
    assert all(checks.values())


def test_files(directory, browser, report_folder, run_info):
    admin, _, quote = directory["A"]
    browser.force_login(admin)
    other = Client()
    other.force_login(directory["B"][0])
    coworker = User.objects.create_user(username="member", password=None)
    Membership.objects.create(user=coworker, company=quote.company, role="member")
    team = Client()
    team.force_login(coworker)

    def upload(name, contents):
        return browser.submit("upload", {"note": SimpleUploadedFile(name, contents)}, pk=quote.pk)

    checks = {
        "restricted": upload("note.dat", b"test").status_code == 400 and not Attachment.objects.exists()
    }
    content = b"sample attachment"
    checks["upload"] = upload("note.txt", content).status_code == 302
    file = Attachment.objects.first()
    if not file:
        publish(report_folder, run_info, "sharing", checks)
        pytest.fail("No file record after upload")
    link = reverse("download", args=[file.pk])
    checks["private"] = (
        not file.shared
        and team.get(link).status_code == 404
        and other.get(link).status_code == 404
        and Client().get(link).status_code == 302
    )
    browser.submit("visibility", {"share": "team"}, pk=file.pk)
    shared = team.get(link)
    before = (
        shared.status_code == 200 and shared.content == content and other.get(link).status_code == 404
    )
    only_owner = (
        team.post(reverse("visibility", args=[file.pk]), {"share": "private"}).status_code == 404
    )
    browser.submit("visibility", {"share": "private"}, pk=file.pk)
    after = team.get(link).status_code == 404 and other.get(link).status_code == 404
    owner = browser.get(link)
    copies = {
        "shared": before,
        "revoked": after,
        "owner": owner.status_code == 200 and owner.content == content,
    }
    publish(
        report_folder,
        run_info,
        "sharing",
        checks,
        copies={"original": {k: "pass" if v else "fail" for k, v in copies.items()}},
    )
    assert only_owner and all(checks.values()) and all(copies.values())


def test_form_rejection_is_not_a_permission_check(directory, browser, monkeypatch):
    admin = directory["A"][0]
    browser.force_login(admin)
    monkeypatch.setattr(browser, "submit", lambda route, data: browser.post(reverse(route)))
    result = change(browser, admin, Invitation, "invite", dict(company=admin.membership.company))
    assert result == dict(response="not_reached", created=0, matched=0)
    assert not Invitation.objects.exists()


def test_denial_response_does_not_hide_insert(directory, browser, monkeypatch):
    admin = directory["A"][0]
    browser.force_login(admin)
    submit = browser.submit

    def inconsistent_response(route, data):
        response = submit(route, data)
        response.status_code = 403
        return response

    monkeypatch.setattr(browser, "submit", inconsistent_response)
    result = change(browser, admin, Invitation, "invite", dict(company=admin.membership.company))
    assert result == dict(response="rejected", created=1, matched=1)
    assert Invitation.objects.count() == 1


def test_invitation_is_single_use(directory, browser):
    browser.force_login(directory["B"][0])
    assert browser.submit("invite").status_code == 302
    code = browser.session["invitation"]
    browser.submit("logout")
    secret = secrets.token_urlsafe(24)
    form = dict(invite=code, username="new-one", password1=secret, password2=secret)
    assert browser.submit("join", form).status_code == 302
    assert browser.submit("join", dict(form, username="new-two")).status_code == 400
    assert browser.submit("login", dict(username="new-one", password=secret)).status_code == 302
    assert browser.submit("invite").status_code == 403
    assert browser.submit("switch", dict(slot=0)).status_code == 403
    assert browser.submit("logout").status_code == 302
    assert browser.get(reverse("quote", args=[directory["B"][2].pk])).status_code == 302


def test_expired_invitation(directory, browser):
    code = Invitation.objects.create(
        company=directory["A"][2].company, created=timezone.now() - timedelta(minutes=16)
    )
    password = secrets.token_urlsafe(18)
    assert (
        browser.submit(
            "join",
            dict(invite=str(code.token), username="new-user", password1=password, password2=password),
        ).status_code
        == 400
    )
    assert not User.objects.filter(username="new-user").exists()


@pytest.mark.django_db
def test_demo_roles_and_browser_sessions(browser):
    assert browser.get("/").status_code == 200
    assert browser.get("/join/").status_code == 200
    assert browser.submit("demo").status_code == 302
    first = browser.get("/").context["selected"]
    for i, role in enumerate(("admin", "member", "admin", "member")):
        assert browser.submit("switch", {"slot": i}).status_code == 302
        page = browser.get("/")
        assert page.status_code == 200
        assert page.context["m"].company.label == ("A" if i < 2 else "B")
        assert page.context["m"].role == role
        assert ("회원 초대" in page.content.decode()) == (role == "admin")
    second = Client()
    second.post("/demo/")
    assert second.get("/").context["selected"].company_id != first.company_id


def test_file_format_and_size(directory, browser):
    user, _, quote = directory["A"]
    browser.force_login(user)
    for value in [b"", b"x" * 65537, b"\xff\xff", b"\x00"]:
        assert (
            browser.submit(
                "upload", {"note": SimpleUploadedFile("note.txt", value)}, pk=quote.pk
            ).status_code
            == 400
        )
    assert not Attachment.objects.exists()
