from pathlib import Path
import os
import secrets
import pytest
from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from workspace.models import Company, Membership, Quote
from frontend import render
from pilot import artifact


@pytest.fixture(scope="session")
def run_info():
    def binding(area):
        return dict(
            project="moa-pilot",
            app="customer",
            environment="development",
            build=1,
            artifact=artifact(render()),
            rule_version=1,
            source="moa-tests",
            run=os.environ["MOA_BATCH"] + "-" + area,
        )

    return binding


@pytest.fixture
def directory(db):
    assert str(settings.DATABASES["default"]["NAME"]).startswith(("file:memorydb_", ":memory:"))
    records = {}
    for i, tenant in enumerate(("A", "B"), 1):
        company = Company.objects.create(label=tenant, name="실습 " + tenant)
        password = secrets.token_urlsafe(24)
        admin = User.objects.create_user("demo-admin-" + tenant, password=password)
        Membership.objects.create(user=admin, company=company, role="admin")
        quote = Quote.objects.create(
            company=company, title="테스트 견적 " + tenant, amount=i * 1000, number="Q-" + tenant
        )
        records[tenant] = (admin, password, quote)
    return records


@pytest.fixture(scope="session")
def report_folder():
    return Path(os.environ["MOA_REPORTS"])


@pytest.fixture
def browser():
    # Exercise the normal CSRF-protected HTML forms.
    class Browser(Client):
        def submit(self, route, data=None, **kw):
            if settings.CSRF_COOKIE_NAME not in self.cookies:
                self.get("/")
            token = self.cookies[settings.CSRF_COOKIE_NAME].value
            return self.post(reverse(route, kwargs=kw), data or {}, HTTP_X_CSRFTOKEN=token)

    return Browser(enforce_csrf_checks=True)
