"""Keep pytest confined to this demo and Django's separate test database."""

import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "guard" / "scripts"))
os.environ["DJANGO_SETTINGS_MODULE"] = "workspace.settings"
os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
os.environ.pop("PYTEST_ADDOPTS", None)
os.environ.pop("PYTEST_PLUGINS", None)
import pytest


class RequireCompleteRun:
    """A skipped file or session check must not leave a green development run."""

    skipped = False

    def pytest_runtest_logreport(self, report):
        if report.skipped:
            self.skipped = True

    def pytest_collectreport(self, report):
        if report.skipped:
            self.skipped = True

    def pytest_sessionfinish(self, session, exitstatus):
        if exitstatus == 0 and self.skipped:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


if __name__ == "__main__":
    raise SystemExit(
        pytest.main(
            [
                "-p",
                "pytest_django.plugin",
                "-p",
                "no:cacheprovider",
                "--confcutdir=.",
                "-q",
                "--tb=short",
                *sys.argv[1:],
            ],
            plugins=[RequireCompleteRun()],
        )
    )
