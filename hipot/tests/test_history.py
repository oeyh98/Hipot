"""Exercise the saved ledger and CLI together, including ambiguous and missing runs."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_features import PRIVATE, ROOT, samples


def account(build=42, *, failed=False, **kwargs):
    files = samples("accounts" if failed else "project")
    policy = files["account-policy.json"]
    results = files["account-checks.json"]
    binding = dict(build=build, artifact=f"quote-build-{build}", run=f"suite-accounts-{build}")
    binding.update(kwargs)
    policy.update(binding)
    results["results"][0].update(binding)
    return {"account-policy.json": policy, "account-checks.json": results}


def changes(ledger, event):
    return [item for item in ledger["history"]["items"] if item["event"] == event]


def legacy(run=None, *, confirm=False, failed=False):
    finding = dict(id=PRIVATE, title=PRIVATE, severity="high", control="tenant", verdict="confirmed")
    scope = {"project": "legacy"}
    files = {"external.json": [finding], "history-scope.json": scope}
    if run:
        checks = {"isolated": "fail" if failed else "pass", "authorized": "pass"}
        receipt = dict(id=PRIVATE, control="tenant", evidence=run)
        files["recheck.json"] = {"revision": "build-2", "results": [dict(receipt, checks=checks)]}
        if confirm:
            scope["confirmations"] = [dict(receipt, review="review-1", revision="build-2")]
    return files


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="hipot compare ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def review(self, files, previous=None, *, cli=False, flags=(), code=0):
        work = self.root / str(len(list(self.root.iterdir())))
        folder = work / "security-reports"
        folder.mkdir(parents=True)
        output = work / "save"
        args = [
            sys.executable,
            "-I",
            "-B",
            str(ROOT / "scripts/review.py"),
            "--save-to",
            str(output),
            *flags,
        ]
        files = dict(files)
        if previous is not None:
            if cli:
                path = work / "previous ledger.json"
                path.write_text(json.dumps(previous))
                args.extend(["--previous", str(path)])
            else:
                files["previous-ledger.json"] = previous
        for name, value in files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if value is None:
                path.symlink_to(self.root)
            elif isinstance(value, bytes):
                path.write_bytes(value)
            else:
                path.write_text(json.dumps(value))
        proc = subprocess.run(args, cwd=work, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        self.assertNotIn(PRIVATE, proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        if code == 2:
            self.assertFalse(output.exists())
            return proc.stderr
        (saved,) = output.iterdir()
        raw = (saved / "ledger.json").read_text()
        html = (saved / "report.html").read_text()
        self.display = (proc.stdout, html)
        self.assertNotIn(PRIVATE, raw + html)
        ledger = json.loads(raw)
        self.assertEqual(ledger["version"], 13)
        if ledger["history"] and not ledger["demo"]:
            self.assertIn("다음 비교 · 이번 ledger.json", proc.stdout)
        else:
            self.assertNotIn("다음 비교 · 이번 ledger.json", proc.stdout)
        if previous is not None:
            self.assertTrue(ledger["history"]["compared"])
            self.assertIn("이전 검사와 비교", html)
            self.assertIn("이전 검사와 비교", proc.stdout)
            counts = ledger["history"]["counts"]
            priority = next(
                (k for k in ("reopened", "new", "ongoing", "pending", "resolved") if counts[k]),
                None,
            )
            hint = {
                "reopened": "재발 항목부터",
                "new": "신규 발견 항목부터",
                "ongoing": "지속 항목부터",
                "pending": "비교에 필요한 자료",
                "resolved": "해결로 표시된 검사",
                None: "기록된 지적의 상태 변동은 없습니다",
            }[priority]
            for content in (html, proc.stdout):
                self.assertIn("재검사 안내 · " + hint, content)
            for key, label in zip(
                ("new", "reopened", "pending", "ongoing", "resolved"),
                ("신규 발견", "재발", "확인 필요", "지속", "해결"),
            ):
                n = len(changes(ledger, key))
                self.assertEqual(ledger["history"]["counts"][key], n)
                for content in (html, proc.stdout):
                    self.assertIn(f"{label} {n}건", content)
        return ledger

    def test_purposes_recheck_requires_the_original_scope_and_fresh_proof(self):
        files = samples("purposes")
        policy = files["document-policy.json"]
        row = files["document-checks.json"]["results"][0]
        previous = self.review(files)
        review = row["purposes"]["channels"]["analytics"]
        review["email"]["purpose"] = "contact"
        policy["allowed"]["analytics"].remove("phone")
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "purposes")
        row["purposes"]["receipt"] += 1
        changed = deepcopy(files)
        changed["document-policy.json"]["purposes"]["analytics"].pop("phone")
        changed["document-checks.json"]["results"][0]["purposes"]["channels"]["analytics"].pop("phone")
        reduced = self.review(changed, previous)
        self.assertFalse(changes(reduced, "resolved"))
        self.assertEqual(changes(reduced, "pending")[0]["topic"], "document.purpose_analytics")
        policy["allowed"]["analytics"].reverse()
        fixed = self.review(files, previous)
        self.assertEqual(
            [x["topic"] for x in changes(fixed, "resolved")], ["document.purpose_analytics"]
        )
        policy["run"] = row["run"] = "later"
        row["purposes"]["receipt"] += 1
        policy["allowed"]["analytics"].append("phone")
        self.assertEqual(
            changes(self.review(files, fixed), "reopened")[0]["topic"], "document.purpose_analytics"
        )
        item = next(
            x for x in previous["history"]["items"] if x["topic"] == "document.purpose_analytics"
        )
        item["receipt_ref"] = PRIVATE
        self.review(files, previous, code=2)

    def test_purposes_do_not_change_account_ci(self):
        ledger = self.review({**account(), **samples("purposes")}, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["documents"]["status"], "fix")

    def test_exposure_requires_same_incident_scope_new_run_and_receipt(self):
        files = samples("exposure")
        policy = files["document-policy.json"]
        row = files["document-checks.json"]["results"][0]
        previous = self.review(files)
        row["observed"]["analytics"] = ["event"]
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "exposure")
        row["exposure"]["receipt"] += 1
        policy["exposure"]["channels"]["api"]["required"].reverse()
        policy["allowed"]["api"].reverse()
        for field in ("id", "start", "fields", "required", "allowed"):
            changed = deepcopy(files)
            approval = changed["document-policy.json"]
            evidence = changed["document-checks.json"]["results"][0]["exposure"]
            api = approval["exposure"]["channels"]["api"]
            if field == "id":
                approval["exposure"]["id"] = evidence["id"] = 211
            elif field == "start":
                api["start"] = "2026-10-31"
                evidence["channels"]["api"]["days"][api["start"]] = 0
            elif field == "fields":
                api[field] = ["address"]
            elif field == "required":
                api[field] = ["amount"]
            else:
                approval["allowed"]["screen"].append("email")
            result = self.review(changed, previous)
            self.assertEqual(result["documents"]["status"], "verified")
            self.assertEqual(changes(result, "pending")[0]["topic"], "document.field_recheck")
            self.assertFalse(changes(result, "resolved"))
        fixed = self.review(files, previous)
        self.assertEqual([r["topic"] for r in changes(fixed, "resolved")], ["document.field_recheck"])
        policy["run"] = row["run"] = "later"
        row["exposure"]["receipt"] += 1
        row["observed"]["analytics"].append("email")
        self.assertEqual(
            changes(self.review(files, fixed), "reopened")[0]["topic"], "document.field_recheck"
        )

    def test_exposure_without_counts_still_reports_a_recheck_and_leaves_ci_unchanged(self):
        files = {**account(), **samples("exposure")}
        previous = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(previous["account_gate"]["code"], 0)
        policy = files["document-policy.json"]
        row = files["document-checks.json"]["results"][0]
        row["exposure"].pop("distinct")
        policy["run"] = row["run"] = "again"
        row["observed"]["analytics"] = ["event"]
        row["exposure"]["receipt"] += 1
        incomplete = self.review(files, previous)
        self.assertEqual(incomplete["documents"]["status"], "missing")
        self.assertEqual(changes(incomplete, "resolved")[0]["topic"], "document.field_recheck")
        entry = next(x for x in previous["history"]["items"] if x["topic"] == "document.field_recheck")
        entry["receipt_ref"] = PRIVATE
        self.review(files, previous, code=2)

    def test_noise_resolution_requires_the_same_load_and_new_observation(self):
        files = samples("noise")
        policy = files["volume-policy.json"]
        row = files["volume-checks.json"]["results"][0]
        previous = self.review(files)
        trial = row["controls"]["mixed_tenants"]
        trial["alarm"].update(status="absent", seconds=50)
        trial["delivery"].update(status="absent", seconds=50)
        trial["delivery"].pop("receipt")
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        for item in (
            policy["controls"]["mixed_tenants"],
            trial["event"],
            trial["alarm"],
            trial["delivery"],
        ):
            item["id"] += 10
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        trial["observation"] += 100
        requests = trial["event"]["requests"]
        requests[0]["rows"] -= 1
        changed = self.review(files, previous)
        self.assertEqual(changes(changed, "pending")[0]["topic"], "volume.mixed_tenants")
        self.assertFalse(changes(changed, "resolved"))
        requests[0]["rows"] += 1
        requests.reverse()
        row["delivery"]["seconds"] = 51
        self.assertFalse(changes(self.review(files, previous), "resolved"))
        row["delivery"]["seconds"] = 50
        fixed = self.review(files, previous)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], ["volume.mixed_tenants"])
        policy["run"] = row["run"] = "later"
        for item in (
            policy["controls"]["mixed_tenants"],
            trial["event"],
            trial["alarm"],
            trial["delivery"],
        ):
            item["id"] += 1
        trial["observation"] += 1
        trial["alarm"].update(status="raised", seconds=40)
        self.assertEqual(
            changes(self.review(files, fixed), "reopened")[0]["topic"], "volume.mixed_tenants"
        )

    def test_grant_alert_requires_the_same_change_and_new_event_and_receipt(self):
        files = samples("grants")
        policy = files["sharing-policy.json"]
        row = files["sharing-checks.json"]["results"][0]
        plan, drill = policy["grant_alert"], row["grant_alert"]
        previous = self.review(files)
        topic = "sharing.grant_alert"
        self.assertEqual([i["topic"] for i in changes(previous, "baseline")], [topic])
        drill["alarm"]["grants"] = deepcopy(plan["added"])
        drill["delivery"]["seconds"] = 40
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        for item in (plan, drill["event"], drill["alarm"], drill["delivery"]):
            item["id"] += 1
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        drill["delivery"]["receipt"] += 1
        plan["max_seconds"] += 1
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "missing")
        plan["max_seconds"] -= 1
        for items in (row["grants"], policy["grants"], drill["before"]):
            items[0]["operation"] = "other"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "missing")
        for items in (row["grants"], policy["grants"], drill["before"]):
            items[0]["operation"] = "read"
        plan["added"].reverse()
        row["grants"].reverse()
        fixed = self.review(files, previous)
        self.assertEqual([i["topic"] for i in changes(fixed, "resolved")], [topic])
        policy["run"] = row["run"] = "later"
        for item in (plan, drill["event"], drill["alarm"], drill["delivery"]):
            item["id"] += 1
        drill["delivery"]["receipt"] += 1
        drill["alarm"]["grants"].pop()
        self.assertEqual([i["topic"] for i in changes(self.review(files, fixed), "reopened")], [topic])

    def test_grant_alert_missing_receipt_and_omission_do_not_close_an_issue(self):
        files = samples("grants")
        row = files["sharing-checks.json"]["results"][0]
        row["grant_alert"]["delivery"].pop("receipt")
        previous = self.review(files)
        self.assertIsNone(changes(previous, "baseline")[0]["receipt_ref"])
        files["sharing-policy.json"].pop("grant_alert")
        row.pop("grant_alert")
        compared = self.review(files, previous)
        self.assertEqual([i["topic"] for i in changes(compared, "pending")], ["sharing.grant_alert"])

    def test_restoration_requires_a_new_restore_receipt_for_the_same_approval(self):
        files = samples("restoration")
        policy = files["suspension-policy.json"]
        row = files["suspension-checks.json"]["results"][0]
        plan, proof = policy["restoration"], row["restoration"]
        previous = self.review(files)
        topics = {
            "suspension.restore_policy",
            "suspension.restore_revoked",
            "suspension.restore_owner",
        }
        self.assertEqual({x["topic"] for x in changes(previous, "baseline")}, topics)
        cutoff_only = samples("suspension")
        links = cutoff_only["suspension-checks.json"]["results"][0]["links"]
        links[1]["copies"]["preview"]["after"] = "denied"
        links[2]["copies"]["original"]["after"] = "allowed"
        omitted = self.review(cutoff_only, previous)
        self.assertEqual({x["topic"] for x in changes(omitted, "pending")}, topics)
        self.assertEqual(len(omitted["history"]["items"]), 8)
        proof["files"][0]["readers"] = [41, 43]
        preview = row["links"][1]["copies"]["preview"]
        preview["shared_restored"] = "denied"
        row["links"][0]["copies"]["download"]["owner_restored"] = "allowed"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "recheck"
        row["receipt"] = 404
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "restoration")
        proof["receipt"] = 405
        plan["approval"] = proof["approval"] = 98
        self.assertEqual(len(changes(self.review(files, previous), "pending")), 3)
        plan["approval"] = proof["approval"] = 91
        for source in (plan, proof):
            source["files"][0]["readers"].append(77)
        self.assertEqual(len(changes(self.review(files, previous), "pending")), 3)
        for source in (plan, proof):
            source["files"][0]["readers"].pop()
            source["files"].reverse()
        plan["files"][-1]["readers"].reverse()
        policy["case"]["links"].reverse()
        fixed = self.review(files, previous)
        self.assertEqual({x["topic"] for x in changes(fixed, "resolved")}, topics)
        policy["run"] = row["run"] = "later"
        proof["receipt"] = 406
        preview["shared_restored"] = "allowed"
        self.assertEqual(
            [x["topic"] for x in changes(self.review(files, fixed), "reopened")],
            ["suspension.restore_revoked"],
        )

    def test_suspension_needs_fresh_evidence_for_the_same_scope_in_any_order(self):
        files = samples("suspension")
        policy = files["suspension-policy.json"]
        links = policy["case"]["links"]
        row = files["suspension-checks.json"]["results"][0]
        previous = self.review(files)
        topics = {"suspension.suspend_copies", "suspension.suspend_unaffected"}
        self.assertEqual({x["topic"] for x in changes(previous, "baseline")}, topics)
        row["links"][1]["copies"]["preview"]["after"] = "denied"
        row["links"][2]["copies"]["original"]["after"] = "allowed"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "suspension")
        row["receipt"] += 1
        for index, field in ((0, "id"), (1, "owner"), (2, "file")):
            for link in (links[index], row["links"][index]):
                link[field] += 10
            changed = self.review(files, previous)
            self.assertEqual(changed["suspension"]["status"], "verified")
            self.assertEqual({x["topic"] for x in changes(changed, "pending")}, topics)
            for link in (links[index], row["links"][index]):
                link[field] -= 10
        links[0]["variants"].reverse()
        links.reverse()
        fixed = self.review(files, previous)
        self.assertEqual({x["topic"] for x in changes(fixed, "resolved")}, topics)
        policy["run"] = row["run"] = "later"
        row["receipt"] += 1
        row["links"][1]["copies"]["preview"]["after"] = "allowed"
        reopened = self.review(files, fixed)
        self.assertEqual(
            [x["topic"] for x in changes(reopened, "reopened")], ["suspension.suspend_copies"]
        )

    def test_suspension_does_not_affect_account_ci_and_omission_cannot_resolve(self):
        files = {**account(), **samples("suspension")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["suspension"]["status"], "fix")
        self.assertEqual(len(changes(self.review(account(), ledger), "pending")), 2)

    def test_downloads_require_the_same_workload_and_fresh_evidence_per_drill(self):
        files = samples("downloads")
        policy = files["downloads-policy.json"]
        row = files["downloads-checks.json"]["results"][0]
        case = policy["drills"]["download_distinct"]
        drill = row["drills"]["download_distinct"]
        previous = self.review(files)
        topic = "downloads.download_distinct"
        self.assertEqual([x["topic"] for x in changes(previous, "baseline")], [topic])
        drill["delivery"]["seconds"] = 100
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        for item in (case, drill["event"], drill["alarm"], drill["delivery"]):
            item["id"] += 1
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        drill["delivery"]["receipt"] += 1
        requests = drill["event"]["requests"]
        for item, field in (
            (case, "max_seconds"),
            (requests[-1], "file"),
            (requests[2], "seconds"),
        ):
            item[field] += 1
            changed = self.review(files, previous)
            self.assertEqual(changed["downloads"]["status"], "verified")
            self.assertEqual(changes(changed, "pending")[0]["topic"], topic)
            item[field] -= 1
        requests.reverse()
        fixed = self.review(files, previous)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], [topic])
        policy["run"] = row["run"] = "later"
        for item in (case, drill["event"], drill["alarm"], drill["delivery"]):
            item["id"] += 1
        drill["delivery"].pop("receipt")
        drill["delivery"]["status"] = "absent"
        reopened = self.review(files, fixed)
        self.assertEqual([x["topic"] for x in changes(reopened, "reopened")], [topic])

    def test_downloads_do_not_change_account_ci_or_resolve_missing_evidence(self):
        files = {**account(), **samples("downloads")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["downloads"]["status"], "fix")
        self.assertEqual(
            changes(self.review(account(), ledger), "pending")[0]["topic"],
            "downloads.download_distinct",
        )

    def test_volume_requires_fresh_run_event_and_delivery_for_the_same_policy(self):
        files = samples("volume")
        policy = files["volume-policy.json"]
        row = files["volume-checks.json"]["results"][0]
        previous = self.review(files)
        row["delivery"]["seconds"] = 95
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        for item in (policy["case"], row["event"], row["alarm"], row["delivery"]):
            item["id"] += 1
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "drill")
        row["delivery"]["receipt"] += 1
        for field, value in (("max_rows", 110), ("window_seconds", 58), ("max_seconds", 45)):
            changed = deepcopy(files)
            changed["volume-policy.json"]["case"][field] = value
            wider = self.review(changed, previous)
            self.assertEqual(wider["volume"]["status"], "verified")
            self.assertEqual(changes(wider, "pending")[0]["topic"], "volume.volume_alert")
        row["event"]["requests"].reverse()
        fixed = self.review(files, previous)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], ["volume.volume_alert"])
        policy["run"] = row["run"] = "later"
        for item in (policy["case"], row["event"], row["alarm"], row["delivery"]):
            item["id"] += 1
        row["delivery"].pop("receipt")
        row["delivery"]["status"] = "absent"
        reopened = self.review(files, fixed)
        self.assertEqual(changes(reopened, "reopened")[0]["topic"], "volume.volume_alert")
        self.assertIsNone(changes(reopened, "reopened")[0]["receipt_ref"])
        self.assertEqual(
            changes(self.review(files, reopened), "ongoing")[0]["topic"], "volume.volume_alert"
        )

    def test_volume_is_independent_of_exports_and_account_ci(self):
        files = {**account(), **samples("volume"), **samples("exports")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["volume"]["status"], "fix")
        missing = self.review({**account(), **samples("exports")}, ledger)
        self.assertEqual(changes(missing, "pending")[0]["topic"], "volume.volume_alert")
        entry = next(x for x in ledger["history"]["items"] if x["topic"] == "volume.volume_alert")
        entry["event_ref"] = PRIVATE
        self.review(files, ledger, code=2)

    def test_exports_resolution_requires_same_limits_and_new_run_and_receipt(self):
        files = samples("exports")
        policy = files["exports-policy.json"]
        row = files["exports-checks.json"]["results"][0]
        previous = self.review(files)
        row["denials"]["admin"].update(file_issued=False, delivered=0)
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "new-run"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "exports")
        row["receipt"] += 1
        wider = deepcopy(files)
        wider["exports-policy.json"]["case"]["roles"]["admin"]["max_rows"] = 200
        updated = wider["exports-checks.json"]["results"][0]
        updated["effective"]["admin"] = 200
        updated["normal"]["admin"].update(requested=200, delivered=200)
        updated["denials"]["admin"]["requested"] = 201
        changed = self.review(wider, previous)
        self.assertEqual(changed["exports"]["status"], "verified")
        self.assertEqual(changes(changed, "pending")[0]["topic"], "exports.export_denial")
        partial = deepcopy(files)
        partial["exports-checks.json"]["results"][0]["denials"].pop("member")
        self.assertEqual(
            changes(self.review(partial, previous), "pending")[0]["topic"], "exports.export_denial"
        )
        fixed = self.review(files, previous)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], ["exports.export_denial"])
        row["run"] = policy["run"] = "later"
        row["receipt"] += 1
        row["denials"]["member"].update(delivered=1)
        self.assertEqual(
            changes(self.review(files, fixed), "reopened")[0]["topic"], "exports.export_denial"
        )

    def test_exports_do_not_change_account_ci_or_close_on_omission(self):
        files = {**account(), **samples("exports")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["exports"]["status"], "fix")
        missing = self.review(account(), ledger)
        self.assertEqual(changes(missing, "pending")[0]["topic"], "exports.export_denial")
        entry = next(x for x in ledger["history"]["items"] if x["topic"] == "exports.export_denial")
        entry["receipt_ref"] = PRIVATE
        self.review(files, ledger, code=2)

    def test_admin_resolution_binds_requirements_and_fresh_execution(self):
        files = samples("admin")
        policy = files["admin-policy.json"]
        row = files["admin-checks.json"]["results"][0]
        previous = self.review(files)
        mfa = row["omissions"]["mfa"]
        mfa.update(admin_session="denied", admin_access="denied", reason="mfa")
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "run")
        row["run"] = policy["run"] = "again"
        self.assertEqual(changes(self.review(files, previous), "pending")[0]["reason"], "admin")
        row["receipt"] += 1
        reduced = deepcopy(files)
        reduced["admin-policy.json"]["case"]["required"].remove("mfa")
        subset = reduced["admin-checks.json"]["results"][0]
        subset["effective"].pop("mfa")
        subset["omissions"].pop("mfa")
        for trial in (subset["normal"], subset["omissions"]["sso"]):
            trial["conditions"].pop("mfa")
        smaller = self.review(reduced, previous)
        self.assertEqual(smaller["admin"]["status"], "verified")
        self.assertEqual(changes(smaller, "pending")[0]["topic"], "admin.enforcement")
        policy["case"]["required"].reverse()
        resolved = self.review(files, previous)
        self.assertEqual([x["topic"] for x in changes(resolved, "resolved")], ["admin.enforcement"])
        row["run"] = policy["run"] = "later"
        row["receipt"] += 1
        mfa.update(admin_access="allowed")
        self.assertEqual(
            changes(self.review(files, resolved), "reopened")[0]["topic"], "admin.enforcement"
        )

    def test_admin_evidence_is_separate_from_account_ci_and_receipts_are_validated(self):
        files = {**account(), **samples("admin")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["admin"]["status"], "fix")
        missing = self.review(account(), ledger)
        self.assertEqual(changes(missing, "pending")[0]["topic"], "admin.enforcement")
        entry = next(x for x in ledger["history"]["items"] if x["topic"] == "admin.enforcement")
        entry["receipt_ref"] = PRIVATE
        self.review(files, ledger, code=2)

    def test_sessions_resolution_requires_same_set_and_fresh_run_and_receipt(self):
        files = samples("sessions")
        policy = files["sessions-policy.json"]
        row = files["sessions-checks.json"]["results"][0]
        prior = self.review(files)
        row["sessions"][1]["recheck"] = "denied"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "next"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "sessions")
        row["receipt"] = 501
        smaller = deepcopy(files)
        smaller["sessions-policy.json"]["case"]["sessions"].pop(1)
        smaller["sessions-checks.json"]["results"][0]["sessions"].pop(1)
        self.assertFalse(changes(self.review(smaller, prior), "resolved"))
        policy["case"]["sessions"].reverse()
        fixed = self.review(files, prior)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], ["sessions.recheck"])
        policy["run"] = row["run"] = "again"
        row["receipt"] = 502
        row["sessions"][2]["recheck"] = "allowed"
        self.assertEqual(changes(self.review(files, fixed), "reopened")[0]["topic"], "sessions.recheck")

    def test_account_ci_cannot_close_sessions_and_untrusted_history_is_rejected(self):
        files = {**account(), **samples("sessions")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["sessions"]["status"], "fix")
        missing = self.review(account(), ledger)
        self.assertEqual(changes(missing, "pending")[0]["topic"], "sessions.recheck")
        changes(ledger, "baseline")[0]["receipt_ref"] = PRIVATE
        self.review(files, ledger, code=2)

    def test_revocation_history_requires_the_original_scope_and_fresh_checks(self):
        files = samples("revocation")
        policy = files["revocation-policy.json"]
        row = files["revocation-checks.json"]["results"][0]
        prior = self.review(files)
        row["grants"]["items"][1]["access"] = "denied"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "run")
        row["run"] = policy["run"] = "recheck"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "revocation")
        row["grants"]["receipt"] = 402
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "revocation")
        row["control"]["receipt"] = 403
        smaller = deepcopy(files)
        smaller["revocation-policy.json"]["case"]["grants"].pop()
        smaller["revocation-checks.json"]["results"][0]["grants"]["items"].pop()
        self.assertFalse(changes(self.review(smaller, prior), "resolved"))
        other = deepcopy(files)
        other["revocation-policy.json"]["case"]["id"] = 99
        other["revocation-checks.json"]["results"][0]["case_id"] = 99
        self.assertFalse(changes(self.review(other, prior), "resolved"))
        policy["case"]["grants"].reverse()
        fixed = self.review(files, prior)
        self.assertEqual([x["topic"] for x in changes(fixed, "resolved")], ["revocation.grants"])
        row["run"] = policy["run"] = "again"
        row["grants"]["receipt"] = 502
        row["control"]["receipt"] = 503
        row["grants"]["items"][1]["access"] = "allowed"
        self.assertEqual(
            changes(self.review(files, fixed), "reopened")[0]["topic"], "revocation.grants"
        )

    def test_account_ci_does_not_close_a_revocation_finding(self):
        files = {**account(), **samples("revocation")}
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["revocation"]["status"], "fix")
        only_accounts = self.review(account(), ledger)
        self.assertEqual(changes(only_accounts, "pending")[0]["topic"], "revocation.grants")

    def test_backfill_requires_same_outage_and_original_snapshot_but_fresh_evidence(self):
        files = samples("recovery")
        policy = files["alerts-policy.json"]
        row = files["alerts-checks.json"]["results"][0]
        check = row["recovery"]["backfill"]
        prior = self.review(files)
        check["after"].append(703)
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "run")
        policy["run"] = row["run"] = "new-check"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "recovery")
        check["receipt"] = 605
        check["before"].append(703)
        self.assertFalse(changes(self.review(files, prior), "resolved"))
        check["before"].pop()
        changed = deepcopy(files)
        changed["alerts-policy.json"]["drills"]["audit_gap"]["id"] = 902
        other = changed["alerts-checks.json"]["results"][0]
        for stage in [*other["drills"]["audit_gap"].values(), *other["recovery"].values()]:
            stage["id"] = 902
        self.assertFalse(changes(self.review(changed, prior), "resolved"))
        check["before"].reverse()
        policy["recovery"]["expected"].reverse()
        fixed = self.review(files, prior)
        self.assertEqual([item["topic"] for item in changes(fixed, "resolved")], ["alerts.backfill"])

    def test_collection_requires_a_fresh_probe_and_cannot_resolve_backfill(self):
        files = samples("recovery")
        policy = files["alerts-policy.json"]
        row = files["alerts-checks.json"]["results"][0]
        check = row["recovery"]["collection"]
        check.update(status="absent", seconds=175)
        prior = self.review(files)
        row["run"] = policy["run"] = "collection-retest"
        check.update(status="received", receipt=951)
        self.assertFalse(changes(self.review(files, prior), "resolved"))
        check["probe"] = policy["recovery"]["probe"] = 99
        repaired = self.review(files, prior)
        self.assertEqual(changes(repaired, "resolved")[0]["topic"], "alerts.collection")
        self.assertEqual(changes(repaired, "ongoing")[0]["topic"], "alerts.backfill")
        del policy["recovery"], row["recovery"]
        self.assertEqual(
            changes(self.review(files, repaired), "pending")[0]["topic"], "alerts.backfill"
        )

    def test_drill_repair_requires_new_run_event_and_receipt_with_unchanged_criteria(self):
        files = samples("alerts")
        policy = files["alerts-policy.json"]
        row = files["alerts-checks.json"]["results"][0]
        prior = self.review(files)
        test = policy["drills"]["role_change"]
        drill = row["drills"]["role_change"]
        drill["delivery"]["seconds"] = 60
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "run")
        row["run"] = policy["run"] = "new-run"
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "drill")
        test["id"] = 902
        for stage in drill.values():
            stage["id"] = 902
        self.assertEqual(changes(self.review(files, prior), "pending")[0]["reason"], "drill")
        drill["delivery"]["receipt"] = 998
        test["max_seconds"] = 300
        self.assertFalse(changes(self.review(files, prior), "resolved"))
        test["max_seconds"] = 60
        repaired = self.review(files, prior)
        self.assertEqual(changes(repaired, "resolved")[0]["topic"], "alerts.role_change")
        drill["delivery"]["seconds"] = 61
        row["run"] = policy["run"] = "next-run"
        self.assertEqual(changes(self.review(files, repaired), "pending")[0]["reason"], "drill")
        test["id"] = 903
        for stage in drill.values():
            stage["id"] = 903
        drill["delivery"]["receipt"] = 999
        self.assertEqual(
            changes(self.review(files, repaired), "reopened")[0]["topic"], "alerts.role_change"
        )

    def test_drill_history_never_substitutes_for_account_ci(self):
        files = dict(samples("alerts"), **account())
        ledger = self.review(files, flags=("--ci-accounts",))
        self.assertEqual(ledger["account_gate"]["code"], 0)
        self.assertEqual(ledger["alerts"]["status"], "fix")
        self.assertEqual(
            self.review(samples("alerts"), flags=("--ci-accounts",), code=3)["account_gate"]["code"],
            3,
        )

    def test_permission_change_is_not_proof_of_repair(self):
        def expanded(build, invite, *, allow_member=False):
            files = account(build)
            files["account-policy.json"]["permissions"] = {
                "invite": ["admin", "member"] if allow_member else ["admin"]
            }
            rows = files["account-checks.json"]["results"][0]["sessions"]
            for row in rows:
                row["access"] = dict(
                    invite="allowed" if row["role"] == "admin" or allow_member else "denied",
                    after_logout="denied",
                    after_revoke="denied",
                )
            rows[0]["access"]["invite"] = invite
            return files

        original = self.review(expanded(1, "allowed"))
        self.assertEqual(changes(original, "baseline")[0]["topic"], "account.invite")
        changed = self.review(expanded(2, "allowed", allow_member=True), original)
        self.assertFalse(changes(changed, "resolved"))
        self.assertEqual(changes(changed, "pending")[0]["topic"], "account.invite")
        gap = self.review(expanded(2, "skip"), original)
        self.assertEqual(changes(gap, "pending")[0]["slot"], "A.member")
        for control in ("skip", "denied", dict(response="accepted", created=2, matched=2)):
            incomplete = expanded(2, dict(response="rejected", created=0, matched=0))
            incomplete["account-checks.json"]["results"][0]["sessions"][1]["access"]["invite"] = control
            paired = self.review(incomplete, original)
            self.assertFalse(changes(paired, "resolved"))
            self.assertEqual(changes(paired, "pending")[0]["slot"], "A.member")
        fixed = self.review(expanded(3, "denied"), gap)
        self.assertEqual(changes(fixed, "resolved")[0]["topic"], "account.invite")
        reopened = self.review(expanded(4, "allowed"), fixed)
        self.assertEqual(changes(reopened, "reopened")[0]["topic"], "account.invite")

    def test_chain_matches_three_review_demo(self):
        one = self.review(samples("history/first"))
        self.assertEqual(len(changes(one, "baseline")), 1)
        self.assertFalse(one["history"]["compared"])
        two = self.review(samples("history/second"), one, cli=True)
        three = self.review(samples("history"), two)
        self.assertEqual(
            three["history"]["counts"], dict(reopened=1, new=1, pending=1, ongoing=1, resolved=1)
        )
        self.assertEqual(changes(three, "reopened")[0]["slot"], "B.admin")
        self.assertEqual(changes(three, "new")[0]["slot"], "A.member")
        self.assertEqual(changes(three, "resolved")[0]["topic"], "account.own")
        self.assertEqual(changes(three, "pending")[0]["build"], 41)
        demo = self.review({}, flags=("--demo-history",))
        self.assertEqual(demo["history"], three["history"])
        self.assertTrue(demo["demo"])
        self.review(account(), demo, code=2)

    def test_unchanged_retest_is_quiet_and_missing_does_not_reset_memory(self):
        one = self.review(account(1, failed=True))
        two = self.review(account(2), one)
        self.assertEqual(len(changes(two, "resolved")), 1)
        three = self.review(account(3), two)
        self.assertEqual(sum(three["history"]["counts"].values()), 0)
        gap = self.review({"project-scope.json": samples("project")["project-scope.json"]}, three)
        reopened = self.review(account(4, failed=True), gap)
        self.assertEqual(len(changes(reopened, "reopened")), 1)
        self.assertEqual(len(changes(self.review(account(5, failed=True), reopened), "ongoing")), 1)

    def test_stale_artifact_mismatch_and_reused_run(self):
        one = self.review(account(3, failed=True))
        for data, reason in (
            (account(2), "older"),
            (account(3, artifact="other-build"), "artifact"),
            (account(3), "run"),
        ):
            with self.subTest(reason=reason):
                two = self.review(data, one)
                self.assertEqual(changes(two, "resolved"), [])
                self.assertIn(reason, [r["reason"] for r in changes(two, "pending")])
        self.assertEqual(len(changes(self.review(account(3, run="fresh"), one), "resolved")), 1)

    def test_skips_conflicting_records_and_login_failure_do_not_resolve_access(self):
        one = self.review(account(1, failed=True))
        for change in ("skip", "login", "conflict", "unknown"):
            data = account(2)
            rows = data["account-checks.json"]["results"]
            last = rows[0]["sessions"][3]
            if change == "skip":
                last["reads"]["A"] = "skip"
            if change == "login":
                last["login"] = "fail"
            if change == "conflict":
                bad = deepcopy(rows[0])
                bad["run"] = "unapproved"
                bad["sessions"][3]["reads"]["A"] = "allowed"
                rows.append(bad)
            if change == "unknown":
                data = account(42)
                profile = samples("project")["project-scope.json"]
                profile["features"]["accounts"] = "unknown"
                data["project-scope.json"] = profile
            result = self.review(data, one)
            self.assertEqual(changes(result, "resolved"), [], change)
            self.assertEqual(changes(result, "pending")[0]["topic"], "account.other")

    def test_scope_changes_do_not_link_distinct_checks(self):
        start = self.review(account(1, failed=True))
        self.review(account(2, project=PRIVATE), start, code=2)
        for change in ({"environment": "production"}, {"app": PRIVATE}, {"source": "other-ci"}, {}):
            data = account(2, failed=True, **change)
            if not change:
                data["account-policy.json"]["question"]["version"] = 2
            result = self.review(data, start)
            self.assertEqual(len(changes(result, "new")), 1)
            self.assertEqual(len(changes(result, "pending")), 1)

    def test_junit_to_json_and_ci_gate_are_independent(self):
        first = samples("ci")
        first["account-junit.xml"] = (ROOT / "examples/ci/account-junit.xml").read_bytes()
        one = self.review(first, flags=("--ci-accounts",), code=1)
        two = self.review(account(43), one, flags=("--ci-accounts",))
        self.assertEqual(two["account_gate"]["code"], 0)
        self.assertEqual(changes(two, "resolved")[0]["slot"], "B.admin")

    def test_multi_app_reordering_uses_alias_and_environment(self):
        def multiple(build, order):
            data = {}
            targets = []
            for index, app in enumerate(order, 1):
                files = account(build, app=app, failed=(app == PRIVATE))
                policy = files["account-policy.json"]
                row = {key: policy[key] for key in ("app", "environment", "build", "artifact")}
                targets.append(dict(row, files=[]))
                profile = dict(row, project=policy["project"], features={"accounts": "used"})
                files["project-scope.json"] = profile
                data.update({f"apps/{index}/{file}": value for file, value in files.items()})
            data["deployment.json"] = {"project": "demo-quotes", "targets": targets}
            return data

        one = self.review(multiple(1, ["other-web", PRIVATE]))
        two = self.review(multiple(2, [PRIVATE, "other-web"]), one)
        self.assertEqual(len(changes(two, "ongoing")), 1)
        self.assertEqual(sum(two["history"]["counts"].values()), 1)
        three = self.review(multiple(3, ["other-web"]), two)
        self.assertEqual(len(changes(three, "pending")), 1)

    @staticmethod
    def coverage_inputs():
        examples = samples("")
        inputs = {
            name: examples[name] for name in ("deployment.json", "coverage.json", "key-policy.json")
        }
        for name, key in (("deployment.json", "targets"), ("coverage.json", "results")):
            inputs[name][key] = inputs[name][key][:1]
        return inputs

    def test_record_counts_are_not_a_fix_or_a_change_to_the_release_decision(self):
        files = self.coverage_inputs()
        web = files["coverage.json"]["results"][0]["web"]
        observed = dict(web)
        web.clear()
        first = self.review(files)
        self.assertEqual(first["keys"]["decision"], "hold")
        web.update(
            {
                k: v
                for k, v in observed.items()
                if k not in ("source", "module", "history", "public_env", "build_config")
            }
        )
        second = self.review(files, first, cli=True)
        self.assertEqual(second["keys"]["decision"], "hold")
        self.assertEqual(sum(second["history"]["counts"].values()), 0)
        for text in self.display:
            self.assertIn("브라우저 기록 0/7 → 7/7 · 변경 검토 기록 0/5", text)
            self.assertEqual(text.count("브라우저 기록"), 1)
            self.assertIn("기록된 지적의 상태 변동은 없습니다", text)
        web.pop("api")
        web["source"] = []
        self.review(files, second)
        for text in self.display:
            self.assertIn("브라우저 기록 7/7 → 6/7 · 변경 검토 기록 0/5 → 1/5", text)

    def test_missing_or_untrusted_coverage_never_invents_prior_results(self):
        files = self.coverage_inputs()
        first = self.review(files)
        files["coverage.json"]["results"][0]["web"].pop("api")
        for change in (
            lambda row: row["keys"].pop("surfaces"),
            lambda row: row["keys"]["surfaces"][0]["browser"].update(api=PRIVATE),
            lambda row: row["keys"]["surfaces"][0]["browser"].update(api=False),
            lambda row: row["keys"]["surfaces"][0].update(status="conflict"),
            lambda row: row["scope"]["targets"][0].update(environment=PRIVATE),
            lambda row: row["scope"]["targets"][0].update(evidence=[]),
            lambda row: row["scope"]["targets"][0].update(evidence=[1, 2]),
            lambda row: row["scope"]["targets"][0].update(evidence=[PRIVATE]),
            lambda row: row["scope"]["targets"][0].update(evidence=[True]),
            lambda row: row["scope"]["targets"][0].update(evidence=[9]),
            lambda row: row["scope"].update(unmatched=None),
            lambda row: row["scope"].pop("unmatched"),
            lambda row: row["scope"]["targets"][0].update(build=41),
            lambda row: row["scope"]["targets"][0].update(rule_version=2),
        ):
            prev = deepcopy(first)
            change(prev)
            result = self.review(files, prev)
            self.assertEqual(result["keys"]["decision"], "hold")
            for text in self.display:
                self.assertIn("이전 범위 비교 불가", text)
                self.assertNotIn("브라우저 기록 7/7 →", text)

    def test_shared_prior_record_suppresses_only_conflicting_comparisons(self):
        files = samples("multi")
        rows = files["coverage.json"]["results"]
        rows[2].update(build=42, artifact="share-42", run="demo-share-42")
        prev = self.review(files)
        prev["scope"]["targets"][1]["evidence"] = [1]
        for row in rows:
            row["web"].pop("api")
        result = self.review(files, prev)
        self.assertEqual(result["keys"]["decision"], "block")
        for text in self.display:
            self.assertEqual(text.count("이전 범위 비교 불가"), 2)
            self.assertEqual(text.count("브라우저 기록 7/7 → 6/7"), 1)
            self.assertIn("공유 페이지 · 운영 · 빌드 42 · 브라우저 기록 7/7 → 6/7", text)

    def test_prior_record_must_not_also_be_unmatched_or_in_a_conflict(self):
        files = samples("multi")
        first = self.review(files)
        files["coverage.json"]["results"][0]["web"].pop("api")
        for change in (
            lambda scope: scope.update(unmatched=[1]),
            lambda scope: scope["targets"][2].update(evidence=[3, 1]),
        ):
            prev = deepcopy(first)
            change(prev["scope"])
            self.review(files, prev)
            for text in self.display:
                self.assertEqual(text.count("이전 범위 비교 불가"), 1)
                self.assertNotIn("브라우저 기록 7/7 →", text)

    def test_coverage_matches_app_and_environment_when_target_order_changes(self):
        files = samples("multi")
        first = self.review(files)
        files["deployment.json"]["targets"].reverse()
        files["coverage.json"]["results"][0]["web"].pop("api")
        result = self.review(files, first)
        self.assertEqual(result["keys"]["decision"], "block")
        for text in self.display:
            self.assertIn("대상 4번 고객용 웹 · 운영 · 빌드 42 · 브라우저 기록 7/7 → 6/7", text)
            self.assertNotIn("관리자 웹 · 운영 · 빌드 42 · 브라우저 기록 7/7 → 6/7", text)

    def test_web_block_hold_clear_block(self):
        def web(build, decision):
            files = samples("")
            binding = dict(build=build, run=f"run-{build}", artifact=f"web-{build}")
            for name, key in (("deployment.json", "targets"), ("coverage.json", "results")):
                row = files[name][key][0]
                row.update(binding)
                files[name][key] = [row]
            if decision == "block":
                files["key-policy.json"]["keys"] = [dict(ref="demo-1", purpose="server")]
            elif decision == "hold":
                files["coverage.json"]["results"][0]["web"].pop("api")
            return {
                name: files[name] for name in ("deployment.json", "coverage.json", "key-policy.json")
            }

        one = self.review(web(1, "block"))
        two = self.review(web(2, "hold"), one)
        self.assertEqual(changes(two, "pending")[0]["topic"], "web")
        three = self.review(web(3, "clear"), two)
        self.assertEqual(changes(three, "resolved")[0]["topic"], "web")
        four = self.review(web(4, "block"), three)
        self.assertEqual(changes(four, "reopened")[0]["topic"], "web")
        self.assertEqual(four["keys"]["decision"], "block")

    def test_issue_requires_independent_receipt_and_new_failure(self):
        start = self.review(legacy())
        pending = self.review(legacy("test-2"), start)
        self.assertEqual(len(changes(pending, "pending")), 1)
        solved = self.review(legacy("test-2", confirm=True), pending)
        self.assertEqual(len(changes(solved, "resolved")), 1)
        self.assertEqual(solved["issues"][0]["status"], "독립 확인 기록 제출")
        self.assertFalse(changes(self.review(legacy(), solved), "reopened"))
        self.assertFalse(changes(self.review(legacy("test-2", failed=True), solved), "reopened"))
        again = self.review(legacy("test-3", failed=True), solved)
        self.assertEqual(changes(again, "reopened")[0]["topic"], "issue.tenant")

    def test_independent_confirmation_can_arrive_after_the_first_saved_recheck(self):
        first = self.review(legacy("test-2"))
        self.assertEqual(len(changes(first, "baseline")), 1)
        second = self.review(legacy("test-2", confirm=True), first)
        self.assertEqual(len(changes(second, "resolved")), 1)
        self.assertEqual(changes(self.review(legacy("test-2", confirm=True), second), "resolved"), [])

    def test_issue_reordering_rejection_and_disappearance(self):
        files = legacy()
        first = self.review(files)
        files["external.json"].insert(0, dict(files["external.json"][0], id="new", severity="critical"))
        second = self.review(files, first)
        self.assertEqual(changes(second, "ongoing")[0]["number"], 2)
        self.assertEqual(changes(second, "new")[0]["number"], 1)
        files["external.json"][0]["verdict"] = "rejected"
        files["external.json"].pop()
        third = self.review(files, second)
        self.assertEqual(len(changes(third, "pending")), 2)
        self.assertFalse(changes(third, "resolved"))

    def test_invalid_or_unbound_receipts_are_refused(self):
        for name in ("control", "id", "revision", "evidence", "review"):
            data = legacy("test", confirm=True)
            data["history-scope.json"]["confirmations"][0][name] = (
                "test" if name == "review" else "other"
            )
            self.review(data, code=2)
        self.review(legacy("test", confirm=True, failed=True), code=2)
        self.review(dict(account(), **{"history-scope.json": {"project": PRIVATE}}), code=2)

    def test_malformed_and_legacy_ledgers_are_refused_before_save(self):
        previous = self.review(account(1, failed=True))
        for value in (
            None,
            b"",
            b'{"version":13,"version":13}',
            b"x" * (4 * 1024 * 1024 + 1),
            dict(previous, version=12),
            dict(previous, history=None),
            dict(previous, demo=True),
        ):
            self.review(dict(account(), **{"previous-ledger.json": value}), code=2)
        for key, value in (
            ("topic", PRIVATE),
            ("state", {}),
            ("slot", []),
            ("event", None),
            ("app", PRIVATE),
            ("build", False),
            ("id", "bad"),
            ("reason", PRIVATE),
        ):
            data = deepcopy(previous)
            data["history"]["items"][0][key] = value
            self.review(account(), data, code=2)
        for invalid in (
            {"counts": {}},
            {"counts": dict(previous["history"]["counts"], ongoing=1)},
            {"compared": 1},
        ):
            data = deepcopy(previous)
            data["history"].update(invalid)
            self.review(account(), data, code=2)
        previous["history"]["items"] *= 2
        self.review(account(), previous, code=2)

    def test_previous_file_must_be_explicit_and_separate_from_examples(self):
        self.review(account(), flags=("--previous", PRIVATE), code=2)
        self.review(account(), flags=("--demo-history", "--previous", PRIVATE), code=2)
        self.review(account(), flags=("--lab", "--previous", PRIVATE), code=2)
        previous = self.review(account())
        self.review(dict(account(), **{"previous-ledger.json": previous}), previous, cli=True, code=2)
        unscoped = self.review({"external.json": []})
        self.assertIsNone(unscoped["history"])
        self.review({"external.json": []}, previous, code=2)

    def test_each_supported_feature_can_roundtrip(self):
        for folder in ("document", "sharing", "ai", "operations", "project"):
            with self.subTest(folder=folder):
                files = samples(folder)
                first = self.review(files)
                second = self.review(files, first)
                self.assertTrue(changes(second, "ongoing"))
                self.assertFalse(changes(second, "new"))
                self.assertFalse(changes(second, "resolved"))
