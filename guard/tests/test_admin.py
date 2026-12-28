"""Admin policy evidence, isolated by principal, artifact, and approved conditions."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_admin import assess_admin  # noqa: E402


class AdminTests(ReviewCase):
    section = "admin"

    def setUp(self):
        self.files = samples("admin")
        self.policy = self.files["admin-policy.json"]
        self.checks = self.files["admin-checks.json"]
        self.row = self.checks["results"][0]
        self.case = self.policy["case"]
        self.normal = self.row["normal"]
        self.mfa = self.row["omissions"]["mfa"]
        self.sso = self.row["omissions"]["sso"]
        self.policy["run"] = self.row["run"] = PRIVATE
        for item in (self.row, self.case, self.normal, self.mfa, self.sso):
            item["subject"] = 91033781

    def fixed(self):
        self.mfa.update(admin_session="denied", admin_access="denied", reason="mfa")

    def assess(self):
        return assess_admin(self.policy, self.checks, None)

    def test_admin_access_granted_despite_mandatory_configuration(self):
        section, out, ledger = self.review("fix")
        self.assertEqual(
            section["records"][0]["areas"],
            dict(settings="verified", normal="verified", enforcement="fix"),
        )
        self.assertIn("다중 인증 미충족 상태에서 관리자 세션 발급·관리자 기능 접근 허용", out)
        self.assertIn("통합 로그인 미충족 시 관리자 세션과 기능 접근 차단 확인", out)
        self.assertEqual(
            [i["topic"] for i in ledger["history"]["items"] if i["state"] == "open"],
            ["admin.enforcement"],
        )

    def test_login_error_before_denials_is_inconclusive(self):
        self.fixed()
        self.normal.update(login="error", admin_session="denied", admin_access="denied", reason="other")
        result, out, _ = self.review("missing")
        self.assertEqual(result["records"][0]["blocked"], [])
        self.assertNotIn("차단 확인", out)

    def test_control_conflict_keeps_observed_grant_but_withholds_denials(self):
        other = deepcopy(self.row)
        other.update(run="other", receipt=909)
        other["normal"].update(admin_access="denied", reason="other")
        self.checks["results"].append(other)
        result, out, _ = self.review("fix")
        self.assertIn("다중 인증 미충족 상태에서", out)
        self.assertNotIn("차단 확인", out)
        self.assertEqual(result["records"][0]["blocked"], [])

    def test_ordinary_login_can_remain_available(self):
        self.fixed()
        self.review("verified")
        self.mfa["login"] = "denied"
        self.review("verified")

    def test_negatives_require_conclusive_privilege_outcomes_and_matching_reason(self):
        self.fixed()
        values = ("allowed", "denied", "error", "skip")
        for login, session, access, reason in product(
            values, values, values, ("mfa", "sso", "other", "granted")
        ):
            self.mfa.update(login=login, admin_session=session, admin_access=access, reason=reason)
            if "allowed" in (session, access):
                expected = "fix"
            elif (
                login not in values[:2]
                or session != "denied"
                or access != "denied"
                or reason == "other"
            ):
                expected = "missing"
            else:
                expected = "verified" if reason == "mfa" else "conflict"
            self.assertEqual(self.assess().status, expected, self.mfa)

    def test_approved_requirement_is_not_inferred_from_effective_settings(self):
        self.fixed()
        for setting, expected in (("optional", "fix"), ("off", "fix"), ("unknown", "missing")):
            self.row["effective"]["sso"] = setting
            self.assertEqual(self.assess().status, expected)
        self.row["effective"].pop("sso")
        section, _, ledger = self.review("missing")
        self.assertEqual(section["records"][0]["areas"]["enforcement"], "verified")
        self.assertNotIn("admin.settings", {x["topic"] for x in ledger["history"]["items"]})

    def test_project_can_require_only_managed_devices(self):
        self.fixed()
        self.case.update(tenant="B", required=["managed_device"])
        self.row.update(
            tenant="B", effective={"managed_device": "required"}, omissions={"managed_device": self.mfa}
        )
        self.normal.update(tenant="B", conditions={"managed_device": "met"})
        self.mfa.update(tenant="B", conditions={"managed_device": "unmet"}, reason="managed_device")
        self.review("verified")
        self.row["effective"]["sso"] = "required"
        self.review("conflict")

    def test_blocking_everyone_does_not_prove_enforcement(self):
        self.fixed()
        self.normal.update(
            login="denied", admin_session="denied", admin_access="denied", reason="other"
        )
        section, out, ledger = self.review("restore")
        self.assertEqual(section["records"][0]["areas"]["enforcement"], "missing")
        self.assertNotIn("차단 확인", out)
        self.assertNotIn("admin.enforcement", {x["topic"] for x in ledger["history"]["items"]})
        self.normal["admin_access"] = "allowed"
        self.review("conflict")

    def test_unconfirmed_normal_access_cannot_validate_denials(self):
        self.fixed()
        for field in ("login", "admin_session", "admin_access", "id", "reason", "conditions"):
            value = self.normal.pop(field)
            report = self.assess()
            self.assertEqual(report.status, "missing")
            self.assertEqual(report.records[0]["areas"]["enforcement"], "missing")
            self.normal[field] = value

    def test_missing_condition_is_distinct_from_explicitly_unmet(self):
        self.mfa["conditions"].pop("mfa")
        self.review("missing")
        self.mfa["conditions"]["mfa"] = "unknown"
        self.review("missing")
        self.mfa["conditions"]["mfa"] = "met"
        self.review("conflict")

    def test_no_credit_for_reused_ids_or_incorrect_combinations(self):
        self.fixed()
        self.mfa["id"] = self.normal["id"]
        self.review("conflict")
        self.mfa["id"] = 2
        self.mfa["conditions"]["sso"] = "unmet"
        self.review("conflict")
        self.mfa["conditions"].pop("sso")
        self.review("missing")
        self.row["omissions"].pop("mfa")
        self.review("missing")

    def test_granted_privileges_remain_visible_in_incomplete_trials(self):
        self.row.pop("normal")
        self.row.pop("effective")
        self.row["omissions"].pop("sso")
        self.mfa["conditions"].pop("sso")
        self.mfa.pop("admin_session")
        section, out, _ = self.review("fix")
        self.assertEqual(
            section["records"][0]["areas"],
            dict(settings="missing", normal="missing", enforcement="fix"),
        )
        self.assertIn("다중 인증 미충족 상태에서 관리자 기능 접근 허용", out)

    def test_unrelated_principal_is_never_treated_as_this_admin(self):
        for item in (self.mfa, self.row):
            for key, value in dict(tenant="B", role="member", subject=96).items():
                old = item[key]
                item[key] = value
                self.assertEqual(self.assess().status, "conflict")
                item[key] = old
            item["role"] = "admin"
        self.row["case_id"] += 1
        self.review("conflict")

    def test_unbound_or_repeated_evidence_is_not_an_accepted_result(self):
        self.fixed()
        self.row["artifact"] = "old"
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row["artifact"] = self.policy["artifact"]
        self.row["run"] = "other"
        self.assertIsNone(self.review("unverified")[0]["evidence"])
        self.checks["results"].append(dict(self.row, run=PRIVATE))
        self.review("conflict")
        self.row.update(run=PRIVATE, receipt=5)
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_conflicting_normal_in_another_run_withholds_denial_credit(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(run="other", receipt=909)
        other["normal"].update(admin_access="denied", reason="other")
        self.checks["results"].append(other)
        section, out, ledger = self.review("conflict")
        self.assertEqual(set(section["records"][0]["conflicts"]), {"normal", "enforcement"})
        self.assertNotIn("차단 확인", out)
        self.assertEqual([x["topic"] for x in ledger["history"]["items"]], ["admin.settings"])

    def test_missing_files_or_receipt_do_not_pass(self):
        for name in tuple(self.files):
            part = self.files.pop(name)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[name] = part
        self.row.pop("receipt")
        self.review("missing")

    def test_rejects_raw_values_unknown_fields_and_ambiguous_policies(self):
        for target, key, value in (
            (self.normal, "token", PRIVATE),
            (self.mfa, "reason", PRIVATE),
            (self.sso["conditions"], "mfa", PRIVATE),
            (self.row, "receipt", True),
            (self.row, "checks", {}),
            (self.row, "omissions", []),
            (self.row["effective"], PRIVATE, "required"),
            (self.case, "required", ["sso", "sso"]),
            (self.case, "required", []),
            (self.case, "required", [{}]),
            (self.case, "role", "member"),
        ):
            original = target.copy()
            target[key] = value
            self.review("invalid")
            target.clear()
            target.update(original)

    def test_only_authentication_gets_optional_checks(self):
        self.files.update(samples("project"))
        _, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(areas["02"]["status"], "fix")
        self.assertEqual(
            [n for n, area in areas.items() for task in area["tasks"] if task["feature"] == "admin"],
            ["02"] * 3,
        )
