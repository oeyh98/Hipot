"""Check receipt binding and independent containment outcomes using synthetic records."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_revocation import assess_revocation  # noqa: E402


class RevocationTests(ReviewCase):
    section = "revocation"

    def setUp(self):
        self.files = samples("revocation")
        self.policy = self.files["revocation-policy.json"]
        self.case = self.policy["case"]
        self.checks = self.files["revocation-checks.json"]
        self.row = self.checks["results"][0]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.ticket = self.row["ticket"]
        self.grants = self.row["grants"]
        self.items = self.grants["items"]
        self.control = self.row["control"]
        self.case["subject"] = self.control["subject"] = self.grants["subject"] = 91033781

    def fixed(self):
        self.items[1]["access"] = "denied"

    def check(self, status, **expected):
        report, out, ledger = self.review(status)
        record = report["records"][0]
        for k, value in expected.items():
            self.assertEqual(record["areas"][k], value, out)
        return record["grant_counts"], out, ledger

    def test_cancelled_invitation_still_has_effective_access(self):
        self.items.reverse()
        counts, out, ledger = self.check("fix", ticket="verified", grants="fix", control="verified")
        self.assertEqual(counts, dict(required=2, revoked=1, remaining=1, unknown=0))
        self.assertIn("대상 2번 회수 후 접근 허용", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"] if x["state"] == "open"],
            ["revocation.grants"],
        )

    def test_cancellation_needs_state_and_reuse_block(self):
        self.fixed()
        for state in ("used", "expired", "unknown"):
            self.ticket.update(state=state)
            self.check("missing", ticket="missing", grants="verified")
        self.ticket.update(state="revoked", reuse="error")
        self.check("missing", ticket="missing")
        self.ticket.update(reuse="allowed")
        self.check("fix", ticket="fix")
        self.ticket.update(state="active", reuse="denied")
        self.check("fix", ticket="fix")

    def test_account_wide_denial_never_proves_selective_recall(self):
        self.fixed()
        self.control["after"] = "denied"
        counts, out, _ = self.check("restore", ticket="verified", grants="missing", control="restore")
        self.assertEqual(counts["revoked"], 0)
        self.assertIn("기존 정상 권한까지 차단됨", out)

    def test_control_failure_and_remaining_access_are_both_visible(self):
        self.control["after"] = "denied"
        counts, out, _ = self.check("fix", grants="fix", control="restore")
        self.assertEqual(counts["remaining"], 1)
        self.assertEqual(counts["unknown"], 1)
        self.assertIn("정상 권한을 복구", out)

    def test_unknown_grant_is_not_a_confirmed_denial(self):
        self.fixed()
        self.items[0].update(state="unknown")
        self.items[1].update(access="skip")
        counts, _, _ = self.check("missing", grants="missing")
        self.assertEqual(counts["unknown"], 2)

    def test_empty_approved_inventory_requires_complete_evidence(self):
        self.case["grants"] = []
        self.grants["items"] = []
        self.assertIn("파생 권한 0건 확인", self.check("verified")[1])
        self.grants["status"] = "partial"
        self.assertIsNone(self.check("missing")[0])
        del self.grants["items"]
        self.grants["status"] = "complete"
        self.assertIsNone(self.check("missing")[0])

    def test_partial_inventory_preserves_known_violation(self):
        self.grants.update(status="partial", items=self.items[1:])
        counts, _, _ = self.check("fix", grants="fix")
        self.assertEqual((counts["remaining"], counts["unknown"]), (1, 1))

    def test_wrong_tenant_subject_invitation_or_incident(self):
        self.fixed()
        for field, value in (("tenant", "B"), ("invitation", 55), ("subject", 34)):
            self.row["grants"] = dict(self.grants, **{field: value})
            self.assertIsNone(self.check("conflict", grants="conflict", control="verified")[0])
        self.row["grants"] = self.grants
        self.control["subject"] = 99
        self.check("conflict", control="conflict", grants="missing")
        self.row["case_id"] = 89
        self.check("conflict", ticket="conflict", grants="conflict", control="conflict")

    def test_same_count_with_duplicate_or_foreign_grants(self):
        self.fixed()
        for wrong in (71, 99):
            self.items[1]["id"] = wrong
            counts, _, _ = self.check("conflict", grants="conflict")
            self.assertLess(counts["revoked"], 2)

    def test_shared_receipt_cannot_support_two_results(self):
        self.fixed()
        self.ticket["receipt"] = self.control["receipt"]
        self.check("conflict", ticket="conflict", grants="missing", control="conflict")

    def test_foreign_run_cannot_contradict_normal_access_and_preserve_credit(self):
        other = deepcopy(self.row)
        other.update(run="alternate", control=dict(self.control, after="denied", receipt=909))
        del other["ticket"], other["grants"]
        self.checks["results"].append(other)
        counts, out, _ = self.check("fix", grants="fix")
        self.assertEqual(counts, dict(required=2, revoked=0, remaining=1, unknown=1))
        self.assertIn("회수 확인 0건 · 잔존 확인 1건 · 미확인 1건", out)
        self.fixed()
        counts, out, ledger = self.check("conflict")
        self.assertIsNone(counts)
        self.assertIn("정상 권한 대조 기록 충돌", out)
        self.assertNotIn("revocation.grants", {x["topic"] for x in ledger["history"]["items"]})

    def test_only_matching_build_and_run_contribute(self):
        self.row["build"] = 41
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row.update(build=42, run="other")
        self.assertIsNone(self.review("unverified")[0]["evidence"])

    def test_ticket_only_is_not_enough(self):
        self.row.pop("grants")
        self.row.pop("control")
        self.check("missing", ticket="verified", grants="missing", control="missing")
        self.files.pop("revocation-policy.json")
        self.assertIsNone(self.review("missing")[0]["evidence"])

    def test_approved_and_retained_ids_must_be_disjoint_and_no_free_text(self):
        self.case["control"] = 71
        self.review("invalid")
        self.case["control"] = 94
        self.items[0]["id"] = True
        self.review("invalid")
        self.items[0].update(id=71, token=PRIVATE)
        self.review("invalid")

    def test_project_separates_new_and_existing_violations(self):
        self.files.update(samples("project"))
        _, _, ledger = self.check("fix")
        self.assertEqual(ledger["project"]["areas"]["03"]["status"], "fix")
        self.fixed()
        _, _, ledger = self.check("verified")
        self.assertEqual(ledger["project"]["areas"]["03"]["status"], "verified")
        self.assertEqual(ledger["project"]["areas"]["02"]["status"], "fix")

    def test_independent_control_cross_product(self):
        for state, access, before, after in product(
            ("revoked", "active", "unknown"), *[("allowed", "denied", "skip", "error")] * 3
        ):
            self.items[1].update(state=state, access=access)
            self.control.update(before=before, after=after)
            result = assess_revocation(self.policy, self.checks, None)
            observed = result.records[0]["areas"]["grants"]
            if state == "active" or access == "allowed":
                expected = "fix"
            elif state == "revoked" and access == "denied" and before == after == "allowed":
                expected = "verified"
            else:
                expected = "missing"
            self.assertEqual(observed, expected)
