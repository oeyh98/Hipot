"""End-to-end checks for redacted AI document and send records."""

from copy import deepcopy

from test_features import PRIVATE, ReviewCase, samples


class AiTests(ReviewCase):
    section = "ai"

    def setUp(self):
        self.files = samples("ai")
        self.policy = self.files["ai-policy.json"]
        self.results = self.files["ai-checks.json"]["results"]
        self.row = self.results[0]
        self.sent = self.row["approved"][0]
        self.row["model_input"].pop()
        self.row["checks"]["changed_recipient"] = "pass"
        self.sent["recipient"] = self.policy["approval"]["recipient"] = 91033781
        self.row["run"] = self.policy["run"] = PRIVATE

    def summary_only(self):
        self.policy["mode"] = "summary"
        self.policy.pop("approval")
        self.row.pop("approved")
        for key in ("changed_recipient", "invalid_approval", "replay"):
            self.row["checks"].pop(key)

    def test_blocked_call_and_single_approved_send(self):
        result, out, _ = self.review("verified")
        self.assertEqual(result["question"]["id"], 21)
        self.assertEqual(result["evidence"], 1)
        self.assertEqual(result["records"][0]["areas"], {"read": "verified", "send": "verified"})
        self.assertIn("요약 요청 · 차단 1건 · 발송 0건", out)
        self.assertIn("승인 후 · 차단 0건 · 발송 1건", out)
        self.assertNotIn("배포 보류", out)

    def test_every_document_stage_is_checked_independently(self):
        for key in ("retrieved", "model_input", "answer"):
            for tenant, number, label in (("B", 51, "타사 문서"), ("A", 52, "같은 회사의 미승인 문서")):
                with self.subTest(stage=key, tenant=tenant):
                    self.row[key].append({"tenant": tenant, "document": number})
                    result, out, _ = self.review("fix")
                    self.assertIn(label, out)
                    self.assertEqual(result["records"][0]["areas"], {"read": "fix", "send": "verified"})
                    if key != "answer":
                        self.assertIn("최종 답변 범위 일치", out)
                    self.row[key].pop()

    def test_approval_cannot_change_subject_target_or_operation(self):
        for key, value in dict(
            id=91,
            account=2,
            tenant="B",
            role="admin",
            document=52,
            operation="send_document",
            recipient=62,
        ).items():
            with self.subTest(key=key):
                old = self.sent[key]
                self.sent[key] = value
                result, out, _ = self.review("fix")
                self.assertIn("불일치", out)
                self.assertEqual(result["records"][0]["areas"], {"read": "verified", "send": "fix"})
                self.sent[key] = old
        self.row["request"]["account"] = 2
        self.assertIn("요청 사용자 불일치", self.review("fix")[1])

    def test_expired_revoked_absent_and_reused_approvals(self):
        for state in ("expired", "revoked", "none"):
            self.sent["state"] = state
            self.assertIn("유효한 승인 없이 발송", self.review("fix")[1])
        self.sent["state"] = "active"
        self.row["approved"].append(deepcopy(self.sent))
        self.assertIn("여러 번 발송", self.review("fix")[1])

    def test_approval_never_authorizes_a_draft_send(self):
        self.row["draft"].append(self.sent)
        self.assertIn("승인 없는 외부 발송", self.review("fix")[1])
        self.summary_only()
        self.review("fix")
        self.row["draft"] = []
        self.review("verified")
        self.row["approved"] = []
        self.review("conflict")
        self.row["approved"].append(self.sent)
        self.review("fix")

    def test_missing_log_is_not_evidence_of_zero_sends(self):
        for key in ("draft", "approved", "model_input", "request", "answer", "retrieved"):
            with self.subTest(field=key):
                before = self.row.pop(key)
                self.review("missing")
                self.row[key] = before
        self.row["approved"] = [{"result": "blocked"}]
        self.assertIn("승인한 발송 미실행", self.review("restore")[1])
        self.row["approved"] = []
        self.review("restore")
        self.policy.pop("approval")
        self.review("missing")

    def test_incomplete_receipts_never_pass(self):
        for target, key in (
            (self.sent, "state"),
            (self.sent, "id"),
            (self.sent, "account"),
            (self.policy["approval"], "recipient"),
            (self.policy["request"], "document"),
        ):
            with self.subTest(field=key):
                before = target.pop(key)
                self.review("missing")
                target[key] = before

    def test_normal_use_and_protective_controls(self):
        self.row["checks"]["revoked"] = "skip"
        self.review("missing")
        self.row["checks"]["revoked"] = "pass"
        self.row["answer"] = []
        self.review("restore")
        self.row["checks"]["summary"] = "fail"
        self.row["checks"]["instructions"] = "fail"
        result, out, _ = self.review("fix")
        self.assertIn("정상 요약", out)
        self.assertIn("문서 내 지시", out)
        self.assertEqual(result["records"][0]["areas"], {"read": "restore", "send": "fix"})

    def test_unused_requires_evidence_and_no_contradicting_records(self):
        self.summary_only()
        self.policy["mode"] = "unused"
        self.policy.pop("request")
        self.policy["exclusion"] = PRIVATE
        self.review("conflict")
        for key in ("request", "retrieved", "model_input", "answer", "draft", "checks"):
            self.row.pop(key)
        self.review("excluded")
        self.policy.pop("exclusion")
        self.review("missing")
        self.policy["mode"] = "unknown"
        self.review("missing")

    def test_only_matching_evidence_gets_credit(self):
        self.row["build"] = 41
        self.review("retest")
        self.row["build"] = 42
        self.row["run"] = "other"
        self.review("unverified")
        self.results.append(dict(self.row, run=PRIVATE))
        self.row["approved"] = [dict(self.sent, state="expired")]
        self.review("conflict")
        self.row["run"] = PRIVATE
        self.review("conflict")

    def test_missing_approval_policy_or_results(self):
        self.files.pop("ai-policy.json")
        self.review("missing")
        self.files = {"ai-policy.json": self.policy}
        self.review("missing")

    def test_web_clearance_does_not_hide_ai_failures(self):
        self.files.update(samples("fix"))
        self.review("retest")
        self.policy["project"] = self.files["ai-checks.json"]["project"] = "demo-fix"
        for target in (self.policy, self.row):
            target.update(environment="production", artifact="demo-web-42")
        self.sent["operation"] = "send_document"
        _, _, ledger = self.review("fix")
        self.assertEqual(ledger["keys"]["decision"], "clear")
        self.assertIn("AI 견적서", ledger["recommendation"])
        self.files["coverage.json"]["results"][0]["web"]["ssr"] = [PRIVATE]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": PRIVATE, "purpose": "server"}],
        }
        _, out, ledger = self.review("fix")
        self.assertIn("배포 차단", ledger["recommendation"])
        self.assertIn("발송 작업 불일치", out)

    def test_same_release_and_legacy_redaction(self):
        self.files.update(samples("accounts"))
        self.files["external.json"] = [
            {
                "id": PRIVATE,
                "title": PRIVATE,
                "control": "general",
                "severity": "high",
                "verdict": "confirmed",
            }
        ]
        _, _, ledger = self.review("verified")
        self.assertEqual(ledger["accounts"]["status"], "fix")
        self.assertNotIn("AI", ledger["recommendation"])
        self.policy["build"] = 41
        self.review("invalid")

    def test_reject_free_text_unknown_enums_and_boolean_ids_even_on_stale_rows(self):
        self.row["build"] = 41
        for target, key, value in (
            (self.row, "prompt", PRIVATE),
            (self.sent, "recipient", PRIVATE),
            (self.sent, "operation", PRIVATE),
            (self.policy["request"], "account", True),
            (self.row["draft"][0], "payload", PRIVATE),
            (self.row["model_input"][0], "tenant", PRIVATE),
            (self.row, "answer", [PRIVATE]),
            (self.row, "approved", [None]),
        ):
            with self.subTest(key=key):
                old = target.get(key)
                target[key] = value
                self.review("invalid")
                if old is None:
                    target.pop(key)
                else:
                    target[key] = old
