"""Exercise the shared offline account and sharing reviews with synthetic evidence."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = "SYNTHETIC-PRIVATE-VALUE"


def samples(name):
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in (ROOT / "examples" / name).glob("*.json")
    }


class ReviewCase(unittest.TestCase):
    def review(self, expected):
        with TemporaryDirectory(prefix="guard test ") as temp:
            work = Path(temp)
            inputs = work / "security-reports"
            inputs.mkdir()
            for name, data in self.files.items():
                (inputs / name).write_text(json.dumps(data), encoding="utf-8")
            output = work / "saved"
            run = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "scripts/review.py"), "--save-to", str(output)],
                cwd=work,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotIn(PRIVATE, run.stdout + run.stderr)
            self.assertNotIn("Traceback", run.stderr)
            if expected == "invalid":
                self.assertEqual(run.returncode, 2)
                self.assertFalse(output.exists())
                self.assertFalse(run.stdout)
                return
            self.assertEqual(run.returncode, 0, run.stderr)
            (folder,) = output.iterdir()
            html = (folder / "report.html").read_text(encoding="utf-8")
            raw = (folder / "ledger.json").read_text(encoding="utf-8")
            self.assertNotIn(PRIVATE, raw + html)
            self.assertNotIn("91033781", raw + html + run.stdout)
            ledger = json.loads(raw)
            self.assertEqual(ledger["version"], 6)
            self.assertTrue(ledger["redacted"])
            self.assertIsNone(ledger["scope"])
            self.assertEqual(ledger["recommendation"], run.stdout.splitlines()[1])
            self.assertIn(ledger["recommendation"], html)
            result = ledger[self.section]
            self.assertEqual(result["status"], expected, run.stdout)
            for action in result["actions"]:
                self.assertIn(action, run.stdout)
                self.assertIn(action, html)
            return result, run.stdout, ledger


class AccountTests(ReviewCase):
    section = "accounts"

    def setUp(self):
        self.files = samples("accounts")
        self.policy = self.files["account-policy.json"]
        self.accounts = self.policy["accounts"]
        self.results = self.files["account-checks.json"]["results"]
        self.sessions = self.results[0]["sessions"]
        self.sessions[3]["reads"]["A"] = "denied"
        self.sessions[0]["subject"] = 91033781

    def test_policy_only_lists_accounts_without_fabricating_results(self):
        self.files.pop("account-checks.json")
        self.accounts.pop()
        review, out, _ = self.review("missing")
        self.assertEqual(review["records"], [])
        self.assertIsNone(review["evidence"])
        self.assertEqual(out.count("계정 준비 · "), 4)
        self.assertIn("A사 회원 · 계정 1번 · 신규 가입 후 로그인", out)
        self.assertIn("A사 관리자 · 계정 2번 · 기존 계정 로그인", out)
        self.assertIn("B사 관리자 · 미지정", out)
        self.assertNotIn("로그인 통과", out)

    def test_two_signups_two_admins_eight_reads(self):
        self.sessions.reverse()
        result, out, _ = self.review("verified")
        self.assertEqual(result["question"]["id"], 18)
        self.assertEqual(out.count("가입 통과"), 2)
        self.assertEqual(out.count("로그인 통과"), 4)
        observed = result["records"][0]["accounts"]
        self.assertEqual(len(observed), 4)
        for account in observed:
            self.assertTrue(account["assessed"])
            self.assertNotIn("subject", account)
            self.assertEqual(account["reads"][account["tenant"]], "allowed")
            self.assertCountEqual(account["reads"].values(), ["allowed", "denied"])

    def test_each_role_in_both_directions(self):
        for session in self.sessions:
            other = "A" if session["tenant"] == "B" else "B"
            with self.subTest(account=session["account"]):
                session["reads"][other] = "allowed"
                result, out, _ = self.review("fix")
                self.assertIn(other + "사 견적서 접근을 차단하세요.", out)
                self.assertEqual(len(result["actions"]), 1)
                session["reads"][other] = "denied"

    def test_denied_normal_read_and_incomplete_foreign_read(self):
        self.sessions[0]["reads"]["A"] = "denied"
        self.assertIn("소속 견적서 조회를 복구", self.review("restore")[1])
        for missing in ({"A": "allowed"}, {"A": "allowed", "B": "error"}, {"A": "allowed", "B": "skip"}):
            self.sessions[0]["reads"] = missing
            self.review("missing")

    def test_signup_and_login_are_prerequisites_for_negative_evidence(self):
        session = self.sessions[0]
        for step in ("signup", "login"):
            for value, status in (("fail", "restore"), ("skip", "missing"), (None, "missing")):
                with self.subTest(step=step, value=value):
                    if value is None:
                        session.pop(step)
                    else:
                        session[step] = value
                    result, out, _ = self.review(status)
                    row = result["records"][0]["accounts"][0]
                    self.assertFalse(row["assessed"])
                    self.assertEqual(row["reads"], {})
                    self.assertIn("조회 결과 판정 제외", out)
                    session[step] = "pass"

    def test_existing_user_and_no_admin_signup(self):
        self.accounts[0]["setup"] = "existing"
        self.review("conflict")
        self.sessions[0].pop("signup")
        self.review("verified")
        self.accounts[1]["setup"] = "signup"
        self.review("invalid")

    def test_role_or_tenant_changed_after_signup(self):
        for key, value in (("role", "admin"), ("tenant", "B")):
            original = self.sessions[0][key]
            self.sessions[0][key] = value
            self.assertIn("로그인 소속·역할 불일치", self.review("fix")[1])
            self.sessions[0][key] = original

    def test_same_login_subject_cannot_prove_separation(self):
        self.sessions[2]["subject"] = self.sessions[0]["subject"]
        result, out, _ = self.review("conflict")
        self.assertEqual(out.count("동일한 로그인 주체"), 2)
        self.assertEqual(
            [x["assessed"] for x in result["records"][0]["accounts"]], [False, True, False, True]
        )
        self.sessions[2].pop("subject")
        self.review("missing")

    def test_all_four_roles_must_be_present_and_unique(self):
        self.sessions.append(deepcopy(self.sessions[0]))
        self.review("invalid")
        self.sessions.pop()
        self.accounts.pop()
        self.review("conflict")
        self.sessions.pop()
        self.review("missing")
        self.accounts[1]["role"] = "member"
        self.review("invalid")

    def test_account_secrets_and_unknown_session_fields_are_rejected(self):
        for row, field in (
            (self.accounts[0], "password"),
            (self.sessions[0], "token"),
            (self.sessions[1], "cookie"),
            (self.sessions[0], "subject"),
            (self.accounts[1], "account"),
        ):
            with self.subTest(field=field):
                old = row.get(field)
                row[field] = PRIVATE
                self.review("invalid")
                if old is None:
                    row.pop(field)
                else:
                    row[field] = old

    def test_binding_history_and_missing_policy(self):
        row = self.results[0]
        row["build"] = 41
        self.review("retest")
        row.update(build=42, source=PRIVATE)
        self.review("unverified")
        matched = deepcopy(row)
        matched["source"] = "test-ci"
        self.results.append(matched)
        self.assertEqual(self.review("verified")[0]["evidence"], 2)
        self.sessions[3]["reads"]["A"] = "allowed"
        self.review("conflict")
        self.files.pop("account-policy.json")
        self.review("missing")

    def test_one_report_one_candidate_and_most_urgent_first(self):
        self.files.update(samples("document"))
        self.files.update(samples("sharing"))
        result, out, ledger = self.review("verified")
        self.assertEqual(ledger["documents"]["status"], "fix")
        self.assertEqual(ledger["sharing"]["status"], "fix")
        self.assertLess(out.index("보호 조치 수정 필요"), out.index(result["title"]))
        self.files["sharing-policy.json"]["project"] = PRIVATE
        self.review("invalid")
        self.files["sharing-policy.json"].update(project="demo-quotes", build=51)
        self.review("invalid")


class SharingTests(ReviewCase):
    section = "sharing"

    def setUp(self):
        self.files = samples("sharing")
        self.policy = self.files["sharing-policy.json"]
        self.row = self.files["sharing-checks.json"]["results"][0]
        self.checks = self.row["checks"]
        self.copies = self.row["copies"]
        self.checks.update(rendered="pass", disconnected="pass")
        self.copies["preview"]["revoked"] = "pass"

    def test_protection_failures_and_normal_failures(self):
        good, _, _ = self.review("verified")
        self.assertEqual(good["question"]["id"], 19)
        for key in self.checks:
            with self.subTest(check=key):
                self.checks[key] = "fail"
                expected = "restore" if key in ("accepted", "upload", "sync") else "fix"
                self.review(expected)
                self.checks[key] = "pass"
        self.checks["sender"] = "skip"
        self.review("missing")

    def test_revoke_every_copy_and_keep_owner_access(self):
        self.policy["variants"].append("download")
        self.review("missing")
        self.copies["download"] = dict(self.copies["original"])
        for name, record in self.copies.items():
            with self.subTest(name=name):
                record["revoked"] = "fail"
                self.assertIn("공유 철회 시", self.review("fix")[1])
                record.update(revoked="pass", owner="fail")
                self.review("restore")
                record.update(owner="pass", shared="fail")
                self.review("restore")
                record["shared"] = "pass"
        self.review("verified")

    def test_original_cannot_be_omitted_or_extra_copy_ignored(self):
        self.policy["variants"].remove("original")
        self.review("conflict")
        self.copies.pop("original")
        self.review("missing")

    def test_grants_are_exact_combinations_not_independent_sets(self):
        first = self.policy["grants"][0]
        second = dict(first, tenant="company-b", operation="write", service=PRIVATE)
        self.policy["grants"].append(second)
        self.row["grants"].append(deepcopy(second))
        self.review("verified")
        for key in first:
            with self.subTest(field=key):
                self.row["grants"][1] = dict(second, **{key: first[key]})
                self.assertIn("미승인 연동 권한 1건", self.review("fix")[1])
        self.row.pop("grants")
        self.review("missing")

    def test_usage_and_exclusion_are_explicit(self):
        features = self.policy["features"]
        features["files"] = "unknown"
        self.review("missing")
        features["files"] = "unused"
        self.review("conflict")
        self.policy.pop("variants")
        self.row.pop("copies")
        for key in ("private", "upload", "restricted"):
            self.checks.pop(key)
        self.review("missing")
        self.policy["exclusions"] = {"files": PRIVATE}
        result, _, _ = self.review("verified")
        self.assertEqual(result["records"][0]["areas"]["files"], "excluded")
        self.policy.pop("grants")
        self.row.pop("grants")
        self.checks.clear()
        for name in ("input", "integration"):
            features[name] = "unused"
            self.policy["exclusions"][name] = PRIVATE
        self.review("excluded")

    def test_bad_fields_rejected_even_for_old_evidence(self):
        self.row["build"] = 41
        self.row["grants"][0]["access_token"] = PRIVATE
        self.review("invalid")
        self.row["grants"][0].pop("access_token")
        self.copies["preview"]["url"] = PRIVATE
        self.review("invalid")

    def test_no_record_is_not_a_pass(self):
        self.files.pop("sharing-checks.json")
        self.assertIn("sharing-checks.json 미제출", self.review("missing")[1])


if __name__ == "__main__":
    unittest.main()
