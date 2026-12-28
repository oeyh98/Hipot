"""Test key impact explanations exclusively with synthetic, redacted files."""

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import hipot_impact  # noqa: E402
import hipot_parallel  # noqa: E402
import review  # noqa: E402

PRIVATE = "DO-NOT-PUBLISH-SYNTHETIC-ID"


class ImpactTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="impact test ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "security-reports"
        self.folder.mkdir()
        self.files = {
            f.name: json.loads(f.read_text()) for f in (ROOT / "examples/impact").glob("*.json")
        }
        self.policy = self.files["key-policy.json"]
        self.public, self.server = self.policy["keys"]
        self.results = self.files["coverage.json"]["results"]
        self.customer, self.admin = self.results
        self.targets = self.files["deployment.json"]["targets"]
        self.cases = self.files["incidents.json"]["cases"]
        self.incident = self.cases[0]

    def save(self):
        for name, data in self.files.items():
            (self.folder / name).write_text(json.dumps(data))

    def report(self):
        self.save()
        result = review.review(self.folder)
        data = review.ledger_data(result, False, datetime.now(timezone.utc))
        summary = review.summary(result.issues, result.sources, result.rejected)
        document = review.html_report(result, summary, False)
        self.text = "\n".join(hipot_impact.lines(result.keys.impacts))
        self.html = document
        self.assertEqual(document.count('<article class="impact '), len(result.keys.impacts))
        for value in (
            PRIVATE,
            "sample-shared",
            "sample-previous",
            "test-response",
            "case-17",
            "admin-run",
        ):
            self.assertNotIn(value, document + self.text + json.dumps(data))
        self.keys = data["keys"]
        return self.keys["impacts"]

    def test_shared_key_separate_locations_and_grant_owner(self):
        shared, old = self.report()
        self.assertEqual([row["decision"] for row in shared["observations"]], ["hold", "hold"])
        first, second = shared["observations"]
        self.assertEqual(first["locations"], ["배포 파일(JS)", "초기 데이터"])
        self.assertEqual(second["locations"], ["공용 모듈", "배포 파일(런타임 설정)"])
        (grant,) = shared["excess"]
        self.assertEqual((grant["target"], grant["operation"], grant["read_only"]), (2, "write", True))
        self.assertEqual(shared["usage"], "unknown")
        self.assertEqual(shared["incidents"], [])
        self.assertEqual(old["decision"], "history")
        for text in (self.html, self.text):
            self.assertIn("공개 목록", text)
            self.assertIn("실제 변경 여부는 미확인", text)
            self.assertIn("키 관리자", text)
            self.assertIn("앱 담당자", text)
            self.assertNotIn("비공개 자료", text)

    def test_reordered_inputs_do_not_join_by_display_number(self):
        self.targets.reverse()
        self.policy["keys"].reverse()
        shared, old = self.report()
        self.assertEqual((shared["number"], old["number"]), (2, 1))
        self.assertEqual(shared["excess"][0]["target"], 1)
        self.assertEqual(old["incidents"][0]["target"], 1)
        self.assertEqual(old["incidents"][0]["case"], 17)

    def test_unregistered_ref_is_separate_for_each_app(self):
        self.policy["keys"].pop(0)
        first, second, old = self.report()
        self.assertNotEqual(first["number"], second["number"])
        for row in (first, second):
            self.assertFalse(row["mapped"])
            self.assertEqual(len(row["observations"]), 1)
            self.assertEqual(row["excess"], [])
        self.assertEqual(old["number"], 1)
        self.assertNotIn("같은 키 확인", self.text)

    def test_wrong_owner_project_and_unsupported_names_never_leak(self):
        self.policy["project"] = PRIVATE
        groups = self.report()
        self.assertEqual(len(groups), 3)
        self.assertFalse(any(g["mapped"] or g["incidents"] for g in groups))
        self.assertNotIn("쓰기 권한", self.text)

    def test_unknown_grant_vocabulary_is_never_echoed(self):
        self.public["granted"][-1].update(app=PRIVATE, data=PRIVATE, api=PRIVATE, operation=PRIVATE)
        shared, _ = self.report()
        (grant,) = shared["excess"]
        self.assertIsNone(grant["target"])
        self.assertEqual(grant["operation"], "other")
        self.assertFalse(grant["read_only"])
        self.assertIn("배포 목록 밖", self.html)

    def test_approval_for_other_api_does_not_count_as_read_only(self):
        self.public["granted"][-1].update(api=PRIVATE)
        shared, _ = self.report()
        self.assertFalse(shared["excess"][0]["read_only"])
        self.assertNotIn("읽기만 승인", self.text)

    def test_partial_or_stale_policy_does_not_infer_impact(self):
        for key in ("allowed", "granted", "state"):
            old = self.public.pop(key)
            shared, _ = self.report()
            self.assertEqual(shared["permissions"], "unverified")
            self.assertFalse(shared["excess"])
            self.assertNotIn("가능한 영향", self.text)
            self.public[key] = old
        self.public["state"] = "stale"
        self.assertEqual(self.report()[0]["excess"], [])

    def test_no_finding_on_authorized_current_key(self):
        self.public["granted"].pop()
        self.public["usage"] = "public_read"
        groups = self.report()
        shared = next(g for g in groups if g["purpose"] == "public")
        self.assertEqual(shared["decision"], "allowed")
        self.assertEqual(shared["actions"], [])
        self.assertEqual(self.keys["decision"], "clear")
        self.assertIn("공개 자료 열람 기록만 확인", self.html)

    def test_app_specific_missing_grant_does_not_revoke_sibling_approval(self):
        self.public["granted"] = self.public["granted"][:1]
        shared, _ = self.report()
        self.assertEqual([r["decision"] for r in shared["observations"]], ["allowed", "hold"])
        self.assertTrue(shared["observations"][1]["binding_gap"])
        self.assertIn("최신 승인 기준", self.text)
        self.assertNotIn("승인 범위 안에 있습니다", self.text)

    def test_wrong_build_is_not_an_observation_even_with_a_grant(self):
        self.admin["build"] = 41
        shared, old = self.report()
        self.assertEqual([r["target"] for r in shared["observations"]], [1])
        self.assertEqual(shared["excess"][0]["target"], 2)
        self.assertEqual(old["observations"], [])
        self.assertNotIn("런타임 설정", self.text)
        self.assertNotIn("같은 키 확인", self.text)

    def test_duplicate_measurement_keeps_block_with_incomplete_status(self):
        self.results.append(deepcopy(self.admin))
        self.admin["web"]["cache"] = [self.server["ref"]]
        server, shared = self.report()
        self.assertEqual(self.keys["decision"], "block")
        self.assertTrue(server["observations"][0]["incomplete"])
        self.assertTrue(server["observations"][0]["delivered"])
        self.assertEqual(len(shared["observations"]), 2)
        self.assertIn("공개 경로를 제거", self.text)
        self.assertIn("누락되거나 중복", self.text)

    def test_prior_incident_valid_match_and_unverified_revocation(self):
        _, old = self.report()
        (item,) = old["incidents"]
        self.assertEqual(item["outstanding"], {"revoked": "missing"})
        self.assertEqual(item["build"], 41)
        self.assertEqual(item["state"], "open")
        self.assertIn("노출 키 폐기", self.text)
        self.assertFalse(old["observations"][0]["delivered"])

    def test_key_controls_do_not_infer_alert_delivery_from_replacement(self):
        checks = self.incident["after"][0]["checks"]
        del checks["alert_received"]
        checks["restricted"] = "fail"
        shared, old = self.report()
        self.assertFalse(shared["incidents"])
        self.assertEqual(
            old["incidents"][0]["defense"],
            dict(restricted="fail", alert_received="missing", revoked="missing", functional="pass"),
        )
        for result in (self.text, self.html):
            self.assertIn("교체 키 권한 제한 실패 · 이상 사용 알림 수신 미확인", result)
            self.assertIn("노출 키 폐기 미확인 · 정상 기능 확인 통과", result)
            self.assertIn("운영 담당자", result)
            self.assertIn("교체 후 권한과 승인 범위", result)

    def test_missing_owner_cannot_join_incident(self):
        self.policy["keys"].pop()
        groups = self.report()
        self.assertTrue(all(not g["incidents"] for g in groups))
        self.assertNotIn("조치 17번", self.text)

    def test_other_or_incomplete_incident_does_not_link(self):
        for record, field in (
            (self.files["incidents.json"], "project"),
            (self.incident, "ref"),
            (self.incident, "app"),
            (self.incident["before"], "source"),
            (self.incident["before"], "evidence"),
        ):
            previous = record.pop(field)
            if field != "evidence":
                record[field] = PRIVATE
            self.assertFalse(any(g["incidents"] for g in self.report()))
            record[field] = previous

    def test_prevented_exposure_does_not_require_revocation(self):
        self.incident["exposure"] = "prevented"
        self.assertFalse(any(g["incidents"] for g in self.report()))
        self.assertNotIn("폐기", self.text + self.html)

    def test_case_with_unbound_after_receipt_cannot_claim_remedy(self):
        self.incident["after"][0]["source"] = PRIVATE
        _, old = self.report()
        missing = old["incidents"][0]["outstanding"]
        self.assertEqual(missing["replaced"], "missing")
        self.assertEqual(missing["impact"], "missing")
        self.assertIn("키 교체", self.html)

    def test_same_alias_as_public_key_is_a_conflict_not_a_join(self):
        self.incident["ref"] = self.public["ref"]
        shared, _ = self.report()
        self.assertTrue(shared["identity_conflict"])
        self.assertFalse(shared["incidents"])
        self.assertIn("참조 충돌", self.text)

    def test_confirmed_abuse_is_not_attributed_to_one_grant(self):
        self.public["usage"] = "confirmed_abuse"
        shared, _ = self.report()
        self.assertEqual(shared["usage"], "confirmed_abuse")
        self.assertIn("사용 중단", self.text)
        self.assertIn("실제 변경 여부는 미확인", self.text)

    def test_parallel_single_app_review_uses_same_observation(self):
        self.targets.pop(0)
        self.results.pop(0)
        shared, _ = self.report()
        result = hipot_parallel.run(None, root=self.root)
        self.assertEqual(result["checks"]["web"]["impacts"][0], shared)
        self.assertEqual(result["checks"]["web"]["key_decision"], "hold")
        self.assertNotIn("sample-shared", json.dumps(result))

    def test_secret_removed_current_evidence_keeps_history_separate(self):
        self.admin["web"]["history"] = []
        shared, old = self.report()
        self.assertFalse(old["observations"])
        self.assertEqual(old["incidents"][0]["case"], 17)
        self.assertFalse(shared["incidents"])

    def test_pending_or_missing_records_are_not_reported_as_zero_incidents(self):
        self.cases.clear()
        self.report()
        self.assertIn("기존 사고 기록 미제출", self.html)
        self.assertNotIn("미종결 0건", self.html)

    def test_unknown_identity_does_not_imply_server_or_abuse(self):
        self.public["purpose"] = "unknown"
        shared, _ = self.report()
        self.assertEqual(shared["permissions"], "unknown")
        self.assertFalse(shared["excess"])
        self.assertIn("발급 용도", self.text)
        self.assertNotIn("쓰기 권한 초과", self.text)

    def test_confirmed_prior_key_ready_does_not_close_automatically(self):
        self.public["granted"].pop()
        self.incident["after"][0]["checks"]["revoked"] = "pass"
        results = []
        for i, target in enumerate(self.targets):
            target["deploy_source"] = "test-release"
            results.append(
                dict(
                    app=target["app"],
                    environment=target["environment"],
                    build=42,
                    artifact=target["artifact"],
                    source="test-release",
                    evidence=f"release-{i}",
                )
            )
        self.files["rollout.json"] = dict(project=self.policy["project"], results=results)
        old, _ = self.report()
        self.assertEqual(old["incidents"][0]["state"], "ready")
        self.assertIn("종결 여부를 결정", old["actions"][0]["task"])

    def test_unlisted_file_does_not_assert_delivery(self):
        self.admin["web"]["history"] = []
        self.admin["files"].append(dict(id=PRIVATE, status="checked", refs=[self.server["ref"]]))
        groups = self.report()
        server = next(row for row in groups if row["purpose"] == "server")
        self.assertTrue(server["observations"][0]["unlisted"])
        self.assertFalse(server["observations"][0]["delivered"])
        self.assertIn("목록 밖 파일", self.text)

    def test_unmatched_grant_does_not_add_an_unobserved_environment(self):
        self.public["granted"][-1]["environment"] = "staging"
        shared, _ = self.report()
        self.assertIsNone(shared["excess"][0]["target"])
        self.assertFalse(shared["excess"][0]["read_only"])
        self.assertEqual([r["environment"] for r in shared["observations"]], ["운영", "운영"])
