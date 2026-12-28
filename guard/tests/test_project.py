"""Ensure the project checklist is independent of the submitted test results."""

from copy import deepcopy
from test_features import PRIVATE, ReviewCase, samples


class ProjectTests(ReviewCase):
    section = "project"

    def setUp(self):
        self.files = samples("project")
        self.inventory = self.files["project-scope.json"]
        self.features = self.inventory["features"]
        self.exclusions = self.inventory["exclusions"]
        self.exclusions["integration"]["evidence"] = PRIVATE

    def inventory_only(self):
        self.files = {"project-scope.json": self.inventory}

    def exclude(self, name):
        self.features[name] = "unused"
        self.exclusions[name] = {"reason": "absent", "evidence": PRIVATE}

    def states(self, status):
        result, _, _ = self.review(status)
        self.assertEqual(sum(result["counts"].values()), 12)
        self.assertEqual(list(result["areas"]), [f"{n:02}" for n in range(1, 13)])
        return {number: item["status"] for number, item in result["areas"].items()}

    def operating_release(self):
        self.inventory_only()
        self.files.update(samples("operations"))
        self.files.update(samples("fix"))
        self.inventory.update(project="demo-fix", environment="production", artifact="demo-web-42")
        row = self.files["operations-checks.json"]["results"][0]
        row["grants"].pop()
        row["components"][1]["version"] = "pdf-42"
        row["limits"]["tenant_per_hour"] = 100
        row["checks"]["tenant_limit"] = "pass"
        row["drill"].update(seconds=300, followup="pass")
        return row

    def test_generic_pdf_drill_does_not_clear_an_incomplete_audit_gap_test(self):
        self.operating_release()
        self.assertEqual(self.states("review")["12"], "verified")
        alerts = samples("alerts")
        for record in (alerts["alerts-policy.json"], alerts["alerts-checks.json"]["results"][0]):
            record.update(environment="production", artifact="demo-web-42")
        alerts["alerts-policy.json"]["project"] = alerts["alerts-checks.json"]["project"] = "demo-fix"
        self.files.update(alerts)
        states = self.states("action")
        self.assertEqual(states["03"], "fix")
        self.assertEqual(states["12"], "missing")

    def test_demo_splits_the_same_records_by_area(self):
        self.assertEqual(
            list(self.states("action").values()),
            [
                "pending",
                "fix",
                "verified",
                "verified",
                "fix",
                "missing",
                "excluded",
                "pending",
                "pending",
                "unknown",
                "unknown",
                "pending",
            ],
        )

    def test_inventory_without_evidence_is_useful(self):
        self.inventory_only()
        result, out, _ = self.review("review")
        self.assertIn("기능 목록을 기준으로", out)
        self.assertIn("account-policy.json과 account-checks.json 또는 account-junit.xml 준비", out)
        self.assertIn("AI 문서 요약이나 도구 실행을 제공하나요?", out)
        self.assertEqual(result["counts"]["verified"], 0)
        self.assertEqual(result["counts"]["pending"], 9)
        self.assertNotIn("배포 보류", out)

    def test_plan_before_checks_and_results_without_policy(self):
        self.files.pop("document-checks.json")
        self.assertEqual(self.states("review")["03"], "planned")
        self.files.pop("document-policy.json")
        self.assertEqual(self.states("review")["03"], "pending")
        self.files["document-checks.json"] = samples("project")["document-checks.json"]
        self.assertEqual(self.states("review")["03"], "missing")

    def test_unspecified_features_do_not_pass_even_with_records(self):
        self.features.clear()
        self.exclusions.clear()
        states = self.states("action")
        self.assertEqual(states["02"], "fix")
        self.assertEqual(states["03"], "unknown")
        self.assertEqual(states["05"], "fix")
        self.inventory_only()
        self.assertEqual(set(self.states("review").values()), {"unknown"})

    def test_exclusion_requires_reasons_and_preserves_baseline(self):
        self.inventory_only()
        for key in self.features:
            self.exclude(key)
        states = self.states("review")
        self.assertEqual(
            {n for n, state in states.items() if state == "manual"}, {"01", "08", "09", "12"}
        )
        self.assertEqual(list(states.values()).count("excluded"), 8)
        self.exclusions.pop("integration")
        self.assertEqual(self.states("review")["07"], "unknown")

    def test_conflicting_exclusions_cannot_suppress_records(self):
        self.exclude("documents")
        states = self.states("action")
        self.assertEqual(states["02"], "fix")
        self.assertEqual(states["03"], "conflict")
        self.assertEqual(states["05"], "fix")
        self.features["integration"] = "used"
        self.exclusions.pop("integration")
        self.assertEqual(self.states("action")["07"], "conflict")

    def test_account_and_document_controls_both_count(self):
        doc = self.files["document-checks.json"]["results"][0]
        doc["checks"]["revoked"] = "pass"
        doc["observed"]["analytics"] = ["event"]
        session = self.files["account-checks.json"]["results"][0]["sessions"][3]
        session["reads"]["A"] = "allowed"
        states = self.states("action")
        self.assertEqual((states["02"], states["03"], states["05"]), ("verified", "fix", "verified"))
        session["login"] = "fail"
        states = self.states("action")
        self.assertEqual((states["02"], states["03"]), ("restore", "missing"))

    def test_stale_unverified_or_duplicate_results_are_not_counted(self):
        row = self.files["document-checks.json"]["results"][0]
        row["build"] = 41
        self.assertEqual(self.states("review")["05"], "missing")
        row.update(build=42, run=PRIVATE)
        self.assertEqual(self.states("review")["05"], "missing")
        row["run"] = "suite-42"
        self.files["document-checks.json"]["results"].append(deepcopy(row))
        self.assertEqual(self.states("review")["05"], "conflict")

    def test_contradiction_is_per_area_even_if_another_check_needs_attention(self):
        rows = self.files["document-checks.json"]["results"]
        selected = rows[0]
        selected["observed"]["analytics"] = ["event"]
        other = deepcopy(selected)
        other["run"] = PRIVATE
        other["checks"].update(revoked="pass", isolated="fail")
        rows.insert(0, other)
        for revoked, auth, overall, document in (
            ("fail", "fix", "action", "fix"),
            ("skip", "missing", "review", "conflict"),
            ("pass", "verified", "review", "conflict"),
        ):
            with self.subTest(revoked=revoked):
                selected["checks"]["revoked"] = revoked
                project, out, ledger = self.review(overall)
                areas = project["areas"]
                self.assertEqual(areas["02"]["status"], auth)
                self.assertEqual(areas["03"]["status"], "conflict")
                self.assertEqual(areas["05"]["status"], "verified")
                evidence = ledger["documents"]
                self.assertEqual((evidence["evidence"], evidence["status"]), (2, document))
                self.assertEqual(evidence["records"][1]["conflicts"], {"isolation": [1]})
                self.assertEqual(evidence["records"][1]["areas"]["isolation"], "verified")
                self.assertIn("고객사 격리 · 검사 기록 1번", out)
        other["artifact"] = "another-artifact"
        self.assertEqual(self.states("review")["03"], "verified")

    def test_conflicts_preserve_other_failures_and_exclusions_in_shared_checks(self):
        rows = self.files["sharing-checks.json"]["results"]
        rows[0]["copies"]["preview"]["revoked"] = "fail"
        other = deepcopy(rows[0])
        other["source"] = PRIVATE
        other["checks"]["bound"] = "fail"
        rows.append(other)
        states = self.states("action")
        self.assertEqual((states["04"], states["06"], states["07"]), ("conflict", "fix", "excluded"))

    def test_web_scope_needs_a_matching_release_and_key_checks(self):
        self.operating_release()
        self.assertEqual(self.states("review")["01"], "verified")
        row = self.files["coverage.json"]["results"][0]
        row.pop("web")
        self.assertEqual(self.states("review")["01"], "missing")
        for entry in row["files"]:
            entry.pop("refs")
        self.assertEqual(self.states("review")["01"], "missing")
        self.files.pop("coverage.json")
        self.assertEqual(self.states("review")["01"], "planned")
        self.files["deployment.json"]["targets"][0]["artifact"] = PRIVATE
        self.assertEqual(self.states("review")["01"], "conflict")

    def test_block_stays_visible_even_if_web_was_declared_unused(self):
        self.operating_release()
        self.exclude("web")
        self.files["coverage.json"]["results"][0]["web"]["ssr"] = [PRIVATE]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": PRIVATE, "purpose": "server"}],
        }
        project, output, ledger = self.review("action")
        self.assertIn("배포 차단", ledger["recommendation"])
        self.assertEqual(project["areas"]["01"]["status"], "fix")
        self.assertIn("미사용 선언과 제출 자료 충돌", output)

    def test_approved_ai_is_not_a_cost_test(self):
        self.features["ai"] = "used"
        self.files.update(samples("ai"))
        row = self.files["ai-checks.json"]["results"][0]
        row["model_input"].pop()
        row["approved"][0]["recipient"] = 61
        row["checks"]["changed_recipient"] = "pass"
        self.exclude("pdf")
        states = self.states("action")
        self.assertEqual(states["11"], "verified")
        self.assertEqual(states["10"], "manual")
        self.exclude("ai")
        self.assertEqual(self.states("action")["11"], "conflict")

    def test_partial_operations_do_not_hide_a_conflict_or_fail_all_areas(self):
        row = self.operating_release()
        self.exclude("ai")
        row["drill"]["id"] = 99
        states = self.states("review")
        self.assertEqual(states["12"], "conflict")
        for key in ("08", "09", "10"):
            self.assertEqual(states[key], "verified")
        row["components"][1]["patch"] = "fail"
        self.assertEqual(self.states("action")["09"], "fix")

    def test_covered_only_after_all_applicable_evidence(self):
        self.operating_release()
        for name in ("accounts", "documents", "input", "files", "ai"):
            self.exclude(name)
        states = self.states("covered")
        self.assertEqual(set(states.values()), {"verified", "excluded"})
        self.files.pop("operations-checks.json")
        self.assertEqual(self.states("review")["08"], "planned")

    def test_invalid_inventory_and_mixed_targets_stop_before_saving(self):
        for field, value in (
            ("project", PRIVATE),
            ("app", PRIVATE),
            ("artifact", PRIVATE),
            ("build", 99),
            ("build", True),
            ("environment", "production"),
            ("features", {"ai": PRIVATE}),
            ("features", {PRIVATE: "used"}),
            ("features", []),
            ("exclusions", {"integration": {}}),
            ("exclusions", {"ai": {"reason": "absent", "evidence": PRIVATE}}),
        ):
            with self.subTest(field=field):
                original = self.inventory[field]
                self.inventory[field] = value
                self.review("invalid")
                self.inventory[field] = original

    def test_project_only_also_scrubs_legacy_and_custom_target_strings(self):
        self.inventory_only()
        self.inventory.update(app=PRIVATE, project=PRIVATE, artifact=PRIVATE)
        self.files["external.json"] = [
            {
                "id": PRIVATE,
                "title": PRIVATE,
                "control": "general",
                "severity": "high",
                "verdict": "confirmed",
            }
        ]
        self.review("review")
