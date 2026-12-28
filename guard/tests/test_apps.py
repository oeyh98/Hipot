"""Exercise multi-app comparison through the isolated CLI and both saved formats."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_features import PRIVATE, ROOT, samples


class AppsTests(unittest.TestCase):
    def setUp(self):
        source = ROOT / "examples/multi"
        self.files = {
            path.relative_to(source).as_posix(): json.loads(path.read_text(encoding="utf-8"))
            for path in source.rglob("*.json")
        }
        self.profiles = self.files["apps/10/project-scope.json"]
        self.deploy = self.files["deployment.json"]["targets"]
        self.results = self.files["coverage.json"]["results"]
        self.files["key-policy.json"]["keys"][0]["ref"] = PRIVATE
        self.results[1]["files"][0]["refs"] = [PRIVATE]

    def review(self, *, invalid=False, explicit=False, link=None):
        with TemporaryDirectory(prefix="guard apps ") as temp:
            work = Path(temp)
            inputs = work / "security-reports"
            inputs.mkdir()
            for name, data in self.files.items():
                path = inputs / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(data), encoding="utf-8")
            if link:
                (inputs / link).symlink_to(work)
            command = [sys.executable, "-I", "-B", str(ROOT / "scripts/review.py")]
            output = work / "saved"
            if explicit:
                command.append("--apps")
            result = subprocess.run(
                [*command, "--save-to", str(output)],
                cwd=work,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn(PRIVATE, result.stdout + result.stderr)
            if invalid:
                self.assertEqual(result.returncode, 2)
                self.assertFalse(output.exists())
                self.assertEqual(result.stdout, "")
                return result.stderr
            self.assertEqual(result.returncode, 0, result.stderr)
            (folder,) = output.iterdir()
            html = (folder / "report.html").read_text(encoding="utf-8")
            raw = (folder / "ledger.json").read_text(encoding="utf-8")
            self.assertNotIn(PRIVATE, html + raw)
            ledger = json.loads(raw)
            self.assertEqual(ledger["version"], 13)
            self.assertTrue(ledger["redacted"])
            self.assertIsNone(ledger["project"])
            self.assertEqual(ledger["recommendation"], result.stdout.splitlines()[1])
            self.assertIn(ledger["recommendation"], html)
            apps = ledger["apps"]
            self.assertEqual(sum(apps["counts"].values()), len(apps["targets"]))
            self.assertEqual(html.count('class="bundle '), len(apps["targets"]))
            self.assertEqual(html.count('class="area '), 12 * apps["matched"])
            for item in apps["targets"]:
                label = f"대상 {item['number']}번 {item['app']} · {item['environment']}"
                for text in (result.stdout, html):
                    self.assertIn(label, text)
                    for gap in item["gaps"]:
                        self.assertIn(gap, text)
                    for report in item["reports"].values():
                        for line in report["actions"] + report["gaps"]:
                            self.assertIn(line, text)
            return apps, ledger, result.stdout

    def test_purposes_are_scoped_per_app(self):
        files = samples("purposes")
        for entry in (files["document-policy.json"], files["document-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + name: value for name, value in files.items()})
        apps, _, out = self.review()
        self.assertEqual(out.count("불필요한 필드 허용 · 이번 응답 미포함"), 1)
        for app in apps["targets"]:
            for row in app["reports"].get("document", {}).get("records", []):
                self.assertEqual("purposes" in row, app["folder"] == 10)

    def test_exposure_counts_only_appear_in_the_app_with_the_incident(self):
        files = samples("exposure")
        for entry in (files["document-policy.json"], files["document-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + name: value for name, value in files.items()})
        apps, _, out = self.review()
        self.assertEqual(out.count("전체 경로 중복 제거 9명"), 1)
        for app in apps["targets"]:
            for row in app["reports"].get("document", {}).get("records", []):
                self.assertEqual("exposure" in row, app["folder"] == 10)

    def test_noise_controls_are_local_to_the_selected_app(self):
        files = samples("noise")
        for entry in (files["volume-policy.json"], files["volume-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("volume", ledger)
        self.assertEqual(out.count("오경보 확인 · 경보 발생 24초"), 1)
        for app in apps["targets"]:
            self.assertEqual("volume" in app["reports"], app["folder"] == 10)

    def test_grant_alert_is_limited_to_the_matched_app(self):
        files = samples("grants")
        for entry in (files["sharing-policy.json"], files["sharing-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertIsNone(ledger["sharing"])
        self.assertEqual(out.count("누락된 시험 권한 2번"), 1)
        for app in apps["targets"]:
            report = app["reports"].get("sharing")
            self.assertEqual(
                bool(report and "grant_alert" in report["records"][0]), app["folder"] == 10
            )

    def test_restoration_belongs_to_the_selected_app_only(self):
        files = samples("restoration")
        for entry in (files["suspension-policy.json"], files["suspension-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("suspension", ledger)
        self.assertEqual(out.count("링크 2번 · 미리보기 복원 후 열람 허용"), 1)
        for app in apps["targets"]:
            self.assertEqual("suspension" in app["reports"], app["folder"] == 10)

    def test_suspension_is_limited_to_the_approved_app(self):
        files = samples("suspension")
        for entry in (files["suspension-policy.json"], files["suspension-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("suspension", ledger)
        self.assertEqual(out.count("링크 2번 · 미리보기 중지 후 열람 허용"), 1)
        for app in apps["targets"]:
            self.assertEqual("suspension" in app["reports"], app["folder"] == 10)

    def test_downloads_are_scoped_to_the_approved_app(self):
        files = samples("downloads")
        for entry in (files["downloads-policy.json"], files["downloads-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("downloads", ledger)
        self.assertEqual(out.count("전송 4회 · 파일 3개"), 1)
        for app in apps["targets"]:
            self.assertEqual("downloads" in app["reports"], app["folder"] == 10)

    def test_volume_does_not_mix_activity_between_apps(self):
        files = samples("volume")
        for entry in (files["volume-policy.json"], files["volume-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("volume", ledger)
        self.assertEqual(out.count("4건 합계 120행"), 1)
        for app in apps["targets"]:
            self.assertEqual("volume" in app["reports"], app["folder"] == 10)

    def test_exports_are_limited_to_the_app_with_evidence(self):
        files = samples("exports")
        for entry in (files["exports-policy.json"], files["exports-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("exports", ledger)
        self.assertEqual(out.count("관리자 101행 요청 거부 기록"), 1)
        for app in apps["targets"]:
            self.assertEqual("exports" in app["reports"], app["folder"] == 10)

    def test_admin_policy_belongs_only_to_the_matching_app(self):
        files = samples("admin")
        for entry in (files["admin-policy.json"], files["admin-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("admin", ledger)
        self.assertEqual(out.count("다중 인증 미충족 상태에서"), 1)
        for app in apps["targets"]:
            self.assertEqual("admin" in app["reports"], app["folder"] == 10)

    def test_sessions_are_scoped_to_the_app_with_evidence(self):
        files = samples("sessions")
        for entry in (files["sessions-policy.json"], files["sessions-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("sessions", ledger)
        self.assertEqual(out.count("기기 2번 · 세션 2번 접근 허용"), 1)
        for app in apps["targets"]:
            self.assertEqual("sessions" in app["reports"], app["folder"] == 10)

    def test_revocation_does_not_change_a_sibling_app(self):
        files = samples("revocation")
        for entry in (files["revocation-policy.json"], files["revocation-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review()
        self.assertNotIn("revocation", ledger)
        self.assertEqual(out.count("대상 2번 회수 후 접근 허용"), 1)
        for app in apps["targets"]:
            self.assertEqual("revocation" in app["reports"], app["folder"] == 10)

    def test_recovery_stays_with_the_app_that_submitted_it(self):
        files = samples("recovery")
        for entry in (files["alerts-policy.json"], files["alerts-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, _, out = self.review()
        self.assertEqual(out.count("누락 4건 · 보충 3건 · 잔여 1건"), 1)
        for app in apps["targets"]:
            if not app["project"]:
                continue
            tasks = app["project"]["areas"]["12"]["tasks"]
            statuses = [task["status"] for task in tasks if task["feature"] == "recovery"]
            self.assertEqual(statuses, ["verified", "restore"] if app["folder"] == 10 else [])

    def test_alerts_belong_only_to_the_bound_app(self):
        files = samples("alerts")
        for entry in (files["alerts-policy.json"], files["alerts-checks.json"]["results"][0]):
            entry.update(environment="production", artifact="customer-42")
        self.files.update({"apps/10/" + key: value for key, value in files.items()})
        apps, ledger, out = self.review(explicit=True)
        customer = next(item for item in apps["targets"] if item["folder"] == 10)
        self.assertNotIn("alerts", ledger)
        self.assertIn("담당자 수신 94초", out)
        self.assertEqual(customer["reports"]["alerts"]["status"], "fix")
        self.assertEqual(customer["project"]["areas"]["03"]["tasks"][-1]["status"], "fix")
        for item in apps["targets"]:
            if item is not customer:
                self.assertNotIn("alerts", item["reports"])

    def test_priority_order_and_independent_key_results(self):
        apps, ledger, out = self.review()
        self.assertEqual((apps["status"], apps["checked"], apps["matched"]), ("block", 2, 2))
        admin, customer, share, widget = apps["targets"]
        self.assertEqual([x["number"] for x in apps["targets"]], [2, 1, 3, 4])
        self.assertEqual(ledger["keys"]["targets"], ["clear", "block", "hold", "hold"])
        self.assertEqual(admin["project"]["areas"]["01"]["status"], "fix")
        self.assertEqual(customer["project"]["areas"]["01"]["status"], "verified")
        self.assertEqual(customer["reports"]["document"]["status"], "fix")
        self.assertEqual(customer["project"]["areas"]["02"]["status"], "fix")
        self.assertEqual(share["status"], "missing")
        self.assertIsNone(widget["project"])
        self.assertIn("빌드 불일치 (제출 빌드 41)", out)
        self.assertIn("account-checks.json 또는 account-junit.xml 준비", out)

    def test_console_includes_each_apps_setup_and_selected_record_details(self):
        account = samples("accounts")["account-policy.json"]
        account.update(environment="production", artifact="customer-42", run=PRIVATE)
        self.files["apps/10/account-policy.json"] = account
        apps, _, out = self.review()
        customer = apps["targets"][1]
        for line in customer["reports"]["account"]["actions"]:
            self.assertIn(line, out)
        self.assertIn("고객 요구서 문항 17번", out)
        self.assertIn("document-checks.json 1번", out)
        self.assertIn("계정 회수 후 기존 세션 차단 실패", out)
        self.assertIn("분석 이벤트 · 미승인 필드", out)
        self.assertIn("대상 1번 · apps/10", out)
        self.assertEqual(out.count("계정 준비 · "), 4)
        self.assertLess(out.index("위젯 · 운영"), out.index("고객 요구서 문항 17번"))

    def test_input_order_and_folder_numbers_do_not_bind_an_app(self):
        self.results.reverse()
        self.deploy.reverse()
        for name in list(self.files):
            if name.startswith("apps/10/"):
                self.files[name.replace("/10/", "/82/")] = self.files.pop(name)
        apps, _, _ = self.review(explicit=True)
        admin, customer = apps["targets"][:2]
        self.assertEqual((admin["number"], admin["folder"], admin["web"]), (3, 20, "block"))
        self.assertEqual((customer["number"], customer["folder"], customer["web"]), (4, 82, "clear"))

    def test_web_block_survives_missing_profile_and_duplicate_profiles(self):
        profile = self.files.pop("apps/20/project-scope.json")
        apps, _, _ = self.review()
        self.assertEqual((apps["matched"], apps["targets"][0]["status"]), (1, "block"))
        self.files["apps/80/project-scope.json"] = self.files["apps/20/project-scope.json"] = profile
        apps, _, out = self.review()
        self.assertEqual((apps["matched"], apps["targets"][0]["status"]), (1, "block"))
        self.assertIn("기능 목록 중복", out)

    def test_duplicate_never_selects_the_most_favorable_result(self):
        self.files["apps/90/project-scope.json"] = self.profiles
        apps, _, _ = self.review()
        customer = apps["targets"][1]
        self.assertEqual((customer["number"], customer["status"]), (1, "conflict"))
        self.assertIsNone(customer["folder"])
        self.assertEqual(customer["reports"], {})

    def test_stale_wrong_project_unknown_and_missing_profiles_get_no_credit(self):
        for key, value in (
            ("project", PRIVATE),
            ("app", PRIVATE),
            ("environment", "staging"),
            ("artifact", PRIVATE),
            ("build", 41),
        ):
            with self.subTest(field=key):
                old = self.profiles[key]
                self.profiles[key] = value
                apps, _, _ = self.review()
                self.assertEqual(apps["matched"], 1)
                self.assertEqual(apps["targets"][1]["status"], "missing")
                self.profiles[key] = old
        self.files.pop("apps/10/project-scope.json")
        self.assertIn("apps/10 · project-scope.json 미제출", self.review()[2])

    def test_identical_app_in_two_environments_remains_separate(self):
        second = dict(self.deploy[0], environment="preview")
        self.deploy.append(second)
        self.files["apps/40/project-scope.json"] = dict(self.profiles, environment="preview")
        apps, _, _ = self.review()
        preview = next(item for item in apps["targets"] if item["number"] == 5)
        self.assertEqual((preview["environment"], preview["folder"]), ("미리보기", 40))
        self.assertEqual(preview["web"], "hold")
        self.assertEqual(preview["reports"], {})

    def test_unmatched_records_cannot_inflate_the_denominator(self):
        self.results.append(dict(self.results[0], app=PRIVATE))
        self.files["apps/99/project-scope.json"] = dict(self.profiles, app=PRIVATE)
        apps, _, out = self.review()
        self.assertEqual(len(apps["targets"]), 4)
        self.assertEqual(apps["matched"], 2)
        self.assertIn("배포 목록 밖의 웹 검사 기록 1건", out)
        self.assertIn("apps/99", out)

    def test_only_deployment_list_is_enough_for_explicit_comparison(self):
        self.files = {"deployment.json": self.files["deployment.json"]}
        apps, _, _ = self.review(explicit=True)
        self.assertEqual(apps["counts"]["missing"], 4)
        self.assertEqual(apps["checked"], 0)
        self.assertEqual(apps["matched"], 0)
        self.assertTrue(all(item["web"] == "missing" for item in apps["targets"]))

    def test_hold_in_one_target_cannot_contaminate_another(self):
        self.files.pop("key-policy.json")
        apps, ledger, out = self.review()
        self.assertEqual(ledger["keys"]["decision"], "hold")
        self.assertEqual(apps["status"], "action")
        self.assertEqual(apps["targets"][0]["web"], "clear")
        self.assertIn("관리자 웹 · 운영 · 빌드 42 · 확인 필요 · 키 보류", out)

    def test_missing_web_policy_binding_applies_to_all_targets(self):
        self.files["key-policy.json"]["project"] = PRIVATE
        _, ledger, _ = self.review()
        self.assertEqual(ledger["keys"]["targets"], ["hold"] * 4)

    def test_foreign_feature_check_cannot_count_as_current(self):
        row = self.files["apps/10/document-checks.json"]["results"][0]
        row["app"] = "admin"
        apps, _, _ = self.review()
        customer = next(item for item in apps["targets"] if item["number"] == 1)
        self.assertEqual(customer["reports"]["document"]["status"], "retest")
        self.assertEqual(customer["status"], "review")

    def test_missing_inventory_or_unscoped_policy_stops_without_output(self):
        deployment = self.files.pop("deployment.json")
        self.assertIn("deployment.json", self.review(invalid=True))
        self.files["deployment.json"] = deployment
        self.files["project-scope.json"] = self.profiles
        self.assertIn("대상별 폴더", self.review(invalid=True))

    def test_reject_symlinks_unexpected_paths_and_malformed_files(self):
        for path in ("apps/75", "apps/10/ai-checks.json"):
            with self.subTest(link=path):
                self.review(invalid=True, link=path)
        for path in (
            f"apps/{PRIVATE}/project-scope.json",
            "apps/10/coverage.json",
            "apps/10/ai-checks.json",
        ):
            with self.subTest(file=path):
                self.files[path] = {PRIVATE: PRIVATE}
                self.review(invalid=True)
                self.files.pop(path)
        self.files = {"deployment.json": self.files["deployment.json"]}
        self.review(invalid=True, link="apps")

    def test_child_and_global_legacy_records_stay_redacted(self):
        self.files["external.json"] = [
            {
                "id": PRIVATE,
                "title": PRIVATE,
                "control": "general",
                "severity": "high",
                "verdict": "confirmed",
            }
        ]
        self.files["apps/10/document-policy.json"]["run"] = PRIVATE
        self.files["apps/10/document-checks.json"]["results"][0]["run"] = PRIVATE
        self.review()

    def test_open_incidents_are_preserved_even_with_complete_representative_coverage(self):
        self.files = samples("fix")
        operation = samples("operations")
        policy = operation["operations-policy.json"]
        row = operation["operations-checks.json"]["results"][0]
        row["grants"].pop()
        row["components"][1]["version"] = "pdf-42"
        row["limits"]["tenant_per_hour"] = 100
        row["checks"]["tenant_limit"] = "pass"
        row["drill"].update(seconds=300, followup="pass")
        for name, data in operation.items():
            self.files["apps/10/" + name] = data
        profile = deepcopy(self.profiles)
        for key in ("project", "app", "build", "artifact", "environment"):
            profile[key] = policy[key]
        profile["features"]["pdf"] = "used"
        for key in profile["features"]:
            if key not in ("web", "pdf"):
                profile["features"][key] = "unused"
                profile.setdefault("exclusions", {})[key] = {"reason": "absent", "evidence": PRIVATE}
        self.files["apps/10/project-scope.json"] = profile
        apps, _, out = self.review()
        self.assertEqual(apps["counts"]["covered"], 1)
        self.assertEqual(apps["status"], "review")
        self.assertIn("기존 사고 미종결 1건", out)
        self.files.pop("incidents.json")
        self.assertEqual(self.review()[0]["status"], "covered")
