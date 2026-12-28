"""Exercise the bounded scheduler with synthetic data only."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Lock
import unittest
from unittest.mock import patch

from test_browser import phase
from test_features import ROOT, PRIVATE, samples

sys.path.insert(0, str(ROOT / "scripts"))
import hipot_parallel as parallel  # noqa: E402
from hipot_build import new_probe  # noqa: E402


class ParallelTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="parallel hipot ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inputs = self.root / "security-reports"
        self.inputs.mkdir()

    def write(self, name, value):
        (self.inputs / name).write_text(json.dumps(value))

    def load(self, name):
        for filename, data in samples(name).items():
            self.write(filename, data)

    def cli(self, code, *args, text=False):
        command = [sys.executable, "-I", "-B", ROOT / "scripts/scan.py", "--parallel", *args]
        if not text:
            command.append("--json")
        run = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)
        for secret in (
            PRIVATE,
            "HIPOT_PROBE_",
            self.root.name,
            "account-junit.xml",
            "Traceback",
            "test.js",
        ):
            self.assertNotIn(secret, run.stdout + run.stderr)
        if text:
            return run.stdout + run.stderr
        self.assertFalse(run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual(result["exit_code"], code)
        return result

    def build(self, leak=False, browser_leak=False):
        probe = new_probe(1)
        raw = (probe.values[0] + (probe.values[1] if leak else "")).encode()
        (self.root / "dist").mkdir()
        (self.root / "dist/test.js").write_bytes(raw)
        binding = dict(
            app="customer", environment="development", source="toy", artifact=PRIVATE, build=3
        )
        target = dict(binding, files=[dict(id="entry", kind="js")], rule_version=1, run=probe.run)
        self.write("deployment.json", dict(project="toy", targets=[target]))
        receipt = probe.receipt(
            dict(binding, project="toy"), probe.values, {"entry": ("test.js", raw)}, control="entry"
        )
        self.write("build-probe.json", receipt)
        digest = sha256((self.inputs / "build-probe.json").read_bytes()).hexdigest()
        observed = dict(success=phase("analytics", []), failure=phase("errors", []))
        if browser_leak:
            observed["failure"]["api"]["slots"] = [1]
        self.write(
            "browser-probe.json",
            dict(
                version=1,
                build_sha256=digest,
                observed=observed,
                controls=dict(success=phase("analytics", [0]), failure=phase("errors", [0])),
            ),
        )

    def test_purposes_share_document_job_and_keep_partial_results(self):
        self.load("purposes")
        report = self.cli(2)
        self.assertEqual(report["decision"], "action")
        self.assertEqual(report["incomplete"], ["document"])
        areas = report["checks"]["document"]["areas"]
        self.assertEqual(areas["data"], "verified")
        self.assertEqual(areas["purpose_analytics"], "fix")
        self.assertIn("불필요한 필드 허용 · 이번 응답 미포함", self.cli(2, text=True))
        data = samples("purposes")["document-checks.json"]
        channels = data["results"][0]["purposes"]["channels"]
        channels["api"]["email"]["approval"] = 307
        self.write("document-checks.json", data)
        self.assertFalse(self.cli(1)["incomplete"])
        channels["analytics"]["event"].pop("decision")
        self.write("document-checks.json", data)
        self.assertEqual(self.cli(2)["incomplete"], ["document"])

    def test_exposure_retains_impact_and_recheck_as_independent_document_results(self):
        self.load("exposure")
        report = self.cli(1)
        document = report["checks"]["document"]
        self.assertEqual(document["areas"]["affected"], "verified")
        self.assertEqual(document["areas"]["data"], "fix")
        self.assertEqual(document["exposure"]["distinct"], 9)
        self.assertIn("전체 경로 중복 제거 9명", self.cli(1, text=True))
        data = samples("exposure")["document-checks.json"]
        data["results"][0]["exposure"].pop("distinct")
        self.write("document-checks.json", data)
        partial = self.cli(2)
        self.assertEqual(partial["decision"], "action")
        self.assertEqual(partial["incomplete"], ["document"])

    def test_noise_shares_the_positive_drill_job_but_preserves_each_outcome(self):
        self.load("noise")
        report = self.cli(2)
        self.assertEqual(report["incomplete"], ["volume"])
        self.assertEqual(report["decision"], "action")
        checks = report["checks"]
        self.assertEqual(list(checks), ["volume"])
        volume = checks["volume"]
        self.assertEqual(
            volume["areas"],
            dict(
                volume_alert="verified",
                at_limit="verified",
                mixed_tenants="fix",
                mixed_users="missing",
            ),
        )
        self.assertEqual(volume["controls"]["at_limit"]["observe_until"], 50)
        self.assertIn("오경보 확인 · 경보 발생 24초", self.cli(2, text=True))
        data = samples("noise")["volume-checks.json"]
        data["results"][0]["controls"]["mixed_users"]["delivery"]["seconds"] = 50
        self.write("volume-checks.json", data)
        self.assertFalse(self.cli(1)["incomplete"])

    def test_grant_alert_keeps_late_delivery_and_missing_contents_visible(self):
        self.load("grants")
        self.assertEqual(self.cli(0, "--preview")["checks"]["sharing"]["status"], "planned")
        report = self.cli(1)
        self.assertEqual(list(report["checks"]), ["sharing"])
        job = report["checks"]["sharing"]
        self.assertEqual(job["grant_alert"]["counts"]["omitted"], 1)
        self.assertEqual(job["areas"]["integration"], "verified")
        self.assertIn("누락된 시험 권한 2번", self.cli(1, text=True))
        data = samples("grants")["sharing-checks.json"]
        drill = data["results"][0]["grant_alert"]
        drill["alarm"].pop("grants")
        self.write("sharing-checks.json", data)
        report = self.cli(2)
        self.assertEqual(report["incomplete"], ["sharing"])
        self.assertEqual(report["decision"], "action")
        drill["alarm"]["grants"] = drill["event"]["grants"]
        drill["delivery"]["seconds"] = 39
        self.write("sharing-checks.json", data)
        self.assertEqual(self.cli(0)["decision"], "clear")

    def test_restoration_and_cutoff_share_one_job_with_separate_counts(self):
        self.load("restoration")
        job = self.cli(1)["checks"]["suspension"]
        self.assertEqual(job["counts"]["all_links"]["passed"], 2)
        self.assertEqual(job["counts"]["restore_revoked"]["failed"], 1)
        self.assertEqual(job["areas"]["restore_owner"], "restore")
        self.assertIn("파일 1번 · 미승인 열람자 포함", self.cli(1, text=True))
        data = samples("restoration")["suspension-checks.json"]
        data["results"][0]["restoration"]["files"].pop()
        self.write("suspension-checks.json", data)
        report = self.cli(2)
        self.assertEqual(report["incomplete"], ["suspension"])
        self.assertEqual(report["decision"], "action")
        self.assertEqual(report["checks"]["suspension"]["counts"]["restore_policy"]["unknown"], 1)

    def test_suspension_keeps_incomplete_results_alongside_a_known_failure(self):
        self.load("suspension")
        self.assertEqual(self.cli(0, "--preview")["checks"]["suspension"]["status"], "planned")
        job = self.cli(1)["checks"]["suspension"]
        self.assertEqual(job["counts"]["all_links"]["passed"], 1)
        self.assertEqual(job["areas"]["suspend_unaffected"], "restore")
        self.assertIn("링크 2번 · 미리보기 중지 후 열람 허용", self.cli(1, text=True))
        data = samples("suspension")["suspension-checks.json"]
        data["results"][0]["links"][0]["copies"]["thumbnail"]["after"] = "skip"
        self.write("suspension-checks.json", data)
        self.load("downloads")
        report = self.cli(2)
        self.assertEqual(report["decision"], "action")
        self.assertEqual(report["incomplete"], ["suspension"])
        self.assertEqual(report["checks"]["suspension"]["counts"]["all_links"]["unknown"], 1)

    def test_downloads_are_independent_and_partial_evidence_stays_visible(self):
        self.load("downloads")
        self.assertEqual(self.cli(0, "--preview")["checks"]["downloads"]["status"], "planned")
        report = self.cli(1)
        self.assertEqual(list(report["checks"]), ["downloads"])
        job = report["checks"]["downloads"]
        self.assertEqual(job["areas"], dict(download_repeat="verified", download_distinct="fix"))
        self.assertEqual(job["windows"]["download_distinct"]["files"], 3)
        self.assertEqual(job["timing"]["download_repeat"]["delivery"]["seconds"], 25)
        self.assertIn("여러 파일 연속 다운로드 · 최근 60초", self.cli(1, text=True))
        data = samples("downloads")["downloads-checks.json"]
        data["results"][0]["drills"].pop("download_repeat")
        self.write("downloads-checks.json", data)
        report = self.cli(2)
        self.assertEqual(report["decision"], "action")
        self.assertEqual(report["incomplete"], ["downloads"])

    def test_volume_uses_a_separate_job_and_counts_elapsed_from_the_crossing(self):
        self.load("volume")
        self.assertEqual(self.cli(0, "--preview")["checks"]["volume"]["status"], "planned")
        checks = self.cli(1)["checks"]
        self.assertEqual(list(checks), ["volume"])
        volume = checks["volume"]
        self.assertEqual(volume["areas"]["volume_alert"], "fix")
        self.assertEqual(volume["window"]["seconds"], 65)
        self.assertEqual(volume["timing"]["delivery"]["seconds"], 42)
        self.assertIn("경보 5초 · 담당자 수신 42초", self.cli(1, text=True))

    def test_exports_have_a_separate_parallel_job(self):
        self.load("exports")
        self.assertEqual(self.cli(0, "--preview")["checks"]["exports"]["status"], "planned")
        checks = self.cli(1)["checks"]
        self.assertEqual(list(checks), ["exports"])
        self.assertEqual(checks["exports"]["areas"]["export_denial"], "fix")
        self.assertIn(
            "관리자 101행 요청 거부 기록 · 파일 발급 · 1행 전달",
            checks["exports"]["notes"]["export_denial"],
        )
        self.assertIn("파일 발급 · 1행 전달", self.cli(1, text=True))

    def test_admin_has_a_separate_parallel_job(self):
        self.load("admin")
        self.assertEqual(self.cli(0, "--preview")["checks"]["admin"]["status"], "planned")
        result = self.cli(1)
        self.assertEqual(list(result["checks"]), ["admin"])
        self.assertEqual(result["checks"]["admin"]["areas"]["enforcement"], "fix")
        self.assertEqual(result["checks"]["admin"]["blocked"], ["sso"])
        self.assertIn("다중 인증 미충족 상태에서", self.cli(1, text=True))

    def test_sessions_are_checked_in_one_parallel_job(self):
        self.load("sessions")
        self.assertEqual(self.cli(0, "--preview")["checks"]["sessions"]["status"], "planned")
        result = self.cli(1)
        self.assertEqual(list(result["checks"]), ["sessions"])
        counts = result["checks"]["sessions"]["session_counts"]
        self.assertEqual(counts["cutoff"]["blocked"], 3)
        self.assertEqual(counts["recheck"]["remaining"], 1)
        self.assertIn("차단 2건 · 접근 허용 1건", self.cli(1, text=True))

    def test_revocation_has_its_own_parallel_job(self):
        self.load("revocation")
        data = self.cli(1)
        self.assertEqual(list(data["checks"]), ["revocation"])
        self.assertEqual(data["checks"]["revocation"]["grant_counts"]["remaining"], 1)
        self.assertIn("회수 확인 1건 · 잔존 확인 1건", self.cli(1, text=True))

    def test_recovery_counts_and_status_in_one_parallel_job(self):
        self.load("recovery")
        result = self.cli(1)
        self.assertEqual(result["decision"], "action")
        self.assertEqual(list(result["checks"]), ["alerts"])
        data = result["checks"]["alerts"]
        self.assertEqual(data["areas"]["collection"], "verified")
        self.assertEqual(data["areas"]["backfill"], "restore")
        self.assertEqual(data["recovery"]["backfill"]["remaining"], 1)
        self.assertIn("누락 4건 · 보충 3건 · 잔여 1건", self.cli(1, text=True))

    def test_alerts_preserve_both_a_late_delivery_and_an_incomplete_drill(self):
        self.load("alerts")
        self.assertEqual(self.cli(0, "--preview")["checks"]["alerts"]["status"], "planned")
        data = self.cli(2)
        self.assertEqual(data["decision"], "action")
        self.assertEqual(data["incomplete"], ["alerts"])
        self.assertEqual(
            data["checks"]["alerts"]["areas"],
            {"unusual_login": "verified", "role_change": "fix", "audit_gap": "missing"},
        )
        self.assertIn("감사 로그 수집 중단 증빙 부족", self.cli(2, text=True))

    def test_independent_workers_overlap_and_remain_bounded(self):
        barrier = Barrier(3, timeout=4)
        lock = Lock()
        active = peak = 0

        def work():
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(active, peak)
            barrier.wait()
            with lock:
                active -= 1
            return True

        with patch.object(parallel, "ThreadPoolExecutor", wraps=parallel.ThreadPoolExecutor) as pool:
            self.assertEqual(
                parallel.execute(dict.fromkeys(range(6), work)), dict.fromkeys(range(6), True)
            )
            self.assertEqual(pool.call_args.kwargs["max_workers"], 3)
        self.assertEqual(peak, 3)

    def test_source_and_feature_jobs_start_independently_and_keep_order(self):
        self.load("accounts")
        (self.root / "requirements.txt").write_text("")
        barrier = Barrier(2, timeout=3)
        real = parallel.submitted

        def feature(*args):
            barrier.wait()
            return real(*args)

        def broken_source():
            barrier.wait()
            raise RuntimeError(PRIVATE)

        with patch.object(parallel, "submitted", side_effect=feature):
            report = parallel.run(broken_source, root=self.root)
        self.assertEqual(list(report["checks"]), ["source", "account"])
        self.assertEqual(report["decision"], "action")
        self.assertEqual(report["incomplete"], ["source"])
        self.assertEqual(report["exit_code"], 2)
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_preview_does_not_start_workers_or_open_evidence(self):
        (self.root / "package.json").write_text(PRIVATE)
        (self.inputs / "account-policy.json").write_text(PRIVATE)
        (self.inputs / "build-probe.json").write_text(PRIVATE)
        with patch.object(parallel, "execute", side_effect=AssertionError):
            result = parallel.run(None, preview=True, root=self.root)
        self.assertEqual(result["decision"], "preview")
        self.assertEqual(list(result["checks"]), ["source", "build", "browser", "account"])
        self.assertIn("검사를 실행하지 않았습니다", self.cli(0, "--preview", text=True))

    def test_one_build_check_for_both_lanes(self):
        self.build(browser_leak=True)
        with patch.object(parallel.build, "bound_check", wraps=parallel.build.bound_check) as bound:
            result = parallel.run(None, root=self.root)
        bound.assert_called_once()
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["decision"], "block")
        self.assertIsNone(result["checks"]["build"]["decision"])
        self.assertEqual(result["checks"]["browser"]["surfaces"]["api"]["server"], [1])
        self.assertEqual(result, self.without_version(self.cli(1)))

    @staticmethod
    def without_version(data):
        data.pop("hipot_version")
        return data

    def test_build_failure_blocks_only_dependent_job(self):
        self.load("accounts")
        self.write("browser-probe.json", {"raw": PRIVATE})
        data = self.cli(2)
        self.assertEqual(data["decision"], "action")
        self.assertEqual(data["checks"]["browser"]["status"], "blocked")
        self.assertEqual(data["checks"]["account"]["status"], "fix")

    def test_receipt_mismatch_and_invalid_record_never_clear_prior_block(self):
        self.build(leak=True)
        self.assertIsNone(self.cli(1)["checks"]["browser"]["decision"])
        path = self.inputs / "browser-probe.json"
        info = json.loads(path.read_text())
        info["build_sha256"] = "0" * 64
        self.write(path.name, info)
        data = self.cli(2)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["checks"]["browser"]["gaps"], ["binding"])
        self.write(path.name, {"raw": PRIVATE})
        self.assertEqual(self.cli(2)["decision"], "block")

    def test_exception_in_browser_preserves_build_result(self):
        self.build(leak=True)
        with patch.object(parallel.browser, "check_bound", side_effect=RuntimeError(PRIVATE)):
            result = parallel.run(None, root=self.root)
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.assertEqual(result["incomplete"], ["browser"])
        self.assertEqual(result["decision"], "block")

    def test_evidence_only_and_single_feature(self):
        data = samples("project")
        for file in ("account-policy.json", "account-checks.json"):
            self.write(file, data[file])
        result = self.cli(0)
        self.assertEqual(result["decision"], "clear")
        self.assertIn("source", result["not_selected"])
        self.assertEqual(result["checks"]["account"]["status"], "verified")
        self.load("accounts")
        self.assertEqual(self.cli(1)["decision"], "action")

    def test_invalid_feature_does_not_suppress_other_issues(self):
        self.load("accounts")
        self.write("ai-policy.json", {"wrong": PRIVATE})
        result = self.cli(2)
        self.assertEqual(result["decision"], "action")
        self.assertEqual(result["incomplete"], ["ai"])
        self.assertIn("조치 필요", self.cli(2, text=True))

    def test_conflicting_targets_cannot_yield_clean(self):
        data = samples("project")
        for file in ("account-policy.json", "account-checks.json"):
            self.write(file, data[file])
        data["project-scope.json"].update(features={"accounts": "used"}, app="different", exclusions={})
        self.write("project-scope.json", data["project-scope.json"])
        self.assertIn("targets", self.cli(2)["gaps"])

    def test_invoked_from_project_with_missing_declared_evidence(self):
        inventory = samples("project")["project-scope.json"]
        inventory["features"] = {"accounts": "used", "ai": "used", "pdf": "used"}
        inventory.pop("exclusions")
        self.write("project-scope.json", inventory)
        result = self.cli(2)
        self.assertEqual(result["incomplete"], ["account", "operations", "ai"])
        self.assertEqual(result["decision"], "hold")

    def test_prior_history_is_signposted_without_parsing_it_or_changing_decisions(self):
        self.load("accounts")
        before = self.cli(1)
        self.assertFalse(before["history_available"])
        (self.inputs / "previous-ledger.json").write_text(PRIVATE)
        self.assertEqual(self.cli(1), dict(before, history_available=True))
        self.assertIn("병렬 검사에서는 비교하지 않습니다", self.cli(1, text=True))

    def test_mismatched_dual_account_formats(self):
        self.load("accounts")
        shutil.copy2(ROOT / "examples/ci/account-junit.xml", self.inputs)
        self.assertEqual(self.cli(2)["checks"]["account"]["status"], "error")

    def test_changed_files_require_rerun(self):
        self.load("accounts")
        (self.root / "requirements.txt").write_text("")

        def scan():
            self.write("ai-checks.json", {})
            return dict(gaps={}, candidates=0, files=1), []

        result = parallel.run(scan, root=self.root)
        self.assertIn("changed", result["gaps"])
        self.assertEqual(result["exit_code"], 2)

    def test_links_and_empty_input(self):
        self.assertEqual(self.cli(2)["decision"], "hold")
        self.load("accounts")
        self.inputs.rename(self.root / "untrusted")
        self.inputs.symlink_to(self.root / "untrusted")
        result = self.cli(2)
        self.assertIn("reports", result["gaps"])
        self.assertFalse(result["checks"])

    def test_flags_and_secrets_remain_isolated(self):
        for option in ("--locations", "--build", "--demo-browser", "--browser"):
            self.assertIn("검사 중단", self.cli(2, option, text=True))

    def test_executable_input_is_never_loaded(self):
        (self.root / "package.json").write_text(json.dumps(dict(scripts={"test": PRIVATE})))
        self.write("account-policy.json", {"run": PRIVATE})
        self.write("ai-policy.json", {"app": PRIVATE})
        (self.inputs / "hipot_parallel.py").write_text("raise RuntimeError('" + PRIVATE + "')")
        data = self.cli(2)
        self.assertEqual(data["checks"]["ai"]["status"], "error")
        self.assertIn(data["checks"]["source"]["status"], ("partial", "complete"))

    def test_demo_ignores_local_reports_and_is_stable(self):
        self.write("account-policy.json", {"wrong": PRIVATE})
        runs = [parallel.demo() for _ in range(3)]
        self.assertEqual(runs[0], runs[1])
        self.assertEqual(runs[1], runs[2])
        self.assertTrue(runs[0]["synthetic"])
        self.assertEqual(runs[0]["exit_code"], 1)
        self.assertEqual(runs[0]["checks"]["account"]["status"], "verified")
        self.assertEqual(runs[0]["checks"]["ai"]["status"], "fix")
        self.assertEqual(len(list(self.inputs.iterdir())), 1)

    def test_operations_checks_are_independent(self):
        self.load("operations")
        result = self.cli(1)
        self.assertEqual(result["checks"]["operations"]["areas"]["supply"], "fix")
        self.assertIn("공급망", self.cli(1, text=True))

    def test_web_block_survives_broken_feature(self):
        data = samples("")
        for filename, key in (("deployment.json", "targets"), ("coverage.json", "results")):
            data[filename][key] = [data[filename][key][1]]
            self.write(filename, data[filename])
        data["key-policy.json"]["keys"] = [{"ref": "demo-2", "purpose": "server"}]
        self.write("key-policy.json", data["key-policy.json"])
        self.write("ai-checks.json", {"bad": PRIVATE})
        result = self.cli(2)
        self.assertEqual(result["checks"]["web"]["key_decision"], "block")
        self.assertEqual(result["decision"], "block")

    def test_multi_app_web_block_survives_omissions_and_preserves_app_review_boundary(self):
        shutil.copytree(ROOT / "examples/multi", self.inputs, dirs_exist_ok=True)
        result = self.cli(2)
        self.assertEqual(result["decision"], "block")
        self.assertIn("multi", result["gaps"])
        self.assertIn("extra", result["gaps"])
        self.assertIn("account", result["not_selected"])
        rows = result["checks"]["web"]["targets"]
        self.assertEqual([r["decision"] for r in rows], ["clear", "block", "hold", "hold"])
        text = self.cli(2, text=True)
        for detail in ("키 차단 · 대상 2번 관리자 웹", "빌드 불일치", "검사 기록 없음", "review apps"):
            self.assertIn(detail, text)
        preview = self.cli(2, "--preview")
        self.assertNotIn("targets", preview["checks"]["web"])
        self.assertNotIn("multi", preview["gaps"])
        # The parallel job must not start opening untrusted nested profiles.
        self.write("apps/20/project-scope.json", {"ignored": PRIVATE})
        self.assertEqual(self.cli(2), result)

    def test_deferred_scans_never_clear_a_target_or_suppress_a_block(self):
        data = samples("multi")
        (self.inputs / "gitleaks").mkdir()
        self.write("gitleaks/1.json", {"ignored": PRIVATE})
        for filename in ("deployment.json", "coverage.json", "key-policy.json"):
            self.write(filename, data[filename])
        web = self.cli(2)["checks"]["web"]
        self.assertTrue(web["deferred_scans"])
        self.assertEqual(web["key_decision"], "block")
        self.assertEqual([t["decision"] for t in web["targets"]], ["hold", "block", "hold", "hold"])
        self.assertIn("변환된 Gitleaks 자료", self.cli(2, text=True))
        for name, key in (("deployment.json", "targets"), ("coverage.json", "results")):
            data[name][key] = data[name][key][:1]
            self.write(name, data[name])
        single = self.cli(2)["checks"]["web"]
        self.assertEqual(single["status"], "partial")
        self.assertEqual(single["key_decision"], "hold")

    def test_multi_app_deployment_does_not_claim_unsubmitted_key_checks(self):
        data = samples("multi")["deployment.json"]
        data["targets"][0]["app"] = PRIVATE
        self.write("deployment.json", data)
        result = self.cli(2)
        self.assertEqual(result["decision"], "hold")
        self.assertEqual([r["decision"] for r in result["checks"]["web"]["targets"]], ["missing"] * 4)
        self.assertIn("키 미검사", self.cli(2, text=True))

    def test_unreadable_deployment_manifest_cannot_clear(self):
        self.write("deployment.json", {})
        self.load("accounts")
        data = self.cli(2)
        self.assertIn("scope", data["gaps"])
        self.assertEqual(data["decision"], "action")

    def test_unsupported_nested_profiles_require_review(self):
        (self.inputs / "apps").mkdir()
        self.write("apps/account-policy.json", {"wrong": PRIVATE})
        data = self.cli(2)
        self.assertIn("extra", data["gaps"])
        self.assertIn("account", data["not_selected"])

    def test_mixed_coverage_includes_source_location_without_filename(self):
        (self.root / "package.json").write_text("{}")
        (self.root / "test.js").write_text("const label = process.env.NEXT_PUBLIC_APP_SIGNING_KEY")
        self.write("account-checks.json", {"bad": PRIVATE})
        output = self.cli(2, text=True)
        self.assertIn("1행 · 공개 환경변수", output)
        self.assertNotIn("NEXT_PUBLIC", output)
        self.assertIn("미완료", output)
        self.assertIn("소스 후보 검토 필요", output)
