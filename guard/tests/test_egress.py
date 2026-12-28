"""Synthetic request, mock receipt and optional frame counts have separate evidentiary roles."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_browser

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_browser as browser  # noqa: E402
import guard_build as build  # noqa: E402
import guard_egress as egress  # noqa: E402
import guard_parallel as parallel  # noqa: E402


def reading(*slots):
    return dict(slots=list(slots), unknown=False)


def phases():
    return {
        k: dict(destination=v, request=reading(0), blocked=False, receiver=reading(0))
        for k, v in egress.DESTINATIONS.items()
    }


class EgressTests(unittest.TestCase):
    def setUp(self):
        sample = test_browser.BrowserTests()
        self.addCleanup(sample.doCleanups)
        sample.setUp()
        self.sample = sample
        self.root = sample.root
        self.path = sample.inputs / egress.PROBE
        self.packet_file = sample.inputs / egress.PACKETS
        sample.data.update(version=2, measurement="a" * 32)
        self.data = dict(version=1, transport="memory", observed=phases(), controls=phases())
        self.failure = self.data["observed"]["failure"]
        self.bind()

    def bind(self):
        self.sample.save()
        self.data["browser_sha256"] = sha256(self.sample.record.read_bytes()).hexdigest()
        self.save()

    def save(self):
        self.path.write_text(json.dumps(self.data))

    def packets(self, analytics=b"", errors=b""):
        info = egress.tshark_summary(self.path.read_bytes(), dict(analytics=analytics, errors=errors))
        self.packet_file.write_text(json.dumps(info))
        return info

    def cli(self, code, *args, mode="--egress", raw=True):
        cmd = [sys.executable, "-I", "-B", ROOT / "scripts/scan.py", mode, *args]
        p = subprocess.run(
            cmd + (["--json"] if raw else []), cwd=self.root, text=True, capture_output=True, timeout=10
        )
        self.assertEqual(p.returncode, code, p.stderr)
        for private in (
            test_browser.PRIVATE,
            self.data["browser_sha256"],
            "a" * 32,
            str(self.root),
            self.sample.probe.run[6:],
            "GUARD_PROBE_",
            "widget.js",
            "Traceback",
            "127.0.0.1",
        ):
            self.assertNotIn(private, p.stdout + p.stderr)
        if raw:
            self.assertFalse(p.stderr)
            return json.loads(p.stdout)
        return p.stdout + p.stderr

    def test_public_sentinel_is_not_a_server_finding(self):
        data = self.cli(0)
        self.assertEqual(data["decision"], "clear")
        self.assertEqual(data["egress"]["checked"], 2)
        self.assertEqual(data["egress"]["tshark"], {"status": "absent"})
        self.assertEqual(data["egress"]["server"], [])
        self.assertIn("공개용 0번", self.cli(0, raw=False))

    def test_no_markers_is_distinct_from_missing_measurement(self):
        self.failure.update(request=reading(), receiver=reading())
        self.save()
        self.assertEqual(self.cli(0)["egress"]["phases"]["failure"]["receiver"], [])
        self.failure.update(request=None, receiver=None)
        self.save()
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["receiver", "request"])

    def test_blocked_attempt_does_not_imply_receipt(self):
        self.failure.update(request=reading(2), blocked=True, receiver=None)
        self.save()
        data = self.cli(1)
        self.assertEqual(data["browser"]["decision"], "clear")
        self.assertEqual(data["decision"], "block")
        self.assertIsNone(data["egress"]["phases"]["failure"]["receiver"])
        self.assertIn("요청 서버용 2번 · 전송 전 차단", self.cli(1, raw=False))

    def test_confirmed_receipt_and_no_duplicate_count(self):
        self.failure.update(request=reading(0, 1), receiver=reading(0, 1))
        self.save()
        data = self.cli(1)
        self.assertEqual(data["egress"]["server"], [1])
        self.assertIn("수신 공개용 0번, 서버용 1번", self.cli(1, raw=False))

    def test_missing_receiver_preserves_request(self):
        self.failure.update(request=reading(1), receiver=None)
        self.save()
        data = self.cli(2)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["egress"]["gaps"], ["receiver"])

    def test_contradictory_data_keeps_finding_with_gap(self):
        for blocked in (True, False):
            self.failure.update(request=reading(1), blocked=blocked, receiver=reading(2))
            self.save()
            traffic = self.cli(2)["egress"]
            self.assertEqual(traffic["server"], [1, 2])
            self.assertEqual(traffic["gaps"], ["conflict"])

    def test_controls_required_at_both_ends_even_when_request_blocked(self):
        self.failure.update(request=reading(0), blocked=True, receiver=None)
        for key in ("request", "receiver"):
            self.data["controls"] = phases()
            self.data["controls"]["failure"][key] = None
            self.save()
            data = self.cli(2)
            self.assertEqual(data["decision"], "hold")
            self.assertEqual(data["egress"]["checked"], 1)
            self.assertIn("control", data["egress"]["gaps"])

    def test_unknown_marker_and_bad_control_keep_known_slot(self):
        self.failure.update(
            request=dict(slots=[2], unknown=True), receiver=dict(slots=[2], unknown=True)
        )
        del self.data["controls"]["failure"]
        self.save()
        traffic = self.cli(2)["egress"]
        self.assertEqual(traffic["gaps"], ["control", "marker"])
        self.assertEqual(traffic["server"], [2])

    def test_missing_or_invalid_phase_does_not_hide_other_phase(self):
        self.failure.update(request=reading(1), receiver=reading(1))
        del self.data["observed"]["success"]
        self.save()
        self.assertEqual(self.cli(2)["decision"], "block")
        self.data["observed"]["success"] = dict(body=test_browser.PRIVATE)
        self.save()
        self.assertEqual(self.cli(2)["egress"]["server"], [1])

    def test_missing_browser_event_does_not_become_request_evidence(self):
        self.sample.data["observed"]["failure"] = None
        self.bind()
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["phase"])

    def test_different_measurement_of_same_build_is_rejected(self):
        self.failure.update(request=reading(1), receiver=reading(1))
        self.save()
        self.sample.data["measurement"] = "b" * 32
        self.sample.save()
        data = self.cli(2)
        self.assertEqual(data["decision"], "hold")
        self.assertEqual(data["egress"]["gaps"], ["binding"])
        self.assertIsNone(data["egress"]["server"])

    def test_legacy_browser_record_cannot_bind_new_evidence(self):
        self.sample.data["version"] = 1
        del self.sample.data["measurement"]
        self.bind()
        self.assertEqual(self.cli(0, mode="--browser")["checked"], 7)
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["binding"])

    def test_tampering_ancestors_breaks_chain(self):
        (self.sample.dist / "widget.js").write_text(test_browser.PRIVATE)
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["binding"])
        self.assertEqual(self.cli(2, mode="--parallel")["checks"]["egress"]["status"], "blocked")

    def test_invalid_or_extra_fields_fail_closed(self):
        for bad in ([True], [0, 0], [2, 1], [3], [-1], [test_browser.PRIVATE], None):
            self.failure["request"]["slots"] = bad
            self.save()
            self.assertIn("record", egress.check(self.root)["egress"]["gaps"])
        self.failure.update(request=reading(0), destination=test_browser.PRIVATE)
        self.save()
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["record"])
        self.data["raw"] = test_browser.PRIVATE
        self.save()
        self.assertIn("형식 오류", self.cli(2, raw=False))

    def test_malformed_receiver_retains_independent_request(self):
        self.failure.update(request=reading(2), receiver=reading(True))
        self.save()
        data = self.cli(2)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["egress"]["server"], [2])
        self.assertIn("record", data["egress"]["gaps"])

    def test_control_boolean_cannot_impersonate_zero(self):
        self.data["controls"]["failure"]["receiver"] = reading(False)
        self.save()
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["control"])

    def test_duplicate_keys_and_links_rejected(self):
        self.path.write_text('{"version":1,' + self.path.read_text()[1:])
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["record"])
        self.save()
        self.path.rename(self.root / "other")
        self.path.symlink_to(self.root / "other")
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["record"])

    def test_parallel_reuses_one_observation_and_matches_cli(self):
        self.failure.update(request=reading(2), receiver=reading(2))
        self.save()
        with (
            patch.object(build, "bound_check", wraps=build.bound_check) as first,
            patch.object(browser, "check_bound", wraps=browser.check_bound) as second,
        ):
            report = parallel.run(None, root=self.root)
        first.assert_called_once()
        second.assert_called_once()
        self.assertEqual(list(report["checks"]), ["build", "browser", "egress"])
        self.assertEqual(
            report["checks"]["egress"], dict(self.cli(1)["egress"], status="complete", decision="block")
        )
        self.assertIn("수신 서버용 2번", self.cli(1, mode="--parallel", raw=False))

    def test_lost_companion_keeps_browser_block(self):
        self.sample.data["observed"]["success"]["api"]["slots"] = [1]
        self.bind()
        self.path.rename(self.root / "other")
        data = self.cli(2, mode="--parallel")
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["incomplete"], ["egress"])
        self.assertEqual(self.cli(2)["browser"]["decision"], "block")

    def test_egress_exception_preserves_completed_lanes(self):
        self.sample.data["observed"]["failure"]["api"]["slots"] = [1]
        self.bind()
        with patch.object(egress, "check_bound", side_effect=RuntimeError(test_browser.PRIVATE)):
            data = parallel.run(None, root=self.root)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["incomplete"], ["egress"])
        self.assertNotIn(test_browser.PRIVATE, json.dumps(data))

    def test_packet_counts_never_establish_receipt(self):
        self.data["transport"] = "isolated"
        self.failure["receiver"] = None
        self.save()
        self.packets(b"2\n4\n5\n", b"13\n")
        data = self.cli(2)
        self.assertEqual(data["decision"], "hold")
        self.assertEqual(data["egress"]["gaps"], ["receiver"])
        self.assertEqual(
            data["egress"]["tshark"], dict(status="matched", counts=dict(analytics=3, errors=1))
        )

    def test_memory_sink_has_no_packets(self):
        self.packets()
        self.assertEqual(self.cli(0)["egress"]["tshark"]["status"], "matched")
        self.packets(errors=b"9\n")
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["traffic"])

    def test_packet_crosscheck_rejects_traffic_after_block_and_missing_traffic(self):
        self.data["transport"] = "isolated"
        self.failure.update(request=reading(2), receiver=None, blocked=True)
        self.save()
        self.packets(analytics=b"4\n")
        self.assertEqual(self.cli(1)["egress"]["tshark"]["status"], "matched")
        for analytics, errors in [(b"", b""), (b"7\n", b"9\n")]:
            self.packets(analytics, errors)
            data = self.cli(2)
            self.assertEqual(data["decision"], "block")
            self.assertIn("traffic", data["egress"]["gaps"])

    def test_stale_or_malformed_aggregate_cannot_erase_finding(self):
        self.packets()
        self.failure.update(request=reading(1), receiver=reading(1))
        self.save()
        self.assertEqual(self.cli(2)["egress"]["gaps"], ["packets"])
        info = self.packets()
        for value in (True, -1, 4097, test_browser.PRIVATE):
            info["counts"]["analytics"] = value
            self.packet_file.write_text(json.dumps(info))
            data = egress.check(self.root)
            self.assertEqual(data["decision"], "block")
            self.assertEqual(data["egress"]["tshark"], {"status": "invalid"})
            self.assertNotIn(test_browser.PRIVATE, json.dumps(data))

    def test_only_bounded_frame_number_columns_allowed(self):
        for column in (b"1\t2\n", b"1\n1\n", b"0\n", b"\n", b"1\n" * 5000, b"http://127.0.0.1/", None):
            with self.assertRaises(ValueError):
                self.packets(analytics=column)

    def test_preview_omits_results_and_skips_dist(self):
        self.sample.dist.rename(self.root / "elsewhere")
        self.packets(errors=b"18\n")
        traffic = self.cli(0, "--preview")["egress"]
        self.assertEqual(traffic["phases"], {})
        self.assertEqual(traffic["tshark"], {"status": "ready"})
        self.assertEqual(
            self.cli(0, "--preview", mode="--parallel")["checks"]["egress"]["status"], "planned"
        )
        for flag in ("--locations", "--parallel", "--browser", "--demo-egress"):
            self.cli(2, flag, raw=False)

    def test_unavailable_browser_does_not_claim_measurement(self):
        with patch.object(browser, "launch_demo", side_effect=ValueError(test_browser.PRIVATE)):
            data = browser.demo(egress.check)
        self.assertEqual(data["decision"], "hold")
        self.assertEqual(data["egress"]["checked"], 0)
        self.assertEqual(data["browser"]["gaps"], ["runtime"])
        self.assertNotIn(test_browser.PRIVATE, "\n".join(egress.summary(data)))
