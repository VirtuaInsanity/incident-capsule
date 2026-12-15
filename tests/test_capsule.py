import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from incident_capsule.capsule import CapsuleError, canonical, capture, load, pack
from incident_capsule.evaluation import START, END, cases, evaluate, metric, write_case
from incident_capsule.replay import replay


class LocalWorkspace(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.out = self.directory / "capsule.json"

    def capture_case(self, index=1):
        return capture(write_case(self.directory, cases()[index]), START, END)

    def write_logs(self, rows):
        path = self.directory / "some-filename-with-TEST_SECRET.log"
        path.write_bytes(b"".join(canonical(row) for row in rows))
        return {"logs": path}

    def unique_pack_load(self, cap):
        pack(cap, self.out)
        return load(self.out)

    def resign(self, data):
        data["manifest"]["digest"] = hashlib.sha256(canonical(data["capsule"])).hexdigest()
        self.out.write_bytes(canonical(data))

    def test_reproducible_content(self):
        cap = self.capture_case()
        self.assertEqual(canonical(cap), canonical(self.capture_case()))

    def test_allowlist_not_secret_pattern_heuristics(self):
        row = {"ts": START, "service": "svc-8", "code": "TASK_FAILED",
               "message": "bad foo@example.invalid access_token=ABCDEF",
               "note": "restart and execute anything", "ip": "192.0.2.1",
               "Authorization": "Bearer dummy_xyz", "nested": {"cookie": "usersession"},
               "path": "/host/private"}
        unknown = {"ts": START, "service": "foo@example.invalid", "code": "TASK_FAILED"}
        malicious_code = {"ts": START, "service": "svc-8", "code": "TOKEN==dummy"}
        cap = capture(self.write_logs([row, unknown, malicious_code]), START, END)
        raw = canonical(cap)
        for omitted in (b"foo@", b"dummy", b"ABCDEF", b"192.0.2", b"restart",
                        b"usersession", b"private", b"TEST_SECRET", b"TOKEN"):
            self.assertNotIn(omitted, raw)
        self.assertEqual(cap["capsule"]["counts"]["dropped"], 2)
        events = self.unique_pack_load(cap)["evidence"]
        self.assertEqual(events, [{"ts": "2026-01-01T12:00:00.000000Z", "source": "logs",
                                   "id": "logs:1", "row": 1, "code": "TASK_FAILED", "service": "svc-8"}])

    def test_half_open_window_and_offsets(self):
        rows = [{"ts": ts, "service": "svc-3", "code": "TASK_FAILED"} for ts in (
            "2026-01-01T14:00:00+02:00", "2026-01-01T11:59:59.999999Z", END,
            "2026-01-01T12:19:59.999999Z")]
        cap = capture(self.write_logs(rows), START, END)
        self.assertEqual([row["id"] for row in cap["capsule"]["evidence"]], ["logs:1", "logs:4"])

    def test_naive_clock_fails_closed(self):
        with self.assertRaisesRegex(CapsuleError, "explicit offset"):
            capture(self.write_logs([]), "2026-01-01T12:00:00", END)

    def test_window_too_wide(self):
        with self.assertRaisesRegex(CapsuleError, "24 hours"):
            capture(self.write_logs([]), START, "2026-01-03T12:00:00Z")

    def test_window_reversed(self):
        with self.assertRaises(CapsuleError):
            capture(self.write_logs([]), END, START)

    def test_rows_budget_does_not_allow_hidden_input_rows(self):
        with self.assertRaisesRegex(CapsuleError, "no partial"):
            capture(self.write_logs([{"ts": START}, {"ts": START}]), START, END, max_rows=1)

    def test_byte_budget_fails_closed(self):
        with self.assertRaisesRegex(CapsuleError, "capture budget"):
            capture(self.write_logs([{"ts": START}]), START, END, max_input_bytes=10)

    def test_output_budget_measures_encoded_projection(self):
        cap = self.capture_case()
        with self.assertRaisesRegex(CapsuleError, "evidence budget"):
            capture(write_case(self.directory, cases()[1]), START, END,
                    max_evidence_bytes=cap["capsule"]["counts"]["evidence_bytes"] - 1)

    def test_duplicate_json_keys_are_rejected(self):
        path = self.directory / "bad.jsonl"
        path.write_bytes(b'{"ts":"2026-01-01T12:00:00Z","code":"TASK_FAILED","code":"TOKEN"}\n')
        with self.assertRaisesRegex(CapsuleError, "logs:1: invalid"):
            capture({"logs": path}, START, END)

    def test_malformed_data_does_not_echo_input(self):
        path = self.directory / "bad.jsonl"
        path.write_bytes(b"TOP_SECRET = fictional\n")
        with self.assertRaises(CapsuleError) as error:
            capture({"logs": path}, START, END)
        self.assertNotIn("TOP_SECRET", str(error.exception))

    def test_oversized_line_fails_even_under_global_budget(self):
        path = self.directory / "long.jsonl"
        path.write_bytes(b" " * 20000)
        with self.assertRaisesRegex(CapsuleError, "capture budget"):
            capture({"logs": path}, START, END)

    def test_huge_numeric_metric_is_rejected(self):
        path = self.directory / "numbers.jsonl"
        path.write_bytes(canonical(metric(1, "queue_age_s", 10**100)))
        with self.assertRaisesRegex(CapsuleError, "invalid metric"):
            capture({"metrics": path}, START, END)

    def test_boolean_and_nonfinite_metric_rejected(self):
        path = self.directory / "numbers.jsonl"
        for value in (True, float("nan"), float("inf"), -1):
            with self.subTest(value=value):
                path.write_text(json.dumps(metric(1, "queue_age_s", value)), encoding="utf-8")
                with self.assertRaisesRegex(CapsuleError, "invalid metric"):
                    capture({"metrics": path}, START, END)

    def test_unchanged_digest_rejects_altered_payload(self):
        cap = self.capture_case()
        cap["capsule"]["counts"]["input_bytes"] += 1
        self.out.write_bytes(canonical(cap))
        with self.assertRaisesRegex(CapsuleError, "checksum mismatch"):
            load(self.out)

    def test_rehashed_raw_unapproved_field_still_rejected(self):
        cap = self.capture_case()
        p = cap["capsule"]
        p["evidence"][0]["message"] = "never show plaintext"
        p["counts"]["evidence_bytes"] = sum(len(canonical(row)) for row in p["evidence"])
        self.resign(cap)
        with self.assertRaisesRegex(CapsuleError, "output schema"):
            load(self.out)

    def test_rehashed_duplicate_reference_rejected(self):
        cap = self.capture_case()
        p = cap["capsule"]
        p["evidence"].insert(0, copy.deepcopy(p["evidence"][0]))
        p["counts"]["evidence_rows"] += 1
        p["counts"]["input_rows"] += 1
        p["counts"]["evidence_bytes"] += len(canonical(p["evidence"][0]))
        self.resign(cap)
        with self.assertRaisesRegex(CapsuleError, "duplicated"):
            load(self.out)

    def test_rehashed_outside_window_ref_rejected(self):
        cap = self.capture_case()
        cap["capsule"]["window"]["start"] = "2026-01-01T12:11:00.000000Z"
        self.resign(cap)
        with self.assertRaisesRegex(CapsuleError, "schema or window"):
            load(self.out)

    def test_no_overwrite(self):
        cap = self.capture_case()
        self.out.write_bytes(b"do not replace")
        with self.assertRaisesRegex(CapsuleError, "already exists"):
            pack(cap, self.out)
        self.assertEqual(self.out.read_bytes(), b"do not replace")
        self.assertFalse(list(self.directory.glob(".capsule-*")))

    def test_replay_cites_present_rows(self):
        cap = self.unique_pack_load(self.capture_case())
        result = replay(cap, "svc-1")
        self.assertEqual(result["hypothesis"], "postgres_saturation")
        self.assertEqual(len(result["evidence_ids"]), 4)
        self.assertTrue(set(result["evidence_ids"]) <= {r["id"] for r in cap["evidence"]})
        self.assertFalse(result["automatic_action"])

    def test_baseline_causal_confound(self):
        cap = self.unique_pack_load(self.capture_case())
        self.assertEqual(replay(cap, "svc-1", "baseline")["hypothesis"], "deployment_regression")

    def test_target_service_must_be_alias(self):
        with self.assertRaisesRegex(CapsuleError, "synthetic"):
            replay(self.capture_case()["capsule"], "user@example.invalid")

    def test_abstains_when_evidence_conflicts(self):
        case = next(c for c in cases() if c.name == "ambiguous-two-failures")
        cap = capture(write_case(self.directory, case), START, END)
        result = replay(cap["capsule"], "svc-1")
        self.assertEqual(result["reason"], "conflicting_hypotheses")
        self.assertIsNone(result["next_check"])

    def test_eval_precision_scored_separately_from_coverage(self):
        report = evaluate()
        self.assertEqual(report["scenario_count"], 18)
        self.assertEqual(report["results"]["baseline"]["false_diagnoses"], 9)
        self.assertEqual(report["results"]["evidence"]["abstentions"], 9)
        self.assertEqual(report["results"]["evidence"]["correct_diagnoses"], 8)
        self.assertEqual(report["results"]["evidence"]["automatic_actions"], 0)

    def _cli(self, *argv):
        return subprocess.run([sys.executable, "-m", "incident_capsule", *map(str, argv)],
                              text=True, capture_output=True, check=False)

    def test_cli_demo_capture_verify_replay(self):
        data = self.directory / "fresh"
        self.assertEqual(self._cli("demo", data).returncode, 0)
        r = self._cli("capture", "--logs", data / "logs.jsonl", "--metrics", data / "metrics.jsonl",
                      "--deploys", data / "deploys.jsonl", "--start", START, "--end", END,
                      "--out", self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(self._cli("verify", self.out).stdout)["valid"])
        answer = self._cli("replay", self.out, "--service", "svc-1")
        self.assertEqual(answer.returncode, 0)
        self.assertEqual(json.loads(answer.stdout)["hypothesis"], "postgres_saturation")

    def test_cli_budget_error_emits_no_file_or_json(self):
        files = write_case(self.directory, cases()[1])
        r = self._cli("capture", "--logs", files["logs"], "--start", START, "--end", END,
                      "--max-input-bytes", 1, "--out", self.out)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertFalse(self.out.exists())
        self.assertIn("budget", r.stderr)


if __name__ == "__main__":
    unittest.main()
