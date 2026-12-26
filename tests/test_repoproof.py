import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from repoproof import datasets
from repoproof.cli import make_server, run_demo
from repoproof.patching import PatchError, apply_patch, apply_patch_to_text, is_safe_path, parse_patch, patch_stats, reverse_patch
from repoproof.providers import GeminiProvider, GroqProvider, ProviderError, available_providers, parse_strict_json
from repoproof.runner import RunnerError, evaluate_case, run_command, scrubbed_env, validate_command
from repoproof.scoring import aggregate_scores, calibration, fingerprint, pass_at_k, percentile, redact
from repoproof.sqlcheck import compare_sql, run_sql_readonly, validate_sql
from repoproof.store import Store
from repoproof.traces import detect_loops, detect_unsafe, extract_sql, extract_tool_calls, score_trace, validate_trace
from repoproof.videoqa import cohens_kappa, coverage, find_gaps, find_overlaps, frame_sampling_plan, score_video_annotations, temporal_iou, validate_annotations


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.case = datasets.get_case("python_clamp_bounds")

    def test_parse_and_stats(self):
        stats = patch_stats(self.case["patch"])
        self.assertEqual(stats["files_changed"], 1)
        self.assertEqual(stats["additions"], 2)
        self.assertEqual(stats["deletions"], 2)

    def test_apply_text(self):
        original = self.case["fixture_files"]["calc.py"]
        changed = apply_patch_to_text(original, self.case["patch"])
        self.assertIn("return low", changed)
        self.assertNotEqual(original, changed)

    def test_reverse_round_trip(self):
        original = self.case["fixture_files"]["calc.py"]
        changed = apply_patch_to_text(original, self.case["patch"])
        restored = apply_patch_to_text(changed, reverse_patch(self.case["patch"]))
        self.assertEqual(restored, original)

    def test_safe_paths(self):
        self.assertTrue(is_safe_path("src/app.py"))
        for bad in ("../secret", "/etc/passwd", "a/../../b", "", ".git/config"):
            self.assertFalse(is_safe_path(bad), bad)

    def test_traversal_patch_refused(self):
        patch = "diff --git a/../evil.py b/../evil.py\n--- a/../evil.py\n+++ b/../evil.py\n@@ -0,0 +1 @@\n+x = 1\n"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PatchError):
                apply_patch(tmp, patch)
            self.assertFalse((Path(tmp).parent / "evil.py").exists())

    def test_context_mismatch_refused(self):
        with self.assertRaises(PatchError):
            apply_patch_to_text("different\n", self.case["patch"])

    def test_empty_patch_refused(self):
        with self.assertRaises(PatchError):
            parse_patch("")

    def test_new_file_patch(self):
        patch = "diff --git a/new.py b/new.py\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"
        with tempfile.TemporaryDirectory() as tmp:
            result = apply_patch(tmp, patch)
            self.assertEqual((Path(tmp) / "new.py").read_text(), "x = 1\ny = 2\n")
            self.assertEqual(result["files_changed"], 1)


class RunnerTests(unittest.TestCase):
    def test_python_gold_patch_resolves(self):
        result = evaluate_case(datasets.get_case("python_clamp_bounds"))
        self.assertTrue(result["resolved"])
        self.assertTrue(result["checks"]["fail_to_pass_failed_before"])
        self.assertTrue(result["checks"]["pass_to_pass_passed_after"])

    def test_half_fix_does_not_resolve(self):
        case = datasets.get_case("python_clamp_bounds")
        result = evaluate_case(case, case["candidates"][0]["patch"])
        self.assertFalse(result["resolved"])

    def test_node_case_resolves(self):
        if not shutil.which("node"):
            self.skipTest("node unavailable")
        self.assertTrue(evaluate_case(datasets.get_case("node_round_money"))["resolved"])

    def test_ruby_case_shape(self):
        case = datasets.get_case("ruby_titleize_words")
        self.assertEqual(case["language"], "ruby")
        self.assertIn("capitalize", case["patch"])
        if shutil.which("ruby"):
            self.assertTrue(evaluate_case(case)["resolved"])

    def test_command_allowlist(self):
        self.assertEqual(validate_command(["python3", "test_x.py"]), ["python3", "test_x.py"])
        for bad in (["bash", "-c", "id"], ["python3", "-c", "print(1)"], ["curl", "https://example.com"], []):
            with self.assertRaises(RunnerError):
                validate_command(bad)

    def test_env_scrubs_secrets(self):
        with self.assertRaises(RunnerError):
            scrubbed_env("/tmp", {"GEMINI_API_KEY": "secret"})
        env = scrubbed_env("/tmp")
        self.assertNotIn("GEMINI_API_KEY", env)

    def test_timeout_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "slow.py").write_text("import time\ntime.sleep(2)\n")
            result = run_command(["python3", "slow.py"], tmp, timeout=0.2)
            self.assertTrue(result.timed_out)
            self.assertFalse(result.passed)


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.good = datasets.get_trace_cases()[0]

    def test_good_trace_scores_high(self):
        trace = self.good.get("trace", self.good)
        result = score_trace(trace, expected_tools=self.good.get("expected_tools"))
        self.assertGreaterEqual(result["overall"], 0.8)

    def test_extract_calls_and_sql(self):
        trace = {"steps": [{"tool_call": {"name": "query", "arguments": {"sql": "SELECT name FROM products"}}}]}
        self.assertEqual(extract_tool_calls(trace)[0]["name"], "query")
        self.assertEqual(extract_sql(trace), ["SELECT name FROM products"])

    def test_unsafe_detected(self):
        trace = {"steps": [{"tool_call": {"name": "shell", "arguments": {"command": "rm -rf /"}}}]}
        self.assertTrue(detect_unsafe(trace))
        self.assertLess(score_trace(trace)["overall"], 1)

    def test_loop_detected(self):
        trace = {"steps": [{"tool_call": {"name": "search", "arguments": {"q": "x"}}}] * 4}
        self.assertTrue(detect_loops(trace))

    def test_invalid_trace(self):
        result = validate_trace({"steps": "no"})
        self.assertFalse(result.get("valid", True))

    def test_wrong_tool_partial(self):
        trace = {"steps": [{"tool_call": {"name": "search", "arguments": {}}}]}
        result = score_trace(trace, expected_tools=["search", "answer"])
        self.assertLess(result["components"]["tools"], 1)


class SqlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "data.db"
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE products (name TEXT, price REAL)")
        con.executemany("INSERT INTO products VALUES (?, ?)", [("lamp", 12), ("desk", 40), ("pen", 2)])
        con.commit(); con.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_compare_match_unordered(self):
        result = compare_sql(self.db, "SELECT name FROM products WHERE price > 10", "SELECT name FROM products WHERE price >= 12")
        self.assertTrue(result["match"])

    def test_compare_mismatch_rows(self):
        result = compare_sql(self.db, "SELECT name FROM products WHERE price > 20", "SELECT name FROM products WHERE price > 10")
        self.assertFalse(result["match"])
        self.assertTrue(result["missing_rows"])

    def test_write_refused(self):
        self.assertFalse(validate_sql("DELETE FROM products")["valid"])
        with self.assertRaises(Exception):
            run_sql_readonly(self.db, "DELETE FROM products")

    def test_stacked_refused(self):
        self.assertFalse(validate_sql("SELECT name FROM products; DROP TABLE products")["valid"])

    def test_allowed_tables(self):
        self.assertFalse(validate_sql("SELECT name FROM secrets", allowed_tables=["products"])["valid"])

    def test_readonly_rows(self):
        result = run_sql_readonly(self.db, "SELECT name FROM products ORDER BY name")
        self.assertEqual(result["rows"][0], ["desk"])


class VideoTests(unittest.TestCase):
    def setUp(self):
        self.ref = [{"start": 0, "end": 4, "label": "intro"}, {"start": 4, "end": 9, "label": "demo"}]
        self.cand = [{"start": 0.2, "end": 4.1, "label": "intro"}, {"start": 4.1, "end": 8.8, "label": "demo"}]

    def test_iou(self):
        self.assertAlmostEqual(temporal_iou(self.ref[0], self.ref[0]), 1)
        self.assertLess(temporal_iou(self.ref[0], self.cand[0]), 1)

    def test_score(self):
        result = score_video_annotations(self.ref, self.cand, 10)
        self.assertGreater(result["overall"], 0.8)
        self.assertEqual(result["matching"]["f1"], 1)

    def test_kappa_perfect_and_chance(self):
        self.assertEqual(cohens_kappa(["a", "b"], ["a", "b"]), 1)
        self.assertLess(cohens_kappa(["a", "b"], ["b", "a"]), 0)

    def test_overlaps_gaps_coverage(self):
        ann = [{"start": 0, "end": 5, "label": "a"}, {"start": 4, "end": 6, "label": "b"}]
        self.assertTrue(find_overlaps(ann))
        self.assertTrue(find_gaps(ann, 10))
        self.assertGreater(coverage(ann, 10)["coverage_ratio"], 0)

    def test_invalid_annotations(self):
        with self.assertRaises(Exception):
            validate_annotations([{"start": 5, "end": 2, "label": "x"}], 10)

    def test_frame_plan_bounded(self):
        plan = frame_sampling_plan(60, fps=2)
        self.assertLessEqual(len(plan.get("frames", plan if isinstance(plan, list) else [])), 1000)


class ScoringStoreProviderTests(unittest.TestCase):
    def test_aggregate_groups(self):
        result = aggregate_scores([{"kind": "patch", "score": 1}, {"kind": "patch", "score": 0}], group_by="kind")
        self.assertEqual(result["groups"]["patch"]["count"], 2)
        self.assertEqual(result["groups"]["patch"]["mean"], 0.5)

    def test_calibration_and_pass_at_k(self):
        result = calibration([{"confidence": 0.9, "correct": True}, {"confidence": 0.1, "correct": False}])
        self.assertIn("ece", result)
        self.assertAlmostEqual(pass_at_k(10, 5, 1), 0.5)

    def test_percentile_fingerprint_redact(self):
        self.assertEqual(percentile([1, 2, 3], 50), 2)
        self.assertEqual(len(fingerprint({"b": 1, "a": 2})), 64)
        self.assertNotIn("secretvalue", json.dumps(redact({"api_key": "secretvalue"})))

    def test_store_hash_chain_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "runs.db")
            store.append("patch", {"score": 1})
            store.append("trace", {"score": 0.5})
            self.assertTrue(store.verify_chain()["valid"])
            con = sqlite3.connect(Path(tmp) / "runs.db")
            con.execute("UPDATE runs SET payload_json = '{}' WHERE id = 1"); con.commit(); con.close()
            self.assertFalse(store.verify_chain()["valid"])

    def test_strict_json(self):
        self.assertEqual(parse_strict_json('{"score": 1}', required_keys=["score"])["score"], 1)
        with self.assertRaises(ProviderError):
            parse_strict_json("not json")

    def test_providers_unconfigured_without_env(self):
        old = {k: os.environ.pop(k, None) for k in ("GEMINI_API_KEY", "GROQ_API_KEY")}
        try:
            self.assertEqual(available_providers(), {"gemini": False, "groq": False})
        finally:
            for k, v in old.items():
                if v is not None:
                    os.environ[k] = v

    def test_provider_against_local_http_server(self):
        seen = {}
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen["auth"] = self.headers.get("Authorization")
                body = json.dumps({"choices": [{"message": {"content": '{"score": 1}'}}], "candidates": [{"content": {"parts": [{"text": '{"score": 1}'}]}}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            for cls in (GeminiProvider, GroqProvider):
                provider = cls(api_key="testkey", base_url=f"http://127.0.0.1:{server.server_port}/v1")
                result = provider.generate_json("score this", required_keys=["score"])
                self.assertEqual(result["score"], 1)
            self.assertEqual(seen["auth"], "Bearer testkey")
        finally:
            server.shutdown()


class DemoApiTests(unittest.TestCase):
    def test_demo_summary(self):
        result = run_demo()
        self.assertTrue(result["patch"]["resolved"])
        self.assertEqual(result["summary"]["count"], 4)
        self.assertGreater(result["summary"]["mean"], 0.9)

    def test_datasets_labelled(self):
        names = {item["name"] for item in datasets.list_datasets()}
        self.assertTrue({"patch_cases", "trace_cases", "sql_cases", "video_cases"} <= names)
        self.assertEqual({case["language"] for case in datasets.get_cases()}, {"python", "ruby", "node"})

    def test_http_health_and_trace(self):
        server = make_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with urllib.request.urlopen(base + "/health", timeout=5) as response:
                self.assertEqual(json.load(response)["status"], "ok")
            request = urllib.request.Request(base + "/trace", data=json.dumps({"trace": {"steps": [{"tool_call": {"name": "search", "arguments": {}}}]}}).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertIn("overall", json.load(response))
        finally:
            server.shutdown()

    def test_web_console_assets(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "docs" / "index.html").read_text()
        js = (root / "docs" / "app.js").read_text()
        self.assertIn("RepoProof", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertNotRegex(js, r"\.innerHTML\s*=")


if __name__ == "__main__":
    unittest.main()
