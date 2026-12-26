"""Command line interface and a small localhost HTTP API.

Subcommands: demo, evaluate, trace, video, sql, report and serve. Every
command prints JSON so results can be piped into other tools. The HTTP
API binds to localhost by default and exposes the same evaluations;
candidate SQL over HTTP runs only against the synthetic demo database.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import datasets
from .patching import PatchError, patch_stats
from .providers import ProviderError, available_providers, get_provider
from .runner import RunnerError, evaluate_case
from .scoring import aggregate_scores, calibration
from .sqlcheck import SqlError, compare_sql, validate_sql
from .store import Store
from .traces import score_trace
from .videoqa import VideoQaError, score_video_annotations

__all__ = ["main", "build_parser", "make_server", "run_demo"]


def _print(payload) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _demo_sql() -> dict:
    case = datasets.get_sql_cases()[0]
    with tempfile.TemporaryDirectory(prefix="repoproofsql") as tmp:
        db = datasets.create_sql_db(case, Path(tmp) / "demo.db")
        return compare_sql(db, case["candidate_sql"], case["expected_sql"],
                           allowed_tables=case["allowed_tables"],
                           ordered=case["ordered"])


def run_demo() -> dict:
    """Run one patch, trace, SQL and video evaluation end to end."""
    case = datasets.get_case("python_clamp_bounds")
    patch_result = evaluate_case(case, reruns=1)
    trace_case = datasets.get_trace_cases()[0]
    trace_result = score_trace(
        trace_case["trace"], expected_tools=trace_case["expected_tools"],
        expected_sql=trace_case["expected_sql"],
        allowed_tables=trace_case["allowed_tables"],
        required_json_keys=trace_case["required_json_keys"])
    sql_result = _demo_sql()
    video_case = datasets.get_video_cases()[0]
    video_result = score_video_annotations(
        video_case["reference"], video_case["candidate"], video_case["duration"])
    summary = aggregate_scores([
        {"score": 1.0 if patch_result["resolved"] else 0.0, "kind": "patch"},
        {"score": trace_result["overall"], "kind": "trace"},
        {"score": 1.0 if sql_result["match"] else 0.0, "kind": "sql"},
        {"score": video_result["overall"], "kind": "video"},
    ], group_by="kind", pass_threshold=0.8)
    return {
        "patch": {"case_id": case["id"], "resolved": patch_result["resolved"],
                  "status": patch_result["status"],
                  "patch_stats": patch_result["patch_stats"],
                  "checks": patch_result["checks"]},
        "trace": {"case_id": trace_case["id"], "overall": trace_result["overall"],
                  "passed": trace_result["passed"],
                  "components": trace_result["components"]},
        "sql": {"case_id": "sql_products_over_ten", "match": sql_result["match"],
                "candidate_rows": sql_result["candidate"]["rows"]},
        "video": {"case_id": video_case["id"], "overall": video_result["overall"],
                  "f1": video_result["matching"]["f1"],
                  "kappa": video_result["agreement"]["kappa"]},
        "summary": summary,
        "providers_configured": available_providers(),
        "datasets": datasets.list_datasets(),
    }


def _cmd_demo(args) -> int:
    result = run_demo()
    if args.store:
        with Store(args.store) as store:
            record = store.append("demo", result)
        result["stored_record_id"] = record["id"]
    _print(result)
    return 0 if result["patch"]["resolved"] else 1


def _cmd_evaluate(args) -> int:
    case = datasets.get_case(args.case)
    patch_text = None
    if args.patch_file:
        patch_text = Path(args.patch_file).read_text(encoding="utf-8")
    result = evaluate_case(case, patch_text, timeout=args.timeout,
                           reruns=args.reruns)
    if args.store:
        with Store(args.store) as store:
            store.append("evaluate", {"case_id": case["id"],
                                      "resolved": result["resolved"],
                                      "status": result["status"]})
    _print(result)
    return 0 if result["resolved"] else 1


def _load_json_file(path: str):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cmd_trace(args) -> int:
    if args.file:
        payload = _load_json_file(args.file)
        trace = payload.get("trace", payload) if isinstance(payload, dict) else payload
        options = {}
        if isinstance(payload, dict):
            for key in ("expected_tools", "expected_sql", "expected_json",
                        "required_json_keys", "forbidden_tools", "allowed_tables"):
                if key in payload:
                    options[key] = payload[key]
    else:
        case = datasets.get_trace_cases()[0]
        trace = case["trace"]
        options = {key: case[key] for key in
                   ("expected_tools", "expected_sql", "allowed_tables",
                    "required_json_keys") if key in case}
    result = score_trace(trace, **options)
    _print(result)
    return 0 if result["passed"] else 1


def _cmd_video(args) -> int:
    if args.file:
        payload = _load_json_file(args.file)
    else:
        payload = datasets.get_video_cases()[0]
    result = score_video_annotations(payload["reference"], payload["candidate"],
                                     float(payload["duration"]))
    _print(result)
    return 0


def _cmd_sql(args) -> int:
    if args.candidate:
        if not args.db:
            _print({"valid": False,
                    "errors": ["candidate sql needs a database path"]})
            return 2
        result = compare_sql(args.db, args.candidate, args.expected or args.candidate,
                             ordered=args.ordered)
    elif args.db and args.expected:
        result = compare_sql(args.db, args.expected, args.expected,
                             ordered=args.ordered)
    else:
        result = _demo_sql()
    _print(result)
    return 0 if result.get("match") else 1


def _cmd_report(args) -> int:
    if not args.store:
        _print({"error": "report needs a store path"})
        return 2
    with Store(args.store) as store:
        records = store.list(limit=args.limit)
        chain = store.verify_chain()
    scores = []
    for record in records:
        payload = record["payload"] if isinstance(record["payload"], dict) else {}
        if isinstance(payload.get("resolved"), bool):
            scores.append({"resolved": payload["resolved"], "kind": record["kind"],
                           "confidence": payload.get("confidence")})
        elif isinstance(payload.get("patch"), dict):
            scores.append({"resolved": bool(payload["patch"].get("resolved")),
                           "kind": record["kind"]})
    _print({
        "records": len(records),
        "chain": chain,
        "aggregate": aggregate_scores(scores, group_by="kind"),
        "calibration": calibration(scores),
        "kinds": sorted({record["kind"] for record in records}),
    })
    return 0 if chain["valid"] else 1


def _cmd_providers(args) -> int:
    if args.prompt:
        provider = get_provider(args.provider)
        _print(provider.generate(args.prompt))
    else:
        _print({"providers_configured": available_providers()})
    return 0


class _Handler(BaseHTTPRequestHandler):
    server_version = "RepoProof"

    def log_message(self, *_args) -> None:  # keep test and demo output clean
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 http handler naming
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "repoproof"})
        elif self.path == "/cases":
            self._send(200, {"cases": [
                {key: case[key] for key in ("id", "language", "title", "labels")}
                for case in datasets.get_cases()]})
        elif self.path == "/datasets":
            self._send(200, {"datasets": datasets.list_datasets()})
        elif self.path == "/demo":
            self._send(200, run_demo())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 http handler naming
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            self._send(413, {"error": "request body too large"})
            return
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "request body must be json"})
            return
        try:
            if self.path == "/evaluate":
                case = datasets.get_case(str(payload.get("case_id", "")))
                result = evaluate_case(case, payload.get("patch"), reruns=0)
                self._send(200, {"case_id": case["id"],
                                 "resolved": result["resolved"],
                                 "status": result["status"],
                                 "checks": result["checks"]})
            elif self.path == "/patch/stats":
                self._send(200, patch_stats(str(payload.get("patch", ""))))
            elif self.path == "/trace":
                self._send(200, score_trace(payload.get("trace", payload)))
            elif self.path == "/video":
                self._send(200, score_video_annotations(
                    payload["reference"], payload["candidate"],
                    float(payload["duration"])))
            elif self.path == "/sql/validate":
                self._send(200, validate_sql(str(payload.get("sql", "")),
                                             payload.get("allowed_tables")))
            elif self.path == "/sql/compare":
                case = datasets.get_sql_cases()[0]
                with tempfile.TemporaryDirectory(prefix="repoproofsql") as tmp:
                    db = datasets.create_sql_db(case, Path(tmp) / "demo.db")
                    self._send(200, compare_sql(
                        db, str(payload.get("candidate_sql", "")),
                        str(payload.get("expected_sql", case["expected_sql"])),
                        allowed_tables=case["allowed_tables"]))
            else:
                self._send(404, {"error": "not found"})
        except KeyError as exc:
            self._send(404, {"error": str(exc)})
        except (PatchError, RunnerError, SqlError, VideoQaError, ValueError) as exc:
            self._send(400, {"error": str(exc)})


def make_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create the HTTP API server without starting it."""
    return ThreadingHTTPServer((host, port), _Handler)


def _cmd_serve(args) -> int:
    server = make_server(args.host, args.port)
    print(f"RepoProof api listening on http://{args.host}:{args.port}",
          file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="repoproof",
                                     description="RepoProof evaluation toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the full synthetic demo")
    demo.add_argument("--store", help="sqlite store path for the demo record")
    demo.set_defaults(func=_cmd_demo)

    evaluate = sub.add_parser("evaluate", help="evaluate a patch on a case")
    evaluate.add_argument("--case", default="python_clamp_bounds")
    evaluate.add_argument("--patch-file", help="unified diff file; default is the gold patch")
    evaluate.add_argument("--timeout", type=float, default=30.0)
    evaluate.add_argument("--reruns", type=int, default=1)
    evaluate.add_argument("--store")
    evaluate.set_defaults(func=_cmd_evaluate)

    trace = sub.add_parser("trace", help="score an agent trace json file or the demo trace")
    trace.add_argument("--file")
    trace.set_defaults(func=_cmd_trace)

    video = sub.add_parser("video", help="score video annotations json or the demo case")
    video.add_argument("--file")
    video.set_defaults(func=_cmd_video)

    sql = sub.add_parser("sql", help="compare candidate sql or run the demo comparison")
    sql.add_argument("--db")
    sql.add_argument("--candidate")
    sql.add_argument("--expected")
    sql.add_argument("--ordered", action="store_true")
    sql.set_defaults(func=_cmd_sql)

    report = sub.add_parser("report", help="summarise a hash chained store")
    report.add_argument("--store", required=True)
    report.add_argument("--limit", type=int, default=1000)
    report.set_defaults(func=_cmd_report)

    providers = sub.add_parser("providers", help="show configured providers or run a prompt")
    providers.add_argument("--provider", default="gemini", choices=["gemini", "groq"])
    providers.add_argument("--prompt")
    providers.set_defaults(func=_cmd_providers)

    serve = sub.add_parser("serve", help="serve the localhost http api")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PatchError, RunnerError, SqlError, VideoQaError,
            ProviderError, KeyError, FileNotFoundError, json.JSONDecodeError) as exc:
        _print({"error": str(exc)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
