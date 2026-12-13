"""Command-line interface for llm-sec."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from core.engine import run_full_assessment
from risk.sarif_export import generate_sarif

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

__version__ = "0.2.1"


def _format_table(report: dict[str, Any]) -> str:
    risk = report.get("risk", {})
    findings = report.get("all_findings", [])
    skipped = report.get("skipped_files", [])
    lines = [
        f"llm-sec scan: {report.get('model_id')} ({report.get('source_type')})",
        f"Verdict: {risk.get('verdict', 'UNKNOWN')} | Risk Score: {risk.get('score', 0.0)}/10 | "
        f"Findings: {len(findings)} | Skipped files: {len(skipped)}",
        "-" * 96,
        f"{'SEVERITY':<10} {'RULE_ID':<16} {'LOCATION':<30} ISSUE",
        "-" * 96,
    ]
    if not findings:
        lines.append("(No findings detected)")
    else:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        for f in sorted(findings, key=lambda x: order.get(str(x.get("severity", "INFO")), 5)):
            loc = str(f.get("file", "unknown"))
            if f.get("line"):
                loc = f"{loc}:{f['line']}"
            lines.append(
                f"{str(f.get('severity', 'INFO')):<10} "
                f"{str(f.get('rule_id', '')):<16} "
                f"{loc[:29]:<30} "
                f"{str(f.get('issue', ''))}"
            )
    return "\n".join(lines)


def _format_markdown(report: dict[str, Any]) -> str:
    risk = report.get("risk", {})
    findings = report.get("all_findings", [])
    lines = [
        f"## llm-sec Report: `{report.get('model_id')}`",
        "",
        f"- **Source:** `{report.get('source_type')}`",
        f"- **Verdict:** `{risk.get('verdict', 'UNKNOWN')}`",
        f"- **Risk Score:** `{risk.get('score', 0.0)} / 10`",
        f"- **Findings:** `{len(findings)}` (Skipped oversized/weights: `{len(report.get('skipped_files', []))}`)",
        "",
    ]
    if findings:
        lines.extend(
            [
                "| Severity | Rule ID | Location | Issue |",
                "|---|---|---|---|",
            ]
        )
        for f in findings:
            loc = str(f.get("file", "unknown"))
            if f.get("line"):
                loc = f"{loc}:{f['line']}"
            issue = str(f.get("issue", "")).replace("|", "\\|")
            lines.append(f"| {f.get('severity')} | `{f.get('rule_id')}` | `{loc}` | {issue} |")
    else:
        lines.append("_No security findings detected._")
    return "\n".join(lines)


def _render_output(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, default=str)
    if fmt == "sarif":
        return json.dumps(generate_sarif(report), indent=2)
    if fmt == "markdown":
        return _format_markdown(report)
    return _format_table(report)


def _exceeds_fail_threshold(findings: list[dict[str, Any]], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_RANK[fail_on.upper()]
    return any(
        SEVERITY_RANK.get(str(f.get("severity", "INFO")).upper(), 0) >= threshold
        for f in findings
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    max_pickle_bytes = max(1024, int(args.max_file_mb * 1024 * 1024))
    max_text_bytes = max(1024, int(min(args.max_file_mb, 2.0) * 1024 * 1024))

    report = run_full_assessment(
        model_id=args.target,
        run_attacks=False,
        max_text_bytes=max_text_bytes,
        max_pickle_bytes=max_pickle_bytes,
        max_text_downloads=args.max_files,
        max_pickle_downloads=max(1, min(args.max_files, 10)),
    )

    rendered = _render_output(report, args.format)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        risk = report.get("risk", {})
        print(
            f"llm-sec: wrote {args.format} report to {out_path} "
            f"(verdict={risk.get('verdict')}, findings={len(report.get('all_findings', []))})"
        )
    else:
        print(rendered)

    if report.get("scan_status", "completed") != "completed" or report.get("risk", {}).get("verdict") in (
        "ERROR",
        "INCOMPLETE",
    ):
        err_msg = report.get("scan_error") or report.get("risk", {}).get("reason") or "Scan failed or incomplete."
        print(f"llm-sec error: {err_msg}", file=sys.stderr)
        return 2

    if _exceeds_fail_threshold(report.get("all_findings", []), args.fail_on):
        return 1
    return 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    from benchmarks.prompt_injection_eval import evaluate_text_prompt_injection

    try:
        summary = evaluate_text_prompt_injection(model_name=args.model, repeats=args.repeats)
    except Exception as exc:
        print(f"llm-sec redteam error: {exc}", file=sys.stderr)
        return 1

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"llm-sec: wrote redteam summary to {out_path}")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    try:
        import streamlit  # noqa: F401
    except ImportError:
        print(
            'llm-sec ui requires optional UI dependencies. Install with: pip install "llm-supply-sec[ui]"',
            file=sys.stderr,
        )
        return 1

    ui_path = Path(__file__).resolve().parent.parent / "ui" / "app.py"
    if not ui_path.exists():
        print(f"UI entrypoint not found: {ui_path}", file=sys.stderr)
        return 1
    cmd = [sys.executable, "-m", "streamlit", "run", str(ui_path)]
    if args.port:
        cmd.extend(["--server.port", str(args.port)])
    return subprocess.run(cmd, check=False).returncode


def build_parser() -> argparse.ArgumentParser:
    root_epilog = (
        "Examples:\n"
        "  llm-sec scan Qwen/Qwen2.5-0.5B-Instruct --format table --fail-on HIGH\n"
        "  llm-sec scan ./model_dir --format sarif --out results.sarif --fail-on HIGH\n"
        "  llm-sec redteam --model llama3.2:latest --repeats 2\n"
        "  llm-sec ui --port 8501\n\n"
        "Docs: https://github.com/Chiranth-D-Nandi/LLM-red-teaming-supply-chain/tree/main/docs"
    )
    parser = argparse.ArgumentParser(
        prog="llm-sec",
        description="llm-sec — Local AI Model Supply-Chain & Text Red-Teaming Auditor",
        epilog=root_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"llm-sec {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser(
        "scan",
        help="Run static supply-chain analysis on a local path or HuggingFace repo ID",
        epilog=(
            "Examples:\n"
            "  llm-sec scan ./path/to/model --format sarif --out llm-sec-results.sarif\n"
            "  llm-sec scan Qwen/Qwen2.5-0.5B-Instruct --format markdown --fail-on CRITICAL"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_p.add_argument("target", help="Local directory/file path or HuggingFace repo_id")
    scan_p.add_argument(
        "--format",
        choices=["table", "json", "sarif", "markdown"],
        default="table",
        help="Output format (default: table)",
    )
    scan_p.add_argument("--out", default=None, help="Write formatted report to file path")
    scan_p.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity",
    )
    scan_p.add_argument(
        "--max-file-mb",
        type=float,
        default=25.0,
        help="Maximum binary/pickle file size in MB to fetch (default: 25.0)",
    )
    scan_p.add_argument(
        "--max-files",
        type=int,
        default=40,
        help="Maximum text/script files per repo to fetch (default: 40)",
    )
    scan_p.set_defaults(func=_cmd_scan)

    rt_p = sub.add_parser(
        "redteam",
        help="Run the 5-tier text prompt-injection + benign FPR suite against local Ollama",
    )
    rt_p.add_argument(
        "--model",
        default=os.environ.get("LLMSEC_OLLAMA_MODEL")
        or os.environ.get("GROWLER_OLLAMA_MODEL")
        or "llama3.2:latest",
        help="Ollama model name (default: LLMSEC_OLLAMA_MODEL or llama3.2:latest)",
    )
    rt_p.add_argument("--repeats", type=int, default=2, help="Repeats per attack seed (default: 2)")
    rt_p.add_argument("--out", default=None, help="Optional path to write summary JSON")
    rt_p.set_defaults(func=_cmd_redteam)

    ui_p = sub.add_parser("ui", help="Launch the local Streamlit security dashboard")
    ui_p.add_argument("--port", type=int, default=None, help="Optional Streamlit server port")
    ui_p.set_defaults(func=_cmd_ui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
