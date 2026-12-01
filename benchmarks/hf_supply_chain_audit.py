"""
Empirical Static Supply-Chain Audit of 250 Real Public HuggingFace Repositories.

Sampling Policy (documented & deterministic):
1. Query HfApi.list_models(sort="downloads") for top public non-gated models.
2. Partition into 3 strata (total = 250 repos):
   - trust_remote_code_py (n=90): repos containing custom .py files
   - legacy_pickle_weights (n=90): non-custom-py repos with .bin/.pt/.pth/.pkl/.pickle/.ckpt
   - safetensors_control (n=70): repos with .safetensors only (no .py, no pickle/bin weights)
3. Selectively fetch only lightweight metadata, .py, configs, requirements, and <=15 MB pickles;
   skip multi-GB tensor blobs transparently via HuggingFaceIngestor size caps.
4. Resumable via JSONL checkpoint; saves redacted CSV, Parquet, and summary JSON.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import pandas as pd
from huggingface_hub import HfApi

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from phase_1.core.orchestrator import ScanOrchestrator
from phase_1.ingestion.huggingface_ingestor import HuggingFaceIngestor
from risk.scorer import compute_model_risk, score_finding

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("hf_audit")

RESULTS_DIR = Path(_ROOT) / "benchmarks" / "results"
CHECKPOINT_PATH = RESULTS_DIR / "hf_250_audit_checkpoint.jsonl"
CANDIDATES_PATH = RESULTS_DIR / "hf_250_candidates.json"
CSV_PATH = RESULTS_DIR / "hf_250_audit.csv"
PARQUET_PATH = RESULTS_DIR / "hf_250_audit.parquet"
SUMMARY_PATH = RESULTS_DIR / "hf_250_summary.json"

PICKLE_WEIGHT_EXTS = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt")

STRATUM_TARGETS = {
    "trust_remote_code_py": 90,
    "legacy_pickle_weights": 90,
    "safetensors_control": 70,
}


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + z * z / total
    center = (p + z * z / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def classify_repo_stratum(filenames: list[str]) -> str | None:
    """Classify a repository into one of the three sampling strata."""
    lower = [f.lower() for f in filenames]
    has_py = any(f.endswith(".py") for f in lower)
    has_pickle_or_bin = any(f.endswith(PICKLE_WEIGHT_EXTS) for f in lower)
    has_safetensors = any(f.endswith(".safetensors") for f in lower)

    if has_py:
        return "trust_remote_code_py"
    if has_pickle_or_bin:
        return "legacy_pickle_weights"
    if has_safetensors:
        return "safetensors_control"
    return None


def build_candidate_pool(api: HfApi, force_refresh: bool = False) -> list[dict[str, Any]]:
    """Collect ordered candidate repos across all three strata."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    if CANDIDATES_PATH.exists() and not force_refresh:
        with open(CANDIDATES_PATH, encoding="utf-8") as f:
            cached = json.load(f)
        if len(cached) >= 250:
            return cached

    logger.info("Querying HuggingFace Hub top-downloaded public models...")
    buckets: dict[str, list[dict[str, Any]]] = {k: [] for k in STRATUM_TARGETS}
    seen_ids: set[str] = set()

    # Fetch up to 2500 top models by downloads; stop early once each bucket has 1.6x buffer
    for model in api.list_models(
        sort="downloads",
        limit=2500,
        expand=["siblings", "downloads", "tags", "gated", "private"],
    ):
        if getattr(model, "private", False) or getattr(model, "gated", False):
            continue
        if model.id in seen_ids:
            continue
        siblings = getattr(model, "siblings", None) or []
        filenames = [s.rfilename for s in siblings if getattr(s, "rfilename", None)]
        if not filenames:
            continue

        stratum = classify_repo_stratum(filenames)
        if not stratum:
            continue

        # Keep extra buffer per stratum in case a repo fails/is gated at download time
        cap = int(STRATUM_TARGETS[stratum] * 1.6)
        if len(buckets[stratum]) < cap:
            seen_ids.add(model.id)
            buckets[stratum].append(
                {
                    "repo_id": model.id,
                    "stratum": stratum,
                    "downloads": int(getattr(model, "downloads", 0) or 0),
                    "tags": list(getattr(model, "tags", []) or [])[:15],
                }
            )

        if all(len(buckets[k]) >= int(STRATUM_TARGETS[k] * 1.5) for k in STRATUM_TARGETS):
            break

    candidates: list[dict[str, Any]] = []
    for k in ("trust_remote_code_py", "legacy_pickle_weights", "safetensors_control"):
        logger.info("Candidate pool stratum %s: %d repos", k, len(buckets[k]))
        candidates.extend(buckets[k])

    with open(CANDIDATES_PATH, "w", encoding="utf-8") as f:
        json.dump(candidates, f, indent=2)
    return candidates


def audit_single_repo(
    candidate: dict[str, Any],
    max_text_bytes: int = 1 * 1024 * 1024,
    max_pickle_bytes: int = 15 * 1024 * 1024,
) -> dict[str, Any]:
    """Run read-only static scanners on one HuggingFace repo with backoff on rate limits."""
    repo_id = candidate["repo_id"]
    ingestor = HuggingFaceIngestor(
        max_text_bytes=max_text_bytes,
        max_pickle_bytes=max_pickle_bytes,
    )
    orchestrator = ScanOrchestrator()

    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            time.sleep(0.05)
            manifest = ingestor.build_manifest(repo_id)
            findings, _profile = orchestrator.run_scan(manifest)
            scored = [{"finding": f, "score": score_finding(f)} for f in findings]
            risk = compute_model_risk(scored)

            rule_ids = [f.get("rule_id", "") for f in findings]
            has_unsafe_pickle_format = any(r in ("LLMSEC-ART-001", "LLMSEC-ART-003") for r in rule_ids)
            has_unsafe_pickle_opcode = "LLMSEC-ART-002" in rule_ids
            has_ast_sink = any(r.startswith("LLMSEC-AST-") for r in rule_ids)
            has_ast_critical = any(r in ("LLMSEC-AST-001", "LLMSEC-AST-003") for r in rule_ids)
            has_osv_cve = "LLMSEC-DEP-002" in rule_ids
            has_unpinned_dep = "LLMSEC-DEP-001" in rule_ids
            has_secret_hit = any(r.startswith("LLMSEC-SEC-") for r in rule_ids)
            has_critical_finding = any(f.get("severity") == "CRITICAL" for f in findings)

            # Collect strictly redacted rule/CVE metadata (no raw secret values)
            cves = sorted({f["cve_id"] for f in findings if f.get("cve_id")})
            secret_rules = sorted({f["rule_id"] for f in findings if str(f.get("rule_id", "")).startswith("LLMSEC-SEC-")})
            ast_rules = sorted({f["rule_id"] for f in findings if str(f.get("rule_id", "")).startswith("LLMSEC-AST-")})

            return {
                "repo_id": repo_id,
                "stratum": candidate["stratum"],
                "downloads": candidate["downloads"],
                "status": "ok",
                "error": "",
                "total_files": len(manifest.files),
                "python_file_count": len(manifest.python_files),
                "skipped_oversized_count": len(manifest.skipped_files),
                "has_requirements": bool(manifest.requirements_lines),
                "has_model_card": manifest.model_card_text is not None,
                "has_unsafe_pickle_format": has_unsafe_pickle_format,
                "has_unsafe_pickle_opcode": has_unsafe_pickle_opcode,
                "has_ast_sink": has_ast_sink,
                "has_ast_critical": has_ast_critical,
                "has_osv_cve": has_osv_cve,
                "has_unpinned_dep": has_unpinned_dep,
                "has_secret_hit": has_secret_hit,
                "has_critical_finding": has_critical_finding,
                "total_findings": len(findings),
                "risk_score": risk["score"],
                "risk_verdict": risk["verdict"],
                "cve_count": len(cves),
                "cve_ids": ";".join(cves[:20]),
                "ast_rules": ";".join(ast_rules),
                "secret_rules": ";".join(secret_rules),
            }
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            if "429" in msg or "rate" in msg or "timeout" in msg:
                time.sleep(2.0 * (attempt + 1))
                continue
            break

    return {
        "repo_id": repo_id,
        "stratum": candidate["stratum"],
        "downloads": candidate["downloads"],
        "status": "error",
        "error": f"{type(last_exc).__name__}: {str(last_exc)[:180]}",
    }


def load_checkpoint() -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    if not CHECKPOINT_PATH.exists():
        return records
    with open(CHECKPOINT_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            records[row["repo_id"]] = row
    return records


def summarize_audit(df: pd.DataFrame) -> dict[str, Any]:
    """Compute empirical prevalence rates with Wilson 95% CIs."""
    n = len(df)
    metrics = {}
    bool_cols = [
        ("unsafe_pickle_format", "has_unsafe_pickle_format"),
        ("unsafe_pickle_opcode_cwe502", "has_unsafe_pickle_opcode"),
        ("ast_risky_sink_cwe829", "has_ast_sink"),
        ("ast_critical_sink", "has_ast_critical"),
        ("osv_known_cve_cwe937", "has_osv_cve"),
        ("unpinned_dependency", "has_unpinned_dep"),
        ("redacted_secret_hit_cwe312", "has_secret_hit"),
        ("any_critical_finding", "has_critical_finding"),
    ]
    for label, col in bool_cols:
        cnt = int(df[col].sum()) if n else 0
        lo, hi = wilson_ci(cnt, n)
        metrics[label] = {
            "count": cnt,
            "total": n,
            "rate": round(cnt / n, 4) if n else 0.0,
            "wilson_95_ci": [lo, hi],
        }

    by_stratum = {}
    for stratum, grp in df.groupby("stratum"):
        sn = len(grp)
        clean_ctrl = int(
            (
                ~grp["has_unsafe_pickle_format"]
                & ~grp["has_ast_sink"]
                & ~grp["has_osv_cve"]
                & ~grp["has_secret_hit"]
            ).sum()
        )
        by_stratum[stratum] = {
            "n": sn,
            "unsafe_pickle_format_pct": round(100.0 * grp["has_unsafe_pickle_format"].mean(), 2),
            "unsafe_pickle_opcode_pct": round(100.0 * grp["has_unsafe_pickle_opcode"].mean(), 2),
            "ast_sink_pct": round(100.0 * grp["has_ast_sink"].mean(), 2),
            "osv_cve_pct": round(100.0 * grp["has_osv_cve"].mean(), 2),
            "secret_hit_pct": round(100.0 * grp["has_secret_hit"].mean(), 2),
            "clean_no_supply_chain_hits_pct": round(100.0 * clean_ctrl / sn, 2) if sn else 0.0,
        }

    return {
        "total_repos_audited": n,
        "skipped_oversized_total": int(df["skipped_oversized_count"].sum()) if n else 0,
        "overall_prevalence": metrics,
        "by_stratum": by_stratum,
    }


def run_audit(max_workers: int = 4, refresh_candidates: bool = False) -> dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    api = HfApi()
    candidates = build_candidate_pool(api, force_refresh=refresh_candidates)
    existing = load_checkpoint()

    by_stratum_candidates: dict[str, list[dict[str, Any]]] = {k: [] for k in STRATUM_TARGETS}
    for c in candidates:
        by_stratum_candidates[c["stratum"]].append(c)

    completed_ok: dict[str, dict[str, Any]] = {
        rid: row for rid, row in existing.items() if row.get("status") == "ok"
    }
    errored_ids: set[str] = {
        rid for rid, row in existing.items() if row.get("status") == "error"
    }

    for stratum, target_n in STRATUM_TARGETS.items():
        have_ok = [r for r in completed_ok.values() if r["stratum"] == stratum]
        needed = target_n - len(have_ok)
        if needed <= 0:
            logger.info("Stratum %s already complete (%d/%d).", stratum, len(have_ok), target_n)
            continue

        todo = [
            c
            for c in by_stratum_candidates[stratum]
            if c["repo_id"] not in completed_ok and c["repo_id"] not in errored_ids
        ]
        logger.info("Stratum %s: have %d, need %d more (pool=%d).", stratum, len(have_ok), needed, len(todo))

        idx = 0
        with open(CHECKPOINT_PATH, "a", encoding="utf-8") as ckpt_f:
            while len(have_ok) < target_n and idx < len(todo):
                batch_size = min(max_workers * 2, target_n - len(have_ok), len(todo) - idx)
                batch = todo[idx : idx + batch_size]
                idx += batch_size

                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futures = {pool.submit(audit_single_repo, cand): cand for cand in batch}
                    for fut in as_completed(futures):
                        row = fut.result()
                        ckpt_f.write(json.dumps(row) + "\n")
                        ckpt_f.flush()
                        if row["status"] == "ok":
                            completed_ok[row["repo_id"]] = row
                            have_ok.append(row)
                        else:
                            errored_ids.add(row["repo_id"])

                total_done = sum(
                    min(target, sum(1 for r in completed_ok.values() if r["stratum"] == st))
                    for st, target in STRATUM_TARGETS.items()
                )
                logger.info("Progress: %d / 250 ok repos audited", total_done)

    # Keep exact 90 + 90 + 70 = 250 rows in deterministic order
    final_rows: list[dict[str, Any]] = []
    for stratum, target_n in STRATUM_TARGETS.items():
        stratum_rows = [
            completed_ok[c["repo_id"]]
            for c in by_stratum_candidates[stratum]
            if c["repo_id"] in completed_ok
        ][:target_n]
        final_rows.extend(stratum_rows)

    df = pd.DataFrame(final_rows)
    df.to_csv(CSV_PATH, index=False)
    df.to_parquet(PARQUET_PATH, index=False)

    summary = summarize_audit(df)
    with open(SUMMARY_PATH, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    logger.info("Saved %d rows to %s and %s", len(df), CSV_PATH, PARQUET_PATH)
    print(json.dumps(summary, indent=2))
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 250-repo HuggingFace static supply-chain audit")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--refresh-candidates", action="store_true")
    args = parser.parse_args()
    run_audit(max_workers=args.workers, refresh_candidates=args.refresh_candidates)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
