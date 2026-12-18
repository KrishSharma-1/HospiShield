"""CLI entrypoint: python -m app.evaluate (prints & optionally saves Markdown/JSON benchmark report)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from app.evaluation.runner import run_http_evaluation


def format_markdown_report(result: Dict[str, Any]) -> str:
    leg = result["legacy"]
    new = result["new_engine"]
    lines = [
        f"# HospitalShield Evaluation Report (Seed `{result['seed']}`, `{result['num_days']}` Simulated Days)",
        "",
        f"- **Total HTTP API Events Evaluated:** `{new['total_events']}` (`{new['total_attacks']}` ground-truth attacks, `{new['total_benign']}` benign baseline operations)",
        "",
        "## Old Rules vs. New Behavioural Weighted Engine",
        "",
        "| Metric | Legacy Fixed-Rule Baseline | New Behavioural Weighted Engine |",
        "|---|---:|---:|",
        f"| True Positives (TP) | {leg['tp']} | {new['tp']} |",
        f"| False Positives (FP) | {leg['fp']} | {new['fp']} |",
        f"| False Negatives (FN) | {leg['fn']} | {new['fn']} |",
        f"| Precision | {leg['precision']:.4f} | {new['precision']:.4f} |",
        f"| Recall | {leg['recall']:.4f} | {new['recall']:.4f} |",
        f"| F1 Score | {leg['f1']:.4f} | {new['f1']:.4f} |",
        f"| False Positive Rate (FPR) | {leg['fpr']:.4f} | {new['fpr']:.4f} |",
        f"| Alerts / User / Day | {leg['alerts_per_user_per_day']:.3f} | {new['alerts_per_user_per_day']:.3f} |",
        f"| Mean HTTP + Detection Latency | — | {new['mean_detect_ms']:.2f} ms (p95: {new['p95_detect_ms']:.2f} ms) |",
        "",
        "## Per-Detector Breakdown (New Engine)",
        "",
        "| Detector Category | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for cat, stats in new["per_detector"].items():
        lines.append(
            f"| `{cat}` | {stats['tp']} | {stats['fp']} | {stats['fn']} | "
            f"{stats['precision']:.4f} | {stats['recall']:.4f} | {stats['f1']:.4f} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate HospitalShield detection accuracy via HTTP TestClient")
    parser.add_argument("--seed", type=int, default=20260308)
    parser.add_argument("--days", type=int, default=32)
    parser.add_argument("--out-md", type=str, default="")
    parser.add_argument("--out-json", type=str, default="")
    parser.add_argument("--min-precision", type=float, default=0.85)
    parser.add_argument("--min-recall", type=float, default=0.80)
    args = parser.parse_args()

    result = run_http_evaluation(seed=args.seed, num_days=args.days)
    md = format_markdown_report(result)
    print(md)

    if args.out_md:
        Path(args.out_md).write_text(md, encoding="utf-8")
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(result, indent=2), encoding="utf-8")

    new = result["new_engine"]
    if new["precision"] < args.min_precision or new["recall"] < args.min_recall:
        print(
            f"GATE FAILED: precision={new['precision']:.4f} (min {args.min_precision}), "
            f"recall={new['recall']:.4f} (min {args.min_recall})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
