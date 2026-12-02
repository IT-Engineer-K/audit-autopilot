"""Command-line interface for audit-autopilot."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import Any, Sequence

from audit_autopilot.adapters import AuditAdapter, MockAuditAdapter, SubprocessJsonAdapter
from audit_autopilot.pipeline import (
    export_ground_truth,
    generate_tests_from_candidate_labels,
    run_audit_pipeline,
)
from audit_autopilot.promote import promote_candidates


def _format_table(rows: Sequence[tuple[str, Any]]) -> str:
    if not rows:
        return ""
    key_width = max(len(k) for k, _ in rows)
    lines = [f"{'Metric'.ljust(key_width)} | Value", f"{'-' * key_width}-+------"]
    for key, val in rows:
        if isinstance(val, (dict, list)):
            formatted = json.dumps(val, ensure_ascii=False, sort_keys=True)
        else:
            formatted = str(val)
        lines.append(f"{key.ljust(key_width)} | {formatted}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-autopilot",
        description="Automated audit batching, isolated label management, and anonymized test generation.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run an isolated audit batch.")
    run_parser.add_argument("--pool", required=True, type=Path, help="Path to candidate pool JSON/JSONL.")
    run_parser.add_argument(
        "--candidate-labels",
        default=Path("candidate_labels.json"),
        type=Path,
        help="Path to isolated candidate_labels.json (default: candidate_labels.json).",
    )
    run_parser.add_argument(
        "--production-labels",
        default=None,
        type=Path,
        help="Optional read-only path to production_labels.json for deduplication.",
    )
    run_parser.add_argument(
        "--max-per-bucket",
        default=5,
        type=int,
        help="Maximum unaudited single-blocker records selected per reason bucket (default: 5).",
    )
    run_parser.add_argument(
        "--adapter",
        choices=("mock", "subprocess"),
        default="mock",
        help="Audit adapter to execute (default: mock).",
    )
    run_parser.add_argument(
        "--adapter-cmd",
        default=None,
        help="Command string for --adapter subprocess.",
    )
    run_parser.add_argument(
        "--adapter-timeout",
        default=30.0,
        type=float,
        help="Timeout in seconds for subprocess adapter calls (default: 30.0).",
    )
    run_parser.add_argument(
        "--tests-dir",
        default=None,
        type=Path,
        help="Optional output directory for anonymized regression test scaffolds.",
    )
    run_parser.add_argument(
        "--min-cluster-size",
        default=3,
        type=int,
        help="Minimum same-root-cause cluster size to generate a test scaffold (default: 3).",
    )
    run_parser.add_argument(
        "--evaluator",
        default=None,
        help="Optional 'module.path:func' evaluator hook embedded into generated regression tests.",
    )
    run_parser.add_argument(
        "--summary-out",
        default=None,
        type=Path,
        help="Optional path to write summary JSON.",
    )
    run_parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )

    promote_parser = subparsers.add_parser(
        "promote",
        help="Preview diff (--dry-run default) or promote candidate labels with --approve.",
    )
    promote_parser.add_argument(
        "--candidate-labels",
        required=True,
        type=Path,
        help="Path to candidate_labels.json.",
    )
    promote_parser.add_argument(
        "--production-labels",
        required=True,
        type=Path,
        help="Path to target production_labels.json.",
    )
    promote_parser.add_argument(
        "--record-id",
        action="append",
        default=None,
        help="Specific record_id to promote (repeatable). Promotes all if omitted.",
    )
    promote_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show promotion diff without writing (default when --approve is omitted).",
    )
    promote_parser.add_argument(
        "--approve",
        action="store_true",
        help="Explicitly approve merging selected candidates into target labels file.",
    )
    promote_parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )

    gen_parser = subparsers.add_parser(
        "generate-tests",
        help="Generate anonymized unittest scaffolds from candidate_labels.json.",
    )
    gen_parser.add_argument(
        "--candidate-labels",
        required=True,
        type=Path,
        help="Path to candidate_labels.json.",
    )
    gen_parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Directory where anonymized regression tests will be written.",
    )
    gen_parser.add_argument(
        "--pool",
        default=None,
        type=Path,
        help="Optional candidate pool JSON/JSONL to include anonymized raw_text context.",
    )
    gen_parser.add_argument(
        "--min-cluster-size",
        default=3,
        type=int,
        help="Minimum cluster size per root_cause_category (default: 3).",
    )
    gen_parser.add_argument(
        "--evaluator",
        default=None,
        help="Optional 'module.path:func' evaluator hook embedded into generated tests.",
    )
    gen_parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )

    exp_parser = subparsers.add_parser(
        "export-ground-truth",
        help="Export labels to rule-what-if --ground-truth compatible JSON/JSONL.",
    )
    exp_parser.add_argument("--labels", required=True, type=Path, help="Input labels JSON/JSONL.")
    exp_parser.add_argument("--output", required=True, type=Path, help="Output ground-truth JSON/JSONL.")
    exp_parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `audit-autopilot` console script."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "run":
            adapter: AuditAdapter
            if args.adapter == "mock":
                adapter = MockAuditAdapter()
            else:
                if not args.adapter_cmd:
                    parser.error("--adapter-cmd is required when --adapter subprocess is selected.")
                adapter = SubprocessJsonAdapter(
                    shlex.split(args.adapter_cmd),
                    timeout_seconds=args.adapter_timeout,
                )

            summary = run_audit_pipeline(
                pool_path=args.pool,
                candidate_labels_path=args.candidate_labels,
                adapter=adapter,
                production_labels_path=args.production_labels,
                max_per_bucket=args.max_per_bucket,
                tests_output_dir=args.tests_dir,
                min_cluster_size=args.min_cluster_size,
                summary_output_path=args.summary_out,
                evaluator_spec=args.evaluator,
            )
            payload = summary.to_dict()
            if args.format == "json":
                print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
            else:
                rows = [
                    ("selected_count", summary.selected_count),
                    ("audited_count", summary.audited_count),
                    ("rejected_count", summary.rejected_count),
                    ("by_root_cause", summary.by_root_cause),
                    ("pending_promotion_count", summary.pending_promotion_count),
                    ("generated_test_files", summary.generated_test_files),
                    ("missing_evidence_by_bucket", summary.missing_evidence_by_bucket),
                ]
                print(_format_table(rows))
            return 0

        if args.command == "promote":
            if args.dry_run and args.approve:
                parser.error("Cannot specify both --dry-run and --approve.")
            diff = promote_candidates(
                candidate_labels_path=args.candidate_labels,
                target_labels_path=args.production_labels,
                record_ids=args.record_id,
                approve=bool(args.approve),
            )
            if diff.missing_record_ids:
                print(
                    f"Warning: requested record_id(s) not found in candidate labels: {diff.missing_record_ids}",
                    file=sys.stderr,
                )
            payload = diff.to_dict()
            if args.format == "json":
                print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
            else:
                added_ids = [
                    str(e.get("record_id") or e.get("id") or "")
                    for e in diff.added
                ]
                updated_ids = [str(item.get("record_id") or "") for item in diff.updated]
                rows = [
                    ("applied", diff.applied),
                    ("added_count", len(diff.added)),
                    ("added_ids", added_ids),
                    ("updated_count", len(diff.updated)),
                    ("updated_ids", updated_ids),
                    ("unchanged_count", len(diff.unchanged)),
                    ("unchanged_ids", diff.unchanged),
                    ("missing_record_ids", diff.missing_record_ids),
                    ("candidate_path", diff.candidate_path),
                    ("target_path", diff.target_path),
                ]
                print(_format_table(rows))
            return 0

        if args.command == "generate-tests":
            generated = generate_tests_from_candidate_labels(
                candidate_labels_path=args.candidate_labels,
                output_dir=args.output_dir,
                pool_path=args.pool,
                min_cluster_size=args.min_cluster_size,
                evaluator_spec=args.evaluator,
            )
            payload = {
                "generated_count": len(generated),
                "generated_test_files": generated,
            }
            if args.format == "json":
                print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
            else:
                rows = [
                    ("generated_count", len(generated)),
                    ("generated_test_files", generated),
                ]
                print(_format_table(rows))
            return 0

        if args.command == "export-ground-truth":
            count = export_ground_truth(args.labels, args.output)
            payload = {"exported_count": count, "output": str(args.output)}
            if args.format == "json":
                print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
            else:
                print(_format_table([("exported_count", count), ("output", str(args.output))]))
            return 0
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
