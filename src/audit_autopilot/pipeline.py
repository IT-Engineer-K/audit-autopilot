"""Batch selection, isolated candidate label storage, and end-to-end audit pipeline."""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence

from audit_autopilot.adapters import AuditAdapter, AuditValidationError, validate_audit_payload
from audit_autopilot.models import AuditResult, CandidateRecord, RejectedAudit, RunSummary
from audit_autopilot.scaffold import generate_regression_test_scaffold


def _entry_record_id(entry: dict[str, Any]) -> str:
    for key in ("record_id", "id", "doc_id", "sample_id"):
        val = entry.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically using a temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, payload: Any) -> None:
    """Write JSON atomically using a temporary file in the same directory."""
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    atomic_write_text(path, serialized)


def atomic_write_jsonl(path: Path, entries: Sequence[dict[str, Any]]) -> None:
    """Write JSONL lines atomically using a temporary file in the same directory."""
    lines = [json.dumps(item, ensure_ascii=False, sort_keys=True) for item in entries]
    content = ("\n".join(lines) + "\n") if lines else ""
    atomic_write_text(path, content)


def _read_jsonl_objects(path: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL in {path}:{line_no}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected JSON object in {path}:{line_no}.")
        items.append(parsed)
    return items


def load_candidate_pool(pool_path: Path) -> list[CandidateRecord]:
    """Load candidate records from a ranker/sampler JSON or JSONL/NDJSON file."""
    if pool_path.suffix.lower() in {".jsonl", ".ndjson"}:
        return [CandidateRecord.from_dict(item) for item in _read_jsonl_objects(pool_path)]

    data = json.loads(pool_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        for key in ("records", "candidates", "items"):
            if isinstance(data.get(key), list):
                raw_items = data[key]
                break
        else:
            raise ValueError(
                "Candidate pool JSON object must contain a list under 'records', 'candidates', or 'items'."
            )
    else:
        raise ValueError("Candidate pool JSON must be a list or an object.")

    return [CandidateRecord.from_dict(item) for item in raw_items]


def load_label_entries(path: Path) -> list[dict[str, Any]]:
    """Load label records from a candidate or production labels JSON/JSONL file (read-only)."""
    if not path.exists():
        return []
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        return _read_jsonl_objects(path)

    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        if isinstance(raw.get("labels"), list):
            return [item for item in raw["labels"] if isinstance(item, dict)]
        if isinstance(raw.get("records"), list):
            return [item for item in raw["records"] if isinstance(item, dict)]
        entries: list[dict[str, Any]] = []
        for key, value in raw.items():
            if isinstance(value, dict):
                entry = dict(value)
                entry.setdefault("record_id", key)
                entries.append(entry)
        return entries
    raise ValueError(f"Unsupported labels JSON format in {path}.")


def load_existing_audited_ids(paths: Sequence[Path]) -> set[str]:
    """Collect already-audited record IDs across one or more label files."""
    existing: set[str] = set()
    for path in paths:
        if path.exists():
            for entry in load_label_entries(path):
                rec_id = _entry_record_id(entry)
                if rec_id:
                    existing.add(rec_id)
    return existing


def validate_candidate_isolation(
    candidate_labels_path: Path,
    production_labels_path: Path | None = None,
) -> None:
    """Enforce strict isolation so candidate runs can never target production labels."""
    resolved_candidate = candidate_labels_path.resolve()
    if resolved_candidate.name == "production_labels.json":
        raise ValueError(
            "Label isolation violation: refusing to write candidate labels to 'production_labels.json'."
        )
    if production_labels_path is not None:
        if resolved_candidate == production_labels_path.resolve():
            raise ValueError(
                "Label isolation violation: candidate_labels_path must differ from production_labels_path."
            )


def select_batch(
    candidates: Sequence[CandidateRecord],
    already_audited_ids: set[str],
    max_per_bucket: int = 5,
) -> tuple[list[CandidateRecord], dict[str, int]]:
    """Select up to `max_per_bucket` unaudited single-blocker records with artifacts per bucket."""
    if max_per_bucket < 0:
        raise ValueError("max_per_bucket must be >= 0.")

    selected: list[CandidateRecord] = []
    per_bucket_counts: Counter[str] = Counter()
    missing_evidence_by_bucket: Counter[str] = Counter()
    seen_ids: set[str] = set()

    for record in candidates:
        if record.record_id in already_audited_ids or record.record_id in seen_ids:
            continue
        if not record.is_single_blocker:
            continue
        if not record.has_artifacts:
            missing_evidence_by_bucket[record.reason_bucket] += 1
            continue
        if per_bucket_counts[record.reason_bucket] >= max_per_bucket:
            continue

        seen_ids.add(record.record_id)
        per_bucket_counts[record.reason_bucket] += 1
        selected.append(record)

    return selected, dict(sorted(missing_evidence_by_bucket.items()))


def save_candidate_labels(
    candidate_labels_path: Path,
    new_results: Sequence[AuditResult],
    production_labels_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Save newly audited results exclusively to the isolated candidate labels file."""
    validate_candidate_isolation(candidate_labels_path, production_labels_path)

    existing_entries = load_label_entries(candidate_labels_path)
    by_id: dict[str, dict[str, Any]] = {}
    for entry in existing_entries:
        rec_id = _entry_record_id(entry)
        if rec_id:
            by_id[rec_id] = entry

    for result in new_results:
        by_id[result.record_id] = result.to_dict()

    merged = [by_id[k] for k in sorted(by_id.keys())]
    if candidate_labels_path.suffix.lower() in {".jsonl", ".ndjson"}:
        atomic_write_jsonl(candidate_labels_path, merged)
    else:
        atomic_write_json(candidate_labels_path, merged)
    return merged


def generate_tests_from_candidate_labels(
    candidate_labels_path: Path,
    output_dir: Path,
    pool_path: Path | None = None,
    min_cluster_size: int = 3,
    evaluator_spec: str | None = None,
) -> list[str]:
    """Generate anonymized unittest scaffolds for all qualifying root-cause clusters."""
    entries = load_label_entries(candidate_labels_path)
    results = [AuditResult.from_dict(entry) for entry in entries]

    raw_records_by_id: dict[str, CandidateRecord] = {}
    if pool_path is not None and pool_path.exists():
        for rec in load_candidate_pool(pool_path):
            raw_records_by_id[rec.record_id] = rec

    grouped: dict[str, list[AuditResult]] = defaultdict(list)
    for res in results:
        grouped[res.root_cause_category].append(res)

    generated_files: list[str] = []
    for root_cause in sorted(grouped.keys()):
        cluster = grouped[root_cause]
        path = generate_regression_test_scaffold(
            root_cause_category=root_cause,
            results=cluster,
            output_dir=output_dir,
            raw_records_by_id=raw_records_by_id,
            min_cluster_size=min_cluster_size,
            evaluator_spec=evaluator_spec,
        )
        if path is not None:
            generated_files.append(str(path))

    return generated_files


def export_ground_truth(labels_path: Path, output_path: Path) -> int:
    """Export audited labels to `rule-what-if --ground-truth` compatible JSON."""
    entries = load_label_entries(labels_path)
    exported: list[dict[str, Any]] = []
    for entry in entries:
        rec_id = _entry_record_id(entry)
        if not rec_id:
            continue
        raw_action = str(entry.get("expected_action") or "").strip().lower()
        action_map = {
            "submit": "AUTO",
            "hold": "HOLD",
            "unsupported": "UNSUPPORTED",
        }
        expected_fields = entry.get("field_values")
        if not isinstance(expected_fields, dict):
            expected_fields = {}
        exported.append(
            {
                "doc_id": rec_id,
                "record_id": rec_id,
                "expected_action": action_map.get(raw_action, raw_action.upper() or "HOLD"),
                "expected": dict(expected_fields),
                "field_values": dict(expected_fields),
                "root_cause_category": str(entry.get("root_cause_category") or ""),
                "sha256": str(entry.get("sha256") or ""),
            }
        )
    if output_path.suffix.lower() in {".jsonl", ".ndjson"}:
        atomic_write_jsonl(output_path, exported)
    else:
        atomic_write_json(output_path, exported)
    return len(exported)


def run_audit_pipeline(
    pool_path: Path,
    candidate_labels_path: Path,
    adapter: AuditAdapter,
    *,
    production_labels_path: Path | None = None,
    max_per_bucket: int = 5,
    tests_output_dir: Path | None = None,
    min_cluster_size: int = 3,
    summary_output_path: Path | None = None,
    evaluator_spec: str | None = None,
) -> RunSummary:
    """Execute the full isolated audit pipeline from batch selection to test generation."""
    # Enforce isolation BEFORE loading pools or invoking external adapters.
    validate_candidate_isolation(candidate_labels_path, production_labels_path)

    candidates = load_candidate_pool(pool_path)
    raw_records_by_id = {rec.record_id: rec for rec in candidates}

    existing_label_paths: list[Path] = [candidate_labels_path]
    if production_labels_path is not None:
        existing_label_paths.append(production_labels_path)
    already_audited_ids = load_existing_audited_ids(existing_label_paths)

    selected, missing_evidence_by_bucket = select_batch(
        candidates=candidates,
        already_audited_ids=already_audited_ids,
        max_per_bucket=max_per_bucket,
    )

    audited_results: list[AuditResult] = []
    rejected_audits: list[RejectedAudit] = []

    for record in selected:
        try:
            raw_payload = adapter.audit(record)
            validated = validate_audit_payload(
                raw_payload,
                record,
                adapter_name=getattr(adapter, "name", adapter.__class__.__name__),
            )
            audited_results.append(validated)
        except (AuditValidationError, Exception) as exc:
            rejected_audits.append(
                RejectedAudit(
                    record_id=record.record_id,
                    reason_bucket=record.reason_bucket,
                    error=str(exc),
                )
            )

    all_candidate_entries = save_candidate_labels(
        candidate_labels_path=candidate_labels_path,
        new_results=audited_results,
        production_labels_path=production_labels_path,
    )

    by_root_cause: Counter[str] = Counter()
    for res in audited_results:
        by_root_cause[res.root_cause_category] += 1

    generated_test_files: list[str] = []
    if tests_output_dir is not None:
        grouped_all: dict[str, list[AuditResult]] = defaultdict(list)
        for entry in all_candidate_entries:
            parsed = AuditResult.from_dict(entry)
            grouped_all[parsed.root_cause_category].append(parsed)

        for root_cause in sorted(grouped_all.keys()):
            cluster = grouped_all[root_cause]
            generated_path = generate_regression_test_scaffold(
                root_cause_category=root_cause,
                results=cluster,
                output_dir=tests_output_dir,
                raw_records_by_id=raw_records_by_id,
                min_cluster_size=min_cluster_size,
                evaluator_spec=evaluator_spec,
            )
            if generated_path is not None:
                generated_test_files.append(str(generated_path))

    summary = RunSummary(
        audited_count=len(audited_results),
        rejected_count=len(rejected_audits),
        by_root_cause=dict(sorted(by_root_cause.items())),
        pending_promotion_count=len(all_candidate_entries),
        generated_test_files=generated_test_files,
        missing_evidence_by_bucket=missing_evidence_by_bucket,
        selected_count=len(selected),
        rejected_details=[item.to_dict() for item in rejected_audits],
    )

    if summary_output_path is not None:
        atomic_write_json(summary_output_path, summary.to_dict())

    return summary
