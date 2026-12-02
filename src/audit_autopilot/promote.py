"""Controlled promotion of isolated candidate labels into a target labels file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from audit_autopilot.models import PromotionDiff
from audit_autopilot.pipeline import atomic_write_json, atomic_write_jsonl, load_label_entries

_VOLATILE_AUDIT_KEYS: frozenset[str] = frozenset({"audited_at", "adapter_name"})


def _entry_record_id(entry: dict[str, Any]) -> str:
    for key in ("record_id", "id", "doc_id", "sample_id"):
        val = entry.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _index_by_record_id(entries: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for entry in entries:
        rec_id = _entry_record_id(entry)
        if rec_id:
            normalized = dict(entry)
            normalized.setdefault("record_id", rec_id)
            indexed[rec_id] = normalized
    return indexed


def _semantic_snapshot(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        k: v
        for k, v in entry.items()
        if k not in _VOLATILE_AUDIT_KEYS and k not in {"id", "doc_id", "sample_id"}
    }


def _validate_distinct_paths(candidate_labels_path: Path, target_labels_path: Path) -> None:
    if candidate_labels_path.resolve() == target_labels_path.resolve():
        raise ValueError(
            "Self-promotion is forbidden: candidate_labels_path and target_labels_path must differ."
        )


def _write_entries_preserving_format(path: Path, entries: list[dict[str, Any]]) -> None:
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        atomic_write_jsonl(path, entries)
        return

    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            if isinstance(raw.get("labels"), list):
                updated = dict(raw)
                updated["labels"] = entries
                atomic_write_json(path, updated)
                return
            if isinstance(raw.get("records"), list):
                updated = dict(raw)
                updated["records"] = entries
                atomic_write_json(path, updated)
                return
            mapping = {_entry_record_id(e): e for e in entries if _entry_record_id(e)}
            atomic_write_json(path, mapping)
            return

    atomic_write_json(path, entries)


def compute_promotion_diff(
    candidate_labels_path: Path,
    target_labels_path: Path,
    record_ids: Sequence[str] | None = None,
) -> PromotionDiff:
    """Compute a dry-run diff between candidate labels and target production labels."""
    _validate_distinct_paths(candidate_labels_path, target_labels_path)

    candidates = _index_by_record_id(load_label_entries(candidate_labels_path))
    targets = _index_by_record_id(load_label_entries(target_labels_path))

    if record_ids is not None:
        deduped_ids = list(dict.fromkeys(str(rid).strip() for rid in record_ids if str(rid).strip()))
        selected_ids = [rid for rid in deduped_ids if rid in candidates]
        missing_record_ids = [rid for rid in deduped_ids if rid not in candidates]
    else:
        selected_ids = sorted(candidates.keys())
        missing_record_ids = []

    added: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []
    unchanged: list[str] = []

    for rec_id in selected_ids:
        cand_entry = candidates[rec_id]
        if rec_id not in targets:
            added.append(cand_entry)
        elif _semantic_snapshot(targets[rec_id]) != _semantic_snapshot(cand_entry):
            updated.append(
                {
                    "record_id": rec_id,
                    "before": targets[rec_id],
                    "after": cand_entry,
                }
            )
        else:
            unchanged.append(rec_id)

    return PromotionDiff(
        candidate_path=str(candidate_labels_path),
        target_path=str(target_labels_path),
        added=added,
        updated=updated,
        unchanged=unchanged,
        applied=False,
        missing_record_ids=missing_record_ids,
    )


def promote_candidates(
    candidate_labels_path: Path,
    target_labels_path: Path,
    *,
    record_ids: Sequence[str] | None = None,
    approve: bool = False,
) -> PromotionDiff:
    """Preview or apply promotion from candidate labels into target labels."""
    _validate_distinct_paths(candidate_labels_path, target_labels_path)

    diff = compute_promotion_diff(
        candidate_labels_path=candidate_labels_path,
        target_labels_path=target_labels_path,
        record_ids=record_ids,
    )
    if not approve:
        return diff

    candidates = _index_by_record_id(load_label_entries(candidate_labels_path))
    targets = _index_by_record_id(load_label_entries(target_labels_path))

    promoted_ids: set[str] = set()
    for entry in diff.added:
        rec_id = _entry_record_id(entry)
        targets[rec_id] = entry
        promoted_ids.add(rec_id)
    for item in diff.updated:
        rec_id = _entry_record_id(item["after"]) if "after" in item else str(item["record_id"])
        targets[rec_id] = item["after"]
        promoted_ids.add(rec_id)
    for rec_id in diff.unchanged:
        promoted_ids.add(rec_id)

    merged_targets = [targets[k] for k in sorted(targets.keys())]
    _write_entries_preserving_format(target_labels_path, merged_targets)

    remaining_candidates = [
        candidates[k] for k in sorted(candidates.keys()) if k not in promoted_ids
    ]
    _write_entries_preserving_format(candidate_labels_path, remaining_candidates)

    return PromotionDiff(
        candidate_path=diff.candidate_path,
        target_path=diff.target_path,
        added=diff.added,
        updated=diff.updated,
        unchanged=diff.unchanged,
        applied=True,
        missing_record_ids=diff.missing_record_ids,
    )
