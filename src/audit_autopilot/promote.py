"""Controlled promotion of isolated candidate labels into a target labels file."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from audit_autopilot.models import PromotionDiff
from audit_autopilot.pipeline import atomic_write_json, load_label_entries


def _index_by_record_id(entries: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for entry in entries:
        rec_id = str(entry.get("record_id") or entry.get("id") or "").strip()
        if rec_id:
            indexed[rec_id] = dict(entry)
    return indexed


def compute_promotion_diff(
    candidate_labels_path: Path,
    target_labels_path: Path,
    record_ids: Sequence[str] | None = None,
) -> PromotionDiff:
    """Compute a dry-run diff between candidate labels and target production labels."""
    candidates = _index_by_record_id(load_label_entries(candidate_labels_path))
    targets = _index_by_record_id(load_label_entries(target_labels_path))

    selected_ids = (
        [rid for rid in record_ids if rid in candidates]
        if record_ids is not None
        else sorted(candidates.keys())
    )

    added: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []
    unchanged: list[str] = []

    for rec_id in selected_ids:
        cand_entry = candidates[rec_id]
        if rec_id not in targets:
            added.append(cand_entry)
        elif targets[rec_id] != cand_entry:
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
    )


def promote_candidates(
    candidate_labels_path: Path,
    target_labels_path: Path,
    *,
    record_ids: Sequence[str] | None = None,
    approve: bool = False,
) -> PromotionDiff:
    """Preview or apply promotion from candidate labels into target labels.

    Defaults to dry-run (`approve=False`), leaving target_labels_path untouched.
    When `approve=True`, merges selected candidates into target_labels_path and
    removes promoted entries from candidate_labels_path.
    """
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
        rec_id = str(entry["record_id"])
        targets[rec_id] = entry
        promoted_ids.add(rec_id)
    for item in diff.updated:
        rec_id = str(item["record_id"])
        targets[rec_id] = item["after"]
        promoted_ids.add(rec_id)
    for rec_id in diff.unchanged:
        promoted_ids.add(rec_id)

    merged_targets = [targets[k] for k in sorted(targets.keys())]
    atomic_write_json(target_labels_path, merged_targets)

    remaining_candidates = [
        candidates[k] for k in sorted(candidates.keys()) if k not in promoted_ids
    ]
    atomic_write_json(candidate_labels_path, remaining_candidates)

    return PromotionDiff(
        candidate_path=diff.candidate_path,
        target_path=diff.target_path,
        added=diff.added,
        updated=diff.updated,
        unchanged=diff.unchanged,
        applied=True,
    )
