"""Typed data models for audit-autopilot."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ALLOWED_ACTIONS: tuple[str, ...] = ("submit", "hold", "unsupported")


def _first_present(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first non-None value for any key in `keys`, else None."""
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


@dataclass(frozen=True)
class CandidateRecord:
    """Represents a single candidate record from an upstream ranker or sampler pool."""

    record_id: str
    sha256: str
    reason_bucket: str
    blockers: tuple[str, ...] = ()
    artifacts: tuple[str, ...] = ()
    raw_text: str = ""
    extracted_fields: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_single_blocker(self) -> bool:
        """Return True if the record has exactly one blocker."""
        return len(self.blockers) == 1

    @property
    def has_artifacts(self) -> bool:
        """Return True if the record has at least one non-empty artifact reference."""
        return any(bool(a.strip()) for a in self.artifacts)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "record_id": self.record_id,
            "sha256": self.sha256,
            "reason_bucket": self.reason_bucket,
            "blockers": list(self.blockers),
            "artifacts": list(self.artifacts),
            "raw_text": self.raw_text,
            "extracted_fields": dict(self.extracted_fields),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CandidateRecord:
        """Construct a CandidateRecord from flexible ranker/sampler JSON schemas."""
        if not isinstance(data, dict):
            raise ValueError("Candidate record must be a JSON object.")

        raw_record_id = _first_present(data, ("record_id", "id", "doc_id", "sample_id"))
        record_id = str(raw_record_id).strip() if raw_record_id is not None else ""
        if not record_id:
            raise ValueError(
                "Candidate record is missing required 'record_id' (or 'id'/'doc_id'/'sample_id')."
            )

        raw_sha256 = _first_present(data, ("sha256", "content_sha256", "fingerprint"))
        sha256 = str(raw_sha256).strip() if raw_sha256 is not None else ""
        if not sha256:
            raise ValueError(
                f"Candidate record '{record_id}' is missing required 'sha256' (or 'fingerprint')."
            )

        raw_bucket = _first_present(data, ("reason_bucket", "bucket", "reason"))
        reason_bucket = (
            str(raw_bucket).strip() if raw_bucket is not None and str(raw_bucket).strip() else "unspecified"
        )

        raw_blockers = data.get("blockers")
        if isinstance(raw_blockers, list):
            blockers = tuple(str(b).strip() for b in raw_blockers if str(b).strip())
        elif isinstance(raw_blockers, str) and raw_blockers.strip():
            blockers = (raw_blockers.strip(),)
        elif data.get("single_blocker") is True or data.get("blocker_count") == 1:
            blockers = (reason_bucket,)
        else:
            blockers = ()

        artifacts_list: list[str] = []
        raw_artifacts = data.get("artifacts")
        if isinstance(raw_artifacts, list):
            artifacts_list.extend(str(a).strip() for a in raw_artifacts if str(a).strip())
        elif isinstance(raw_artifacts, str) and raw_artifacts.strip():
            artifacts_list.append(raw_artifacts.strip())

        for key in ("artifact_path", "artifact_relpath", "image_path", "layout_path"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                cleaned = val.strip()
                if cleaned not in artifacts_list:
                    artifacts_list.append(cleaned)

        raw_text_val = _first_present(data, ("raw_text", "text"))
        raw_text = str(raw_text_val) if raw_text_val is not None else ""

        raw_fields = _first_present(data, ("extracted_fields", "fields", "field_values"))
        extracted_fields = dict(raw_fields) if isinstance(raw_fields, dict) else {}

        raw_meta = data.get("metadata")
        metadata = dict(raw_meta) if isinstance(raw_meta, dict) else {}

        return cls(
            record_id=record_id,
            sha256=sha256,
            reason_bucket=reason_bucket,
            blockers=blockers,
            artifacts=tuple(artifacts_list),
            raw_text=raw_text,
            extracted_fields=extracted_fields,
            metadata=metadata,
        )


@dataclass(frozen=True)
class AuditResult:
    """Validated audit outcome stored in isolated candidate labels."""

    record_id: str
    sha256: str
    expected_action: str
    root_cause_category: str
    field_values: dict[str, Any]
    evidence: str
    reason_bucket: str = ""
    audited_at: str = ""
    adapter_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "record_id": self.record_id,
            "sha256": self.sha256,
            "expected_action": self.expected_action,
            "root_cause_category": self.root_cause_category,
            "field_values": dict(self.field_values),
            "evidence": self.evidence,
            "reason_bucket": self.reason_bucket,
            "audited_at": self.audited_at,
            "adapter_name": self.adapter_name,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditResult:
        """Deserialize an AuditResult from a dictionary."""
        if not isinstance(data, dict):
            raise ValueError("Audit result must be a JSON object.")
        raw_id = _first_present(data, ("record_id", "id", "doc_id", "sample_id"))
        if raw_id is None or not str(raw_id).strip():
            raise ValueError("Audit result is missing 'record_id'.")
        raw_sha = _first_present(data, ("sha256", "content_sha256", "fingerprint"))
        if raw_sha is None:
            raise ValueError(f"Audit result '{raw_id}' is missing 'sha256'.")
        return cls(
            record_id=str(raw_id).strip(),
            sha256=str(raw_sha).strip(),
            expected_action=str(data["expected_action"]),
            root_cause_category=str(data["root_cause_category"]),
            field_values=dict(data.get("field_values", {})),
            evidence=str(data.get("evidence", "")),
            reason_bucket=str(data.get("reason_bucket", "")),
            audited_at=str(data.get("audited_at", "")),
            adapter_name=str(data.get("adapter_name", "")),
        )


@dataclass(frozen=True)
class RejectedAudit:
    """Represents a record whose audit output failed validation or execution."""

    record_id: str
    reason_bucket: str
    error: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "record_id": self.record_id,
            "reason_bucket": self.reason_bucket,
            "error": self.error,
        }


@dataclass(frozen=True)
class RunSummary:
    """Structured summary produced for each audit pipeline run."""

    audited_count: int
    rejected_count: int
    by_root_cause: dict[str, int]
    pending_promotion_count: int
    generated_test_files: list[str]
    missing_evidence_by_bucket: dict[str, int]
    selected_count: int = 0
    rejected_details: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "audited_count": self.audited_count,
            "rejected_count": self.rejected_count,
            "by_root_cause": dict(self.by_root_cause),
            "pending_promotion_count": self.pending_promotion_count,
            "generated_test_files": list(self.generated_test_files),
            "missing_evidence_by_bucket": dict(self.missing_evidence_by_bucket),
            "selected_count": self.selected_count,
            "rejected_details": list(self.rejected_details),
        }


@dataclass(frozen=True)
class PromotionDiff:
    """Diff report produced by candidate-to-production promotion."""

    candidate_path: str
    target_path: str
    added: list[dict[str, Any]]
    updated: list[dict[str, Any]]
    unchanged: list[str]
    applied: bool
    missing_record_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "candidate_path": self.candidate_path,
            "target_path": self.target_path,
            "added": list(self.added),
            "updated": list(self.updated),
            "unchanged": list(self.unchanged),
            "applied": self.applied,
            "missing_record_ids": list(self.missing_record_ids),
        }
