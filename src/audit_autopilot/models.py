"""Typed data models for audit-autopilot."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ALLOWED_ACTIONS: tuple[str, ...] = ("submit", "hold", "unsupported")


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

        record_id = str(data.get("record_id") or data.get("id") or "").strip()
        if not record_id:
            raise ValueError("Candidate record is missing required 'record_id' (or 'id').")

        sha256 = str(data.get("sha256") or data.get("content_sha256") or "").strip()
        if not sha256:
            raise ValueError(f"Candidate record '{record_id}' is missing required 'sha256'.")

        reason_bucket = str(
            data.get("reason_bucket")
            or data.get("bucket")
            or data.get("reason")
            or "unspecified"
        ).strip()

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

        artifact_path = data.get("artifact_path")
        if isinstance(artifact_path, str) and artifact_path.strip():
            if artifact_path.strip() not in artifacts_list:
                artifacts_list.append(artifact_path.strip())

        raw_text = str(data.get("raw_text") or data.get("text") or "")

        raw_fields = data.get("extracted_fields")
        if raw_fields is None:
            raw_fields = data.get("fields")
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
        return cls(
            record_id=str(data["record_id"]),
            sha256=str(data["sha256"]),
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

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        return {
            "candidate_path": self.candidate_path,
            "target_path": self.target_path,
            "added": list(self.added),
            "updated": list(self.updated),
            "unchanged": list(self.unchanged),
            "applied": self.applied,
        }
