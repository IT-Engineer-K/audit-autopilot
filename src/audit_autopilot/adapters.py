"""Pluggable audit adapters and strict schema/integrity validation."""

from __future__ import annotations

import hmac
import json
import math
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence, runtime_checkable

from audit_autopilot.models import ALLOWED_ACTIONS, AuditResult, CandidateRecord

ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "expected_action",
        "root_cause_category",
        "field_values",
        "evidence",
        "sha256",
        "record_id",
    }
)

REQUIRED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "expected_action",
        "root_cause_category",
        "field_values",
        "evidence",
        "sha256",
    }
)

_FORBIDDEN_ROOT_CAUSE_CHARS: frozenset[str] = frozenset(
    {"\n", "\r", "\x00", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"}
)


class AuditValidationError(ValueError):
    """Raised when an adapter payload violates schema, type, or integrity checks."""


def _is_json_safe(value: Any, depth: int = 0) -> bool:
    """Verify that a value contains only finite JSON-serializable primitives and containers."""
    if depth > 10:
        return False
    if value is None or isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_is_json_safe(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(
            isinstance(k, str) and _is_json_safe(v, depth + 1)
            for k, v in value.items()
        )
    return False


def validate_root_cause_category(root_cause: Any) -> str:
    """Validate `root_cause_category` against control characters and quote injection."""
    if not isinstance(root_cause, str) or not root_cause.strip():
        raise AuditValidationError("'root_cause_category' must be a non-empty string.")
    if any(
        (ord(ch) < 32 or ord(ch) == 127 or ch in _FORBIDDEN_ROOT_CAUSE_CHARS)
        for ch in root_cause
    ):
        raise AuditValidationError(
            "'root_cause_category' must not contain control or newline characters."
        )
    if '"""' in root_cause or "'''" in root_cause:
        raise AuditValidationError(
            "'root_cause_category' must not contain triple-quote sequences."
        )
    cleaned = root_cause.strip()
    if len(cleaned) > 128:
        raise AuditValidationError("'root_cause_category' exceeds maximum length of 128.")
    return cleaned


def validate_audit_payload(
    payload: Any,
    record: CandidateRecord,
    adapter_name: str = "",
) -> AuditResult:
    """Validate an untrusted audit payload against strict schema and SHA-256 rules."""
    if not isinstance(payload, dict):
        raise AuditValidationError("Audit payload must be a JSON object.")

    payload_keys = set(payload.keys())
    unexpected = sorted(payload_keys - ALLOWED_PAYLOAD_KEYS)
    if unexpected:
        raise AuditValidationError(
            f"Unexpected keys in audit payload (possible injection): {unexpected}"
        )

    missing = sorted(REQUIRED_PAYLOAD_KEYS - payload_keys)
    if missing:
        raise AuditValidationError(f"Missing required keys in audit payload: {missing}")

    if "record_id" in payload:
        payload_record_id = payload["record_id"]
        if not isinstance(payload_record_id, str) or payload_record_id != record.record_id:
            raise AuditValidationError(
                f"Payload record_id mismatch: expected '{record.record_id}', got {payload_record_id!r}."
            )

    payload_sha256 = payload["sha256"]
    if not isinstance(payload_sha256, str) or not payload_sha256.strip():
        raise AuditValidationError("Payload 'sha256' must be a non-empty string.")
    cleaned_payload_sha = payload_sha256.strip()
    cleaned_record_sha = record.sha256.strip()
    if not cleaned_payload_sha.isascii():
        raise AuditValidationError("Payload 'sha256' must contain ASCII characters only.")
    if not hmac.compare_digest(
        cleaned_payload_sha.encode("utf-8"),
        cleaned_record_sha.encode("utf-8"),
    ):
        raise AuditValidationError(
            "Payload 'sha256' does not match input record SHA-256."
        )

    expected_action = payload["expected_action"]
    if not isinstance(expected_action, str) or expected_action not in ALLOWED_ACTIONS:
        raise AuditValidationError(
            f"Invalid 'expected_action': {expected_action!r}. Must be one of {ALLOWED_ACTIONS}."
        )

    root_cause = validate_root_cause_category(payload["root_cause_category"])

    field_values = payload["field_values"]
    if not isinstance(field_values, dict) or not _is_json_safe(field_values):
        raise AuditValidationError("'field_values' must be a JSON-safe object.")

    evidence = payload["evidence"]
    if not isinstance(evidence, str):
        raise AuditValidationError("'evidence' must be a string.")

    audited_at = datetime.now(timezone.utc).isoformat()
    return AuditResult(
        record_id=record.record_id,
        sha256=record.sha256,
        expected_action=expected_action,
        root_cause_category=root_cause,
        field_values=dict(field_values),
        evidence=evidence,
        reason_bucket=record.reason_bucket,
        audited_at=audited_at,
        adapter_name=adapter_name,
    )


@runtime_checkable
class AuditAdapter(Protocol):
    """Protocol implemented by all pluggable audit adapters."""

    name: str

    def audit(self, record: CandidateRecord) -> dict[str, Any]:
        """Run an audit for a single CandidateRecord and return a raw payload dict."""
        ...


class MockAuditAdapter:
    """Deterministic in-memory audit adapter for testing and local workflows."""

    name: str = "mock"

    def __init__(
        self,
        responses: dict[str, dict[str, Any]] | None = None,
        handler: Callable[[CandidateRecord], dict[str, Any]] | None = None,
        default_action: str = "hold",
    ) -> None:
        self._responses = dict(responses) if responses is not None else {}
        self._handler = handler
        self._default_action = default_action

    def audit(self, record: CandidateRecord) -> dict[str, Any]:
        """Return a configured or deterministic mock audit payload."""
        if record.record_id in self._responses:
            return dict(self._responses[record.record_id])
        if self._handler is not None:
            return self._handler(record)
        return {
            "record_id": record.record_id,
            "sha256": record.sha256,
            "expected_action": self._default_action,
            "root_cause_category": record.reason_bucket or "general_mismatch",
            "field_values": dict(record.extracted_fields),
            "evidence": f"Mock audit verified blocker '{record.reason_bucket}' on artifact.",
        }


class SubprocessJsonAdapter:
    """Audit adapter that invokes an external command via stdin/stdout JSON."""

    name: str = "subprocess_json"

    def __init__(
        self,
        command: Sequence[str],
        timeout_seconds: float = 30.0,
        cwd: str | Path | None = None,
        max_output_bytes: int = 10_000_000,
    ) -> None:
        if not command:
            raise ValueError("SubprocessJsonAdapter requires a non-empty command.")
        if timeout_seconds <= 0 or not math.isfinite(timeout_seconds):
            raise ValueError("timeout_seconds must be a positive finite number.")
        if max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be > 0.")
        self._command = list(command)
        self._timeout_seconds = timeout_seconds
        self._cwd = str(cwd) if cwd is not None else None
        self._max_output_bytes = max_output_bytes

    def audit(self, record: CandidateRecord) -> dict[str, Any]:
        """Serialize record to stdin JSON and parse stdout JSON response."""
        request_json = json.dumps(record.to_dict(), ensure_ascii=False)
        try:
            proc = subprocess.run(
                self._command,
                input=request_json,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self._timeout_seconds,
                cwd=self._cwd,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise AuditValidationError(
                f"Subprocess adapter timed out after {self._timeout_seconds}s."
            ) from exc
        except OSError as exc:
            raise AuditValidationError(f"Failed to execute subprocess adapter: {exc}") from exc

        if proc.returncode != 0:
            stderr_preview = (proc.stderr or "").strip()[:300]
            raise AuditValidationError(
                f"Subprocess adapter exited with code {proc.returncode}: {stderr_preview}"
            )

        stdout_text = proc.stdout or ""
        if len(stdout_text.encode("utf-8")) > self._max_output_bytes:
            raise AuditValidationError(
                f"Subprocess adapter output exceeds max_output_bytes ({self._max_output_bytes})."
            )

        raw_stdout = stdout_text.strip()
        if not raw_stdout:
            raise AuditValidationError("Subprocess adapter returned empty stdout.")

        try:
            parsed = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            raise AuditValidationError(
                f"Subprocess adapter returned invalid JSON: {exc}"
            ) from exc

        if not isinstance(parsed, dict):
            raise AuditValidationError("Subprocess adapter JSON output must be an object.")
        return parsed
