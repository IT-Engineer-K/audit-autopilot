"""audit-autopilot: Domain-agnostic automated audit batching and isolated label pipeline."""

from audit_autopilot.adapters import (
    AuditAdapter,
    AuditValidationError,
    MockAuditAdapter,
    SubprocessJsonAdapter,
    validate_audit_payload,
)
from audit_autopilot.anonymizer import (
    AnonymizationContext,
    anonymize_record_data,
    check_no_pii_leak,
    generate_regression_test_scaffold,
)
from audit_autopilot.models import (
    ALLOWED_ACTIONS,
    AuditResult,
    CandidateRecord,
    PromotionDiff,
    RejectedAudit,
    RunSummary,
)
from audit_autopilot.pipeline import (
    generate_tests_from_candidate_labels,
    load_candidate_pool,
    run_audit_pipeline,
    save_candidate_labels,
    select_batch,
)
from audit_autopilot.promote import compute_promotion_diff, promote_candidates

__all__ = [
    "ALLOWED_ACTIONS",
    "AnonymizationContext",
    "AuditAdapter",
    "AuditResult",
    "AuditValidationError",
    "CandidateRecord",
    "MockAuditAdapter",
    "PromotionDiff",
    "RejectedAudit",
    "RunSummary",
    "SubprocessJsonAdapter",
    "anonymize_record_data",
    "check_no_pii_leak",
    "compute_promotion_diff",
    "generate_regression_test_scaffold",
    "generate_tests_from_candidate_labels",
    "load_candidate_pool",
    "promote_candidates",
    "run_audit_pipeline",
    "save_candidate_labels",
    "select_batch",
    "validate_audit_payload",
]

__version__ = "0.1.0"
