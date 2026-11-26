# audit-autopilot Requirements Specification

## 1. Purpose

`audit-autopilot` provides a domain-agnostic workflow for sampling unaudited records, executing pluggable audit adapters under strict schema and integrity verification, storing candidate labels in complete isolation from production ground truth, and generating anonymized regression tests for recurring root-cause clusters.

## 2. Functional Requirements

### 2.1 Batch Selection
- Accept candidate pool JSON files as either a JSON array or a JSON object containing `records`, `candidates`, or `items`.
- Exclude records already present in `candidate_labels.json` or `production_labels.json`.
- Include only single-blocker records (`len(blockers) == 1`).
- Require at least one attached artifact path per selected record; count records missing artifacts in `missing_evidence_by_bucket`.
- Cap selection at `max_per_bucket` records per `reason_bucket`.

### 2.2 Pluggable Audit Adapters & Validation
- Define a typed `AuditAdapter` protocol returning raw JSON-compatible payloads.
- Provide `MockAuditAdapter` for deterministic testing and `SubprocessJsonAdapter` for external process integration over stdin/stdout JSON.
- Strictly validate every adapter response:
  - `expected_action` must be one of `submit`, `hold`, or `unsupported`.
  - `root_cause_category` must be a non-empty, single-line string.
  - `field_values` must be a JSON object (`dict`).
  - `evidence` must be a string.
  - `sha256` must strictly match the input record's `sha256`.
  - Unexpected top-level keys must be rejected to mitigate prompt-injection and payload tampering.
- Validation failures and adapter errors must be captured in the run summary (`rejected_count`) without aborting the remaining batch.

### 2.3 Strict Label Isolation & Promotion
- Audit runs must write exclusively to `candidate_labels.json` and must never modify `production_labels.json`.
- Attempting to pass the production labels path as the candidate output path must raise an error.
- Promotion must be performed via a separate `promote` command or helper:
  - Defaults to dry-run mode showing `added`, `updated`, and `unchanged` entries.
  - Requires an explicit `--approve` flag to mutate the target labels file.

### 2.4 Anonymized Regression Test Generation
- When at least `min_cluster_size` (default `3`) audited candidates share the same `root_cause_category`, generate a `unittest` scaffold file using a `layout_of(...)` helper pattern.
- Replace entity names, store names, phone numbers, registration IDs, email addresses, URLs, and raw amounts with deterministic placeholders (`ENTITY_001`, `STORE_001`, `000-0000-0000`, `1000`, etc.).
- Run `check_no_pii_leak(generated_code, raw_sensitive_values)` before persisting any generated test file and abort generation if any leak is detected.

### 2.5 Run Summary & CLI
- Emit a structured summary containing:
  - `audited_count`
  - `rejected_count`
  - `by_root_cause`
  - `pending_promotion_count`
  - `generated_test_files`
  - `missing_evidence_by_bucket`
- Expose the `audit-autopilot` console script with `run`, `promote`, and `generate-tests` subcommands supporting `--format json` and `--format table`.

## 3. Non-Functional Requirements
- Python `>= 3.10`.
- Zero third-party runtime dependencies (standard library only).
- PEP 561 typed package (`py.typed`).
- 100% domain-agnostic with no hardcoded vendor names, URLs, or real sensitive identifiers.
