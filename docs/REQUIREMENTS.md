# audit-autopilot Requirements Specification

## 1. Purpose

`audit-autopilot` provides a domain-agnostic workflow for sampling unaudited records, executing pluggable audit adapters under strict schema and integrity verification, storing candidate labels in complete isolation from production ground truth, and generating anonymized regression tests for recurring root-cause clusters.

## 2. Functional Requirements

### 2.1 Batch Selection
- Accept candidate pool JSON or JSONL/NDJSON files as either a JSON array, a JSON object containing `records`, `candidates`, or `items`, or line-delimited JSON objects, supporting `record_id`/`doc_id`/`sample_id` and `sha256`/`fingerprint` aliases.
- Exclude records already present in `candidate_labels.json` or `production_labels.json`.
- Include only single-blocker records (`len(blockers) == 1`).
- Require at least one attached artifact path per selected record; count records missing artifacts in `missing_evidence_by_bucket`.
- Cap selection at `max_per_bucket` records per `reason_bucket`.

### 2.2 Pluggable Audit Adapters & Validation
- Define a typed `AuditAdapter` protocol returning raw JSON-compatible payloads.
- Provide `MockAuditAdapter` for deterministic testing and UTF-8 `SubprocessJsonAdapter` with configurable timeout (`--adapter-timeout`) and max output size for external process integration over stdin/stdout JSON.
- Strictly validate every adapter response:
  - `expected_action` must be one of `submit`, `hold`, or `unsupported`.
  - `root_cause_category` must be a non-empty, single-line string without control characters or triple-quote sequences (`"""`, `'''`).
  - `field_values` must be a finite JSON-safe object (`dict`, rejecting `NaN`/`Infinity`).
  - `evidence` must be a string.
  - `sha256` must be ASCII and strictly match the input record's `sha256`.
  - Unexpected top-level keys must be rejected to mitigate prompt-injection and payload tampering.
- Validation failures and adapter errors must be captured in the run summary (`rejected_count`) without aborting the remaining batch.

### 2.3 Strict Label Isolation & Promotion
- Validate before executing any adapter that `candidate_labels.json` and `production_labels.json` resolve to different paths; audit runs must write exclusively to `candidate_labels.json` and never modify `production_labels.json`.
- Promotion must be performed via a separate `promote` command or helper:
  - Reject self-promotion (`candidate_labels == production_labels`) immediately with `ValueError`.
  - Defaults to dry-run mode showing `added`, `updated`, and `unchanged` counts and IDs (ignoring `audited_at`/`adapter_name`-only diffs).
  - Requires an explicit `--approve` flag to mutate the target labels file, preserving wrapper format such as `{"labels": [...]}`.

### 2.4 Anonymized Regression Test Generation
- When at least `min_cluster_size` (default `3`) audited candidates share the same `root_cause_category` (using SHA-256 suffixed slugs to prevent non-ASCII/Japanese filename collisions), perform two-pass anonymization across Japanese and ASCII PII (T-numbers, emails, URLs, Yen amounts, phones, postal codes, addresses, cards, bank accounts, entity/store names, and nested lists).
- Generate a `unittest` scaffold file using a `layout_of(...)` helper pattern (with optional `--evaluator module.path:func` assertions) and verify the generated AST via `ast.parse()` before writing.
- Run `check_no_pii_leak(generated_code, raw_sensitive_values)` before persisting any generated test file and abort generation if any leak is detected.

### 2.5 Run Summary & CLI
- Emit a structured summary containing:
  - `audited_count`
  - `rejected_count`
  - `by_root_cause`
  - `pending_promotion_count`
  - `generated_test_files`
  - `missing_evidence_by_bucket`
- Expose the `audit-autopilot` console script with `run`, `promote`, `generate-tests`, and `export-ground-truth` subcommands supporting `--format json` and `--format table`.

## 3. Non-Functional Requirements
- Python `>= 3.10`.
- Zero third-party runtime dependencies (standard library only).
- PEP 561 typed package (`py.typed`).
- 100% domain-agnostic with no hardcoded vendor names, URLs, or real sensitive identifiers.
