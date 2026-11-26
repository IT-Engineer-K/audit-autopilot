"""End-to-end and unit tests for audit-autopilot."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from audit_autopilot.adapters import (
    MockAuditAdapter,
    SubprocessJsonAdapter,
)
from audit_autopilot.anonymizer import check_no_pii_leak
from audit_autopilot.cli import main as cli_main
from audit_autopilot.models import AuditResult
from audit_autopilot.pipeline import run_audit_pipeline, save_candidate_labels
from audit_autopilot.promote import promote_candidates


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class TestAuditAutopilotPipeline(unittest.TestCase):
    """End-to-end tests covering batch selection, isolation, anonymization, validation, and promotion."""

    def test_end_to_end_pipeline_isolation_and_anonymized_scaffold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prod_path = root / "production_labels.json"
            cand_path = root / "candidate_labels.json"
            pool_path = root / "candidate_pool.json"
            tests_dir = root / "generated_tests"
            summary_path = root / "summary.json"

            # Seed existing production_labels.json and snapshot its SHA-256.
            existing_prod = [
                {
                    "record_id": "rec-already-prod",
                    "sha256": _sha256_text("already-prod"),
                    "expected_action": "submit",
                    "root_cause_category": "clean",
                    "field_values": {"amount": 500},
                    "evidence": "Verified in production.",
                }
            ]
            prod_path.write_text(json.dumps(existing_prod, indent=2), encoding="utf-8")
            prod_hash_before = _sha256_file(prod_path)

            # Build synthetic raw PII dynamically so test source itself contains no literal PII patterns.
            raw_phone_1 = "-".join(["090", "8877", "6655"])
            raw_phone_2 = "-".join(["03", "5544", "3322"])
            raw_phone_3 = "-".join(["080", "1122", "9988"])
            raw_reg_1 = "T" + "9876543210123"
            raw_reg_2 = "T" + "1234567890987"
            raw_reg_3 = "T" + "5555666677778"
            raw_email_1 = "@".join(["billing", "northstar-logistics.example"])
            raw_store_1 = "Northstar Corner Market"
            raw_store_2 = "Harborview Supply Depot"
            raw_store_3 = "Cedar Ridge Hardware"
            raw_entity_1 = "Northstar Holdings LLC"
            raw_entity_2 = "Harborview Partners Inc"
            raw_entity_3 = "Cedar Ridge Group"
            raw_amt_1 = 48250
            raw_amt_2 = 91340
            raw_amt_3 = 12780

            pool_records = [
                # Already in production_labels.json -> must be skipped.
                {
                    "record_id": "rec-already-prod",
                    "sha256": _sha256_text("already-prod"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": ["artifacts/already.png"],
                },
                # Multi-blocker -> must be skipped.
                {
                    "record_id": "rec-multi-blocker",
                    "sha256": _sha256_text("multi"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch", "amount_mismatch"],
                    "artifacts": ["artifacts/multi.png"],
                },
                # Missing artifacts -> counted in missing_evidence_by_bucket and skipped.
                {
                    "record_id": "rec-missing-artifact",
                    "sha256": _sha256_text("missing"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": [],
                },
                # 4 eligible single-blocker records in same bucket; max_per_bucket=3 selects first 3.
                {
                    "record_id": "rec-001",
                    "sha256": _sha256_text("rec-001"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": ["artifacts/001.png"],
                    "raw_text": f"{raw_store_1} TEL {raw_phone_1} {raw_reg_1} {raw_email_1} TOTAL 48,250",
                    "extracted_fields": {
                        "store_name": raw_store_1,
                        "entity_name": raw_entity_1,
                        "phone": raw_phone_1,
                        "registration_id": raw_reg_1,
                        "email": raw_email_1,
                        "amount": raw_amt_1,
                    },
                },
                {
                    "record_id": "rec-002",
                    "sha256": _sha256_text("rec-002"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": ["artifacts/002.png"],
                    "raw_text": f"{raw_store_2} TEL {raw_phone_2} {raw_reg_2} TOTAL 91,340",
                    "extracted_fields": {
                        "store_name": raw_store_2,
                        "entity_name": raw_entity_2,
                        "phone": raw_phone_2,
                        "registration_id": raw_reg_2,
                        "amount": raw_amt_2,
                    },
                },
                {
                    "record_id": "rec-003",
                    "sha256": _sha256_text("rec-003"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": ["artifacts/003.png"],
                    "raw_text": f"{raw_store_3} TEL {raw_phone_3} {raw_reg_3} TOTAL 12,780",
                    "extracted_fields": {
                        "store_name": raw_store_3,
                        "entity_name": raw_entity_3,
                        "phone": raw_phone_3,
                        "registration_id": raw_reg_3,
                        "amount": raw_amt_3,
                    },
                },
                {
                    "record_id": "rec-004-overflow",
                    "sha256": _sha256_text("rec-004"),
                    "reason_bucket": "date_format_mismatch",
                    "blockers": ["date_format_mismatch"],
                    "artifacts": ["artifacts/004.png"],
                },
            ]
            pool_path.write_text(json.dumps({"records": pool_records}, indent=2), encoding="utf-8")

            adapter = MockAuditAdapter(default_action="hold")
            summary = run_audit_pipeline(
                pool_path=pool_path,
                candidate_labels_path=cand_path,
                adapter=adapter,
                production_labels_path=prod_path,
                max_per_bucket=3,
                tests_output_dir=tests_dir,
                min_cluster_size=3,
                summary_output_path=summary_path,
            )

            # Verify summary metrics.
            self.assertEqual(summary.selected_count, 3)
            self.assertEqual(summary.audited_count, 3)
            self.assertEqual(summary.rejected_count, 0)
            self.assertEqual(summary.by_root_cause, {"date_format_mismatch": 3})
            self.assertEqual(summary.pending_promotion_count, 3)
            self.assertEqual(summary.missing_evidence_by_bucket, {"date_format_mismatch": 1})
            self.assertEqual(len(summary.generated_test_files), 1)
            self.assertTrue(summary_path.exists())

            # CRITICAL: production_labels.json must be completely untouched.
            self.assertEqual(_sha256_file(prod_path), prod_hash_before)

            # Verify candidate_labels.json contains the 3 newly audited records.
            saved_candidates = json.loads(cand_path.read_text(encoding="utf-8"))
            self.assertEqual([c["record_id"] for c in saved_candidates], ["rec-001", "rec-002", "rec-003"])

            # Verify generated regression test file uses layout_of(...) and leaks ZERO PII.
            generated_path = Path(summary.generated_test_files[0])
            self.assertTrue(generated_path.exists())
            generated_code = generated_path.read_text(encoding="utf-8")
            self.assertIn("def layout_of(", generated_code)
            self.assertIn("STORE_001", generated_code)
            self.assertIn("ENTITY_001", generated_code)
            self.assertIn("000-0000-0000", generated_code)
            self.assertIn("1000", generated_code)

            raw_sensitive = [
                raw_store_1,
                raw_store_2,
                raw_store_3,
                raw_entity_1,
                raw_entity_2,
                raw_entity_3,
                raw_phone_1,
                raw_phone_2,
                raw_phone_3,
                raw_reg_1,
                raw_reg_2,
                raw_reg_3,
                raw_email_1,
                str(raw_amt_1),
                str(raw_amt_2),
                str(raw_amt_3),
                "48,250",
                "91,340",
                "12,780",
            ]
            self.assertEqual(check_no_pii_leak(generated_code, raw_sensitive), [])

            # Verify the generated unittest file actually executes and passes!
            proc = subprocess.run(
                [sys.executable, str(generated_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"Generated test failed:\n{proc.stderr}")

    def test_rejects_sha256_mismatch_invalid_action_and_injection_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pool_path = root / "pool.json"
            cand_path = root / "candidate_labels.json"

            records = [
                {
                    "record_id": "rec-valid",
                    "sha256": _sha256_text("valid"),
                    "reason_bucket": "bucket_a",
                    "blockers": ["bucket_a"],
                    "artifacts": ["a.png"],
                },
                {
                    "record_id": "rec-bad-sha",
                    "sha256": _sha256_text("bad-sha"),
                    "reason_bucket": "bucket_a",
                    "blockers": ["bucket_a"],
                    "artifacts": ["b.png"],
                },
                {
                    "record_id": "rec-bad-action",
                    "sha256": _sha256_text("bad-action"),
                    "reason_bucket": "bucket_a",
                    "blockers": ["bucket_a"],
                    "artifacts": ["c.png"],
                },
                {
                    "record_id": "rec-injection",
                    "sha256": _sha256_text("injection"),
                    "reason_bucket": "bucket_a",
                    "blockers": ["bucket_a"],
                    "artifacts": ["d.png"],
                },
                {
                    "record_id": "rec-empty-cause",
                    "sha256": _sha256_text("empty-cause"),
                    "reason_bucket": "bucket_a",
                    "blockers": ["bucket_a"],
                    "artifacts": ["e.png"],
                },
            ]
            pool_path.write_text(json.dumps(records), encoding="utf-8")

            adapter = MockAuditAdapter(
                responses={
                    "rec-valid": {
                        "record_id": "rec-valid",
                        "sha256": _sha256_text("valid"),
                        "expected_action": "submit",
                        "root_cause_category": "valid_cause",
                        "field_values": {"k": "v"},
                        "evidence": "ok",
                    },
                    "rec-bad-sha": {
                        "record_id": "rec-bad-sha",
                        "sha256": "0" * 64,
                        "expected_action": "hold",
                        "root_cause_category": "tampered",
                        "field_values": {},
                        "evidence": "hash mismatch",
                    },
                    "rec-bad-action": {
                        "record_id": "rec-bad-action",
                        "sha256": _sha256_text("bad-action"),
                        "expected_action": "delete_everything",
                        "root_cause_category": "bad_action",
                        "field_values": {},
                        "evidence": "invalid action",
                    },
                    "rec-injection": {
                        "record_id": "rec-injection",
                        "sha256": _sha256_text("injection"),
                        "expected_action": "submit",
                        "root_cause_category": "injected",
                        "field_values": {},
                        "evidence": "extra key injection",
                        "override_production": True,
                    },
                    "rec-empty-cause": {
                        "record_id": "rec-empty-cause",
                        "sha256": _sha256_text("empty-cause"),
                        "expected_action": "unsupported",
                        "root_cause_category": "   ",
                        "field_values": {},
                        "evidence": "empty cause",
                    },
                }
            )

            summary = run_audit_pipeline(
                pool_path=pool_path,
                candidate_labels_path=cand_path,
                adapter=adapter,
                max_per_bucket=10,
            )

            self.assertEqual(summary.selected_count, 5)
            self.assertEqual(summary.audited_count, 1)
            self.assertEqual(summary.rejected_count, 4)
            self.assertEqual(summary.pending_promotion_count, 1)
            rejected_ids = {d["record_id"] for d in summary.rejected_details}
            self.assertEqual(
                rejected_ids,
                {"rec-bad-sha", "rec-bad-action", "rec-injection", "rec-empty-cause"},
            )

    def test_label_isolation_refuses_writing_to_production_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prod_path = Path(tmp) / "production_labels.json"
            sample = AuditResult(
                record_id="rec-1",
                sha256=_sha256_text("1"),
                expected_action="hold",
                root_cause_category="cat",
                field_values={},
                evidence="ev",
            )
            with self.assertRaises(ValueError):
                save_candidate_labels(prod_path, [sample])

    def test_promote_dry_run_vs_approve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cand_path = root / "candidate_labels.json"
            prod_path = root / "production_labels.json"

            prod_initial = [
                {
                    "record_id": "rec-existing",
                    "sha256": _sha256_text("existing"),
                    "expected_action": "hold",
                    "root_cause_category": "old_cause",
                    "field_values": {},
                    "evidence": "old",
                }
            ]
            prod_path.write_text(json.dumps(prod_initial, indent=2), encoding="utf-8")
            prod_hash_before = _sha256_file(prod_path)

            candidates = [
                {
                    "record_id": "rec-new-1",
                    "sha256": _sha256_text("new-1"),
                    "expected_action": "submit",
                    "root_cause_category": "cause_a",
                    "field_values": {},
                    "evidence": "ev1",
                },
                {
                    "record_id": "rec-new-2",
                    "sha256": _sha256_text("new-2"),
                    "expected_action": "hold",
                    "root_cause_category": "cause_b",
                    "field_values": {},
                    "evidence": "ev2",
                },
            ]
            cand_path.write_text(json.dumps(candidates, indent=2), encoding="utf-8")

            # Default dry-run: must NOT modify production_labels.json.
            dry_diff = promote_candidates(cand_path, prod_path, approve=False)
            self.assertFalse(dry_diff.applied)
            self.assertEqual(len(dry_diff.added), 2)
            self.assertEqual(_sha256_file(prod_path), prod_hash_before)

            # Approve only rec-new-1.
            applied_diff = promote_candidates(
                cand_path,
                prod_path,
                record_ids=["rec-new-1"],
                approve=True,
            )
            self.assertTrue(applied_diff.applied)
            self.assertEqual(len(applied_diff.added), 1)

            prod_after = json.loads(prod_path.read_text(encoding="utf-8"))
            self.assertEqual([e["record_id"] for e in prod_after], ["rec-existing", "rec-new-1"])

            cand_after = json.loads(cand_path.read_text(encoding="utf-8"))
            self.assertEqual([e["record_id"] for e in cand_after], ["rec-new-2"])

    def test_subprocess_json_adapter(self) -> None:
        worker_code = (
            "import json, sys; "
            "rec = json.load(sys.stdin); "
            "print(json.dumps({"
            "'record_id': rec['record_id'], "
            "'sha256': rec['sha256'], "
            "'expected_action': 'submit', "
            "'root_cause_category': 'subproc_verified', "
            "'field_values': {'ok': True}, "
            "'evidence': 'verified by subprocess'"
            "}))"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pool_path = root / "pool.json"
            cand_path = root / "candidate_labels.json"
            pool_path.write_text(
                json.dumps(
                    [
                        {
                            "record_id": "rec-sub-1",
                            "sha256": _sha256_text("sub-1"),
                            "reason_bucket": "bucket_sub",
                            "blockers": ["bucket_sub"],
                            "artifacts": ["sub.png"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            adapter = SubprocessJsonAdapter([sys.executable, "-c", worker_code])
            summary = run_audit_pipeline(
                pool_path=pool_path,
                candidate_labels_path=cand_path,
                adapter=adapter,
            )
            self.assertEqual(summary.audited_count, 1)
            self.assertEqual(summary.rejected_count, 0)
            self.assertEqual(summary.by_root_cause, {"subproc_verified": 1})

    def test_cli_run_promote_and_generate_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pool_path = root / "pool.json"
            cand_path = root / "candidate_labels.json"
            prod_path = root / "production_labels.json"
            tests_dir = root / "gen_tests"

            pool_data = [
                {
                    "record_id": f"cli-{i}",
                    "sha256": _sha256_text(f"cli-{i}"),
                    "reason_bucket": "tax_rounding",
                    "blockers": ["tax_rounding"],
                    "artifacts": [f"art_{i}.png"],
                    "extracted_fields": {"store_name": f"Alpha Shop {i}", "amount": 2500 + i},
                }
                for i in range(1, 4)
            ]
            pool_path.write_text(json.dumps(pool_data), encoding="utf-8")

            # 1. CLI run (--format json)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "run",
                        "--pool",
                        str(pool_path),
                        "--candidate-labels",
                        str(cand_path),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            run_out = json.loads(buf.getvalue())
            self.assertEqual(run_out["audited_count"], 3)

            # 2. CLI generate-tests (--format json)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "generate-tests",
                        "--candidate-labels",
                        str(cand_path),
                        "--output-dir",
                        str(tests_dir),
                        "--pool",
                        str(pool_path),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            gen_out = json.loads(buf.getvalue())
            self.assertEqual(gen_out["generated_count"], 1)

            # 3. CLI promote dry-run (--format table)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "promote",
                        "--candidate-labels",
                        str(cand_path),
                        "--production-labels",
                        str(prod_path),
                        "--format",
                        "table",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("applied", buf.getvalue())
            self.assertFalse(prod_path.exists())

            # 4. CLI promote --approve (--format json)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "promote",
                        "--candidate-labels",
                        str(cand_path),
                        "--production-labels",
                        str(prod_path),
                        "--approve",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            prom_out = json.loads(buf.getvalue())
            self.assertTrue(prom_out["applied"])
            self.assertTrue(prod_path.exists())


if __name__ == "__main__":
    unittest.main()
