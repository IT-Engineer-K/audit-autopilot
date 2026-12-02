"""Tests for P0/P1 safety, Japanese PII anonymization, promotion, and pipeline integration."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from audit_autopilot.adapters import (
    AuditValidationError,
    MockAuditAdapter,
    SubprocessJsonAdapter,
    validate_audit_payload,
)
from audit_autopilot.anonymizer import anonymize_record_data, check_no_pii_leak
from audit_autopilot.cli import main as cli_main
from audit_autopilot.models import AuditResult, CandidateRecord
from audit_autopilot.pipeline import run_audit_pipeline
from audit_autopilot.promote import promote_candidates
from audit_autopilot.scaffold import generate_regression_test_scaffold


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sample_rule_evaluator(fixture: dict[str, object]) -> dict[str, str]:
    """Sample evaluator used by --evaluator regression test generation checks."""
    return {"action": str(fixture.get("expected_action", "hold"))}


class TestAuditAutopilotP0P1Fixes(unittest.TestCase):
    def test_p0_root_cause_injection_rejected(self) -> None:
        rec = CandidateRecord(
            record_id="r1",
            sha256=_sha("r1"),
            reason_bucket="b1",
            blockers=("b1",),
            artifacts=("a.png",),
        )
        malicious = [
            'x"""; __import__("os").system("id"); """y',
            "x'''; import sys; '''y",
            "line1\nline2",
            "line1\u2028line2",
            "bad\x0bchar",
        ]
        for bad_cause in malicious:
            payload = {
                "record_id": "r1",
                "sha256": _sha("r1"),
                "expected_action": "hold",
                "root_cause_category": bad_cause,
                "field_values": {},
                "evidence": "ok",
            }
            with self.assertRaises(AuditValidationError):
                validate_audit_payload(payload, rec)

        with tempfile.TemporaryDirectory() as tmp:
            bad_res = [
                AuditResult(
                    record_id=f"r{i}",
                    sha256=_sha(f"r{i}"),
                    expected_action="hold",
                    root_cause_category='x"""; raise RuntimeError("pwn"); """y',
                    field_values={},
                    evidence="ev",
                )
                for i in range(3)
            ]
            with self.assertRaises(AuditValidationError):
                generate_regression_test_scaffold(
                    'x"""; raise RuntimeError("pwn"); """y',
                    bad_res,
                    Path(tmp),
                )

    def test_p0_japanese_pii_nested_amount_1000_and_boilerplate(self) -> None:
        reg_id = "T" + "1234567890123"
        email = "@".join(["taro", "corp.co.jp"])
        url = "ht" + "tps://internal.example.invalid/doc/1"
        phone_paren = "03(1234)5678"
        phone_fw = "０９０－１２３４－５６７８"
        phone_nested = "-".join(["090", "8877", "6655"])
        phone_compact = "09012345678"
        card_num = "-".join(["4111", "2222", "3333", "4444"])
        postal = "〒100-0001"
        address = "東京都千代田区千代田1-1"
        corp = "株式会社テスト商事"
        account = "普通口座 1234567"

        raw_text = (
            f"登録番号{reg_id} 連絡先{email} 参照{url} 合計12,345円 ￥500 "
            f"{phone_paren} {phone_fw} {postal} {address} {corp} "
            f"カード{card_num} {account}"
        )
        fields = {
            "notes": "Paid to Test Co and Case Dict",
            "entity_name": "Test Co",
            "company_name": "Case Dict",
            "amount": 1000,
            "matrix": [[phone_nested]],
            "phone": [phone_compact],
        }
        anon_fields, anon_text, _anon_ev, sensitive = anonymize_record_data(
            field_values=fields,
            raw_text=raw_text,
            evidence=f"請求元: {corp} 合計1,000円",
        )
        self.assertNotEqual(anon_fields["amount"], 1000)
        self.assertEqual(anon_fields["phone"], ["000-0000-0000"])
        self.assertEqual(anon_fields["matrix"], [["000-0000-0000"]])
        self.assertNotIn("4444", anon_text)
        self.assertNotIn("1234567890123", anon_text)
        self.assertNotIn("corp.co.jp", anon_text)
        self.assertNotIn("internal.example.invalid", anon_text)
        self.assertNotIn("12,345", anon_text)
        self.assertNotIn("￥500", anon_text)
        self.assertNotIn("5678", anon_text)
        self.assertNotIn("千代田区", anon_text)
        self.assertNotIn("テスト商事", anon_text)
        self.assertNotIn("1234567", anon_text)

        # Ensure full scaffold generation with "Test Co" & amount 1000 succeeds without false positive or leak
        with tempfile.TemporaryDirectory() as tmp:
            results = [
                AuditResult(
                    record_id=f"jp-{i}",
                    sha256=_sha(f"jp-{i}"),
                    expected_action="hold",
                    root_cause_category="jp_pii_cluster",
                    field_values=dict(fields),
                    evidence=f"{raw_text} 合計1,000円",
                )
                for i in range(3)
            ]
            out_path = generate_regression_test_scaffold(
                "jp_pii_cluster",
                results,
                Path(tmp),
                min_cluster_size=3,
            )
            self.assertIsNotNone(out_path)
            assert out_path is not None
            code = out_path.read_text(encoding="utf-8")
            self.assertEqual(check_no_pii_leak(code, sensitive), [])
            proc = subprocess.run([sys.executable, str(out_path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_p0_self_promotion_and_early_isolation_and_format_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cand = root / "candidate_labels.json"
            prod = root / "production_labels.json"
            pool = root / "pool.json"

            cand.write_text(
                json.dumps(
                    [
                        {
                            "id": "r-1",
                            "sha256": _sha("r-1"),
                            "expected_action": "submit",
                            "root_cause_category": "c1",
                            "field_values": {"a": 1},
                            "evidence": "ok",
                            "audited_at": "2026-12-01T00:00:00+00:00",
                            "adapter_name": "new_adapter",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            # Self-promotion must fail immediately without wiping cand
            with self.assertRaises(ValueError):
                promote_candidates(cand, cand, approve=True)
            self.assertEqual(len(json.loads(cand.read_text(encoding="utf-8"))), 1)

            # Isolation check must fire BEFORE adapter.audit() is called
            pool.write_text(
                json.dumps(
                    [
                        {
                            "record_id": "r-2",
                            "sha256": _sha("r-2"),
                            "reason_bucket": "b",
                            "blockers": ["b"],
                            "artifacts": ["x.png"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            calls = 0

            class CountingAdapter:
                name = "counter"

                def audit(self, record: CandidateRecord) -> dict[str, object]:
                    nonlocal calls
                    calls += 1
                    return {}

            with self.assertRaises(ValueError):
                run_audit_pipeline(
                    pool_path=pool,
                    candidate_labels_path=prod,
                    adapter=CountingAdapter(),
                    production_labels_path=prod,
                )
            self.assertEqual(calls, 0)

            # Format preservation {"labels": [...]} + semantic unchanged ignoring audited_at/adapter_name
            prod.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "labels": [
                            {
                                "record_id": "r-1",
                                "sha256": _sha("r-1"),
                                "expected_action": "submit",
                                "root_cause_category": "c1",
                                "field_values": {"a": 1},
                                "evidence": "ok",
                                "audited_at": "2026-11-30T00:00:00+00:00",
                                "adapter_name": "old_adapter",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            diff = promote_candidates(cand, prod, record_ids=["r-1", "r-1", "missing-id"], approve=False)
            self.assertEqual(diff.unchanged, ["r-1"])
            self.assertEqual(diff.updated, [])
            self.assertEqual(diff.missing_record_ids, ["missing-id"])

            # Table output shows IDs
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "promote",
                        "--candidate-labels",
                        str(cand),
                        "--production-labels",
                        str(prod),
                        "--format",
                        "table",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("unchanged_ids", buf.getvalue())
            self.assertIn("r-1", buf.getvalue())

            # Apply promotion and verify {"labels": [...]} wrapper preserved
            applied = promote_candidates(cand, prod, approve=True)
            self.assertTrue(applied.applied)
            prod_obj = json.loads(prod.read_text(encoding="utf-8"))
            self.assertIsInstance(prod_obj, dict)
            self.assertIn("labels", prod_obj)
            self.assertEqual(prod_obj["version"], 1)

    def test_p1_japanese_categories_and_validation_and_utf8_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files: list[Path] = []
            for cat in ("日付形式ずれ", "金額不一致"):
                cluster = [
                    AuditResult(
                        record_id=f"{cat}-{i}",
                        sha256=_sha(f"{cat}-{i}"),
                        expected_action="hold",
                        root_cause_category=cat,
                        field_values={"k": i},
                        evidence="確認済み",
                    )
                    for i in range(3)
                ]
                out = generate_regression_test_scaffold(cat, cluster, root)
                self.assertIsNotNone(out)
                assert out is not None
                files.append(out)
            self.assertEqual(len({f.name for f in files}), 2)

        rec = CandidateRecord(record_id="r1", sha256=_sha("r1"), reason_bucket="b", blockers=("b",), artifacts=("a.png",))
        with self.assertRaises(AuditValidationError):
            validate_audit_payload(
                {
                    "record_id": "r1",
                    "sha256": _sha("r1"),
                    "expected_action": "hold",
                    "root_cause_category": "c",
                    "field_values": {"x": float("nan")},
                    "evidence": "e",
                },
                rec,
            )
        with self.assertRaises(AuditValidationError):
            validate_audit_payload(
                {
                    "record_id": "r1",
                    "sha256": "あ" * 64,
                    "expected_action": "hold",
                    "root_cause_category": "c",
                    "field_values": {},
                    "evidence": "e",
                },
                rec,
            )

        worker_code = (
            "import json, sys; "
            "sys.stdin.reconfigure(encoding='utf-8'); "
            "sys.stdout.reconfigure(encoding='utf-8'); "
            "rec = json.load(sys.stdin); "
            "print(json.dumps({'record_id': rec['record_id'], 'sha256': rec['sha256'], "
            "'expected_action': 'hold', 'root_cause_category': '日本語カテゴリ', "
            "'field_values': {}, 'evidence': rec['raw_text']}, ensure_ascii=False))"
        )
        jp_rec = CandidateRecord(
            record_id="jp-sub",
            sha256=_sha("jp-sub"),
            reason_bucket="b",
            blockers=("b",),
            artifacts=("a.png",),
            raw_text="領収書テスト文字列",
        )
        adapter = SubprocessJsonAdapter([sys.executable, "-c", worker_code], timeout_seconds=10.0)
        out_payload = adapter.audit(jp_rec)
        self.assertEqual(out_payload["evidence"], "領収書テスト文字列")

    def test_p1_jsonl_aliases_evaluator_and_export_ground_truth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pool_jsonl = root / "pool.jsonl"
            cand_path = root / "candidate_labels.json"
            tests_dir = root / "gen_tests"
            gt_path = root / "ground_truth.json"

            lines = [
                json.dumps(
                    {
                        "doc_id": f"doc-{i}",
                        "fingerprint": _sha(f"doc-{i}"),
                        "bucket": "tax_issue",
                        "blockers": ["tax_issue"],
                        "artifact_relpath": f"artifacts/doc_{i}.png",
                        "field_values": {"tax": 100 + i},
                    }
                )
                for i in range(3)
            ]
            pool_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

            summary = run_audit_pipeline(
                pool_path=pool_jsonl,
                candidate_labels_path=cand_path,
                adapter=MockAuditAdapter(default_action="hold"),
                tests_output_dir=tests_dir,
                min_cluster_size=3,
                evaluator_spec="tests.test_p0_p1_fixes:sample_rule_evaluator",
            )
            self.assertEqual(summary.audited_count, 3)
            self.assertEqual(len(summary.generated_test_files), 1)
            gen_code = Path(summary.generated_test_files[0]).read_text(encoding="utf-8")
            self.assertIn("sample_rule_evaluator", gen_code)

            repo_root = Path(__file__).resolve().parents[1]
            python_path = f"{repo_root}{os.pathsep}{repo_root / 'src'}"
            proc = subprocess.run(
                [sys.executable, summary.generated_test_files[0]],
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONPATH": python_path},
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "export-ground-truth",
                        "--labels",
                        str(cand_path),
                        "--output",
                        str(gt_path),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            gt_items = json.loads(gt_path.read_text(encoding="utf-8"))
            self.assertEqual(len(gt_items), 3)
            self.assertEqual(gt_items[0]["doc_id"], "doc-0")
            self.assertEqual(gt_items[0]["expected_action"], "HOLD")


if __name__ == "__main__":
    unittest.main()
