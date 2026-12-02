"""Safe anonymized unittest scaffold generation with AST verification."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from audit_autopilot.adapters import validate_root_cause_category
from audit_autopilot.anonymizer import AnonymizationContext, check_no_pii_leak
from audit_autopilot.models import AuditResult, CandidateRecord

_EVALUATOR_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)


def _safe_slug(name: str) -> str:
    digest = hashlib.sha256(name.strip().encode("utf-8")).hexdigest()[:8]
    ascii_part = re.sub(r"[^a-zA-Z0-9]+", "_", name.strip().lower()).strip("_")
    base = ascii_part or "cluster"
    return f"{base}_{digest}"


def _camel_case(slug: str) -> str:
    return "".join(part.capitalize() for part in slug.split("_") if part) or "Cluster"


def _parse_evaluator_spec(spec: str) -> tuple[str, str]:
    cleaned = spec.strip()
    if not _EVALUATOR_SPEC_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid evaluator spec {spec!r}; expected 'module.path:function_name'."
        )
    module_name, attr_name = cleaned.split(":", 1)
    return module_name, attr_name


def _verify_generated_ast(generated_code: str, allow_evaluator_branch: bool = False) -> None:
    """Verify generated module AST contains only expected safe declarations and assertions."""
    tree = ast.parse(generated_code)
    allowed_top = (ast.Expr, ast.ImportFrom, ast.Import, ast.Assign, ast.FunctionDef, ast.ClassDef, ast.If)
    for node in tree.body:
        if not isinstance(node, allowed_top):
            raise ValueError(f"Unexpected AST node in generated test: {type(node).__name__}")
        if isinstance(node, ast.Expr):
            if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                raise ValueError("Unexpected top-level expression in generated test.")
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.Expr):
                    if not (isinstance(item.value, ast.Constant) and isinstance(item.value.value, str)):
                        raise ValueError("Unexpected class-level expression in generated test.")
                elif isinstance(item, ast.FunctionDef):
                    for stmt in item.body:
                        if isinstance(stmt, (ast.Assign, ast.Expr)):
                            continue
                        if allow_evaluator_branch and isinstance(stmt, ast.If):
                            if all(isinstance(sub, ast.Expr) for sub in stmt.body) and not stmt.orelse:
                                continue
                        raise ValueError(
                            f"Unexpected statement in test method: {type(stmt).__name__}"
                        )
                else:
                    raise ValueError(
                        f"Unexpected node in test class: {type(item).__name__}"
                    )


def generate_regression_test_scaffold(
    root_cause_category: str,
    results: Sequence[AuditResult],
    output_dir: Path,
    raw_records_by_id: Mapping[str, CandidateRecord] | None = None,
    min_cluster_size: int = 3,
    evaluator_spec: str | None = None,
) -> Path | None:
    """Generate a `layout_of(...)` style unittest scaffold for a root-cause cluster."""
    if len(results) < min_cluster_size:
        return None

    validated_cause = validate_root_cause_category(root_cause_category)
    evaluator_parts = _parse_evaluator_spec(evaluator_spec) if evaluator_spec else None

    ctx = AnonymizationContext()
    merged_records: list[tuple[AuditResult, dict[str, Any], str]] = []

    # Pass 1: collect all sensitive values and raw amounts across the entire cluster.
    ctx.collect_from_text(validated_cause)
    for result in results:
        raw_record = raw_records_by_id.get(result.record_id) if raw_records_by_id else None
        raw_text = raw_record.raw_text if raw_record is not None else ""
        merged_fields: dict[str, Any] = {}
        if raw_record is not None:
            merged_fields.update(raw_record.extracted_fields)
        merged_fields.update(result.field_values)
        ctx.collect_from_value(merged_fields)
        ctx.collect_from_text(raw_text)
        ctx.collect_from_text(result.evidence)
        ctx.collect_from_text(result.root_cause_category)
        merged_records.append((result, merged_fields, raw_text))

    # Pass 2: anonymize with complete context.
    anon_cluster_cause = ctx.sanitize_text(validated_cause)
    anonymized_cases: list[dict[str, Any]] = []
    for idx, (result, merged_fields, raw_text) in enumerate(merged_records, start=1):
        anon_fields = ctx.anonymize_fields(merged_fields)
        anon_text = ctx.sanitize_text(raw_text)
        anon_evidence = ctx.sanitize_text(result.evidence)
        anon_case_cause = ctx.sanitize_text(
            validate_root_cause_category(result.root_cause_category)
        )
        anonymized_cases.append(
            {
                "case_id": f"case_{idx:03d}",
                "expected_action": result.expected_action,
                "root_cause_category": anon_case_cause,
                "field_values": anon_fields,
                "raw_text": anon_text,
                "evidence": anon_evidence,
            }
        )

    slug = _safe_slug(validated_cause)
    class_name = f"TestRegression{_camel_case(slug)}"
    lines: list[str] = [
        '"""Auto-generated anonymized regression test scaffold."""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import unittest",
        "from typing import Any",
    ]
    if evaluator_parts is not None:
        mod_name, attr_name = evaluator_parts
        lines.append(f"from {mod_name} import {attr_name} as _evaluate_rule")

    lines.extend(
        [
            "",
            f"ROOT_CAUSE_CATEGORY = json.loads({json.dumps(json.dumps(anon_cluster_cause, ensure_ascii=False))})",
            "",
            "",
            "def layout_of(",
            "    *,",
            "    case_id: str,",
            "    root_cause_category: str,",
            "    expected_action: str,",
            "    fields: dict[str, Any],",
            "    text: str = \"\",",
            "    evidence: str = \"\",",
            ") -> dict[str, Any]:",
            '    """Construct a synthetic, anonymized document layout fixture."""',
            "    return {",
            '        "case_id": case_id,',
            '        "root_cause_category": root_cause_category,',
            '        "expected_action": expected_action,',
            '        "fields": dict(fields),',
            '        "text": text,',
            '        "evidence": evidence,',
            "    }",
            "",
            "",
            f"class {class_name}(unittest.TestCase):",
            '    """Anonymized regression cluster."""',
            "",
        ]
    )

    for case in anonymized_cases:
        method_name = f"test_{slug}_{case['case_id']}"
        fields_json = json.dumps(case["field_values"], ensure_ascii=False, sort_keys=True)
        lines.extend(
            [
                f"    def {method_name}(self) -> None:",
                "        fixture = layout_of(",
                f"            case_id={json.dumps(case['case_id'])},",
                f"            root_cause_category=json.loads({json.dumps(json.dumps(case['root_cause_category'], ensure_ascii=False))}),",
                f"            expected_action={json.dumps(case['expected_action'])},",
                f"            fields=json.loads({json.dumps(fields_json)}),",
                f"            text=json.loads({json.dumps(json.dumps(case['raw_text'], ensure_ascii=False))}),",
                f"            evidence=json.loads({json.dumps(json.dumps(case['evidence'], ensure_ascii=False))}),",
                "        )",
                f"        self.assertEqual(fixture['expected_action'], {json.dumps(case['expected_action'])})",
                f"        self.assertEqual(fixture['root_cause_category'], json.loads({json.dumps(json.dumps(case['root_cause_category'], ensure_ascii=False))}))",
                "        self.assertIsInstance(fixture['fields'], dict)",
            ]
        )
        if evaluator_parts is not None:
            lines.extend(
                [
                    "        outcome = _evaluate_rule(fixture)",
                    "        actual_action = outcome.get('action') if isinstance(outcome, dict) else getattr(outcome, 'action', None)",
                    "        if actual_action is not None:",
                    "            self.assertEqual(str(actual_action).lower(), fixture['expected_action'].lower())",
                ]
            )
        lines.append("")

    lines.extend(
        [
            'if __name__ == "__main__":',
            "    unittest.main()",
            "",
        ]
    )

    generated_code = "\n".join(lines)
    _verify_generated_ast(generated_code, allow_evaluator_branch=evaluator_parts is not None)
    leaks = check_no_pii_leak(generated_code, ctx.raw_sensitive_values)
    if leaks:
        raise ValueError(
            f"Refusing to write regression test due to detected PII leaks: {leaks}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    target_file = output_dir / f"test_regression_{slug}.py"
    target_file.write_text(generated_code, encoding="utf-8")
    return target_file
