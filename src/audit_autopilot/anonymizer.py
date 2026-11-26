"""Deterministic anonymization, PII leak verification, and regression test generation."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from audit_autopilot.models import AuditResult, CandidateRecord

_STORE_KEYS: frozenset[str] = frozenset(
    {
        "store",
        "store_name",
        "merchant",
        "merchant_name",
        "shop",
        "shop_name",
        "branch",
        "branch_name",
    }
)

_ENTITY_KEYS: frozenset[str] = frozenset(
    {
        "entity",
        "entity_name",
        "vendor",
        "vendor_name",
        "customer",
        "customer_name",
        "issuer",
        "payee",
        "counterparty",
        "company",
        "company_name",
        "organization",
        "name",
    }
)

_AMOUNT_KEYS: frozenset[str] = frozenset(
    {
        "amount",
        "total",
        "total_amount",
        "subtotal",
        "tax",
        "tax_amount",
        "price",
        "unit_price",
        "fee",
        "balance",
        "payment_amount",
    }
)

_PHONE_KEYS: frozenset[str] = frozenset(
    {"phone", "phone_number", "tel", "telephone", "fax", "mobile"}
)

_REG_ID_KEYS: frozenset[str] = frozenset(
    {
        "registration_id",
        "registration_number",
        "tax_id",
        "invoice_id",
        "invoice_number",
        "reg_id",
        "reg_no",
    }
)

_EMAIL_KEYS: frozenset[str] = frozenset({"email", "email_address", "contact_email"})

_PHONE_RE = re.compile(
    r"(?:\+\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]\d{2,4}[\s-]\d{3,4})"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_REG_ID_RE = re.compile(r"\b(?:T\d{13}|[A-Z]{2,4}-\d{6,14})\b")
_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://\S+")
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:[$¥€£]\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\b\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?\b)"
)

PLACEHOLDER_PHONE = "000-0000-0000"
PLACEHOLDER_REG_ID = "REG_0000000000000"
PLACEHOLDER_URL = "REDACTED_URL"


class AnonymizationContext:
    """Maintains deterministic raw-to-placeholder mappings across a test cluster."""

    def __init__(self) -> None:
        self._store_map: dict[str, str] = {}
        self._entity_map: dict[str, str] = {}
        self._email_map: dict[str, str] = {}
        self._amount_map: dict[str, int] = {}
        self._raw_sensitive: list[str] = []

    @property
    def raw_sensitive_values(self) -> list[str]:
        """Return all raw sensitive strings collected during anonymization."""
        return list(dict.fromkeys(self._raw_sensitive))

    def _record_sensitive(self, raw_value: str) -> None:
        cleaned = raw_value.strip()
        if (
            cleaned
            and cleaned not in (PLACEHOLDER_PHONE, PLACEHOLDER_REG_ID, PLACEHOLDER_URL)
            and not cleaned.endswith("@example.invalid")
        ):
            self._raw_sensitive.append(cleaned)

    def map_store(self, raw: str) -> str:
        """Map a raw store/merchant name to a deterministic STORE_NNN placeholder."""
        key = raw.strip()
        if not key:
            return ""
        self._record_sensitive(key)
        if key not in self._store_map:
            self._store_map[key] = f"STORE_{len(self._store_map) + 1:03d}"
        return self._store_map[key]

    def map_entity(self, raw: str) -> str:
        """Map a raw entity/organization name to a deterministic ENTITY_NNN placeholder."""
        key = raw.strip()
        if not key:
            return ""
        self._record_sensitive(key)
        if key not in self._entity_map:
            self._entity_map[key] = f"ENTITY_{len(self._entity_map) + 1:03d}"
        return self._entity_map[key]

    def map_email(self, raw: str) -> str:
        """Map a raw email address to a synthetic RFC 2606 .invalid address."""
        key = raw.strip()
        if not key:
            return ""
        self._record_sensitive(key)
        if key not in self._email_map:
            self._email_map[key] = f"user{len(self._email_map) + 1:03d}@example.invalid"
        return self._email_map[key]

    def map_amount(self, raw: Any) -> int:
        """Map a raw monetary amount to a deterministic synthetic integer amount."""
        raw_str = str(raw).strip()
        if raw_str:
            self._record_sensitive(raw_str)
            digits_only = re.sub(r"[^\d.]", "", raw_str)
            if digits_only and digits_only != raw_str:
                self._record_sensitive(digits_only)
        if raw_str not in self._amount_map:
            self._amount_map[raw_str] = 1000 + (len(self._amount_map) * 500)
        return self._amount_map[raw_str]

    def sanitize_text(self, text: str) -> str:
        """Replace known entities/stores and regex-matched PII in free-form text."""
        if not text:
            return ""
        result = text

        # Replace longer known entity/store strings first to avoid partial collisions.
        replacements: list[tuple[str, str]] = []
        replacements.extend(self._store_map.items())
        replacements.extend(self._entity_map.items())
        replacements.extend(self._email_map.items())
        replacements.sort(key=lambda pair: len(pair[0]), reverse=True)
        for raw_val, placeholder in replacements:
            if raw_val:
                result = re.sub(re.escape(raw_val), placeholder, result, flags=re.IGNORECASE)

        def _replace_url(match: re.Match[str]) -> str:
            self._record_sensitive(match.group(0))
            return PLACEHOLDER_URL

        def _replace_email(match: re.Match[str]) -> str:
            token = match.group(0)
            if token.endswith("@example.invalid"):
                return token
            return self.map_email(token)

        def _replace_reg_id(match: re.Match[str]) -> str:
            token = match.group(0)
            if token == PLACEHOLDER_REG_ID:
                return token
            self._record_sensitive(token)
            return PLACEHOLDER_REG_ID

        def _replace_phone(match: re.Match[str]) -> str:
            token = match.group(0)
            if token == PLACEHOLDER_PHONE:
                return token
            self._record_sensitive(token)
            return PLACEHOLDER_PHONE

        def _replace_amount(match: re.Match[str]) -> str:
            return str(self.map_amount(match.group(0)))

        result = _URL_RE.sub(_replace_url, result)
        result = _EMAIL_RE.sub(_replace_email, result)
        result = _REG_ID_RE.sub(_replace_reg_id, result)
        result = _PHONE_RE.sub(_replace_phone, result)
        result = _CURRENCY_AMOUNT_RE.sub(_replace_amount, result)
        return result

    def anonymize_fields(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        """Recursively anonymize a field_values dictionary."""
        sanitized: dict[str, Any] = {}
        for key, value in fields.items():
            lower_key = key.lower().strip()
            if isinstance(value, dict):
                sanitized[key] = self.anonymize_fields(value)
            elif isinstance(value, list):
                sanitized[key] = [
                    self.anonymize_fields(item)
                    if isinstance(item, dict)
                    else self.sanitize_text(str(item))
                    if isinstance(item, str)
                    else item
                    for item in value
                ]
            elif lower_key in _STORE_KEYS and isinstance(value, str):
                sanitized[key] = self.map_store(value)
            elif lower_key in _ENTITY_KEYS and isinstance(value, str):
                sanitized[key] = self.map_entity(value)
            elif lower_key in _PHONE_KEYS and isinstance(value, str):
                self._record_sensitive(value)
                sanitized[key] = PLACEHOLDER_PHONE
            elif lower_key in _REG_ID_KEYS and isinstance(value, str):
                self._record_sensitive(value)
                sanitized[key] = PLACEHOLDER_REG_ID
            elif lower_key in _EMAIL_KEYS and isinstance(value, str):
                sanitized[key] = self.map_email(value)
            elif lower_key in _AMOUNT_KEYS and value is not None:
                sanitized[key] = self.map_amount(value)
            elif isinstance(value, str):
                sanitized[key] = self.sanitize_text(value)
            else:
                sanitized[key] = value
        return sanitized


def anonymize_record_data(
    field_values: Mapping[str, Any],
    raw_text: str = "",
    evidence: str = "",
    extra_sensitive: Iterable[str] = (),
    ctx: AnonymizationContext | None = None,
) -> tuple[dict[str, Any], str, str, list[str]]:
    """Anonymize structured fields, raw text, and evidence text.

    Returns (anonymized_fields, anonymized_raw_text, anonymized_evidence, raw_sensitive_values).
    """
    context = ctx if ctx is not None else AnonymizationContext()
    for item in extra_sensitive:
        if item and item.strip():
            context.map_entity(item)

    anon_fields = context.anonymize_fields(field_values)
    anon_raw_text = context.sanitize_text(raw_text)
    anon_evidence = context.sanitize_text(evidence)
    return anon_fields, anon_raw_text, anon_evidence, context.raw_sensitive_values


def check_no_pii_leak(
    generated_code: str,
    raw_sensitive_values: Iterable[str],
) -> list[str]:
    """Verify that generated test code contains zero leaked raw sensitive values or PII patterns.

    Returns a list of detected leak descriptions; an empty list means no leaks were found.
    """
    leaks: list[str] = []
    lowered_code = generated_code.lower()

    for raw in raw_sensitive_values:
        cleaned = str(raw).strip()
        if not cleaned:
            continue
        if cleaned.isdigit() or re.fullmatch(r"\d+(?:\.\d+)?", cleaned):
            # Numeric amounts: check as standalone numeric token to avoid matching line numbers or IDs.
            if re.search(rf"(?<![\w.]){re.escape(cleaned)}(?![\w.])", generated_code):
                leaks.append(f"raw_amount:{cleaned}")
        elif len(cleaned) >= 2:
            if cleaned.lower() in lowered_code:
                leaks.append(f"raw_value:{cleaned}")

    for match in _EMAIL_RE.finditer(generated_code):
        email = match.group(0)
        if not email.endswith("@example.invalid"):
            leaks.append(f"raw_email:{email}")

    for match in _PHONE_RE.finditer(generated_code):
        phone = match.group(0)
        if phone != PLACEHOLDER_PHONE:
            leaks.append(f"raw_phone:{phone}")

    for match in _REG_ID_RE.finditer(generated_code):
        reg_id = match.group(0)
        if reg_id != PLACEHOLDER_REG_ID:
            leaks.append(f"raw_reg_id:{reg_id}")

    for match in _URL_RE.finditer(generated_code):
        leaks.append(f"raw_url:{match.group(0)}")

    return sorted(set(leaks))


def _safe_slug(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", name.strip().lower()).strip("_")
    return slug or "cluster"


def _camel_case(slug: str) -> str:
    return "".join(part.capitalize() for part in slug.split("_") if part) or "Cluster"


def generate_regression_test_scaffold(
    root_cause_category: str,
    results: Sequence[AuditResult],
    output_dir: Path,
    raw_records_by_id: Mapping[str, CandidateRecord] | None = None,
    min_cluster_size: int = 3,
) -> Path | None:
    """Generate a `layout_of(...)` style unittest scaffold for a root-cause cluster.

    Returns the generated file path when `len(results) >= min_cluster_size`, else `None`.
    Raises `ValueError` if `check_no_pii_leak` detects any leaked sensitive data.
    """
    if len(results) < min_cluster_size:
        return None

    ctx = AnonymizationContext()
    anonymized_cases: list[dict[str, Any]] = []

    for idx, result in enumerate(results, start=1):
        raw_record = raw_records_by_id.get(result.record_id) if raw_records_by_id else None
        raw_text = raw_record.raw_text if raw_record is not None else ""
        merged_fields: dict[str, Any] = {}
        if raw_record is not None:
            merged_fields.update(raw_record.extracted_fields)
        merged_fields.update(result.field_values)

        anon_fields, anon_text, anon_evidence, _ = anonymize_record_data(
            field_values=merged_fields,
            raw_text=raw_text,
            evidence=result.evidence,
            ctx=ctx,
        )
        anonymized_cases.append(
            {
                "case_id": f"case_{idx:03d}",
                "expected_action": result.expected_action,
                "root_cause_category": result.root_cause_category,
                "field_values": anon_fields,
                "raw_text": anon_text,
                "evidence": anon_evidence,
            }
        )

    slug = _safe_slug(root_cause_category)
    class_name = f"TestRegression{_camel_case(slug)}"
    lines: list[str] = [
        f'"""Auto-generated anonymized regression test scaffold for {root_cause_category!r}."""',
        "",
        "from __future__ import annotations",
        "",
        "import unittest",
        "from typing import Any",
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
        f'    """Regression cluster for root_cause_category={root_cause_category!r}."""',
        "",
    ]

    for case in anonymized_cases:
        method_name = f"test_{slug}_{case['case_id']}"
        lines.extend(
            [
                f"    def {method_name}(self) -> None:",
                "        fixture = layout_of(",
                f"            case_id={case['case_id']!r},",
                f"            root_cause_category={case['root_cause_category']!r},",
                f"            expected_action={case['expected_action']!r},",
                f"            fields={case['field_values']!r},",
                f"            text={case['raw_text']!r},",
                f"            evidence={case['evidence']!r},",
                "        )",
                f"        self.assertEqual(fixture['expected_action'], {case['expected_action']!r})",
                f"        self.assertEqual(fixture['root_cause_category'], {case['root_cause_category']!r})",
                "        self.assertIsInstance(fixture['fields'], dict)",
                "",
            ]
        )

    lines.extend(
        [
            'if __name__ == "__main__":',
            "    unittest.main()",
            "",
        ]
    )

    generated_code = "\n".join(lines)
    leaks = check_no_pii_leak(generated_code, ctx.raw_sensitive_values)
    if leaks:
        raise ValueError(
            f"Refusing to write regression test due to detected PII leaks: {leaks}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    target_file = output_dir / f"test_regression_{slug}.py"
    target_file.write_text(generated_code, encoding="utf-8")
    return target_file
