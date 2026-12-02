"""Deterministic anonymization and PII leak verification."""

from __future__ import annotations

import ast
import re
from typing import Any, Callable, Iterable, Mapping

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
        "店舗名",
        "店名",
        "加盟店",
        "支店名",
        "店舗",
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
        "person",
        "person_name",
        "full_name",
        "recipient",
        "会社名",
        "法人名",
        "取引先",
        "取引先名",
        "請求元",
        "請求先",
        "支払先",
        "宛名",
        "氏名",
        "名前",
        "担当者",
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
        "金額",
        "合計",
        "合計金額",
        "小計",
        "税額",
        "消費税",
        "単価",
        "料金",
        "残高",
        "支払金額",
    }
)

_PHONE_KEYS: frozenset[str] = frozenset(
    {
        "phone",
        "phone_number",
        "tel",
        "telephone",
        "fax",
        "mobile",
        "電話番号",
        "電話",
        "携帯",
        "連絡先",
    }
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
        "登録番号",
        "インボイス番号",
        "事業者番号",
        "法人番号",
    }
)

_EMAIL_KEYS: frozenset[str] = frozenset(
    {"email", "email_address", "contact_email", "メール", "メールアドレス"}
)

_ADDRESS_KEYS: frozenset[str] = frozenset(
    {"address", "street_address", "postal_code", "zip", "zip_code", "住所", "所在地", "郵便番号"}
)

_ACCOUNT_KEYS: frozenset[str] = frozenset(
    {
        "bank_account",
        "account_number",
        "card_number",
        "credit_card",
        "口座番号",
        "口座",
        "クレジットカード",
    }
)

# Strictly 1-to-1 character folding so slice offsets match original text identically.
_FOLD_MAP: dict[int, int] = {
    **{code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)},
    0x3000: ord(" "),
    0xFFE5: ord("¥"),
    0x2010: ord("-"),
    0x2011: ord("-"),
    0x2012: ord("-"),
    0x2013: ord("-"),
    0x2014: ord("-"),
    0x2015: ord("-"),
    0x2212: ord("-"),
}

_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>\]\)）)」』】、。]+"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
_REG_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:T\d{13}|[A-Z]{2,4}-\d{6,14})(?![A-Za-z0-9])"
)
_CARD_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{1,7}|\d{13,19})(?![A-Za-z0-9_-])"
)
_POSTAL_RE = re.compile(r"〒\s*\d{3}-?\d{4}")
_BANK_ACCOUNT_RE = re.compile(
    r"(?:(?:普通|当座|貯蓄)\s*(?:口座)?|口座番号[:：\s]*)\s*\d{6,8}"
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?<!\d-)(?<!_)(?:\+\d{1,3}[\s-]?)?"
    r"(?:\(\d{2,4}\)\d{2,4}[-\s]?\d{3,4}"
    r"|\d{2,4}\(\d{2,4}\)\d{3,4}"
    r"|\(?\d{2,4}\)?[\s-]\d{2,4}[\s-]\d{3,4}"
    r"|0[5789]0\d{8}|0\d{9,10})(?!\d)(?!-\d)"
)
_JP_CORP_RE = re.compile(
    r"(?:(?:株式会社|有限会社|合同会社|合資会社|一般社団法人|一般財団法人|特定非営利活動法人|NPO法人|㈱|㈲)"
    r"[ \t]*[^\s,。、()（）「」『』:：\n]{1,30}"
    r"|[^\s,。、()（）「」『』:：\n]{1,30}(?:株式会社|有限会社|合同会社|合資会社))"
)
_JP_PERSON_RE = re.compile(
    r"([^\s,。、()（）「」『』:：\n]{1,20})\s*(?:様|御中|殿)"
)
_JP_ADDRESS_RE = re.compile(
    r"(?:北海道|東京都|(?:大阪|京都)府|[^\W\d_]{2,3}県)[^\s,。、()（）「」『』\n]{2,40}"
)
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:[$¥€£]\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?"
    r"|[$¥€£]\s?\d+(?:\.\d{1,2})?"
    r"|(?<![\d.])\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?(?:\s*円)?"
    r"|(?<![\d.])\d+(?:\.\d{1,2})?\s*円)"
)

_GENERIC_HONORIFIC_STEMS: frozenset[str] = frozenset(
    {"お客", "お客様", "皆", "皆様", "各位", "貴社", "御社", "担当"}
)

PLACEHOLDER_PHONE = "000-0000-0000"
PLACEHOLDER_REG_ID = "REG_0000000000000"
PLACEHOLDER_URL = "REDACTED_URL"
PLACEHOLDER_CARD = "0000-0000-0000-0000"
PLACEHOLDER_POSTAL = "〒000-0000"
PLACEHOLDER_ACCOUNT = "ACCOUNT_0000000"

_ALL_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        PLACEHOLDER_PHONE,
        PLACEHOLDER_REG_ID,
        PLACEHOLDER_URL,
        PLACEHOLDER_CARD,
        PLACEHOLDER_POSTAL,
        PLACEHOLDER_ACCOUNT,
    }
)


def fold_text(text: str) -> str:
    """Apply length-preserving fullwidth-to-ASCII/dash folding for PII matching."""
    return text.translate(_FOLD_MAP)


def _sub_folded(
    text: str,
    pattern: re.Pattern[str],
    repl_fn: Callable[[str, str], str],
) -> str:
    """Run `pattern` on `fold_text(text)` and splice replacements into `text`."""
    folded = fold_text(text)
    out: list[str] = []
    last = 0
    for match in pattern.finditer(folded):
        start, end = match.span()
        out.append(text[last:start])
        out.append(repl_fn(text[start:end], match.group(0)))
        last = end
    if last == 0:
        return text
    out.append(text[last:])
    return "".join(out)


class AnonymizationContext:
    """Maintains deterministic raw-to-placeholder mappings across a test cluster."""

    def __init__(self) -> None:
        self._store_map: dict[str, str] = {}
        self._entity_map: dict[str, str] = {}
        self._address_map: dict[str, str] = {}
        self._email_map: dict[str, str] = {}
        self._amount_map: dict[str, int] = {}
        self._forbidden_amount_strs: set[str] = set()
        self._raw_sensitive: list[str] = []

    @property
    def raw_sensitive_values(self) -> list[str]:
        """Return all raw sensitive strings collected during anonymization."""
        return list(dict.fromkeys(self._raw_sensitive))

    def _record_sensitive(self, raw_value: str) -> None:
        cleaned = raw_value.strip()
        if (
            cleaned
            and cleaned not in _ALL_PLACEHOLDERS
            and not cleaned.endswith("@example.invalid")
        ):
            self._raw_sensitive.append(cleaned)
            folded = fold_text(cleaned)
            if folded != cleaned:
                self._raw_sensitive.append(folded)

    def _record_raw_amount(self, raw: Any) -> None:
        raw_str = str(raw).strip()
        if not raw_str:
            return
        self._record_sensitive(raw_str)
        folded = fold_text(raw_str)
        digits_only = re.sub(r"[^\d.]", "", folded)
        if digits_only:
            self._forbidden_amount_strs.add(digits_only)
            if "." in digits_only:
                self._forbidden_amount_strs.add(digits_only.split(".", 1)[0])
            if digits_only != raw_str:
                self._record_sensitive(digits_only)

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
        """Map a raw entity/organization/person name to an ENTITY_NNN placeholder."""
        key = raw.strip()
        if not key:
            return ""
        self._record_sensitive(key)
        if key not in self._entity_map:
            self._entity_map[key] = f"ENTITY_{len(self._entity_map) + 1:03d}"
        return self._entity_map[key]

    def map_address(self, raw: str) -> str:
        """Map a raw street address to a deterministic ADDR_NNN placeholder."""
        key = raw.strip()
        if not key:
            return ""
        self._record_sensitive(key)
        if key not in self._address_map:
            self._address_map[key] = f"ADDR_{len(self._address_map) + 1:03d}"
        return self._address_map[key]

    def map_email(self, raw: str) -> str:
        """Map a raw email address to a synthetic RFC 2606 .invalid address."""
        key = fold_text(raw.strip())
        if not key:
            return ""
        self._record_sensitive(raw.strip())
        self._record_sensitive(key)
        if key not in self._email_map:
            self._email_map[key] = f"user{len(self._email_map) + 1:03d}@example.invalid"
        return self._email_map[key]

    def map_amount(self, raw: Any) -> int:
        """Map a raw monetary amount to a collision-free synthetic integer amount."""
        raw_str = fold_text(str(raw).strip())
        self._record_raw_amount(raw)
        if raw_str not in self._amount_map:
            candidate = 1000 + (len(self._amount_map) * 500)
            used = set(self._amount_map.values())
            while str(candidate) in self._forbidden_amount_strs or candidate in used:
                candidate += 500
            self._amount_map[raw_str] = candidate
        return self._amount_map[raw_str]

    def collect_from_text(self, text: str) -> None:
        """Pass 1: pre-register sensitive tokens and raw amounts from free-form text."""
        if not text:
            return
        folded = fold_text(text)
        for regex in (_URL_RE, _REG_ID_RE, _CARD_RE, _POSTAL_RE, _BANK_ACCOUNT_RE, _PHONE_RE):
            for match in regex.finditer(folded):
                s, e = match.span()
                self._record_sensitive(text[s:e])
        for match in _EMAIL_RE.finditer(folded):
            if not match.group(0).endswith("@example.invalid"):
                s, e = match.span()
                self.map_email(text[s:e])
        for match in _JP_CORP_RE.finditer(folded):
            s, e = match.span()
            self.map_entity(text[s:e])
        for match in _JP_PERSON_RE.finditer(folded):
            stem = match.group(1).strip()
            if stem and stem not in _GENERIC_HONORIFIC_STEMS:
                s, e = match.span()
                self.map_entity(text[s:e])
        for match in _JP_ADDRESS_RE.finditer(folded):
            s, e = match.span()
            self.map_address(text[s:e])
        for match in _CURRENCY_AMOUNT_RE.finditer(folded):
            self._record_raw_amount(match.group(0))

    def collect_from_value(self, value: Any, key_hint: str = "") -> None:
        """Pass 1: recursively collect sensitive terms from dicts, lists, and scalars."""
        lower_key = key_hint.lower().strip()
        if isinstance(value, Mapping):
            for k, v in value.items():
                self.collect_from_value(v, key_hint=str(k))
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                self.collect_from_value(item, key_hint=key_hint)
            return
        if lower_key in _AMOUNT_KEYS and value is not None:
            self._record_raw_amount(value)
            return
        if not isinstance(value, str):
            return
        if lower_key in _STORE_KEYS:
            self.map_store(value)
        elif lower_key in _ENTITY_KEYS:
            self.map_entity(value)
        elif lower_key in _EMAIL_KEYS:
            self.map_email(value)
        elif lower_key in _ADDRESS_KEYS:
            self.map_address(value)
        elif lower_key in _PHONE_KEYS or lower_key in _REG_ID_KEYS or lower_key in _ACCOUNT_KEYS:
            self._record_sensitive(value)
        else:
            self.collect_from_text(value)

    def _replace_known_terms(self, text: str) -> str:
        lookup: dict[str, str] = {}
        for mapping in (self._store_map, self._entity_map, self._address_map, self._email_map):
            for raw_val, placeholder in mapping.items():
                if not raw_val:
                    continue
                lookup[raw_val.lower()] = placeholder
                lookup[fold_text(raw_val).lower()] = placeholder
        if not lookup:
            return text
        keys_sorted = sorted(lookup.keys(), key=len, reverse=True)
        combined = re.compile("|".join(re.escape(k) for k in keys_sorted), re.IGNORECASE)
        return _sub_folded(
            text,
            combined,
            lambda _raw, folded: lookup[folded.lower()],
        )

    def sanitize_text(self, text: str) -> str:
        """Replace known entities/stores/addresses and regex-matched PII in text."""
        if not text:
            return ""
        result = self._replace_known_terms(text)

        def _replace_url(raw_tok: str, _folded: str) -> str:
            self._record_sensitive(raw_tok)
            return PLACEHOLDER_URL

        def _replace_email(raw_tok: str, folded_tok: str) -> str:
            if folded_tok.endswith("@example.invalid"):
                return raw_tok
            return self.map_email(raw_tok)

        def _replace_reg_id(raw_tok: str, folded_tok: str) -> str:
            if folded_tok == PLACEHOLDER_REG_ID:
                return raw_tok
            self._record_sensitive(raw_tok)
            return PLACEHOLDER_REG_ID

        def _replace_card(raw_tok: str, folded_tok: str) -> str:
            if folded_tok == PLACEHOLDER_CARD:
                return raw_tok
            self._record_sensitive(raw_tok)
            digits = re.sub(r"\D", "", folded_tok)
            if digits:
                self._record_sensitive(digits)
            return PLACEHOLDER_CARD

        def _replace_postal(raw_tok: str, folded_tok: str) -> str:
            if folded_tok == PLACEHOLDER_POSTAL:
                return raw_tok
            self._record_sensitive(raw_tok)
            return PLACEHOLDER_POSTAL

        def _replace_account(raw_tok: str, folded_tok: str) -> str:
            if folded_tok == PLACEHOLDER_ACCOUNT:
                return raw_tok
            self._record_sensitive(raw_tok)
            return PLACEHOLDER_ACCOUNT

        def _replace_phone(raw_tok: str, folded_tok: str) -> str:
            if folded_tok == PLACEHOLDER_PHONE:
                return raw_tok
            self._record_sensitive(raw_tok)
            return PLACEHOLDER_PHONE

        def _replace_corp(raw_tok: str, _folded: str) -> str:
            return self.map_entity(raw_tok)

        def _replace_person(raw_tok: str, folded_tok: str) -> str:
            m = _JP_PERSON_RE.fullmatch(folded_tok)
            if m and m.group(1).strip() in _GENERIC_HONORIFIC_STEMS:
                return raw_tok
            return self.map_entity(raw_tok)

        def _replace_addr(raw_tok: str, _folded: str) -> str:
            return self.map_address(raw_tok)

        def _replace_amount(_raw_tok: str, folded_tok: str) -> str:
            return str(self.map_amount(folded_tok))

        result = _sub_folded(result, _URL_RE, _replace_url)
        result = _sub_folded(result, _EMAIL_RE, _replace_email)
        result = _sub_folded(result, _REG_ID_RE, _replace_reg_id)
        result = _sub_folded(result, _CARD_RE, _replace_card)
        result = _sub_folded(result, _POSTAL_RE, _replace_postal)
        result = _sub_folded(result, _BANK_ACCOUNT_RE, _replace_account)
        result = _sub_folded(result, _PHONE_RE, _replace_phone)
        result = _sub_folded(result, _JP_CORP_RE, _replace_corp)
        result = _sub_folded(result, _JP_PERSON_RE, _replace_person)
        result = _sub_folded(result, _JP_ADDRESS_RE, _replace_addr)
        result = _sub_folded(result, _CURRENCY_AMOUNT_RE, _replace_amount)
        return result

    def _anonymize_value(self, value: Any, key_hint: str = "") -> Any:
        lower_key = key_hint.lower().strip()
        if isinstance(value, Mapping):
            return self.anonymize_fields(value)
        if isinstance(value, list):
            return [self._anonymize_value(item, key_hint=key_hint) for item in value]
        if isinstance(value, tuple):
            return [self._anonymize_value(item, key_hint=key_hint) for item in value]
        if lower_key in _STORE_KEYS and isinstance(value, str):
            return self.map_store(value)
        if lower_key in _ENTITY_KEYS and isinstance(value, str):
            return self.map_entity(value)
        if lower_key in _PHONE_KEYS and isinstance(value, str):
            self._record_sensitive(value)
            return PLACEHOLDER_PHONE
        if lower_key in _REG_ID_KEYS and isinstance(value, str):
            self._record_sensitive(value)
            return PLACEHOLDER_REG_ID
        if lower_key in _EMAIL_KEYS and isinstance(value, str):
            return self.map_email(value)
        if lower_key in _ADDRESS_KEYS and isinstance(value, str):
            if _POSTAL_RE.fullmatch(fold_text(value.strip())):
                self._record_sensitive(value)
                return PLACEHOLDER_POSTAL
            return self.map_address(value)
        if lower_key in _ACCOUNT_KEYS and isinstance(value, str):
            self._record_sensitive(value)
            return PLACEHOLDER_CARD if "card" in lower_key or "カード" in lower_key else PLACEHOLDER_ACCOUNT
        if lower_key in _AMOUNT_KEYS and value is not None:
            return self.map_amount(value)
        if isinstance(value, str):
            return self.sanitize_text(value)
        return value

    def anonymize_fields(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        """Recursively anonymize a field_values dictionary."""
        return {
            key: self._anonymize_value(value, key_hint=str(key))
            for key, value in fields.items()
        }


def anonymize_record_data(
    field_values: Mapping[str, Any],
    raw_text: str = "",
    evidence: str = "",
    extra_sensitive: Iterable[str] = (),
    ctx: AnonymizationContext | None = None,
) -> tuple[dict[str, Any], str, str, list[str]]:
    """Run two-pass anonymization across structured fields, raw text, and evidence."""
    context = ctx if ctx is not None else AnonymizationContext()
    for item in extra_sensitive:
        if item and item.strip():
            context.map_entity(item)

    context.collect_from_value(field_values)
    context.collect_from_text(raw_text)
    context.collect_from_text(evidence)

    anon_fields = context.anonymize_fields(field_values)
    anon_raw_text = context.sanitize_text(raw_text)
    anon_evidence = context.sanitize_text(evidence)
    return anon_fields, anon_raw_text, anon_evidence, context.raw_sensitive_values


def _extract_payload_text_for_leak_check(generated_code: str) -> str:
    """Extract data payloads from generated test code to avoid boilerplate false positives."""
    try:
        tree = ast.parse(generated_code)
    except SyntaxError:
        return generated_code

    is_scaffold = any(
        isinstance(node, ast.FunctionDef) and node.name == "layout_of"
        for node in tree.body
    )
    if not is_scaffold:
        return generated_code

    extracted: list[str] = []

    def _collect_literals(node: ast.AST) -> None:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, int, float)) and not isinstance(node.value, bool):
                extracted.append(str(node.value))
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                _collect_literals(elt)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is not None:
                    _collect_literals(k)
                _collect_literals(v)
        elif isinstance(node, ast.Call):
            for arg in node.args:
                _collect_literals(arg)
            for kw in node.keywords:
                _collect_literals(kw.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "layout_of":
                for kw in node.keywords:
                    if kw.arg != "case_id":
                        _collect_literals(kw.value)
        elif isinstance(node, ast.Assign):
            if any(
                isinstance(t, ast.Name) and t.id == "ROOT_CAUSE_CATEGORY"
                for t in node.targets
            ):
                _collect_literals(node.value)

    return "\n".join(extracted)


def check_no_pii_leak(
    generated_code: str,
    raw_sensitive_values: Iterable[str],
) -> list[str]:
    """Verify anonymized payload contains zero leaked sensitive values or PII patterns."""
    target_text = _extract_payload_text_for_leak_check(generated_code)
    folded_target = fold_text(target_text)
    lowered_target = target_text.lower()
    lowered_folded = folded_target.lower()
    leaks: list[str] = []

    for raw in raw_sensitive_values:
        cleaned = str(raw).strip()
        if not cleaned:
            continue
        if cleaned.isdigit() or re.fullmatch(r"\d+(?:\.\d+)?", cleaned):
            if re.search(rf"(?<![\w.]){re.escape(cleaned)}(?![\w.])", folded_target):
                leaks.append(f"raw_amount:{cleaned}")
        elif len(cleaned) >= 2:
            low = cleaned.lower()
            if low in lowered_target or fold_text(low) in lowered_folded:
                leaks.append(f"raw_value:{cleaned}")

    for match in _EMAIL_RE.finditer(folded_target):
        email = match.group(0)
        if not email.endswith("@example.invalid"):
            leaks.append(f"raw_email:{email}")

    for match in _CARD_RE.finditer(folded_target):
        card = match.group(0)
        if card != PLACEHOLDER_CARD:
            leaks.append(f"raw_card:{card}")

    for match in _PHONE_RE.finditer(folded_target):
        phone = match.group(0)
        if phone != PLACEHOLDER_PHONE:
            leaks.append(f"raw_phone:{phone}")

    for match in _REG_ID_RE.finditer(folded_target):
        reg_id = match.group(0)
        if reg_id != PLACEHOLDER_REG_ID:
            leaks.append(f"raw_reg_id:{reg_id}")

    for match in _POSTAL_RE.finditer(folded_target):
        postal = match.group(0)
        if postal != PLACEHOLDER_POSTAL:
            leaks.append(f"raw_postal:{postal}")

    for match in _URL_RE.finditer(folded_target):
        leaks.append(f"raw_url:{match.group(0)}")

    return sorted(set(leaks))


def __getattr__(name: str) -> Any:
    if name in {"generate_regression_test_scaffold", "_safe_slug", "_camel_case"}:
        from audit_autopilot import scaffold

        return getattr(scaffold, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
