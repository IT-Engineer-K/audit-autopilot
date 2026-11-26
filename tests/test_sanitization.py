"""Repository-wide confidentiality and sanitization verification tests."""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", "build", "dist"}
_TEXT_EXTENSIONS = {".py", ".md", ".toml", ".txt", ".json", ".yml", ".yaml", ".cfg", ".ini", ".gitignore"}


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in _TEXT_EXTENSIONS or path.name in {".gitignore", "py.typed"}:
            files.append(path)
    return sorted(files)


def _build_forbidden_vendor_regex() -> re.Pattern[str] | None:
    # Loaded from environment variable so private terms are never hardcoded in source.
    tokens = [
        re.escape(term.strip())
        for term in os.environ.get("SANITIZATION_FORBIDDEN_TERMS", "").split(",")
        if term.strip()
    ]
    if not tokens:
        return None
    return re.compile("|".join(tokens), flags=re.IGNORECASE)


def _build_url_regex() -> re.Pattern[str]:
    scheme = "".join(["ht", "tp", "s?"])
    return re.compile(scheme + r"://", flags=re.IGNORECASE)


def _build_real_phone_regex() -> re.Pattern[str]:
    # Matches realistic non-zero phone patterns while permitting the 000-0000-0000 placeholder.
    return re.compile(r"\b(?:0[1-9]\d{0,3}|[1-9]\d{1,2})-\d{2,4}-\d{4}\b")


def _build_invoice_reg_id_regex() -> re.Pattern[str]:
    return re.compile(r"\bT\d{13}\b")


class TestRepositorySanitization(unittest.TestCase):
    """Ensure the repository contains zero forbidden names, URLs, or real PII patterns."""

    def test_no_forbidden_vendor_names(self) -> None:
        pattern = _build_forbidden_vendor_regex()
        if pattern is None:
            return
        hits: list[str] = []
        for file_path in _iter_repo_text_files():
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for match in pattern.finditer(content):
                hits.append(f"{file_path.relative_to(REPO_ROOT)}: {match.group(0)!r}")
        self.assertEqual(hits, [], msg=f"Forbidden vendor/service tokens found: {hits}")

    def test_no_http_or_https_urls(self) -> None:
        pattern = _build_url_regex()
        hits: list[str] = []
        for file_path in _iter_repo_text_files():
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for match in pattern.finditer(content):
                hits.append(f"{file_path.relative_to(REPO_ROOT)}: {match.group(0)!r}")
        self.assertEqual(hits, [], msg=f"Unexpected URLs found: {hits}")

    def test_no_real_phone_or_invoice_id_patterns(self) -> None:
        phone_re = _build_real_phone_regex()
        reg_re = _build_invoice_reg_id_regex()
        hits: list[str] = []
        for file_path in _iter_repo_text_files():
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for match in phone_re.finditer(content):
                hits.append(f"{file_path.relative_to(REPO_ROOT)}: phone={match.group(0)!r}")
            for match in reg_re.finditer(content):
                hits.append(f"{file_path.relative_to(REPO_ROOT)}: reg_id={match.group(0)!r}")
        self.assertEqual(hits, [], msg=f"Real phone/invoice ID patterns found: {hits}")


if __name__ == "__main__":
    unittest.main()
