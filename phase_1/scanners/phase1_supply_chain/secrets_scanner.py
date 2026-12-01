"""
llm-sec — Secrets Scanner (CWE-312).

Scans text artifact contents for leaked credentials using regex patterns
and Shannon entropy analysis, with strict secret redaction, FP filtering,
and exclusion of tokenizer/vocabulary artifacts from entropy checks.
"""

from __future__ import annotations

import math
import os
import re
from collections import Counter

from phase_1.scanners.base_scanner import BaseScanner

SECRET_PATTERNS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "github_token": r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})",
    "openai_key": r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}",
    "anthropic_key": r"sk-ant-[A-Za-z0-9_-]{32,}",
    "hf_token": r"hf_[A-Za-z0-9]{30,}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "generic_password": r'(?i)\b(?:password|passwd|secret|api_key|apikey|access_token|auth_token)\s*[=:]\s*["\']([^"\'\s]{8,})["\']',
    "connection_string": r"(?i)(?:mongodb|postgres|postgresql|mysql|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+",
}

TEXT_EXTENSIONS = {"py", "txt", "yaml", "yml", "json", "md", "env", "cfg", "ini", "toml"}

TOKENIZER_ENTROPY_SKIP_FILES = {
    "tokenizer.json",
    "vocab.json",
    "merges.txt",
    "sentencepiece.bpe.model",
    "tokenizer_config.json",
    "special_tokens_map.json",
}

PLACEHOLDER_SUBSTRINGS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "<your",
    "dummy",
    "xxxx",
    "test_",
    "redacted",
)


class SecretsScanner(BaseScanner):
    """Detects and redacts hardcoded credentials and high-entropy tokens."""

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []
        for file in manifest.files:
            ext = (file.file_type or "").lower()
            is_env = file.name.lower().endswith(".env") or ".env." in file.name.lower()
            if file.content and (ext in TEXT_EXTENSIONS or is_env):
                findings.extend(self._scan_content(file.content, file.name))
        return findings

    def _scan_content(self, content: str, filename: str) -> list[dict]:
        findings: list[dict] = []
        matched_tokens: set[tuple[int, str]] = set()
        basename = os.path.basename(filename.replace("\\", "/")).lower()
        skip_entropy = basename in TOKENIZER_ENTROPY_SKIP_FILES

        for lineno, line in enumerate(content.splitlines(), 1):
            # 1. Explicit pattern matching (active even on tokenizer files)
            for secret_type, pattern in SECRET_PATTERNS.items():
                for m in re.finditer(pattern, line):
                    val = m.group(1) if secret_type == "generic_password" and m.lastindex else m.group(0)
                    if secret_type == "generic_password" and self._is_placeholder(val):
                        continue
                    redacted = self._redact(val)
                    matched_tokens.add((lineno, val))
                    findings.append(
                        self._make_finding(
                            "CRITICAL",
                            "LLMSEC-SEC-001",
                            f"Possible {secret_type} detected: {redacted}",
                            filename,
                            line=lineno,
                            cwe="CWE-312",
                            owasp="LLM06",
                            confidence=0.95,
                        )
                    )

            if skip_entropy:
                continue

            # 2. Shannon entropy analysis for unknown secret formats
            for token in re.findall(r"[A-Za-z0-9+/=_-]{24,}", line):
                if any(token in mval or mval in token for ln, mval in matched_tokens if ln == lineno):
                    continue
                if self._is_likely_code_identifier(token):
                    continue
                ent = self._entropy(token)
                if ent > 4.5:
                    redacted = self._redact(token)
                    matched_tokens.add((lineno, token))
                    findings.append(
                        self._make_finding(
                            "HIGH",
                            "LLMSEC-SEC-002",
                            f"High-entropy string (entropy={ent:.2f}): {redacted}",
                            filename,
                            line=lineno,
                            cwe="CWE-312",
                            owasp="LLM06",
                            confidence=0.75,
                        )
                    )

        return findings

    @staticmethod
    def _redact(val: str) -> str:
        if len(val) <= 8:
            return "****"
        return f"{val[:4]}****{val[-4:]}"

    @staticmethod
    def _is_placeholder(val: str) -> bool:
        lower = val.lower()
        if len(set(lower)) <= 3:
            return True
        return any(p in lower for p in PLACEHOLDER_SUBSTRINGS)

    @staticmethod
    def _is_likely_code_identifier(token: str) -> bool:
        has_digit = any(c.isdigit() for c in token)
        if not has_digit and ("_" in token or "-" in token):
            return True
        if len(set(token)) < 10:
            return True
        return False

    @staticmethod
    def _entropy(s: str) -> float:
        """Calculate Shannon entropy (bits/char) of a string."""
        if not s:
            return 0.0
        counts = Counter(s)
        total = len(s)
        return -sum((c / total) * math.log2(c / total) for c in counts.values())
