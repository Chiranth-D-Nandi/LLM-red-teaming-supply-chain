"""
llm-sec — Serialization Scanner (CWE-502).

Flags unsafe serialization formats (pickle, PyTorch checkpoints) and
statically inspects pickle opcode streams (GLOBAL, INST, STACK_GLOBAL)
without ever executing pickle.load(). Also inspects ZIP-wrapped PyTorch
checkpoints (.pt/.pth/.bin/.ckpt) when raw bytes are present.
"""

from __future__ import annotations

import io
import logging
import pickletools
import zipfile

from phase_1.scanners.base_scanner import BaseScanner

logger = logging.getLogger(__name__)

# Normalize platform-specific os modules pickled by Python
MODULE_ALIASES = {
    "posix": "os",
    "nt": "os",
    "__builtin__": "builtins",
}

DANGEROUS_GLOBALS: set[tuple[str, str]] = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "execl"),
    ("os", "execle"),
    ("os", "execlp"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execvp"),
    ("os", "spawnl"),
    ("os", "spawnv"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "run"),
    ("subprocess", "check_output"),
    ("subprocess", "check_call"),
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "compile"),
    ("builtins", "__import__"),
    ("commands", "getoutput"),
    ("commands", "getstatusoutput"),
    ("pty", "spawn"),
    ("marshal", "loads"),
    ("runpy", "run_path"),
    ("runpy", "run_module"),
    ("importlib", "import_module"),
    ("webbrowser", "open"),
    ("socket", "socket"),
    ("socket", "create_connection"),
    ("urllib.request", "urlopen"),
    ("urllib.request", "urlretrieve"),
    ("http.client", "HTTPConnection"),
    ("http.client", "HTTPSConnection"),
    ("ctypes", "CDLL"),
    ("ctypes", "windll"),
}

DANGEROUS_MODULES: set[str] = {
    "subprocess",
    "commands",
    "pty",
    "runpy",
    "ctypes",
}


class SerializationScanner(BaseScanner):
    """Static CWE-502 scanner for pickle and PyTorch checkpoint artifacts."""

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []

        for file in manifest.files:
            ext = (file.file_type or "").lower()

            if ext in ("pkl", "pickle"):
                findings.append(
                    self._make_finding(
                        "CRITICAL",
                        "LLMSEC-ART-001",
                        "Unsafe pickle serialization format",
                        file.name,
                        owasp="LLM05",
                        cwe="CWE-502",
                    )
                )
                if file.content_bytes:
                    for call in self._inspect_bytes(file.content_bytes, file.name):
                        findings.append(
                            self._make_finding(
                                "CRITICAL",
                                "LLMSEC-ART-002",
                                f"Pickle file would execute: {call}",
                                file.name,
                                owasp="LLM05",
                                cwe="CWE-502",
                                confidence=1.0,
                                scope="changed",
                                impact_categories=["integrity_high"],
                            )
                        )

            elif ext in ("pt", "pth", "bin", "ckpt"):
                findings.append(
                    self._make_finding(
                        "HIGH",
                        "LLMSEC-ART-003",
                        "PyTorch/binary checkpoint may use pickle serialization internally",
                        file.name,
                        owasp="LLM05",
                        cwe="CWE-502",
                    )
                )
                if file.content_bytes:
                    for call in self._inspect_bytes(file.content_bytes, file.name):
                        findings.append(
                            self._make_finding(
                                "CRITICAL",
                                "LLMSEC-ART-002",
                                f"Checkpoint pickle stream would execute: {call}",
                                file.name,
                                owasp="LLM05",
                                cwe="CWE-502",
                                confidence=1.0,
                                scope="changed",
                                impact_categories=["integrity_high"],
                            )
                        )

        return findings

    def _inspect_bytes(self, data: bytes, filename: str) -> list[str]:
        """Inspect raw pickle bytes or ZIP-packaged PyTorch checkpoint bytes."""
        if data[:4] == b"PK\x03\x04":
            found: list[str] = []
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for name in zf.namelist():
                        if name.endswith(".pkl") or name.endswith("data.pkl"):
                            with zf.open(name) as member:
                                for call in self._inspect_pickle_opcodes(member.read(), f"{filename}:{name}"):
                                    if call not in found:
                                        found.append(call)
            except zipfile.BadZipFile as exc:
                logger.warning("Malformed ZIP checkpoint %s: %s", filename, exc)
            return found

        return self._inspect_pickle_opcodes(data, filename)

    def _inspect_pickle_opcodes(self, data: bytes, filename: str = "<bytes>") -> list[str]:
        """Statically walk pickle opcodes (GLOBAL, INST, STACK_GLOBAL) for dangerous calls."""
        dangerous_found: list[str] = []
        string_stack: list[str] = []
        memo: dict[int, object] = {}

        try:
            for opcode, arg, _pos in pickletools.genops(data):
                op_name = opcode.name

                # Track string operands pushed to stack for STACK_GLOBAL (proto >= 4)
                if op_name in (
                    "SHORT_BINUNICODE",
                    "BINUNICODE",
                    "BINUNICODE8",
                    "SHORT_BINSTRING",
                    "BINSTRING",
                    "UNICODE",
                    "STRING",
                ) and isinstance(arg, str):
                    string_stack.append(arg)
                elif op_name in ("BINPUT", "LONG_BINPUT") and string_stack:
                    memo[int(arg)] = string_stack[-1]
                elif op_name == "MEMOIZE" and string_stack:
                    memo[len(memo)] = string_stack[-1]
                elif op_name in ("BINGET", "LONG_BINGET"):
                    val = memo.get(int(arg))
                    if isinstance(val, str):
                        string_stack.append(val)
                elif op_name in ("GLOBAL", "INST") and isinstance(arg, str):
                    # Format is "module name" (space-separated)
                    parts = arg.split(" ", 1)
                    if len(parts) == 2:
                        self._check_global(parts[0], parts[1], dangerous_found)
                elif op_name == "STACK_GLOBAL":
                    if len(string_stack) >= 2:
                        attr_name = string_stack.pop()
                        mod_name = string_stack.pop()
                        self._check_global(mod_name, attr_name, dangerous_found)
                elif op_name in ("POP", "POP_MARK"):
                    if string_stack:
                        string_stack.pop()
                elif op_name == "EMPTY_DICT":
                    pass
        except Exception as exc:
            logger.debug("Pickle opcode parse ended early on %s: %s", filename, exc)

        return dangerous_found

    @staticmethod
    def _check_global(module: str, attr: str, dangerous_found: list[str]) -> None:
        norm_mod = MODULE_ALIASES.get(module, module)
        pair = (norm_mod, attr)
        canonical = f"{norm_mod}.{attr}"

        is_dangerous = (
            pair in DANGEROUS_GLOBALS
            or norm_mod in DANGEROUS_MODULES
            or norm_mod.startswith("subprocess")
        )
        if is_dangerous and canonical not in dangerous_found:
            dangerous_found.append(canonical)
