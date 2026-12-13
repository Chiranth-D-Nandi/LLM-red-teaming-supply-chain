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
        has_safetensors = any(
            (file.name or "").lower().endswith(".safetensors")
            for file in getattr(manifest, "files", []) or []
        )
        format_severity = "LOW" if has_safetensors else "MEDIUM"

        for file in manifest.files:
            ext = (file.file_type or "").lower()

            if ext in ("pkl", "pickle"):
                findings.append(
                    self._make_finding(
                        format_severity,
                        "LLMSEC-ART-001",
                        "Unsafe pickle serialization format",
                        file.name,
                        owasp="LLM05",
                        cwe="CWE-502",
                        confidence=0.80,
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
                        format_severity,
                        "LLMSEC-ART-003",
                        "PyTorch/binary checkpoint may use pickle serialization internally",
                        file.name,
                        owasp="LLM05",
                        cwe="CWE-502",
                        confidence=0.75,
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
        """Statically simulate pickle VM stack (incl. MARK/POP_MARK) for dangerous calls."""
        dangerous_found: list[str] = []
        stack: list[object] = []
        memo: dict[int, object] = {}
        mark = object()
        opaque = object()
        string_ops = {
            "SHORT_BINUNICODE",
            "BINUNICODE",
            "BINUNICODE8",
            "SHORT_BINSTRING",
            "BINSTRING",
            "UNICODE",
            "STRING",
        }

        try:
            for opcode, arg, _pos in pickletools.genops(data):
                op_name = opcode.name
                stack_before = list(opcode.stack_before)
                stack_after = list(opcode.stack_after)

                if op_name == "MARK":
                    stack.append(mark)
                    continue

                if op_name in ("BINPUT", "LONG_BINPUT", "PUT"):
                    if stack and arg is not None:
                        memo[int(arg)] = stack[-1]
                    continue

                if op_name == "MEMOIZE":
                    if stack:
                        memo[len(memo)] = stack[-1]
                    continue

                if op_name in ("BINGET", "LONG_BINGET", "GET"):
                    val = memo.get(int(arg), opaque) if arg is not None else opaque
                    stack.append(val)
                    continue

                if op_name == "DUP":
                    if stack:
                        stack.append(stack[-1])
                    continue

                if op_name in ("GLOBAL", "INST") and isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    if len(parts) == 2:
                        self._check_global(parts[0], parts[1], dangerous_found)

                if op_name == "STACK_GLOBAL":
                    if len(stack) >= 2:
                        attr_name = stack.pop()
                        mod_name = stack.pop()
                        if isinstance(mod_name, str) and isinstance(attr_name, str):
                            self._check_global(mod_name, attr_name, dangerous_found)
                    stack.append(opaque)
                    continue

                # Handle stackslice/MARK-consuming opcodes (POP_MARK, TUPLE, LIST, DICT, APPENDS, SETITEMS, INST, OBJ, etc.)
                if pickletools.stackslice in stack_before:
                    slice_idx = stack_before.index(pickletools.stackslice)
                    mark_idx = max(0, slice_idx - 1)
                    # Pop back to nearest MARK sentinel
                    while stack:
                        top = stack.pop()
                        if top is mark:
                            break
                    # Pop any items expected before MARK (e.g. `list` in APPENDS, `dict` in SETITEMS)
                    for _ in range(mark_idx):
                        if stack:
                            stack.pop()
                    for _ in stack_after:
                        stack.append(opaque)
                    continue

                # Standard fixed-arity stack transition
                for _ in stack_before:
                    if stack:
                        stack.pop()

                if op_name in string_ops and isinstance(arg, str):
                    stack.append(arg)
                else:
                    for _ in stack_after:
                        stack.append(opaque)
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
