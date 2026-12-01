"""
llm-sec — Custom Code Scanner (AST-based, CWE-829).

Walks Python ASTs bundled with models (e.g. trust_remote_code=True modeling
scripts) to detect shell execution, dangerous dynamic execution builtins, and
outbound network calls, including import aliases and chained attribute calls.
"""

from __future__ import annotations

import ast
import logging

from phase_1.scanners.base_scanner import BaseScanner

logger = logging.getLogger(__name__)

CRITICAL_SINKS = {
    "os.system",
    "os.popen",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.spawnl",
    "os.spawnv",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.run",
    "subprocess.check_output",
    "subprocess.check_call",
    "commands.getoutput",
    "commands.getstatusoutput",
    "pty.spawn",
    "ctypes.CDLL",
    "ctypes.windll",
}

HIGH_SINKS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.request",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.urlopen",
    "httpx.get",
    "httpx.post",
    "aiohttp.ClientSession",
    "socket.socket",
    "socket.create_connection",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
}

DANGEROUS_BUILTINS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "builtins.eval",
    "builtins.exec",
    "builtins.compile",
    "builtins.__import__",
    "importlib.import_module",
    "runpy.run_path",
    "runpy.run_module",
    "marshal.loads",
}


class CustomCodeScanner(BaseScanner):
    """AST-based static scanner for trust_remote_code Python scripts."""

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []
        for filename, source in manifest.python_files.items():
            findings.extend(self._audit_file(filename, source))
        return findings

    def _audit_file(self, filename: str, source: str) -> list[dict]:
        findings: list[dict] = []
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            logger.warning("SyntaxError parsing %s: %s", filename, exc)
            return findings

        aliases = self._collect_aliases(tree)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            dotted = self._resolve_call_name(node.func, aliases)
            if not dotted:
                continue

            if dotted in CRITICAL_SINKS:
                findings.append(
                    self._make_finding(
                        "CRITICAL",
                        "LLMSEC-AST-001",
                        f"Dangerous call: {dotted}()",
                        filename,
                        line=node.lineno,
                        owasp="LLM05",
                        cwe="CWE-829",
                        confidence=0.95,
                        scope="changed",
                        impact_categories=["integrity_high"],
                    )
                )
            elif dotted in HIGH_SINKS:
                findings.append(
                    self._make_finding(
                        "HIGH",
                        "LLMSEC-AST-002",
                        f"Outbound network call: {dotted}()",
                        filename,
                        line=node.lineno,
                        owasp="LLM05",
                        cwe="CWE-829",
                        confidence=0.85,
                    )
                )
            elif dotted in DANGEROUS_BUILTINS:
                findings.append(
                    self._make_finding(
                        "CRITICAL",
                        "LLMSEC-AST-003",
                        f"Dangerous builtin/dynamic execution: {dotted}()",
                        filename,
                        line=node.lineno,
                        owasp="LLM05",
                        cwe="CWE-829",
                        confidence=0.95,
                        scope="changed",
                        impact_categories=["integrity_high"],
                    )
                )

        return findings

    @staticmethod
    def _collect_aliases(tree: ast.AST) -> dict[str, str]:
        """Map local imported names/aliases back to canonical module.symbol paths."""
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".")[0]
                    # For `import urllib.request`, local binding is `urllib`, unless `as` used
                    if alias.asname:
                        aliases[local_name] = alias.name
                    else:
                        aliases[local_name] = alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    aliases[local_name] = f"{node.module}.{alias.name}"
        return aliases

    @staticmethod
    def _resolve_call_name(func_node: ast.AST, aliases: dict[str, str]) -> str | None:
        parts: list[str] = []
        cur = func_node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        else:
            return None

        parts.reverse()
        root = parts[0]
        canonical_root = aliases.get(root, root)
        if len(parts) == 1:
            return canonical_root
        return ".".join([canonical_root, *parts[1:]])
