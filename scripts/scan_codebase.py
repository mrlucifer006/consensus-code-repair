#!/usr/bin/env python3
"""
Autonomous Codebase Scanner & Call-Graph Triage Engine
Part of the consensus-code-repair skill.
Performs static AST + heuristic analysis for:
- Dead / Unreachable code (unused imports, unreachable statements, orphan private functions)
- Common logic & runtime bugs (mutable defaults, bare/silent excepts, resource leaks)
- System vulnerabilities & insecure patterns (secrets, command/SQL injection, unsafe YAML/pickle/eval)
- Call-graph blast-radius estimation & Debate Control triage (FAST_PATH vs FULL_DEBATE)
"""

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path

IGNORE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".idea", ".vscode", "dist", "build", ".next", ".pytest_cache",
    "eggs", ".eggs", ".mypy_cache", ".ruff_cache", "coverage"
}

SECRET_PATTERNS = [
    (
        r"(?i)(?:api_key|apikey|secret_key|client_secret|password|passwd|auth_token|access_token|private_key)\s*[:=]\s*['\"][A-Za-z0-9_\-\./+=]{8,}['\"]",
        "Hardcoded credential, API key, or secret assignment detected"
    ),
    (
        r"(?i)(?:BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY)",
        "Embedded cryptographic private key block found"
    ),
    (
        r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|glpat-[A-Za-z0-9\-_]{20,})",
        "VCS personal access token (GitHub/GitLab) detected"
    ),
    (
        r"(?:AKIA[0-9A-Z]{16})",
        "AWS Access Key ID token detected"
    ),
    (
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "Hardcoded JWT bearer token detected"
    ),
]

VULN_CALL_PATTERNS = [
    (
        r"\bos\.system\s*\(",
        "os.system() execution detected (command injection risk; prefer subprocess.run with shell=False)",
        "High"
    ),
    (
        r"\bsubprocess\.(?:Popen|call|run|check_output|check_call)\s*\([\s\S]{0,200}?shell\s*=\s*True",
        "subprocess invoked with shell=True (arbitrary command injection risk)",
        "Critical"
    ),
    (
        r"\beval\s*\(",
        "Use of eval() detected (arbitrary code execution risk; use ast.literal_eval for safe parsing)",
        "Critical"
    ),
    (
        r"\bexec\s*\(",
        "Use of exec() detected (arbitrary code execution risk)",
        "Critical"
    ),
    (
        r"\b(?:pickle|cPickle|dill|shelve)\.loads?\s*\(",
        "Insecure deserialization via pickle/dill/shelve (arbitrary code execution risk)",
        "Critical"
    ),
    (
        r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader))",
        "Unsafe yaml.load() without SafeLoader (use yaml.safe_load to prevent RCE)",
        "Critical"
    ),
    (
        r"app\.run\s*\((?=[^)]*debug\s*=\s*True)(?=[^)]*host\s*=\s*['\"]0\.0\.0\.0['\"])",
        "Web server running with debug=True bound to public interface 0.0.0.0 (debugger RCE risk)",
        "Critical"
    ),
    (
        r"(?i)(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"].*?(?:%s|\{.*?\})['\"]\s*(?:%|\.format\())",
        "Potential SQL injection via string interpolation/formatting inside query execution",
        "High"
    ),
    (
        r"\b(?:md5|sha1)\s*\(",
        "Weak cryptographic hash function (MD5/SHA1) used; prefer SHA-256 or bcrypt/argon2 for passwords",
        "Medium"
    ),
    (
        r"verify\s*=\s*False",
        "TLS/SSL certificate verification disabled (verify=False exposes connection to MITM attacks)",
        "High"
    ),
]

RESOURCE_ACQUIRE_CALLS = {
    "open": "close",
    "VideoCapture": "release",
    "AudioStream": "close",
    "socket": "close",
    "connect": "close",
}


class CodeVisitor(ast.NodeVisitor):
    def __init__(self, filename, lines):
        self.filename = filename
        self.lines = lines
        self.findings = []
        self.imported_names = {}
        self.used_names = set()
        self.defined_functions = {}
        self.called_functions = set()
        self.in_with_context = 0

    def visit_Import(self, node):
        for alias in node.names:
            name = (alias.asname or alias.name).split(".")[0]
            self.imported_names[name] = (node.lineno, "import")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module == "__future__":
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            name = alias.asname or alias.name
            self.imported_names[name] = (node.lineno, "from_import")
        self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if isinstance(node.value, ast.Name):
            self.used_names.add(node.value.id)
        self.generic_visit(node)

    def visit_Call(self, node):
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            self.called_functions.add(func_name)
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            self.called_functions.add(func_name)

        self.generic_visit(node)

    def visit_With(self, node):
        self.in_with_context += 1
        self.generic_visit(node)
        self.in_with_context -= 1

    def visit_AsyncWith(self, node):
        self.in_with_context += 1
        self.generic_visit(node)
        self.in_with_context -= 1

    def _check_function_node(self, node):
        has_decorators = len(node.decorator_list) > 0
        self.defined_functions[node.name] = {
            "line": node.lineno,
            "has_decorators": has_decorators,
            "is_private": node.name.startswith("_") and not node.name.startswith("__"),
        }

        all_defaults = [d for d in list(node.args.defaults) + list(node.args.kw_defaults) if d is not None]
        for default in all_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self.findings.append({
                    "category": "bugs",
                    "severity": "Medium",
                    "file": self.filename,
                    "line": node.lineno,
                    "symbol": node.name,
                    "confidence": 0.95,
                    "title": f"Mutable default argument in '{node.name}()'",
                    "details": (
                        f"Function '{node.name}' defines a mutable default argument ({type(default).__name__}), "
                        "which persists state across invocations. Default to None and initialize inside the body."
                    )
                })

        for i, stmt in enumerate(node.body[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                unreachable_stmt = node.body[i + 1]
                self.findings.append({
                    "category": "dead_code",
                    "severity": "Low",
                    "file": self.filename,
                    "line": unreachable_stmt.lineno,
                    "symbol": node.name,
                    "confidence": 0.98,
                    "title": f"Unreachable code after {type(stmt).__name__.lower()} in '{node.name}()'",
                    "details": (
                        f"Statement at line {unreachable_stmt.lineno} in function '{node.name}' immediately "
                        f"follows '{type(stmt).__name__}' and can never execute."
                    )
                })
                break

        self._check_resource_leaks(node)
        self.generic_visit(node)

    def _check_resource_leaks(self, func_node):
        acquired_vars = {}
        released_vars = set()
        has_finally = False

        for subnode in ast.walk(func_node):
            if isinstance(subnode, (ast.With, ast.AsyncWith)):
                for item in subnode.items:
                    if item.optional_vars and isinstance(item.optional_vars, ast.Name):
                        released_vars.add(item.optional_vars.id)
            elif isinstance(subnode, ast.Try) and subnode.finalbody:
                has_finally = True
            elif isinstance(subnode, ast.Assign) and len(subnode.targets) == 1:
                target = subnode.targets[0]
                if isinstance(target, ast.Name) and isinstance(subnode.value, ast.Call):
                    call_name = None
                    if isinstance(subnode.value.func, ast.Name):
                        call_name = subnode.value.func.id
                    elif isinstance(subnode.value.func, ast.Attribute):
                        call_name = subnode.value.func.attr
                    if call_name in RESOURCE_ACQUIRE_CALLS:
                        acquired_vars[target.id] = (subnode.lineno, call_name, RESOURCE_ACQUIRE_CALLS[call_name])
            elif isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute):
                if isinstance(subnode.func.value, ast.Name):
                    var_name = subnode.func.value.id
                    if subnode.func.attr in {"close", "release", "shutdown", "disconnect"}:
                        released_vars.add(var_name)
            elif isinstance(subnode, ast.Return) and isinstance(subnode.value, ast.Name):
                released_vars.add(subnode.value.id)

        for var_name, (lineno, acquire_fn, release_fn) in acquired_vars.items():
            if var_name not in released_vars or not has_finally:
                if var_name not in released_vars:
                    self.findings.append({
                        "category": "bugs",
                        "severity": "High",
                        "file": self.filename,
                        "line": lineno,
                        "symbol": func_node.name,
                        "confidence": 0.85,
                        "title": f"Potential resource leak on '{var_name}' ({acquire_fn})",
                        "details": (
                            f"Resource '{var_name}' acquired via '{acquire_fn}()' in '{func_node.name}()' "
                            f"is never explicitly closed via '.{release_fn}()' or managed with a 'with' block."
                        )
                    })

    def visit_FunctionDef(self, node):
        self._check_function_node(node)

    def visit_AsyncFunctionDef(self, node):
        self._check_function_node(node)

    def visit_If(self, node):
        if isinstance(node.test, ast.Constant) and node.test.value in (False, 0, None, ""):
            self.findings.append({
                "category": "dead_code",
                "severity": "Low",
                "file": self.filename,
                "line": node.lineno,
                "symbol": None,
                "confidence": 0.95,
                "title": f"Invariant dead branch ('if {repr(node.test.value)}:')",
                "details": "Conditional branch predicate is a constant falsy value and will never execute."
            })
        self.generic_visit(node)

    def visit_Try(self, node):
        for handler in node.handlers:
            if handler.type is None:
                self.findings.append({
                    "category": "bugs",
                    "severity": "Medium",
                    "file": self.filename,
                    "line": handler.lineno,
                    "symbol": None,
                    "confidence": 0.92,
                    "title": "Bare 'except:' clause catches BaseException",
                    "details": (
                        "Bare 'except:' catches SystemExit, KeyboardInterrupt, and GeneratorExit, "
                        "masking critical signals. Catch 'Exception' or specific error classes instead."
                    )
                })
            elif isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException"):
                if len(handler.body) == 1 and isinstance(handler.body[0], (ast.Pass, ast.Constant)):
                    self.findings.append({
                        "category": "bugs",
                        "severity": "Medium",
                        "file": self.filename,
                        "line": handler.lineno,
                        "symbol": None,
                        "confidence": 0.90,
                        "title": "Silent exception swallowing ('except Exception: pass')",
                        "details": "Exceptions are caught and silently ignored without logging, telemetry, or fallback."
                    })
        self.generic_visit(node)

    def finalize(self):
        if not self.filename.endswith("__init__.py"):
            for name, (lineno, _) in self.imported_names.items():
                if name not in self.used_names and not name.startswith("_"):
                    self.findings.append({
                        "category": "dead_code",
                        "severity": "Low",
                        "file": self.filename,
                        "line": lineno,
                        "symbol": name,
                        "confidence": 0.95,
                        "title": f"Unused import '{name}'",
                        "details": f"Symbol '{name}' is imported at line {lineno} but never referenced in {self.filename}."
                    })

        for fn_name, meta in self.defined_functions.items():
            if meta["is_private"] and not meta["has_decorators"] and fn_name not in self.called_functions:
                self.findings.append({
                    "category": "dead_code",
                    "severity": "Medium",
                    "file": self.filename,
                    "line": meta["line"],
                    "symbol": fn_name,
                    "confidence": 0.82,
                    "title": f"Orphan private function '{fn_name}()'",
                    "details": (
                        f"Private helper '{fn_name}()' is defined at line {meta['line']} without decorators "
                        "and has zero call sites in this module."
                    )
                })


def scan_file(file_path, root_dir):
    findings = []
    try:
        rel_path = file_path.relative_to(root_dir).as_posix()
    except ValueError:
        rel_path = file_path.as_posix()

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            lines = content.splitlines()
    except Exception:
        return findings, set()

    for line_idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for pattern, desc in SECRET_PATTERNS:
            if re.search(pattern, line):
                findings.append({
                    "category": "vulnerabilities",
                    "severity": "Critical",
                    "file": rel_path,
                    "line": line_idx,
                    "symbol": None,
                    "confidence": 0.90,
                    "title": "Sensitive Information / Hardcoded Secret Disclosure",
                    "details": desc
                })

        for pattern, desc, severity in VULN_CALL_PATTERNS:
            if re.search(pattern, line):
                findings.append({
                    "category": "vulnerabilities",
                    "severity": severity,
                    "file": rel_path,
                    "line": line_idx,
                    "symbol": None,
                    "confidence": 0.92,
                    "title": "Insecure API Usage / Security Vulnerability",
                    "details": desc
                })

    called_symbols = set()
    if file_path.suffix == ".py":
        try:
            tree = ast.parse(content, filename=rel_path)
            visitor = CodeVisitor(rel_path, lines)
            visitor.visit(tree)
            visitor.finalize()
            findings.extend(visitor.findings)
            called_symbols = visitor.called_functions | visitor.used_names
        except SyntaxError as e:
            findings.append({
                "category": "bugs",
                "severity": "High",
                "file": rel_path,
                "line": e.lineno or 1,
                "symbol": None,
                "confidence": 1.0,
                "title": "Syntax Error in Python source file",
                "details": str(e)
            })
    else:
        called_symbols = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", content))

    return findings, called_symbols


def assign_triage_and_blast_radius(all_findings, global_symbol_files):
    for item in all_findings:
        symbol = item.get("symbol")
        referencing_files = sorted(global_symbol_files.get(symbol, set())) if symbol else []
        blast_count = len(referencing_files)
        item["blast_radius"] = {
            "AffectedFilesCount": blast_count,
            "ReferencingFiles": referencing_files[:10]
        }

        if (
            item["category"] == "dead_code"
            and item["severity"] == "Low"
            and item.get("confidence", 0.0) >= 0.85
            and blast_count <= 1
        ):
            item["debate_tier"] = "FAST_PATH"
        else:
            item["debate_tier"] = "FULL_DEBATE"


def scan_project(root_dir="."):
    root = Path(root_dir).resolve()
    all_findings = []
    global_symbol_files = {}

    if root.is_file():
        findings, syms = scan_file(root, root.parent)
        for s in syms:
            global_symbol_files.setdefault(s, set()).add(root.name)
        all_findings.extend(findings)
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and not d.startswith(".")]
            for filename in filenames:
                file_path = Path(dirpath) / filename
                if file_path.suffix in {".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".json", ".yaml", ".yml", ".env"}:
                    findings, syms = scan_file(file_path, root)
                    rel_name = file_path.relative_to(root).as_posix()
                    for s in syms:
                        global_symbol_files.setdefault(s, set()).add(rel_name)
                    all_findings.extend(findings)

    assign_triage_and_blast_radius(all_findings, global_symbol_files)

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    all_findings.sort(key=lambda x: (severity_order.get(x["severity"], 99), x["file"], x["line"]))
    return all_findings


def main():
    parser = argparse.ArgumentParser(
        description="Autonomous Codebase Scanner & Call-Graph Triage Engine (consensus-code-repair)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument(
        "target_dir",
        nargs="?",
        default=".",
        help="Target directory or file to scan"
    )
    parser.add_argument(
        "output_file",
        nargs="?",
        default="scan_findings.json",
        help="Path to write the findings JSON file"
    )
    parser.add_argument(
        "-o", "--output",
        dest="output_flag",
        default=None,
        help="Explicit output path (overrides output_file positional argument)"
    )
    parser.add_argument(
        "--ignore-dir",
        action="append",
        default=[],
        help="Additional directory name to ignore (can be specified multiple times)"
    )

    args = parser.parse_args()

    for extra_ignore in args.ignore_dir:
        IGNORE_DIRS.add(extra_ignore)

    target_dir = args.target_dir
    output_file = args.output_flag or args.output_file

    findings = scan_project(target_dir)

    summary = {
        "total_issues": len(findings),
        "dead_code": sum(1 for f in findings if f["category"] == "dead_code"),
        "bugs": sum(1 for f in findings if f["category"] == "bugs"),
        "vulnerabilities": sum(1 for f in findings if f["category"] == "vulnerabilities"),
        "fast_path_count": sum(1 for f in findings if f.get("debate_tier") == "FAST_PATH"),
        "full_debate_count": sum(1 for f in findings if f.get("debate_tier") == "FULL_DEBATE"),
        "findings": findings
    }

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"Scan complete. Found {len(findings)} potential issues across '{target_dir}'.")
    print(
        f"Dead Code: {summary['dead_code']} | Bugs: {summary['bugs']} | "
        f"Vulnerabilities: {summary['vulnerabilities']}"
    )
    print(
        f"Triage -> Fast-Path: {summary['fast_path_count']} | "
        f"Full Consensus Debate: {summary['full_debate_count']}"
    )
    print(f"Report saved to: {output_file}")


if __name__ == "__main__":
    main()
