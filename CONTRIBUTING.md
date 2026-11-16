# Contributing to Consensus Code Repair

Thank you for your interest in contributing to **Consensus Code Repair**!

This project provides an autonomous multi-agent skill for full-codebase static auditing, fault localization, competitive multi-agent proposal debate, web-verified arbitration, and guardrailed rollback remediation.

---

## 🛠️ Development Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/mrlucifer006/consensus-code-repair.git
   cd consensus-code-repair
   ```

2. **Verify Python environment**:
   Python 3.9+ is supported. Standard library only is required for the core scanner and report ledger (zero external runtime dependencies).

3. **Run unit tests**:
   ```bash
   python3 -m unittest discover tests -v
   ```

---

## 🧪 Adding Scanner Rules

If you'd like to extend `scripts/scan_codebase.py` with new security or bug detection rules:
- Add regex patterns to `SECRET_PATTERNS` or `VULN_CALL_PATTERNS`.
- Extend AST visitors in `CodeVisitor` (e.g. `visit_Call`, `visit_FunctionDef`, `visit_Try`).
- Ensure every new rule includes unit test coverage in `tests/test_scan_codebase.py`.

---

## 📋 Coding Guidelines

- Standard Library Preferred: Keep the core engine zero-dependency so that AI agents and developer environments can run it instantaneously without needing `pip install` or virtual environments.
- Cross-Platform Compatibility: Use `pathlib.Path` for all filesystem operations so it works across Linux, macOS, and Windows.
- Backward Compatibility: Ensure CLI flags maintain compatibility with existing agent prompts.

---

## 📬 Submitting Changes

1. Fork the repository and create your branch from `main`.
2. Add your improvements and tests.
3. Verify that all tests pass: `python3 -m unittest discover tests -v`.
4. Open a Pull Request with a clear explanation of your changes.
