# Contributing to Consensus Code Repair

Thank you for your interest in contributing to **Consensus Code Repair**!

This project provides an autonomous multi-agent skill for full-codebase static auditing, fault localization, competitive multi-agent proposal debate, web-verified arbitration, and guardrailed rollback remediation. The static engine is the `ccr` Rust binary.

---

## 🛠️ Development Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/mrlucifer006/consensus-code-repair.git
   cd consensus-code-repair
   ```

2. **Install Rust 1.85+** from [rustup.rs](https://rustup.rs).

3. **Build, test and lint**:
   ```bash
   cargo test
   cargo fmt --all --check
   cargo clippy --all-targets -- -D warnings
   cargo run --release -- scan . /tmp/self_scan.json
   ```

---

## 🧪 Adding Scanner Rules

Rules live in `src/rules/`, one module per language family (`python.rs`, `javascript.rs`, `dart.rs`, `java.rs`, `cfamily.rs`, `config.rs`), with secrets and shared brace-language checks in `common.rs`.

- **Pattern rules**: add a `rule(...)` entry to the module's `RULES` list. Choose the view the regex runs on:
  - `View::Code`: comments and string contents are blanked. Use this for API calls and syntax.
  - `View::NoComments`: string literals intact. Use this when the rule must read a literal, for example `"MD5"` or an `http://` URL.
  - `View::Raw`: the untouched file, for config files and token formats.
  Use `.no_member()` to ignore method calls such as `model.eval()`, and `.when(filter)` for extra checks such as call arguments or file-level context.
- **Structural rules**: write a function that uses `SourceFile` helpers: `blocks` and `function_scope()` for brace languages, logical lines for Python, `count_word()` and `identifiers()` for usage counts.
- Give every rule a stable `rule_id` (`<lang>.<name>`), a realistic `confidence`, and remediation guidance in `details`.
- Add a test to `tests/scanner.rs` with **both** a true positive and a clean variant that must stay quiet. False positives cost agent time, so precision matters more than recall.
- New languages: map the extensions in `src/lang.rs`, pick or add a lexer `Flavor` in `src/lexer.rs`, and wire the rule pack into `src/rules/mod.rs`.

---

## 📋 Coding Guidelines

- **Fast and self-contained**: the engine must build with `cargo build` alone, with no C compiler or system libraries, so agents can bootstrap it anywhere.
- **Cross-platform**: use `std::path` APIs and report paths with `/` separators. CI runs on Linux, macOS and Windows.
- **Backward compatibility**: keep CLI flags, subcommands and the `audit_report.json` schema compatible with existing agent prompts and ledgers.

---

## 📬 Submitting Changes

1. Fork the repository and create your branch from `main`.
2. Add your improvements and tests.
3. Verify that `cargo test`, `cargo fmt --check` and `cargo clippy -- -D warnings` pass.
4. Open a Pull Request with a clear explanation of your changes.
