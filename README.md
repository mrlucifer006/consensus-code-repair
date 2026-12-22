# Consensus Code Repair 🛡️⚖️

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust: 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org/tools/install)
[![CI Status](https://github.com/mrlucifer006/consensus-code-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/mrlucifer006/consensus-code-repair/actions)
[![Stars](https://img.shields.io/github/stars/mrlucifer006/consensus-code-repair?style=flat&color=f7c948)](https://github.com/mrlucifer006/consensus-code-repair/stargazers)
[![Agent Skill](https://img.shields.io/badge/Skill-Claude%20%7C%20Antigravity%20%7C%20Agents-blueviolet.svg)](https://github.com/mrlucifer006/consensus-code-repair)

> **Autonomous multi-agent lifecycle for holistic codebase auditing, root-cause fault localization, and consensus-driven remediation, for Python, JavaScript/TypeScript, Dart/Flutter, Java, C and C++.**

Piecemeal bug fixing often leaves systemic vulnerabilities, orphaned code, and structural regressions behind. **Consensus Code Repair** replaces ad-hoc patch cycles with a phase-gated, 5-stage multi-agent pipeline inspired by competitive multi-agent debate ([SWE-Debate](https://arxiv.org/html/2507.23348v1)), adversarial false-positive filtering ([TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)), and trajectory-driven execution guardrails ([AgentGuard](https://arxiv.org/html/2609.16287v1)).

It has two parts:

- **`ccr`**, a single Rust binary that scans files in parallel and keeps the audit ledger and reports.
- **An agent skill** ([SKILL.md](./SKILL.md)) that guides your AI coding agent through proposing, debating, applying, testing and rolling back fixes. `ccr` records those steps; the agent carries them out.

---

## 🏗️ Architecture & 5-Phase Pipeline

```mermaid
flowchart TD
    Start["Milestone Completed / Codebase Audit Requested"] --> Phase1["Phase 1: Multi-Language Scan & Call-Graph Audit<br/>(ccr scan + Independent Auditor + False-Positive Filter)"]
    Phase1 --> Triage{"Phase 2: Severity &<br/>Blast-Radius Triage"}

    Triage -->|"Low Severity + Zero Callers<br/>(Fast-Path Queue)"| FastPath["Direct Surgical Cleanup"]
    Triage -->|"Medium/High/Critical or Contested<br/>(Full Debate Queue)"| Phase2A["Proposer Alpha<br/>(Conservative / Minimal Diff)"]
    Triage -->|"Medium/High/Critical or Contested<br/>(Full Debate Queue)"| Phase2B["Proposer Beta<br/>(Structural / Modern Architecture)"]

    Phase2A --> Critique["Cross-Examination & Red-Team Critique<br/>(Fault Propagation & Edge-Case Check)"]
    Phase2B --> Critique

    Critique --> Phase3["Phase 3: Web-Verified Arbiter<br/>(Live Docs/CVE Lookup + Weighted Rubric)"]
    FastPath --> Phase4["Phase 4: Guardrailed Implementation<br/>(Pre-Patch Snapshot + Apply + Test Suite)"]
    Phase3 --> Phase4

    Phase4 --> Verify{"Verification<br/>Passed?"}
    Verify -->|"Yes"| UpdateReport["Phase 5: Update AUDIT_REPORT.md & .html<br/>(Scores, Citations, Confidence & Status)"]
    Verify -->|"No (Regression)"| Rollback["Automatic Rollback + Guardrail Lesson<br/>(Mark REVERTED / Re-open)"]
    Rollback --> UpdateReport
```

---

## ⚡ Key Highlights

- **Multi-language static engine in Rust**: a comment- and string-aware lexer per language family blanks out comments and string literals (keeping interpolations such as `f"{x}"`, `'${x}'` and `` `${x}` ``), so rules only see real code and line numbers stay exact. Files are scanned in parallel.
- **Deep rule packs** for the six core ecosystems:

  | Language | Highlights |
  | :--- | :--- |
  | **Python** | unused imports, mutable defaults, unreachable code, bare/silent `except`, resource leaks, `eval`/`exec`, pickle/yaml, `shell=True`, SQL injection, `verify=False` |
  | **JavaScript / TypeScript** | unused imports, unreachable code, empty `catch`, `if (x = y)`, `eval`, DOM XSS sinks, `child_process` injection, SQL template injection, disabled TLS |
  | **Dart / Flutter** | controller / `StreamSubscription` / `Timer` leaks, `BuildContext`/`setState` across async gaps, unused imports, orphan private members, `badCertificateCallback`, cleartext HTTP, secrets in SharedPreferences |
  | **Java** | unused imports and private methods, leaks outside try-with-resources, SQL concatenation, deserialization, weak hash/cipher/ECB, trust-all TLS, XXE, `==` on strings |
  | **C / C++** | `gets`/`strcpy`/`sprintf`, format strings, `system`/`popen`, leaks, use-after-free, double free, `new[]`/`delete` mismatch, unused `static` functions, `goto fail` |

- **Every other language** (Go, Kotlin, Rust, C#, Swift, Scala, PHP, Ruby, shell, `.env`, JSON/YAML/TOML/XML) gets quoted hardcoded-secret, private-key and cloud/VCS token detection plus symbol indexing. Android manifests and iOS `Info.plist` are checked for debuggable builds, cleartext traffic and ATS exceptions.
- **Intelligent Blast-Radius Triage**:
  - `FAST_PATH`: Low-severity, isolated dead code referenced by at most one file skips multi-agent debate overhead.
  - `FULL_DEBATE`: All vulnerabilities and bugs trigger dual independent remediation proposals.
- **Dual Independent Proposers**:
  - **Proposer Alpha** (*Conservative*): Minimal diff, 100% backward compatibility, zero caller breakage.
  - **Proposer Beta** (*Architectural*): RAII, context managers, try-with-resources, Flutter `dispose()` lifecycles, strict typing, eradication of the root bug class.
- **Web-Verified Arbitration**: Evaluates proposals against official documentation and CVE bulletins using a deterministic 100-point rubric:
  - Security & Root-Cause Closure (40%)
  - Regression Risk & Caller Compatibility (25%)
  - Web-Verified Standards Compliance (20%)
  - Maintainability & Idiomatic Clarity (15%)
- **Rollback Guardrails**: The skill has the agent snapshot code before patching and revert it when regression tests fail. `ccr rollback` marks the issue `REVERTED` and records the lesson so the mistake isn't repeated.
- **Dual-Surface Reporting**: Machine-readable `audit_report.json`, human-friendly `AUDIT_REPORT.md`, and an interactive dashboard in `AUDIT_REPORT.html` with Chart.js telemetry and a per-language breakdown.

---

## 🧰 Tech Stack

Rust 2021 (MSRV 1.85) with `rayon` for parallel scanning, GitHub Actions CI on Linux, macOS and Windows, and an HTML dashboard that loads Tailwind and Chart.js from a CDN.

---

## 📦 Installation

The skill ships its Rust source plus launchers (`scripts/ccr`, `scripts/ccr.cmd`). On first use the launcher builds `ccr` with Cargo (about a minute). To skip that step, put your own prebuilt binary in `<skill-dir>/bin/`.

### 1. Claude Code (personal skill)

```bash
git clone https://github.com/mrlucifer006/consensus-code-repair.git ~/.claude/skills/consensus-code-repair
cargo build --release --manifest-path ~/.claude/skills/consensus-code-repair/Cargo.toml   # optional pre-build
```

### 2. Antigravity / Gemini workspace

```bash
git clone https://github.com/mrlucifer006/consensus-code-repair.git .agents/skills/consensus-code-repair
```

Global install: clone into `~/.gemini/config/skills/consensus-code-repair` instead.

### 3. Agent Skills package managers

```bash
npx skills add mrlucifer006/consensus-code-repair
```

### Requirements

- **Rust 1.85+** to build from source ([rustup.rs](https://rustup.rs)).
- On Windows with the GNU toolchain, a MinGW-w64 toolchain (for example WinLibs) must be on `PATH`; the default MSVC toolchain needs the Visual Studio Build Tools.

---

## 🚀 Quickstart & Usage

`ccr` below stands for `bash <skill-dir>/scripts/ccr` or `<skill-dir>\scripts\ccr.cmd`, or the binary itself (`target/release/ccr`).

### Step 1: Scan Your Codebase

```bash
ccr scan . scan_findings.json
ccr scan . scan_findings.json --lang dart,java --ignore-dir generated
ccr languages                       # supported languages and analysis depth
```

### Step 2: Initialize or Import into the Report Ledger

```bash
ccr import scan_findings.json
```

This creates:
- `audit_report.json`: Structured ledger tracking defect lifecycles and guardrail rules.
- `AUDIT_REPORT.md`: Markdown summary.
- `AUDIT_REPORT.html`: Interactive visual dashboard with Chart.js charts.

Use `--workspace DIR` on any ledger command to keep the reports somewhere other than the current directory.

### Step 3: Record Proposer Alpha & Beta Solutions

```bash
# Proposer Alpha: Conservative fix
ccr propose-alpha ISSUE-001 \
  --desc "Dispose the TextEditingController in State.dispose()." \
  --critique "Beta's refactor to a hooks-based widget touches every caller."

# Proposer Beta: Structural fix
ccr propose-beta ISSUE-001 \
  --desc "Move controller ownership into a dedicated form-state class with an explicit lifecycle." \
  --critique "Alpha fixes this widget but leaves the same pattern in 11 other screens."
```

### Step 4: Arbitrate & Apply

```bash
ccr arbitrate ISSUE-001 \
  --winner hybrid \
  --rationale "Alpha's local dispose() plus Beta's lint rule to stop new occurrences." \
  --citations "https://api.flutter.dev/flutter/widgets/State/dispose.html" \
  --patch-notes "Applied hybrid patch; flutter analyze and flutter test pass." \
  --security-score 92 --compat-score 98 --standards-score 96 --maint-score 93 \
  --verify-cmd "flutter test"
```

### Step 5: Rollback if Regressions Occur

```bash
ccr rollback ISSUE-001 \
  "widget_test.dart failed: controller used after dispose" \
  --guardrail "Dispose controllers only after removing listeners that reference them."
```

### Step 6: Render Final Reports

```bash
ccr render
```

### CI gate

```bash
ccr scan . scan_findings.json --fail-on high   # exit 1 on any High/Critical finding
```

---

## 📊 Interactive Dashboard (`AUDIT_REPORT.html`)

The generated `AUDIT_REPORT.html` file includes:
- **KPI Metrics**: Total issues, resolved rate, debate vs fast-path distribution, regression rollbacks.
- **Issues by language** breakdown.
- **Interactive Chart.js Visualizations**:
  - Defect Category Breakdown (Vulnerabilities, Logic Bugs, Dead Code).
  - Severity Breakdown (Critical, High, Medium, Low).
  - Arbitration Strategy Breakdown (Alpha, Beta, Hybrid, Fast-Path).
- **Responsive Issue Cards**: Filter by category or resolution status, inspect unified diffs, and view rubric scores.

---

## 📂 Repository Structure

```text
consensus-code-repair/
├── .github/workflows/
│   ├── ci.yml                   # fmt, clippy, tests on Linux/macOS/Windows (stable + MSRV)
│   └── release.yml              # prebuilt binaries on version tags
├── examples/
│   └── sample_execution_flow.md # End-to-end walkthrough
├── references/
│   ├── report_template.md       # JSON schema and Markdown report layout
│   ├── subagent_prompts.md      # Persona system prompts for subagents
│   └── vulnerability_and_quality_matrix.md # Rubric and per-language defect taxonomy
├── scripts/
│   ├── ccr                      # Launcher (macOS/Linux/Git Bash): prebuilt binary or cargo build
│   └── ccr.cmd                  # Launcher (Windows)
├── src/
│   ├── main.rs                  # `ccr` CLI
│   ├── lexer.rs                 # Comment/string-aware lexer per language family
│   ├── source.rs                # Masked views, block structure, line index
│   ├── lang.rs                  # Language detection and support matrix
│   ├── scanner.rs               # Parallel walker, blast radius and triage
│   ├── rules/                   # python, javascript, dart, java, cfamily, config, common (secrets)
│   └── report/                  # Ledger model, Markdown and HTML dashboard rendering
├── tests/
│   ├── scanner.rs               # Rule tests per language (true positives and clean code)
│   └── report.rs                # Ledger and CLI round-trip tests
├── Cargo.toml
├── CONTRIBUTING.md
├── LICENSE                      # MIT License
├── package.json                 # Agent skill package specification
├── README.md                    # Public documentation
└── SKILL.md                     # Skill definition for AI agents
```

---

## 🤖 Subagent Personas

The skill bundles dedicated prompt templates in [references/subagent_prompts.md](./references/subagent_prompts.md):
1. **Auditor & False-Positive Challenger** (`Codebase-Auditor`)
2. **Proposer Alpha: The Conservative Engineer** (`Fix-Proposer-Alpha`)
3. **Proposer Beta: The Principal Architect** (`Fix-Proposer-Beta`)
4. **Consensus Arbiter & Guardrailed Implementer** (`Consensus-Arbiter`)

---

## 🔁 Migrating from 1.x (Python scripts)

| 1.x | 2.x |
| :--- | :--- |
| `python3 scripts/scan_codebase.py . out.json` | `ccr scan . out.json` |
| `python3 scripts/report_manager.py <cmd> ...` | `ccr <cmd> ...` (same subcommands and flags) |

Existing `audit_report.json` ledgers load unchanged. Findings gain `language` and `rule_id` fields.

---

## 🤝 Contributing

Contributions, bug reports, and feature requests are welcome!
See [CONTRIBUTING.md](./CONTRIBUTING.md) for details on running tests and adding rules.

---

## 📄 License

This project is licensed under the [MIT License](./LICENSE).
