# Consensus Code Repair 🛡️⚖️

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![CI Status](https://github.com/mrlucifer006/consensus-code-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/mrlucifer006/consensus-code-repair/actions)
[![Agent Skill](https://img.shields.io/badge/Skill-Antigravity%20%7C%20Agents-blueviolet.svg)](https://github.com/mrlucifer006/consensus-code-repair)

> **Autonomous multi-agent lifecycle for holistic codebase auditing, root-cause fault localization, and consensus-driven remediation.**

Piecemeal bug fixing often leaves systemic vulnerabilities, orphaned code, and structural regressions behind. **Consensus Code Repair** replaces ad-hoc patch cycles with a phase-gated, 5-stage multi-agent pipeline inspired by competitive multi-agent debate ([SWE-Debate](https://arxiv.org/html/2507.23348v1)), adversarial false-positive filtering ([TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)), and trajectory-driven execution guardrails ([AgentGuard](https://arxiv.org/html/2609.16287v1)).

---

## 🏗️ Architecture & 5-Phase Pipeline

```mermaid
flowchart TD
    Start["Milestone Completed / Codebase Audit Requested"] --> Phase1["Phase 1: AST & Call-Graph Audit<br/>(Scanner + Independent Auditor + False-Positive Filter)"]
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

- **Static AST & Call-Graph Pre-Scanner**: Zero-dependency Python static analysis detecting unreachable code, unused imports, mutable default arguments, bare `except:` blocks, resource leaks, command injections, and hardcoded secrets.
- **Intelligent Blast-Radius Triage**:
  - `FAST_PATH`: Low-severity, isolated dead code with zero external callers skips multi-agent debate overhead.
  - `FULL_DEBATE`: All vulnerabilities and bugs trigger dual independent remediation proposals.
- **Dual Independent Proposers**:
  - **Proposer Alpha** (*Conservative*): Minimal diff, 100% backward compatibility, zero caller breakage.
  - **Proposer Beta** (*Architectural*): RAII resource safety, context managers, strict typing, schema eradication of root bug class.
- **Web-Verified Arbitration**: Evaluates proposals against official framework documentation and CVE bulletins using a deterministic 100-point rubric:
  - Security & Root-Cause Closure (40%)
  - Regression Risk & Caller Compatibility (25%)
  - Web-Verified Standards Compliance (20%)
  - Maintainability & Idiomatic Clarity (15%)
- **Automatic Rollback Guardrails**: Pre-patch snapshots and automatic reversion on regression test failures, recording persistent constraints to prevent repeated errors.
- **Dual-Surface Reporting**: Generates both machine-readable `audit_report.json`, human-friendly `AUDIT_REPORT.md`, and an interactive visual dashboard in `AUDIT_REPORT.html` with real-time Chart.js telemetry.

---

## 📦 Installation

### 1. In Antigravity / Gemini Workspace (Recommended)

Clone directly into your workspace's `.agents/skills` folder:

```bash
git clone https://github.com/mrlucifer006/consensus-code-repair.git .agents/skills/consensus-code-repair
```

### 2. Global Antigravity Installation

Install globally so all projects on your machine can access the skill:

```bash
git clone https://github.com/mrlucifer006/consensus-code-repair.git ~/.gemini/config/skills/consensus-code-repair
```

### 3. Agent Skills Package Managers

```bash
# Using skills CLI (if installed)
npx skills add mrlucifer006/consensus-code-repair
```

---

## 🚀 Quickstart & Usage

### Step 1: Scan Your Codebase

Run the static scanner against your target project:

```bash
python3 scripts/scan_codebase.py . scan_findings.json
```

### Step 2: Initialize or Import into the Report Ledger

```bash
python3 scripts/report_manager.py import scan_findings.json
```

This creates:
- `audit_report.json`: Structured ledger tracking defect lifecycles and guardrail rules.
- `AUDIT_REPORT.md`: Markdown summary.
- `AUDIT_REPORT.html`: Interactive visual dashboard with Chart.js charts.

### Step 3: Record Proposer Alpha & Beta Solutions

```bash
# Proposer Alpha: Conservative fix
python3 scripts/report_manager.py propose-alpha ISSUE-001 \
  --desc "Read SECRET_KEY from environment with secure fallback." \
  --critique "Beta's full config refactor introduces breaking configuration changes."

# Proposer Beta: Structural fix
python3 scripts/report_manager.py propose-beta ISSUE-001 \
  --desc "Introduce pydantic BaseSettings config class with secret validation." \
  --critique "Alpha's minimal env read leaves other insecure settings unvalidated."
```

### Step 4: Arbitrate & Apply

```bash
python3 scripts/report_manager.py arbitrate ISSUE-001 \
  --winner hybrid \
  --rationale "Combines Alpha's non-breaking env lookup with Beta's schema validation." \
  --citations "https://pydantic-docs.helpmanual.io/usage/settings/" \
  --patch-notes "Applied hybrid patch and ran test suite." \
  --security-score 98 --compat-score 95 --standards-score 96 --maint-score 92 \
  --verify-cmd "pytest tests/"
```

### Step 5: Rollback if Regressions Occur

```bash
python3 scripts/report_manager.py rollback ISSUE-001 \
  "Test suite failed on unhandled ValidationError" \
  --guardrail "All environment configuration parsing must provide default values for legacy tests."
```

### Step 6: Render Final Reports

```bash
python3 scripts/report_manager.py render
```

---

## 📊 Interactive Dashboard (`AUDIT_REPORT.html`)

The generated `AUDIT_REPORT.html` file includes:
- **KPI Metrics**: Total issues, resolved rate, debate vs fast-path distribution, regression rollbacks.
- **Interactive Chart.js Visualizations**:
  - Defect Category Breakdown (Vulnerabilities, Logic Bugs, Dead Code).
  - Severity Breakdown (Critical, High, Medium, Low).
  - Arbitration Strategy Breakdown (Alpha, Beta, Hybrid, Fast-Path).
- **Responsive Issue Cards**: Filter by category or resolution status, inspect unified diffs, and view rubric scores.

---

## 📂 Repository Structure

```text
consensus-code-repair/
├── .github/
│   └── workflows/
│       └── ci.yml               # Multi-OS & multi-version CI workflow
├── examples/
│   └── sample_execution_flow.md # End-to-end walkthrough
├── references/
│   ├── report_template.md       # JSON schema and Markdown report layout
│   ├── subagent_prompts.md      # Persona system prompts for subagents
│   └── vulnerability_and_quality_matrix.md # Rubric and defect taxonomy
├── scripts/
│   ├── scan_codebase.py         # AST & heuristic pre-scanner CLI
│   └── report_manager.py        # Ledger CLI and HTML/MD report generator
├── tests/
│   ├── __init__.py
│   ├── test_scan_codebase.py    # Unit tests for scanner & triage logic
│   └── test_report_manager.py   # Unit tests for ledger CLI & reports
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE                      # MIT License
├── package.json                 # Agent skill package specification
├── pyproject.toml               # Python project configuration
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

## 🤝 Contributing

Contributions, bug reports, and feature requests are welcome!
See [CONTRIBUTING.md](./CONTRIBUTING.md) for details on running tests and submitting pull requests.

---

## 📄 License

This project is licensed under the [MIT License](./LICENSE).
