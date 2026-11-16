---
name: consensus-code-repair
description: >-
  Autonomous multi-agent lifecycle for holistic codebase auditing, root-cause fault
  localization, and consensus-driven remediation. Runs a static call-graph and AST
  pre-scanner plus an independent read-only auditor to detect dead code, logic bugs,
  resource leaks, and security vulnerabilities. Triages issues by blast radius and
  severity (fast-path cleanup for low-risk dead code vs. parallel Alpha/Beta proposals
  with adversarial cross-critique for bugs and vulnerabilities), arbitrates fixes using
  live web documentation and weighted scoring, verifies patches with automatic regression
  rollback guardrails, and logs the full audit trail to AUDIT_REPORT.md and
  audit_report.json. Use whenever a milestone is completed, before deployment, or when
  asked to audit, harden, debug, or repair a codebase.
---

# Consensus Code Repair: Autonomous Audit & Multi-Agent Remediation

Piecemeal bug fixing often leaves systemic vulnerabilities, orphaned code, and structural regressions behind. **Consensus Code Repair** replaces ad-hoc patch cycles with a phase-gated, 5-stage multi-agent pipeline inspired by competitive multi-agent debate ([SWE-Debate](https://arxiv.org/html/2507.23348v1)), adversarial false-positive filtering ([TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)), and trajectory-driven execution guardrails ([AgentGuard](https://arxiv.org/html/2609.16287v1)).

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
    Verify -->|"Yes"| UpdateReport["Phase 5: Update AUDIT_REPORT.md<br/>(Scores, Citations, Confidence & Status)"]
    Verify -->|"No (Regression)"| Rollback["Automatic Rollback + Guardrail Lesson<br/>(Mark REVERTED / Re-open)"]
    Rollback --> UpdateReport
```

## Quick Reference & Bundled Resources

- **Scanner Utility**: [scripts/scan_codebase.py](./scripts/scan_codebase.py) - AST, regex, and call-graph static analyzer for dead code, resource leaks, secrets, insecure APIs, and blast-radius triage (`FAST_PATH` vs. `FULL_DEBATE`).
- **Report Ledger CLI**: [scripts/report_manager.py](./scripts/report_manager.py) - Full CLI (`init`, `import`, `add-issue`, `propose-alpha`, `propose-beta`, `arbitrate`, `rollback`, `render`) managing `AUDIT_REPORT.md`, `AUDIT_REPORT.html` (interactive visual dashboard with charts), and `audit_report.json`.
- **Subagent Personas**: [references/subagent_prompts.md](./references/subagent_prompts.md) - Role prompts for the Auditor, False-Positive Challenger, Proposer Alpha, Proposer Beta, and Web-Verified Arbiter.
- **Taxonomy & Evaluation Matrix**: [references/vulnerability_and_quality_matrix.md](./references/vulnerability_and_quality_matrix.md) - Defect classification, blast-radius rules, and 100-point weighted arbitration rubric.
- **Report Schema**: [references/report_template.md](./references/report_template.md) - JSON schema and Markdown ledger template.
- **Walkthrough Example**: [examples/sample_execution_flow.md](./examples/sample_execution_flow.md) - End-to-end execution walkthrough.

## When to Use

- After completing a major feature, project milestone, or repository migration.
- When asked to perform a pre-production security, bug, and code-quality audit across a codebase.
- When single-pass debugging fails or introduces regressions on coupled modules ([Root-Cause Workflows](https://localskills.sh/blog/claude-code-debugging-skills)).
- When evaluating trade-offs between a minimal hotfix and an architectural refactor ([agent-debate-skill](https://github.com/MagnusTautra/agent-debate-skill)).

## Steps: The 5-Phase Pipeline

### Phase 1: Full-Codebase Audit, Call-Graph Localization & False-Positive Filtering

Never patch symptoms blindly. Start by mapping the repository's defects and their dependency blast radius.

1. **Run the Static & Call-Graph Pre-Scanner**:
   Locate the skill's `scripts/` directory and run `scan_codebase.py` against the target project root:

   ```bash
   # From your skill installation directory (e.g. .agents/skills/consensus-code-repair or ~/.gemini/config/skills/consensus-code-repair):
   python3 <skill-dir>/scripts/scan_codebase.py . /tmp/scan_findings.json
   python3 <skill-dir>/scripts/report_manager.py import /tmp/scan_findings.json
   ```

2. **Invoke the Independent Auditor Subagent**:
   Spawn a read-only auditor (see [references/subagent_prompts.md](./references/subagent_prompts.md)) to inspect the codebase and `/tmp/scan_findings.json`. For every candidate issue, the auditor must:
   - Trace upstream callers and downstream dependencies (fault propagation trace per [SWE-Debate](https://arxiv.org/html/2507.23348v1)) to quantify blast radius.
   - Challenge heuristic findings to filter out false positives (for example, dynamic framework routes, CLI entrypoints, or intentional test fixtures per [TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)) before logging them.
   - Add verified architectural, concurrency, or logic bugs via `report_manager.py add-issue`.

### Phase 2: Debate Control Triage & Dual Independent Proposals

To avoid burning tokens debating trivial cleanups, partition open issues using the `debate_tier` field:

1. **Fast-Path Queue (`FAST_PATH`)**:
   - Applies to `Low` severity `dead_code` (such as unused local imports or unreachable statements after `return`) with `confidence >= 0.85` and zero external callers.
   - Skip dual proposal generation and route directly to Proposer Alpha's surgical removal in Phase 4.

2. **Full Debate Queue (`FULL_DEBATE`)**:
   - Applies to all `vulnerabilities`, all `bugs`, and any `Medium`/`High`/`Critical` issues.
   - Launch two independent proposers **in parallel** so neither anchors the other ([Consensus Review](https://mcpmarket.com/tools/skills/consensus-review)):
     - **Proposer Alpha (`Fix-Proposer-Alpha`)**: Conservative, minimal-diff patch that preserves public signatures, callers, and backward compatibility. Record via `report_manager.py propose-alpha`.
     - **Proposer Beta (`Fix-Proposer-Beta`)**: Structural refactor that eliminates the root-cause bug class using strict validation, context managers (RAII), and modern idioms. Record via `report_manager.py propose-beta`.

3. **Adversarial Cross-Critique**:
   - Before final scoring, inspect both diffs for hidden edge cases: Does Alpha leave an exploit path open? Does Beta break existing callers or tests? Record critique notes alongside each proposal.

### Phase 3: Web-Verified Arbitration & Weighted Rubric Scoring

The **Consensus Arbiter** evaluates contested proposals using live documentation and a deterministic 100-point rubric:

1. **Verify Against Authoritative Web Sources**:
   Search official language/framework docs, OWASP cheat sheets, and CVE advisories for the exact APIs involved in each issue.

2. **Score Each Proposal (0-100 Scale)**:
   Evaluate Alpha, Beta, or a synthesized Hybrid across four weighted criteria (defined in [references/vulnerability_and_quality_matrix.md](./references/vulnerability_and_quality_matrix.md)):
   - **Security & Root-Cause Closure (40%)**
   - **Regression Risk & Caller Compatibility (25%)**
   - **Web-Verified Standards Compliance (20%)**
   - **Maintainability & Idiomatic Clarity (15%)**

3. **Select Winner (`alpha`, `beta`, or `hybrid`)**:
   - Prefer `alpha` when surgical containment achieves full security closure with lower blast radius.
   - Prefer `beta` when the defect stems from a structural anti-pattern (such as manual resource lifecycle management or unvalidated query construction).
   - Synthesize `hybrid` when combining Alpha's backward-compatible function signature with Beta's hardened internal implementation yields the highest composite score.

### Phase 4: Guardrailed Implementation & Regression Rollback

1. **Create a Pre-Patch Safety Snapshot**:
   Before modifying files, ensure the working tree can be restored cleanly (via `git stash`/`git worktree` per [Git Agent Workflows & Consensus](https://mcpmarket.com/tools/skills/git-agent-workflows-consensus) or file backups) if verification fails.

2. **Apply and Verify**:
   - Apply patches one issue (or cohesive module batch) at a time.
   - Re-run `scan_codebase.py` on modified files to confirm the target defect is eliminated and zero new issues were introduced.
   - Run the project's test suite, type-checker, and linter.

3. **Enforce the Rollback Guardrail ([AgentGuard](https://arxiv.org/html/2609.16287v1))**:
   - If verification passes, log the decision, rubric score, web citations, and verification command output via `report_manager.py arbitrate`.
   - If a patch breaks existing tests or introduces a regression that cannot be resolved immediately, revert the file to its pre-patch snapshot and run `report_manager.py rollback <ISSUE_ID> "<failure_trace>"` to record a guardrail constraint and prevent repeat failures.

### Phase 5: Audit Ledger & Visual Dashboard Publication

Render the human-readable `AUDIT_REPORT.md`, interactive dashboard `AUDIT_REPORT.html`, and structured `audit_report.json` via `python3 <skill-dir>/scripts/report_manager.py render`. The generated HTML file features interactive Chart.js graphs displaying defect taxonomy, risk profile severity distributions, arbiter consensus choices, real-time KPI metric cards, and responsive filterable findings with unified diff views.

## Gotchas

- **Do not over-debate trivial dead code**: Always use `FAST_PATH` for isolated unused imports so subagent budget is focused on high-risk bugs and vulnerabilities.
- **Beware of false-positive dead code in dynamic frameworks**: Decorated handlers (`@app.route`, `@pytest.fixture`, FastAPI dependencies, Django signals) may have zero static AST call sites inside the repo. Verify framework decorators before deleting functions.
- **Never skip post-patch verification**: A security fix that breaks runtime startup or callers is an incomplete remediation. Always run tests and re-run the scanner after patching.
