---
name: consensus-code-repair
description: >-
  Audits codebases in Python, JavaScript/TypeScript, Dart/Flutter, Java, C and
  C++ (plus hardcoded secrets in any language) for security vulnerabilities,
  logic bugs, and dead code, then generates competing repair proposals
  evaluated by an arbiter to apply verified, regression-safe fixes with
  automatic rollback.
---

# Consensus Code Repair: Autonomous Audit & Multi-Agent Remediation

Piecemeal bug fixing often leaves systemic vulnerabilities, orphaned code, and structural regressions behind. **Consensus Code Repair** replaces ad-hoc patch cycles with a phase-gated, 5-stage multi-agent pipeline inspired by competitive multi-agent debate ([SWE-Debate](https://arxiv.org/html/2507.23348v1)), adversarial false-positive filtering ([TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)), and trajectory-driven execution guardrails ([AgentGuard](https://arxiv.org/html/2609.16287v1)).

The static engine, `ccr`, is a single Rust binary. It reads each language through a comment- and string-aware lexer, so rules never fire on text inside comments or string literals, and line numbers are exact.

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
    Verify -->|"Yes"| UpdateReport["Phase 5: Update AUDIT_REPORT.md<br/>(Scores, Citations, Confidence & Status)"]
    Verify -->|"No (Regression)"| Rollback["Automatic Rollback + Guardrail Lesson<br/>(Mark REVERTED / Re-open)"]
    Rollback --> UpdateReport
```

## Quick Reference & Bundled Resources

- **Engine launcher**: [scripts/ccr](./scripts/ccr) (macOS/Linux/Git Bash) and [scripts/ccr.cmd](./scripts/ccr.cmd) (Windows). Each runs a prebuilt binary from `bin/` if present, otherwise builds `ccr` once with `cargo build --release` (Rust 1.85+).
- **`ccr scan`**: multi-language static analyzer for dead code, resource leaks, memory safety, secrets and insecure APIs, with blast-radius triage (`FAST_PATH` vs. `FULL_DEBATE`). Run `ccr languages` for the support matrix.
- **`ccr` ledger commands**: `init`, `import`, `add-issue`, `propose-alpha`, `propose-beta`, `arbitrate`, `rollback`, `render`. They manage `AUDIT_REPORT.md`, `AUDIT_REPORT.html` (interactive dashboard with charts) and `audit_report.json`.
- **Subagent Personas**: [references/subagent_prompts.md](./references/subagent_prompts.md) - Role prompts for the Auditor, False-Positive Challenger, Proposer Alpha, Proposer Beta, and Web-Verified Arbiter.
- **Taxonomy & Evaluation Matrix**: [references/vulnerability_and_quality_matrix.md](./references/vulnerability_and_quality_matrix.md) - Per-language defect classes, blast-radius rules, and the 100-point weighted arbitration rubric.
- **Report Schema**: [references/report_template.md](./references/report_template.md) - JSON schema and Markdown ledger template.
- **Walkthrough Example**: [examples/sample_execution_flow.md](./examples/sample_execution_flow.md) - End-to-end execution walkthrough on a Flutter + Python project.

### Language coverage

| Language | Files | Highlights |
| :--- | :--- | :--- |
| Python | `.py` `.pyw` | unused imports, mutable defaults, unreachable code, bare/silent `except`, resource leaks, `eval`/`exec`, pickle/yaml, `shell=True`, SQL injection, TLS `verify=False` |
| JavaScript / TypeScript | `.js` `.mjs` `.cjs` `.jsx` `.ts` `.tsx` | unused imports, unreachable code, empty `catch`, `if (x = y)`, `eval`/`new Function`, DOM XSS sinks, `child_process` injection, SQL template injection, `rejectUnauthorized: false` |
| Dart / Flutter | `.dart` | controller/subscription/timer leaks, `BuildContext`/`setState` across async gaps, unused imports (prefix/`show`), orphan private members, `badCertificateCallback`, cleartext HTTP, secrets in SharedPreferences |
| Java | `.java` | unused imports and private methods, resource leaks outside try-with-resources, empty `catch`, SQL concatenation, deserialization, weak hash/cipher/ECB, trust-all TLS, XXE, `==` on strings |
| C / C++ | `.c` `.h` `.cpp` `.cc` `.hpp` ... | `gets`/`strcpy`/`sprintf`, format strings, `system`/`popen`, leaks, use-after-free, double free, `new[]`/`delete` mismatch, unused `static` functions, `#if 0`, `goto fail` unreachable code |
| Mobile config | `AndroidManifest.xml`, `Info.plist` | `debuggable`, cleartext traffic, `allowBackup`, ATS `NSAllowsArbitraryLoads` |
| Any language | Go, Kotlin, Rust, C#, Swift, Scala, PHP, Ruby, shell, `.env`, JSON/YAML/TOML/XML ... | hardcoded secrets, private keys and cloud/VCS tokens; symbols are indexed for blast radius |

## When to Use

- After completing a major feature, project milestone, or repository migration.
- When asked to perform a pre-production security, bug, and code-quality audit across a codebase, including polyglot repos such as a Flutter app with native Android/iOS code and a Python or Node backend.
- When single-pass debugging fails or introduces regressions on coupled modules ([Root-Cause Workflows](https://localskills.sh/blog/claude-code-debugging-skills)).
- When evaluating trade-offs between a minimal hotfix and an architectural refactor ([agent-debate-skill](https://github.com/MagnusTautra/agent-debate-skill)).

## Steps: The 5-Phase Pipeline

In the commands below, `ccr` means `bash <skill-dir>/scripts/ccr` (macOS/Linux/Git Bash) or `<skill-dir>\scripts\ccr.cmd` (Windows cmd/PowerShell). `<skill-dir>` is where this skill is installed, for example `~/.claude/skills/consensus-code-repair` or `.agents/skills/consensus-code-repair`.

### Phase 1: Full-Codebase Audit, Call-Graph Localization & False-Positive Filtering

Never patch symptoms blindly. Start by mapping the repository's defects and their dependency blast radius.

1. **Run the Static & Call-Graph Pre-Scanner** against the target project root, then import the results into the ledger:

   ```bash
   ccr scan . scan_findings.json                 # whole repo, every supported language
   ccr scan . scan_findings.json --lang dart,java # optional: restrict languages
   ccr import scan_findings.json
   ```

   Generated and vendored code is skipped automatically (`node_modules`, `.dart_tool`, `build`, `target`, `Pods`, `*.g.dart`, `*.freezed.dart`, `*.min.js`, ...). Add more with `--ignore-dir NAME`. Keep `scan_findings.json` out of version control.

2. **Invoke the Independent Auditor Subagent**:
   Spawn a read-only auditor (see [references/subagent_prompts.md](./references/subagent_prompts.md)) to inspect the codebase and `scan_findings.json`. For every candidate issue, the auditor must:
   - Trace upstream callers and downstream dependencies (fault propagation trace per [SWE-Debate](https://arxiv.org/html/2507.23348v1)) to quantify blast radius.
   - Challenge heuristic findings to filter out false positives (for example framework entry points, reflection, dependency injection, platform channels, or intentional test fixtures per [TraceGuard](https://www.computer.org/csdl/proceedings-article/jcc/2026/252600a065/2jdcbKkpa1y)) before logging them.
   - Add verified architectural, concurrency, or logic bugs the scanner cannot see via `ccr add-issue`.

### Phase 2: Debate Control Triage & Dual Independent Proposals

To avoid burning tokens debating trivial cleanups, partition open issues using the `debate_tier` field:

1. **Fast-Path Queue (`FAST_PATH`)**:
   - Applies to `Low` severity `dead_code` (such as unused imports or unreachable statements after `return`) with `confidence >= 0.85` and at most one referencing file.
   - Skip dual proposal generation and route directly to Proposer Alpha's surgical removal in Phase 4.

2. **Full Debate Queue (`FULL_DEBATE`)**:
   - Applies to all `vulnerabilities`, all `bugs`, and any `Medium`/`High`/`Critical` issues.
   - Launch two independent proposers **in parallel** so neither anchors the other ([Consensus Review](https://mcpmarket.com/tools/skills/consensus-review)):
     - **Proposer Alpha (`Fix-Proposer-Alpha`)**: Conservative, minimal-diff patch that preserves public signatures, callers, and backward compatibility. Record via `ccr propose-alpha`.
     - **Proposer Beta (`Fix-Proposer-Beta`)**: Structural refactor that eliminates the root-cause bug class using the language's idioms: context managers (Python), try-with-resources (Java), RAII and smart pointers (C++), `dispose()` lifecycles (Flutter), parameterized queries everywhere. Record via `ccr propose-beta`.

3. **Adversarial Cross-Critique**:
   - Before final scoring, inspect both diffs for hidden edge cases: Does Alpha leave an exploit path open? Does Beta break existing callers, platform builds, or tests? Record critique notes alongside each proposal.

### Phase 3: Web-Verified Arbitration & Weighted Rubric Scoring

The **Consensus Arbiter** evaluates contested proposals using live documentation and a deterministic 100-point rubric:

1. **Verify Against Authoritative Web Sources**:
   Search official language/framework docs (docs.python.org, MDN, dart.dev / api.flutter.dev, docs.oracle.com, cppreference.com), OWASP cheat sheets, SEI CERT coding standards, and CVE advisories for the exact APIs involved in each issue.

2. **Score Each Proposal (0-100 Scale)**:
   Evaluate Alpha, Beta, or a synthesized Hybrid across four weighted criteria (defined in [references/vulnerability_and_quality_matrix.md](./references/vulnerability_and_quality_matrix.md)):
   - **Security & Root-Cause Closure (40%)**
   - **Regression Risk & Caller Compatibility (25%)**
   - **Web-Verified Standards Compliance (20%)**
   - **Maintainability & Idiomatic Clarity (15%)**

3. **Select Winner (`alpha`, `beta`, or `hybrid`)**:
   - Prefer `alpha` when surgical containment achieves full security closure with lower blast radius.
   - Prefer `beta` when the defect stems from a structural anti-pattern (such as manual resource lifecycle management or unvalidated query construction).
   - Synthesize `hybrid` when combining Alpha's backward-compatible signature with Beta's hardened internal implementation yields the highest composite score.

### Phase 4: Guardrailed Implementation & Regression Rollback

1. **Create a Pre-Patch Safety Snapshot**:
   Before modifying files, ensure the working tree can be restored cleanly (via `git stash`/`git worktree` per [Git Agent Workflows & Consensus](https://mcpmarket.com/tools/skills/git-agent-workflows-consensus) or file backups) if verification fails.

2. **Apply and Verify**:
   - Apply patches one issue (or cohesive module batch) at a time.
   - Re-run `ccr scan` on the modified files to confirm the target defect is eliminated and zero new issues were introduced.
   - Run the project's own verification for each language touched: `pytest`, `npm test` / `tsc --noEmit`, `flutter analyze && flutter test`, `mvn test` / `gradle test`, `cmake --build` + `ctest`, plus linters and sanitizers (`-fsanitize=address`) where available.

3. **Enforce the Rollback Guardrail ([AgentGuard](https://arxiv.org/html/2609.16287v1))**:
   - If verification passes, log the decision, rubric score, web citations, and verification command via `ccr arbitrate ... --verify-cmd "<command>"`.
   - If a patch breaks existing tests or introduces a regression that cannot be resolved immediately, revert the file to its pre-patch snapshot and run `ccr rollback <ISSUE_ID> "<failure_trace>" --guardrail "<rule>"` to record a guardrail constraint and prevent repeat failures.

### Phase 5: Audit Ledger & Visual Dashboard Publication

Render the human-readable `AUDIT_REPORT.md`, interactive dashboard `AUDIT_REPORT.html`, and structured `audit_report.json` via `ccr render`. The dashboard shows defect taxonomy, severity distribution, arbiter consensus choices, issues per language, KPI cards, and filterable findings with unified diffs.

## Gotchas

- **Do not over-debate trivial dead code**: Always use `FAST_PATH` for isolated unused imports so subagent budget is focused on high-risk bugs and vulnerabilities.
- **Beware of false-positive dead code in dynamic frameworks**: Code reached by decorators, annotations, reflection or code generation has no static call sites: Flask/FastAPI routes, `@pytest.fixture`, Spring `@Bean`/`@EventListener`, Flutter platform-channel handlers, `build_runner` output, GObject/Qt macros, JNI exports. Verify before deleting.
- **Scanner findings are evidence, not verdicts**: The lexer-based engine does not do whole-program type inference. Confirm each leak, async-gap, or use-after-free trace by reading the surrounding control flow before proposing a fix.
- **Never skip post-patch verification**: A security fix that breaks runtime startup, a platform build, or callers is an incomplete remediation. Always run tests and re-run the scanner after patching.
- **CI gating**: `ccr scan . out.json --fail-on high` exits non-zero when any High or Critical finding exists.
