# Audit & Remediation Report Schema

This document specifies the structure of `audit_report.json`, `AUDIT_REPORT.md`, and `AUDIT_REPORT.html` managed by the `ccr` ledger commands (`init`, `import`, `add-issue`, `propose-alpha`, `propose-beta`, `arbitrate`, `rollback`, `render`).

---

## 1. JSON Schema (`audit_report.json`)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "ConsensusRepairReport",
  "type": "object",
  "properties": {
    "created_at": { "type": "string", "format": "date-time" },
    "updated_at": { "type": "string", "format": "date-time" },
    "status": {
      "type": "string",
      "enum": ["INITIALIZED", "AUDITING", "AUDIT_COMPLETED", "PROPOSING", "ARBITRATING", "PATCHED"]
    },
    "summary": {
      "type": "object",
      "properties": {
        "total_issues": { "type": "integer" },
        "dead_code": { "type": "integer" },
        "bugs": { "type": "integer" },
        "vulnerabilities": { "type": "integer" },
        "fast_path": { "type": "integer" },
        "full_debate": { "type": "integer" },
        "resolved": { "type": "integer" },
        "reverted": { "type": "integer" }
      }
    },
    "guardrail_lessons": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "issue_id": { "type": "string" },
          "constraint": { "type": "string" },
          "timestamp": { "type": "string" }
        }
      }
    },
    "issues": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "id": { "type": "string", "pattern": "^ISSUE-\\d{3}$" },
          "category": { "type": "string", "enum": ["dead_code", "bugs", "vulnerabilities"] },
          "severity": { "type": "string", "enum": ["Critical", "High", "Medium", "Low"] },
          "debate_tier": { "type": "string", "enum": ["FAST_PATH", "FULL_DEBATE"] },
          "confidence": { "type": "number" },
          "blast_radius": {
            "type": "object",
            "properties": {
              "AffectedFilesCount": { "type": "integer" },
              "ReferencingFiles": { "type": "array", "items": { "type": "string" } }
            }
          },
          "file": { "type": "string" },
          "line": { "type": "integer" },
          "symbol": { "type": ["string", "null"] },
          "language": { "type": "string", "description": "Optional. Source language from ccr scan (python, javascript, typescript, dart, java, c, cpp, config, ...)" },
          "rule_id": { "type": "string", "description": "Optional. Scanner rule that produced the issue, e.g. dart.async-gap" },
          "title": { "type": "string" },
          "details": { "type": "string" },
          "status": { "type": "string", "enum": ["OPEN", "IN_REVIEW", "RESOLVED", "REVERTED"] },
          "proposal_alpha": { "type": ["object", "null"] },
          "proposal_beta": { "type": ["object", "null"] },
          "selected_resolution": { "type": ["object", "null"] },
          "web_validation": { "type": ["object", "null"] },
          "patch_log": { "type": ["object", "null"] }
        }
      }
    }
  }
}
```

---

## 2. Markdown Report Template (`AUDIT_REPORT.md`)

```markdown
# Project Audit & Consensus Remediation Report

- **Generated:** `2026-11-13T10:00:00Z`
- **Last Updated:** `2026-11-13T10:30:00Z`
- **Pipeline Status:** `PATCHED`
- **Interactive Visual Dashboard:** [`AUDIT_REPORT.html`](./AUDIT_REPORT.html)

## Executive Summary

| Metric | Count |
| :--- | :--- |
| Total Issues Detected | **3** |
| Dead & Unreachable Code | `1` |
| Logic & Runtime Bugs | `1` |
| System Vulnerabilities | `1` |
| Fast-Path Queue (`FAST_PATH`) | `1` |
| Full Consensus Debate Queue (`FULL_DEBATE`) | `2` |
| Successfully Resolved & Patched | **3 / 3** |
| Rolled Back by Guardrail (`REVERTED`) | `0` |

## Findings & Remediation Ledger

### [ISSUE-001] Insecure API Usage / Security Vulnerability (RESOLVED)

- **Category:** `vulnerabilities` | **Severity:** `Critical` | **Triage Tier:** `FULL_DEBATE`
- **Location:** `core/process.py:42` | **Confidence:** `0.92` | **Blast Radius:** `3 file(s)`
- **Description:** subprocess invoked with shell=True (arbitrary command injection risk)

#### Proposer Submissions & Cross-Critique

- **Proposal Alpha (Conservative / Backward-Compatible):** Parse string commands with `shlex.split(cmd)` and pass `shell=False` while keeping the `str` parameter signature intact.
  - *Cross-Critique:* Preserves existing string callers across 3 modules, though `shlex.split` still requires non-empty input validation.
- **Proposal Beta (Modern Refactoring / Structural Hardening):** Change signature to `Sequence[str]`, validate binary against an allowlist, and call `subprocess.run(..., check=True, shell=False)`.
  - *Cross-Critique:* Superior type safety, but breaking the `str` signature directly would break 2 upstream callers unless overloaded.

#### Arbiter Consensus & Verification

- **Winning Solution:** `hybrid` (Composite Score: **96.25 / 100**)
  - *Rubric Breakdown:* Security/Correctness `98.0` (40%) | Compatibility `95.0` (25%) | Standards `95.0` (20%) | Maintainability `95.0` (15%)
- **Arbitration Rationale:** Combines Alpha's `Union[str, Sequence[str]]` caller compatibility (`shlex.split` fallback for strings) with Beta's binary allowlist and `shell=False` enforcement.
- **Web Validation Sources:**
  - https://docs.python.org/3/library/subprocess.html#security-considerations
  - https://cheatsheetseries.owasp.org/cheatsheets/Command_Injection_Defense_Cheat_Sheet.html
- **Patch Status:** `Applied` (2026-11-13T10:28:15Z)
- **Verification Check:** `pytest -q` - All 24 unit tests passed; re-scan confirmed 0 remaining issues.
```

---

## 3. Interactive Visual Dashboard (`AUDIT_REPORT.html`)

Whenever `ccr` renders or updates the audit ledger, it simultaneously generates `AUDIT_REPORT.html` alongside `AUDIT_REPORT.md`.

### Dashboard Visual Features
- **Chart.js Visual Telemetry**:
  - **Defect Taxonomy (Doughnut Chart)**: Visual breakdown of Vulnerabilities, Logic Bugs, and Dead Code.
  - **Severity Risk Profile (Bar Chart)**: Distribution across Critical, High, Medium, and Low tiers.
  - **Arbiter Consensus Strategy (Doughnut Chart)**: Proportional breakdown of winning solutions (Alpha vs. Beta vs. Hybrid vs. Fast-Path).
- **Real-Time KPI Cards**: Total issues, vulnerabilities, runtime bugs, dead code, resolution success rate (%), and guardrail rollback count.
- **Interactive Multi-Filter Controls**: Instant filtering by Category (`All`, `Vulns`, `Bugs`, `Dead Code`) and Status (`Resolved`, `Open`).
- **Rich Card Deck**:
  - Colored severity and triage tier pills.
  - Side-by-side Proposer Alpha vs. Proposer Beta submission panels with syntax-highlighted code diffs.
  - Cross-critique peer review annotations.
  - Arbiter decision blocks with 4-metric rubric progress breakdown, winning badge, verified web URLs, and verification test outputs.
  - AgentGuard trajectory rollback alert cards.
