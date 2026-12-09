use std::fmt::Write;

use super::{num, ReportData};

pub fn render(data: &ReportData) -> String {
    let s = &data.summary;
    let mut o = String::new();
    let _ = writeln!(o, "# Project Audit & Consensus Remediation Report\n");
    let _ = writeln!(o, "- **Generated:** `{}`", data.created_at);
    let _ = writeln!(o, "- **Last Updated:** `{}`", data.updated_at);
    let _ = writeln!(o, "- **Pipeline Status:** `{}`", data.status);
    let _ = writeln!(
        o,
        "- **Interactive Visual Dashboard:** [`AUDIT_REPORT.html`](./AUDIT_REPORT.html)\n"
    );
    let _ = writeln!(o, "## Executive Summary\n");
    let _ = writeln!(o, "| Metric | Count |");
    let _ = writeln!(o, "| :--- | :--- |");
    let _ = writeln!(o, "| Total Issues Detected | **{}** |", s.total_issues);
    let _ = writeln!(o, "| Dead & Unreachable Code | `{}` |", s.dead_code);
    let _ = writeln!(o, "| Logic & Runtime Bugs | `{}` |", s.bugs);
    let _ = writeln!(o, "| System Vulnerabilities | `{}` |", s.vulnerabilities);
    let _ = writeln!(o, "| Fast-Path Queue (`FAST_PATH`) | `{}` |", s.fast_path);
    let _ = writeln!(
        o,
        "| Full Consensus Debate Queue (`FULL_DEBATE`) | `{}` |",
        s.full_debate
    );
    let _ = writeln!(
        o,
        "| Successfully Resolved & Patched | **{} / {}** |",
        s.resolved, s.total_issues
    );
    let _ = writeln!(
        o,
        "| Rolled Back by Guardrail (`REVERTED`) | `{}` |\n",
        s.reverted
    );

    let mut langs: std::collections::BTreeMap<&str, usize> = Default::default();
    for i in &data.issues {
        if let Some(l) = &i.language {
            *langs.entry(l.as_str()).or_default() += 1;
        }
    }
    if !langs.is_empty() {
        let list: Vec<String> = langs.iter().map(|(l, n)| format!("`{l}` ({n})")).collect();
        let _ = writeln!(o, "**Issues by language:** {}\n", list.join(" · "));
    }

    if !data.guardrail_lessons.is_empty() {
        let _ = writeln!(o, "## Execution Guardrail Lessons (AgentGuard Memory)\n");
        for g in &data.guardrail_lessons {
            let _ = writeln!(
                o,
                "- **[{}]** ({}): {}",
                g.issue_id, g.timestamp, g.constraint
            );
        }
        o.push('\n');
    }

    let _ = writeln!(o, "## Findings & Remediation Ledger\n");
    if data.issues.is_empty() {
        o.push_str("*No issues identified.*");
        return o;
    }

    for issue in &data.issues {
        let badge = match issue.status.as_str() {
            "REVERTED" => "REVERTED (ROLLED BACK)".to_string(),
            other => other.to_string(),
        };
        let lang = issue
            .language
            .as_deref()
            .map(|l| format!(" | **Language:** `{l}`"))
            .unwrap_or_default();
        let _ = writeln!(o, "### [{}] {} ({})\n", issue.id, issue.title, badge);
        let _ = writeln!(
            o,
            "- **Category:** `{}` | **Severity:** `{}` | **Triage Tier:** `{}`{}",
            issue.category, issue.severity, issue.debate_tier, lang
        );
        let _ = writeln!(
            o,
            "- **Location:** `{}:{}` | **Confidence:** `{}` | **Blast Radius:** `{} file(s)`",
            issue.file,
            issue.line,
            num(issue.confidence),
            issue.blast_radius.affected_files_count
        );
        let _ = writeln!(o, "- **Description:** {}\n", issue.details);

        if issue.proposal_alpha.is_some() || issue.proposal_beta.is_some() {
            let _ = writeln!(o, "#### Proposer Submissions & Cross-Critique\n");
            for (label, p) in [
                ("Alpha", &issue.proposal_alpha),
                ("Beta", &issue.proposal_beta),
            ] {
                let Some(p) = p else { continue };
                let _ = writeln!(
                    o,
                    "- **Proposal {label} ({}):** {}",
                    p.strategy, p.description
                );
                if !p.peer_critique.is_empty() {
                    let _ = writeln!(o, "  - *Cross-Critique:* {}", p.peer_critique);
                }
                if !p.diff.is_empty() {
                    let _ = writeln!(o, "\n```diff\n{}\n```\n", p.diff);
                }
            }
        }

        if let Some(res) = &issue.selected_resolution {
            let r = &res.rubric_scores;
            let web = issue.web_validation.clone().unwrap_or_default();
            let patch = issue.patch_log.clone().unwrap_or_default();
            let _ = writeln!(o, "#### Arbiter Consensus & Verification\n");
            let _ = writeln!(
                o,
                "- **Winning Solution:** `{}` (Composite Score: **{} / 100**)",
                res.chosen_source,
                num(r.composite_score)
            );
            let _ = writeln!(
                o,
                "  - *Rubric Breakdown:* Security/Correctness `{}` (40%) | Compatibility `{}` (25%) | Standards `{}` (20%) | Maintainability `{}` (15%)",
                num(r.security_correctness_40),
                num(r.regression_compatibility_25),
                num(r.industry_standards_20),
                num(r.maintainability_15)
            );
            let _ = writeln!(o, "- **Arbitration Rationale:** {}", res.rationale);
            let _ = writeln!(o, "- **Web Validation Sources:**");
            for c in &web.citations {
                let _ = writeln!(o, "  - {c}");
            }
            let _ = writeln!(
                o,
                "- **Patch Status:** `{}` ({})",
                if patch.applied { "Applied" } else { "Reverted" },
                if patch.timestamp.is_empty() {
                    "N/A"
                } else {
                    &patch.timestamp
                }
            );
            let _ = writeln!(
                o,
                "- **Verification Check:** `{}` - {}\n",
                patch.verification_cmd.as_deref().unwrap_or("N/A"),
                patch.details
            );
        } else if let Some(patch) = issue.patch_log.as_ref().filter(|p| !p.applied) {
            let _ = writeln!(o, "#### Guardrail Rollback Log\n");
            let _ = writeln!(o, "- **Status:** `Reverted` ({})", patch.timestamp);
            let _ = writeln!(o, "- **Reason:** {}\n", patch.details);
        }
    }
    while o.ends_with('\n') {
        o.pop();
    }
    o
}
