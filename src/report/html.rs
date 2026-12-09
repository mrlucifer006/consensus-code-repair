use std::collections::BTreeMap;

use super::{num, Issue, ReportData};

/// Escapes text for HTML content and attribute values.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            _ => o.push(c),
        }
    }
    o
}

fn head19(s: &str) -> &str {
    s.get(..19).unwrap_or(s)
}

fn proposal_card(
    p: &super::Proposal,
    label: &str,
    label_color: &str,
    critique_tone: &str,
) -> String {
    let critique = if p.peer_critique.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="mt-2 text-xs text-{t}-300 bg-{t}-950/40 p-2 rounded border border-{t}-800/40"><strong>Peer Critique:</strong> {c}</div>"#,
            t = critique_tone,
            c = esc(&p.peer_critique)
        )
    };
    let diff = if p.diff.is_empty() {
        String::new()
    } else {
        format!(
            r#"<pre class="mt-2 p-2.5 bg-slate-950 rounded text-xs font-mono overflow-x-auto text-emerald-300"><code>{}</code></pre>"#,
            esc(&p.diff)
        )
    };
    format!(
        r#"
                    <div class="bg-slate-900/80 p-3.5 rounded-lg border border-slate-700/60">
                        <div class="flex items-center justify-between text-xs font-semibold text-{label_color}-400 mb-1">
                            <span>{label}</span>
                            <span class="text-slate-400 font-mono">{ts}</span>
                        </div>
                        <p class="text-xs text-slate-300 leading-relaxed">{desc}</p>
                        {critique}
                        {diff}
                    </div>"#,
        ts = esc(head19(&p.timestamp)),
        desc = esc(&p.description),
    )
}

fn issue_card(issue: &Issue) -> String {
    let st = issue.status.as_str();
    let sev = issue.severity.as_str();
    let sev_class = match sev {
        "Critical" => "bg-red-500/20 text-red-400 border-red-500/30",
        "High" => "bg-orange-500/20 text-orange-400 border-orange-500/30",
        "Medium" => "bg-amber-500/20 text-amber-400 border-amber-500/30",
        "Low" => "bg-blue-500/20 text-blue-400 border-blue-500/30",
        _ => "bg-gray-500/20 text-gray-400 border-gray-500/30",
    };
    let status_class = match st {
        "RESOLVED" => "bg-emerald-500/20 text-emerald-400 border-emerald-500/30",
        "REVERTED" => "bg-rose-500/20 text-rose-400 border-rose-500/30",
        "IN_REVIEW" => "bg-indigo-500/20 text-indigo-400 border-indigo-500/30",
        _ => "bg-zinc-500/20 text-zinc-400 border-zinc-500/30",
    };

    let mut proposals = String::new();
    if issue.proposal_alpha.is_some() || issue.proposal_beta.is_some() {
        let mut cards = String::new();
        if let Some(p) = &issue.proposal_alpha {
            cards.push_str(&proposal_card(
                p,
                "Proposal Alpha (Conservative)",
                "sky",
                "rose",
            ));
        }
        if let Some(p) = &issue.proposal_beta {
            cards.push_str(&proposal_card(
                p,
                "Proposal Beta (Structural Refactor)",
                "purple",
                "amber",
            ));
        }
        proposals = format!(
            r#"
                <div class="mt-4 pt-3 border-t border-slate-800">
                    <h5 class="text-xs uppercase font-bold tracking-wider text-slate-400 mb-2">Competing Candidate Proposals</h5>
                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">{cards}
                    </div>
                </div>"#
        );
    }

    let mut arbiter = String::new();
    if let Some(sel) = &issue.selected_resolution {
        let r = &sel.rubric_scores;
        let web = issue.web_validation.clone().unwrap_or_default();
        let patch = issue.patch_log.clone().unwrap_or_default();
        let cites: Vec<String> = web
            .citations
            .iter()
            .map(|c| {
                format!(
                    r#"<li><a href="{c}" target="_blank" rel="noopener noreferrer" class="text-sky-400 hover:underline">{c}</a></li>"#,
                    c = esc(c)
                )
            })
            .collect();
        let cites_html = if cites.is_empty() {
            r#"<span class="text-xs text-slate-500">None cited</span>"#.to_string()
        } else {
            format!(
                r#"<ul class="list-disc pl-4 text-xs space-y-0.5 mt-1">{}</ul>"#,
                cites.join("")
            )
        };
        arbiter = format!(
            r#"
                <div class="mt-4 pt-3 border-t border-slate-800 bg-emerald-950/20 p-3.5 rounded-lg border border-emerald-800/40">
                    <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
                        <span class="text-xs font-bold uppercase tracking-wider text-emerald-400">Consensus Arbiter Decision</span>
                        <div class="flex items-center space-x-2">
                            <span class="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono font-bold">Winner: {winner}</span>
                            <span class="text-xs px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 font-mono font-bold">Composite: {composite} / 100</span>
                        </div>
                    </div>
                    <p class="text-xs text-slate-200 mb-2.5 leading-relaxed">{rationale}</p>
                    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-2.5 text-[11px] font-mono">
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800"><span class="text-slate-400 block text-[10px]">Security (40%)</span><span class="text-emerald-400 font-bold">{sec}</span></div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800"><span class="text-slate-400 block text-[10px]">Compatibility (25%)</span><span class="text-sky-400 font-bold">{compat}</span></div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800"><span class="text-slate-400 block text-[10px]">Standards (20%)</span><span class="text-indigo-400 font-bold">{std}</span></div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800"><span class="text-slate-400 block text-[10px]">Maintainability (15%)</span><span class="text-purple-400 font-bold">{maint}</span></div>
                    </div>
                    <div class="text-xs text-slate-300 mt-2">
                        <strong class="text-slate-400">Verified Web Sources:</strong>
                        {cites_html}
                    </div>
                    <div class="mt-2.5 pt-2 border-t border-emerald-900/60 flex flex-wrap items-center justify-between text-xs text-slate-400">
                        <span><strong>Verification Command:</strong> <code class="text-slate-200 bg-slate-900 px-1 py-0.5 rounded">{cmd}</code></span>
                        <span>{details}</span>
                    </div>
                </div>"#,
            winner = esc(&sel.chosen_source.to_uppercase()),
            composite = num(r.composite_score),
            rationale = esc(&sel.rationale),
            sec = num(r.security_correctness_40),
            compat = num(r.regression_compatibility_25),
            std = num(r.industry_standards_20),
            maint = num(r.maintainability_15),
            cmd = esc(patch.verification_cmd.as_deref().unwrap_or("N/A")),
            details = esc(&patch.details),
        );
    } else if let Some(patch) = issue.patch_log.as_ref().filter(|p| !p.applied) {
        arbiter = format!(
            r#"
                <div class="mt-4 pt-3 border-t border-slate-800 bg-rose-950/30 p-3.5 rounded-lg border border-rose-800/40">
                    <span class="text-xs font-bold uppercase tracking-wider text-rose-400">Rollback Guardrail Triggered</span>
                    <p class="text-xs text-rose-200 mt-1">{}</p>
                </div>"#,
            esc(&patch.details)
        );
    }

    let lang_badge = issue
        .language
        .as_deref()
        .map(|l| format!(r#"<span class="px-2 py-0.5 text-xs font-mono rounded bg-slate-700/40 text-slate-300">{}</span>"#, esc(l)))
        .unwrap_or_default();

    format!(
        r#"
            <div class="issue-card bg-slate-800/60 backdrop-blur rounded-xl p-5 border border-slate-700/60 hover:border-slate-600 transition shadow-lg"
                 data-category="{cat}" data-status="{st}" data-severity="{sev}">
                <div class="flex flex-wrap items-start justify-between gap-3">
                    <div class="space-y-1">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="font-mono font-bold text-sm text-sky-400">[{id}]</span>
                            <span class="px-2 py-0.5 text-xs font-semibold rounded-full border {sev_class}">{sev}</span>
                            <span class="px-2 py-0.5 text-xs font-semibold rounded-full border {status_class}">{st}</span>
                            <span class="px-2 py-0.5 text-xs font-mono rounded bg-slate-700/60 text-slate-300">{tier}</span>
                            {lang_badge}
                        </div>
                        <h4 class="text-base font-semibold text-slate-100">{title}</h4>
                    </div>
                    <div class="text-right text-xs text-slate-400 font-mono">
                        <div>Location: <span class="text-slate-200">{loc}</span></div>
                        <div>Blast Radius: <span class="text-slate-200">{blast} file(s)</span></div>
                    </div>
                </div>
                <p class="text-xs text-slate-300 mt-3 leading-relaxed">{details}</p>
                {proposals}
                {arbiter}
            </div>"#,
        cat = esc(&issue.category),
        st = esc(st),
        sev = esc(sev),
        id = esc(&issue.id),
        tier = esc(&issue.debate_tier),
        title = esc(&issue.title),
        loc = esc(&format!("{}:{}", issue.file, issue.line)),
        blast = issue.blast_radius.affected_files_count,
        details = esc(&issue.details),
    )
}

const TEMPLATE: &str = include_str!("dashboard.html");

pub fn render(data: &ReportData) -> String {
    let s = &data.summary;
    let issues = &data.issues;
    let sev = |name: &str| issues.iter().filter(|i| i.severity == name).count();
    let winner = |name: &str| {
        issues
            .iter()
            .filter(|i| {
                i.selected_resolution
                    .as_ref()
                    .map(|r| r.chosen_source == name)
                    .unwrap_or(false)
            })
            .count()
    };
    let sev_counts = [sev("Critical"), sev("High"), sev("Medium"), sev("Low")];
    let cat_counts = [s.vulnerabilities, s.bugs, s.dead_code];
    let winner_counts = [
        winner("alpha"),
        winner("beta"),
        winner("hybrid"),
        winner("fast_path"),
    ];
    let resolution_rate = if s.total_issues > 0 {
        (s.resolved as f64 / s.total_issues as f64 * 1000.0).round() / 10.0
    } else {
        0.0
    };

    let mut langs: BTreeMap<&str, usize> = BTreeMap::new();
    for i in issues {
        if let Some(l) = &i.language {
            *langs.entry(l.as_str()).or_default() += 1;
        }
    }
    let languages_html = if langs.is_empty() {
        String::new()
    } else {
        let pills: Vec<String> = langs
            .iter()
            .map(|(l, n)| {
                format!(
                    r#"<span class="px-2.5 py-1 rounded-lg bg-slate-800/80 border border-slate-700 font-mono text-xs text-slate-300">{} <span class="text-sky-400 font-bold">{n}</span></span>"#,
                    esc(l)
                )
            })
            .collect();
        format!(
            r#"<section class="flex flex-wrap items-center gap-2"><span class="text-xs uppercase tracking-wider text-slate-400 font-bold mr-1">Issues by language</span>{}</section>"#,
            pills.join("")
        )
    };

    let guardrails_html = if data.guardrail_lessons.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = data
            .guardrail_lessons
            .iter()
            .map(|g| {
                format!(
                    r#"<li class="text-xs text-amber-200/90 font-mono bg-amber-950/30 p-2 rounded border border-amber-800/40"><strong>[{}]</strong> ({}): {}</li>"#,
                    esc(&g.issue_id),
                    esc(head19(&g.timestamp)),
                    esc(&g.constraint)
                )
            })
            .collect();
        format!(
            r#"
            <div class="mb-8 p-5 bg-gradient-to-r from-amber-950/40 to-slate-900/60 rounded-xl border border-amber-700/40 shadow-lg">
                <h3 class="text-sm font-bold uppercase tracking-wider text-amber-400 flex items-center gap-2 mb-3">
                    <svg class="w-4 h-4 text-amber-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
                    Execution Guardrail Lessons (AgentGuard Trajectory Memory)
                </h3>
                <ul class="space-y-2">{}</ul>
            </div>"#,
            items.join("")
        )
    };

    let issues_html = if issues.is_empty() {
        r#"<div class="text-center py-12 text-slate-400 text-sm">No issues recorded in the audit ledger.</div>"#.to_string()
    } else {
        issues.iter().map(issue_card).collect::<Vec<_>>().join("\n")
    };

    let json = |v: &[usize]| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string());
    TEMPLATE
        .replace("%%CREATED%%", &esc(head19(&data.created_at)))
        .replace("%%UPDATED%%", &esc(head19(&data.updated_at)))
        .replace("%%STATUS%%", &esc(&data.status))
        .replace("%%TOTAL%%", &s.total_issues.to_string())
        .replace("%%VULNS%%", &s.vulnerabilities.to_string())
        .replace("%%BUGS%%", &s.bugs.to_string())
        .replace("%%DEAD%%", &s.dead_code.to_string())
        .replace("%%RESOLVED%%", &s.resolved.to_string())
        .replace("%%REVERTED%%", &s.reverted.to_string())
        .replace("%%CRITICAL%%", &sev_counts[0].to_string())
        .replace("%%HIGH%%", &sev_counts[1].to_string())
        .replace("%%RATE%%", &num(resolution_rate))
        .replace("%%LANGUAGES%%", &languages_html)
        .replace("%%GUARDRAILS%%", &guardrails_html)
        .replace("%%CAT_DATA%%", &json(&cat_counts))
        .replace("%%SEV_DATA%%", &json(&sev_counts))
        .replace("%%WIN_DATA%%", &json(&winner_counts))
        .replace("%%ISSUES%%", &issues_html)
}
