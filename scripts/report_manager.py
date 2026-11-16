#!/usr/bin/env python3
"""
Report Manager & Consensus Ledger CLI for consensus-code-repair.
Maintains AUDIT_REPORT.md, AUDIT_REPORT.html, and audit_report.json throughout
the audit, triage, dual proposal, cross-critique, weighted arbiter scoring,
verification, and rollback guardrail lifecycle.
"""

import argparse
import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReportManager:
    def __init__(self, workspace_dir="."):
        self.workspace_dir = Path(workspace_dir).resolve()
        self.json_path = self.workspace_dir / "audit_report.json"
        self.md_path = self.workspace_dir / "AUDIT_REPORT.md"
        self.html_path = self.workspace_dir / "AUDIT_REPORT.html"
        self.data = self._load_data()

    def _load_data(self):
        if self.json_path.exists():
            try:
                with open(self.json_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "status": "INITIALIZED",
            "summary": {
                "total_issues": 0,
                "dead_code": 0,
                "bugs": 0,
                "vulnerabilities": 0,
                "fast_path": 0,
                "full_debate": 0,
                "resolved": 0,
                "reverted": 0
            },
            "guardrail_lessons": [],
            "issues": []
        }

    def save(self):
        self._recalculate_summary()
        self.data["updated_at"] = now_iso()
        # Save JSON
        with open(self.json_path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        # Render Markdown
        md_content = self.render_markdown()
        with open(self.md_path, "w", encoding="utf-8") as f:
            f.write(md_content)
        # Render HTML Dashboard with Charts
        html_content = self.render_html()
        with open(self.html_path, "w", encoding="utf-8") as f:
            f.write(html_content)

    def import_scanner_findings(self, scan_json_path):
        with open(scan_json_path, "r", encoding="utf-8") as f:
            scan_data = json.load(f)

        existing_keys = {f"{i['file']}:{i['line']}:{i['title']}" for i in self.data["issues"]}

        for item in scan_data.get("findings", []):
            key = f"{item['file']}:{item['line']}:{item['title']}"
            if key not in existing_keys:
                issue_id = f"ISSUE-{len(self.data['issues']) + 1:03d}"
                self.data["issues"].append({
                    "id": issue_id,
                    "category": item["category"],
                    "severity": item["severity"],
                    "file": item["file"],
                    "line": item["line"],
                    "symbol": item.get("symbol"),
                    "confidence": item.get("confidence", 0.9),
                    "debate_tier": item.get("debate_tier", "FULL_DEBATE"),
                    "blast_radius": item.get("blast_radius", {"AffectedFilesCount": 1, "ReferencingFiles": []}),
                    "title": item["title"],
                    "details": item["details"],
                    "status": "OPEN",
                    "proposal_alpha": None,
                    "proposal_beta": None,
                    "selected_resolution": None,
                    "web_validation": None,
                    "patch_log": None
                })
                existing_keys.add(key)

        self.data["status"] = "AUDIT_COMPLETED"
        self.save()

    def add_issue(self, category, severity, file_path, line, title, details, debate_tier="FULL_DEBATE", confidence=0.95):
        issue_id = f"ISSUE-{len(self.data['issues']) + 1:03d}"
        self.data["issues"].append({
            "id": issue_id,
            "category": category,
            "severity": severity,
            "file": file_path,
            "line": int(line),
            "symbol": None,
            "confidence": float(confidence),
            "debate_tier": debate_tier,
            "blast_radius": {"AffectedFilesCount": 1, "ReferencingFiles": [file_path]},
            "title": title,
            "details": details,
            "status": "OPEN",
            "proposal_alpha": None,
            "proposal_beta": None,
            "selected_resolution": None,
            "web_validation": None,
            "patch_log": None
        })
        self.save()
        return issue_id

    def record_proposal_alpha(self, issue_id, proposal_text, diff_snippet="", critique=""):
        for issue in self.data["issues"]:
            if issue["id"] == issue_id:
                issue["proposal_alpha"] = {
                    "strategy": "Conservative / Backward-Compatible",
                    "description": proposal_text,
                    "diff": diff_snippet,
                    "peer_critique": critique,
                    "timestamp": now_iso()
                }
                issue["status"] = "IN_REVIEW"
                break
        self.data["status"] = "PROPOSING"
        self.save()

    def record_proposal_beta(self, issue_id, proposal_text, diff_snippet="", critique=""):
        for issue in self.data["issues"]:
            if issue["id"] == issue_id:
                issue["proposal_beta"] = {
                    "strategy": "Modern Refactoring / Structural Hardening",
                    "description": proposal_text,
                    "diff": diff_snippet,
                    "peer_critique": critique,
                    "timestamp": now_iso()
                }
                issue["status"] = "IN_REVIEW"
                break
        self.data["status"] = "PROPOSING"
        self.save()

    @staticmethod
    def compute_weighted_score(security, compatibility, standards, maintainability):
        return round(
            0.40 * float(security)
            + 0.25 * float(compatibility)
            + 0.20 * float(standards)
            + 0.15 * float(maintainability),
            2
        )

    def record_arbiter_decision(
        self,
        issue_id,
        chosen_option,
        rationale,
        web_citations,
        patch_details,
        security_score=95,
        compatibility_score=90,
        standards_score=95,
        maintainability_score=90,
        verification_cmd="pytest"
    ):
        composite = self.compute_weighted_score(
            security_score, compatibility_score, standards_score, maintainability_score
        )
        for issue in self.data["issues"]:
            if issue["id"] == issue_id:
                issue["selected_resolution"] = {
                    "chosen_source": chosen_option,
                    "rationale": rationale,
                    "rubric_scores": {
                        "security_correctness_40": float(security_score),
                        "regression_compatibility_25": float(compatibility_score),
                        "industry_standards_20": float(standards_score),
                        "maintainability_15": float(maintainability_score),
                        "composite_score": composite
                    },
                    "timestamp": now_iso()
                }
                issue["web_validation"] = {
                    "citations": web_citations if isinstance(web_citations, list) else [c.strip() for c in str(web_citations).split(",") if c.strip()],
                    "verified": True
                }
                issue["patch_log"] = {
                    "applied": True,
                    "verification_cmd": verification_cmd,
                    "details": patch_details,
                    "timestamp": now_iso()
                }
                issue["status"] = "RESOLVED"
                break
        self._update_pipeline_status()
        self.save()

    def record_rollback(self, issue_id, failure_reason, learned_guardrail=""):
        for issue in self.data["issues"]:
            if issue["id"] == issue_id:
                issue["status"] = "REVERTED"
                issue["patch_log"] = {
                    "applied": False,
                    "details": f"Rolled back due to verification failure: {failure_reason}",
                    "timestamp": now_iso()
                }
                break
        if learned_guardrail:
            self.data.setdefault("guardrail_lessons", []).append({
                "issue_id": issue_id,
                "constraint": learned_guardrail,
                "timestamp": now_iso()
            })
        self._update_pipeline_status()
        self.save()

    def _update_pipeline_status(self):
        issues = self.data["issues"]
        if issues and all(i.get("status") == "RESOLVED" for i in issues):
            self.data["status"] = "PATCHED"
        else:
            self.data["status"] = "ARBITRATING"

    def _recalculate_summary(self):
        issues = self.data["issues"]
        self.data["summary"] = {
            "total_issues": len(issues),
            "dead_code": sum(1 for i in issues if i.get("category") == "dead_code"),
            "bugs": sum(1 for i in issues if i.get("category") == "bugs"),
            "vulnerabilities": sum(1 for i in issues if i.get("category") == "vulnerabilities"),
            "fast_path": sum(1 for i in issues if i.get("debate_tier") == "FAST_PATH"),
            "full_debate": sum(1 for i in issues if i.get("debate_tier") == "FULL_DEBATE"),
            "resolved": sum(1 for i in issues if i.get("status") == "RESOLVED"),
            "reverted": sum(1 for i in issues if i.get("status") == "REVERTED")
        }

    def render_markdown(self):
        s = self.data["summary"]
        lines = [
            "# Project Audit & Consensus Remediation Report",
            "",
            f"- **Generated:** `{self.data['created_at']}`",
            f"- **Last Updated:** `{self.data['updated_at']}`",
            f"- **Pipeline Status:** `{self.data['status']}`",
            f"- **Interactive Visual Dashboard:** [`AUDIT_REPORT.html`](./AUDIT_REPORT.html)",
            "",
            "## Executive Summary",
            "",
            "| Metric | Count |",
            "| :--- | :--- |",
            f"| Total Issues Detected | **{s['total_issues']}** |",
            f"| Dead & Unreachable Code | `{s['dead_code']}` |",
            f"| Logic & Runtime Bugs | `{s['bugs']}` |",
            f"| System Vulnerabilities | `{s['vulnerabilities']}` |",
            f"| Fast-Path Queue (`FAST_PATH`) | `{s.get('fast_path', 0)}` |",
            f"| Full Consensus Debate Queue (`FULL_DEBATE`) | `{s.get('full_debate', 0)}` |",
            f"| Successfully Resolved & Patched | **{s['resolved']} / {s['total_issues']}** |",
            f"| Rolled Back by Guardrail (`REVERTED`) | `{s.get('reverted', 0)}` |",
            ""
        ]

        if self.data.get("guardrail_lessons"):
            lines.extend([
                "## Execution Guardrail Lessons (AgentGuard Memory)",
                ""
            ])
            for g in self.data["guardrail_lessons"]:
                lines.append(f"- **[{g['issue_id']}]** ({g['timestamp']}): {g['constraint']}")
            lines.append("")

        lines.extend([
            "## Findings & Remediation Ledger",
            ""
        ])

        if not self.data["issues"]:
            lines.append("*No issues identified.*")
            return "\n".join(lines)

        for issue in self.data["issues"]:
            st = issue["status"]
            if st == "RESOLVED":
                status_badge = "RESOLVED"
            elif st == "REVERTED":
                status_badge = "REVERTED (ROLLED BACK)"
            else:
                status_badge = st

            blast = issue.get("blast_radius", {})
            lines.extend([
                f"### [{issue['id']}] {issue['title']} ({status_badge})",
                "",
                f"- **Category:** `{issue['category']}` | **Severity:** `{issue['severity']}` | **Triage Tier:** `{issue.get('debate_tier', 'FULL_DEBATE')}`",
                f"- **Location:** `{issue['file']}:{issue['line']}` | **Confidence:** `{issue.get('confidence', 0.9)}` | **Blast Radius:** `{blast.get('AffectedFilesCount', 1)} file(s)`",
                f"- **Description:** {issue['details']}",
                ""
            ])

            if issue.get("proposal_alpha") or issue.get("proposal_beta"):
                lines.append("#### Proposer Submissions & Cross-Critique")
                lines.append("")
                if issue.get("proposal_alpha"):
                    p = issue["proposal_alpha"]
                    lines.append(f"- **Proposal Alpha ({p['strategy']}):** {p['description']}")
                    if p.get("peer_critique"):
                        lines.append(f"  - *Cross-Critique:* {p['peer_critique']}")
                    if p.get("diff"):
                        lines.append(f"\n```diff\n{p['diff']}\n```\n")
                if issue.get("proposal_beta"):
                    p = issue["proposal_beta"]
                    lines.append(f"- **Proposal Beta ({p['strategy']}):** {p['description']}")
                    if p.get("peer_critique"):
                        lines.append(f"  - *Cross-Critique:* {p['peer_critique']}")
                    if p.get("diff"):
                        lines.append(f"\n```diff\n{p['diff']}\n```\n")

            if issue.get("selected_resolution"):
                res = issue["selected_resolution"]
                rubric = res.get("rubric_scores", {})
                web = issue.get("web_validation", {})
                patch = issue.get("patch_log", {})
                lines.extend([
                    "#### Arbiter Consensus & Verification",
                    "",
                    f"- **Winning Solution:** `{res.get('chosen_source', 'N/A')}` (Composite Score: **{rubric.get('composite_score', 'N/A')} / 100**)",
                    f"  - *Rubric Breakdown:* Security/Correctness `{rubric.get('security_correctness_40', 'N/A')}` (40%) | Compatibility `{rubric.get('regression_compatibility_25', 'N/A')}` (25%) | Standards `{rubric.get('industry_standards_20', 'N/A')}` (20%) | Maintainability `{rubric.get('maintainability_15', 'N/A')}` (15%)",
                    f"- **Arbitration Rationale:** {res.get('rationale', 'N/A')}",
                    "- **Web Validation Sources:**"
                ])
                for cite in web.get("citations", []):
                    lines.append(f"  - {cite}")
                lines.extend([
                    f"- **Patch Status:** `{'Applied' if patch.get('applied') else 'Reverted'}` ({patch.get('timestamp', 'N/A')})",
                    f"- **Verification Check:** `{patch.get('verification_cmd', 'N/A')}` - {patch.get('details', '')}",
                    ""
                ])
            elif issue.get("patch_log") and not issue["patch_log"].get("applied", True):
                patch = issue["patch_log"]
                lines.extend([
                    "#### Guardrail Rollback Log",
                    "",
                    f"- **Status:** `Reverted` ({patch.get('timestamp')})",
                    f"- **Reason:** {patch.get('details')}",
                    ""
                ])

        return "\n".join(lines)

    def render_html(self):
        s = self.data["summary"]
        issues = self.data.get("issues", [])

        # Calculate counts for charts
        sev_counts = {
            "Critical": sum(1 for i in issues if i.get("severity") == "Critical"),
            "High": sum(1 for i in issues if i.get("severity") == "High"),
            "Medium": sum(1 for i in issues if i.get("severity") == "Medium"),
            "Low": sum(1 for i in issues if i.get("severity") == "Low"),
        }
        cat_counts = {
            "Vulnerabilities": s.get("vulnerabilities", 0),
            "Logic Bugs": s.get("bugs", 0),
            "Dead Code": s.get("dead_code", 0),
        }
        status_counts = {
            "Resolved": s.get("resolved", 0),
            "Reverted": s.get("reverted", 0),
            "Open": max(0, s.get("total_issues", 0) - s.get("resolved", 0) - s.get("reverted", 0)),
        }
        winner_counts = {
            "Alpha (Conservative)": sum(1 for i in issues if (i.get("selected_resolution") or {}).get("chosen_source") == "alpha"),
            "Beta (Structural)": sum(1 for i in issues if (i.get("selected_resolution") or {}).get("chosen_source") == "beta"),
            "Hybrid (Synthesized)": sum(1 for i in issues if (i.get("selected_resolution") or {}).get("chosen_source") == "hybrid"),
            "Fast-Path (Direct)": sum(1 for i in issues if (i.get("selected_resolution") or {}).get("chosen_source") == "fast_path"),
        }

        resolution_rate = round((s["resolved"] / s["total_issues"] * 100) if s["total_issues"] > 0 else 0, 1)

        # Build issue cards HTML
        issues_html = []
        for idx, issue in enumerate(issues, 1):
            st = issue.get("status", "OPEN")
            sev = issue.get("severity", "Medium")
            cat = issue.get("category", "bugs")
            tier = issue.get("debate_tier", "FULL_DEBATE")
            blast = issue.get("blast_radius") or {}
            file_loc = f"{issue.get('file', '')}:{issue.get('line', '')}"

            # Badges
            sev_class = {
                "Critical": "bg-red-500/20 text-red-400 border-red-500/30",
                "High": "bg-orange-500/20 text-orange-400 border-orange-500/30",
                "Medium": "bg-amber-500/20 text-amber-400 border-amber-500/30",
                "Low": "bg-blue-500/20 text-blue-400 border-blue-500/30",
            }.get(sev, "bg-gray-500/20 text-gray-400 border-gray-500/30")

            status_class = {
                "RESOLVED": "bg-emerald-500/20 text-emerald-400 border-emerald-500/30",
                "REVERTED": "bg-rose-500/20 text-rose-400 border-rose-500/30",
                "IN_REVIEW": "bg-indigo-500/20 text-indigo-400 border-indigo-500/30",
                "OPEN": "bg-zinc-500/20 text-zinc-400 border-zinc-500/30",
            }.get(st, "bg-zinc-500/20 text-zinc-400 border-zinc-500/30")

            # Proposals block
            proposals_markup = ""
            p_alpha = issue.get("proposal_alpha")
            p_beta = issue.get("proposal_beta")
            if p_alpha or p_beta:
                p_cards = []
                if p_alpha:
                    diff_escaped = html.escape(p_alpha.get("diff", ""))
                    critique_block = f'<div class="mt-2 text-xs text-rose-300 bg-rose-950/40 p-2 rounded border border-rose-800/40"><strong>Peer Critique:</strong> {html.escape(p_alpha.get("peer_critique", ""))}</div>' if p_alpha.get("peer_critique") else ""
                    diff_block = f'<pre class="mt-2 p-2.5 bg-slate-950 rounded text-xs font-mono overflow-x-auto text-emerald-300"><code>{diff_escaped}</code></pre>' if diff_escaped else ""
                    p_cards.append(f"""
                    <div class="bg-slate-900/80 p-3.5 rounded-lg border border-slate-700/60">
                        <div class="flex items-center justify-between text-xs font-semibold text-sky-400 mb-1">
                            <span>Proposal Alpha (Conservative)</span>
                            <span class="text-slate-400 font-mono">{p_alpha.get('timestamp', '')[:19]}</span>
                        </div>
                        <p class="text-xs text-slate-300 leading-relaxed">{html.escape(p_alpha.get('description', ''))}</p>
                        {critique_block}
                        {diff_block}
                    </div>
                    """)
                if p_beta:
                    diff_escaped = html.escape(p_beta.get("diff", ""))
                    critique_block = f'<div class="mt-2 text-xs text-amber-300 bg-amber-950/40 p-2 rounded border border-amber-800/40"><strong>Peer Critique:</strong> {html.escape(p_beta.get("peer_critique", ""))}</div>' if p_beta.get("peer_critique") else ""
                    diff_block = f'<pre class="mt-2 p-2.5 bg-slate-950 rounded text-xs font-mono overflow-x-auto text-emerald-300"><code>{diff_escaped}</code></pre>' if diff_escaped else ""
                    p_cards.append(f"""
                    <div class="bg-slate-900/80 p-3.5 rounded-lg border border-slate-700/60">
                        <div class="flex items-center justify-between text-xs font-semibold text-purple-400 mb-1">
                            <span>Proposal Beta (Structural Refactor)</span>
                            <span class="text-slate-400 font-mono">{p_beta.get('timestamp', '')[:19]}</span>
                        </div>
                        <p class="text-xs text-slate-300 leading-relaxed">{html.escape(p_beta.get('description', ''))}</p>
                        {critique_block}
                        {diff_block}
                    </div>
                    """)
                proposals_markup = f"""
                <div class="mt-4 pt-3 border-t border-slate-800">
                    <h5 class="text-xs uppercase font-bold tracking-wider text-slate-400 mb-2">Competing Candidate Proposals</h5>
                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">
                        {''.join(p_cards)}
                    </div>
                </div>
                """

            # Arbiter & Patch block
            arbiter_markup = ""
            sel = issue.get("selected_resolution")
            web = issue.get("web_validation") or {}
            patch = issue.get("patch_log") or {}
            if sel:
                rubric = sel.get("rubric_scores", {})
                cites = [f'<li><a href="{html.escape(c)}" target="_blank" rel="noopener noreferrer" class="text-sky-400 hover:underline">{html.escape(c)}</a></li>' for c in web.get("citations", [])]
                cites_html = f'<ul class="list-disc pl-4 text-xs space-y-0.5 mt-1">{"".join(cites)}</ul>' if cites else '<span class="text-xs text-slate-500">None cited</span>'
                arbiter_markup = f"""
                <div class="mt-4 pt-3 border-t border-slate-800 bg-emerald-950/20 p-3.5 rounded-lg border border-emerald-800/40">
                    <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
                        <span class="text-xs font-bold uppercase tracking-wider text-emerald-400">Consensus Arbiter Decision</span>
                        <div class="flex items-center space-x-2">
                            <span class="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono font-bold">Winner: {sel.get('chosen_source', '').upper()}</span>
                            <span class="text-xs px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 font-mono font-bold">Composite: {rubric.get('composite_score', 'N/A')} / 100</span>
                        </div>
                    </div>
                    <p class="text-xs text-slate-200 mb-2.5 leading-relaxed">{html.escape(sel.get('rationale', ''))}</p>
                    
                    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-2.5 text-[11px] font-mono">
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800">
                            <span class="text-slate-400 block text-[10px]">Security (40%)</span>
                            <span class="text-emerald-400 font-bold">{rubric.get('security_correctness_40', '-')}</span>
                        </div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800">
                            <span class="text-slate-400 block text-[10px]">Compatibility (25%)</span>
                            <span class="text-sky-400 font-bold">{rubric.get('regression_compatibility_25', '-')}</span>
                        </div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800">
                            <span class="text-slate-400 block text-[10px]">Standards (20%)</span>
                            <span class="text-indigo-400 font-bold">{rubric.get('industry_standards_20', '-')}</span>
                        </div>
                        <div class="bg-slate-900/90 p-1.5 rounded border border-slate-800">
                            <span class="text-slate-400 block text-[10px]">Maintainability (15%)</span>
                            <span class="text-purple-400 font-bold">{rubric.get('maintainability_15', '-')}</span>
                        </div>
                    </div>

                    <div class="text-xs text-slate-300 mt-2">
                        <strong class="text-slate-400">Verified Web Sources:</strong>
                        {cites_html}
                    </div>

                    <div class="mt-2.5 pt-2 border-t border-emerald-900/60 flex flex-wrap items-center justify-between text-xs text-slate-400">
                        <span><strong>Verification Command:</strong> <code class="text-slate-200 bg-slate-900 px-1 py-0.5 rounded">{html.escape(patch.get('verification_cmd', 'N/A'))}</code></span>
                        <span>{html.escape(patch.get('details', ''))}</span>
                    </div>
                </div>
                """
            elif patch and not patch.get("applied", True):
                arbiter_markup = f"""
                <div class="mt-4 pt-3 border-t border-slate-800 bg-rose-950/30 p-3.5 rounded-lg border border-rose-800/40">
                    <span class="text-xs font-bold uppercase tracking-wider text-rose-400">Rollback Guardrail Triggered</span>
                    <p class="text-xs text-rose-200 mt-1">{html.escape(patch.get('details', ''))}</p>
                </div>
                """

            card_html = f"""
            <div class="issue-card bg-slate-800/60 backdrop-blur rounded-xl p-5 border border-slate-700/60 hover:border-slate-600 transition shadow-lg"
                 data-category="{cat}" data-status="{st}" data-severity="{sev}">
                <div class="flex flex-wrap items-start justify-between gap-3">
                    <div class="space-y-1">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="font-mono font-bold text-sm text-sky-400">[{issue.get('id', '')}]</span>
                            <span class="px-2 py-0.5 text-xs font-semibold rounded-full border {sev_class}">{sev}</span>
                            <span class="px-2 py-0.5 text-xs font-semibold rounded-full border {status_class}">{st}</span>
                            <span class="px-2 py-0.5 text-xs font-mono rounded bg-slate-700/60 text-slate-300">{tier}</span>
                        </div>
                        <h4 class="text-base font-semibold text-slate-100">{html.escape(issue.get('title', ''))}</h4>
                    </div>
                    <div class="text-right text-xs text-slate-400 font-mono">
                        <div>Location: <span class="text-slate-200">{html.escape(file_loc)}</span></div>
                        <div>Blast Radius: <span class="text-slate-200">{blast.get('AffectedFilesCount', 1)} file(s)</span></div>
                    </div>
                </div>

                <p class="text-xs text-slate-300 mt-3 leading-relaxed">{html.escape(issue.get('details', ''))}</p>

                {proposals_markup}
                {arbiter_markup}
            </div>
            """
            issues_html.append(card_html)

        guardrails_html = ""
        if self.data.get("guardrail_lessons"):
            g_items = [f'<li class="text-xs text-amber-200/90 font-mono bg-amber-950/30 p-2 rounded border border-amber-800/40"><strong>[{g["issue_id"]}]</strong> ({g["timestamp"][:19]}): {html.escape(g["constraint"])}</li>' for g in self.data["guardrail_lessons"]]
            guardrails_html = f"""
            <div class="mb-8 p-5 bg-gradient-to-r from-amber-950/40 to-slate-900/60 rounded-xl border border-amber-700/40 shadow-lg">
                <h3 class="text-sm font-bold uppercase tracking-wider text-amber-400 flex items-center gap-2 mb-3">
                    <svg class="w-4 h-4 text-amber-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
                    Execution Guardrail Lessons (AgentGuard Trajectory Memory)
                </h3>
                <ul class="space-y-2">
                    {''.join(g_items)}
                </ul>
            </div>
            """

        issues_container_html = "\n".join(issues_html) if issues_html else '<div class="text-center py-12 text-slate-400 text-sm">No issues recorded in the audit ledger.</div>'

        # Full HTML Document
        return f"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Consensus Code Repair - Visual Audit Dashboard</title>
    <!-- Tailwind CSS CDN -->
    <script src="https://cdn.tailwindcss.com"></script>
    <!-- Chart.js CDN -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script>
        tailwind.config = {{
            darkMode: 'class',
            theme: {{
                extend: {{
                    colors: {{
                        slate: {{
                            850: '#151f32',
                            950: '#070d19'
                        }}
                    }}
                }}
            }}
        }}
    </script>
    <style>
        body {{
            background: radial-gradient(circle at 50% 0%, #1e293b 0%, #0f172a 100%);
            min-height: 100vh;
            color: #f1f5f9;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        }}
        .custom-scrollbar::-webkit-scrollbar {{
            width: 6px;
            height: 6px;
        }}
        .custom-scrollbar::-webkit-scrollbar-thumb {{
            background: #334155;
            border-radius: 3px;
        }}
        .chart-container {{
            position: relative;
            height: 220px;
            width: 100%;
        }}
    </style>
</head>
<body class="p-4 sm:p-6 lg:p-8 custom-scrollbar">

    <div class="max-w-7xl mx-auto space-y-8">
        
        <!-- Header -->
        <header class="flex flex-col md:flex-row md:items-center md:justify-between pb-6 border-b border-slate-700/60 gap-4">
            <div>
                <div class="flex items-center gap-2 mb-1">
                    <span class="inline-block w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
                    <span class="text-xs uppercase tracking-widest font-mono text-emerald-400 font-bold">Consensus Code Repair Engine</span>
                </div>
                <h1 class="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">Codebase Audit & Consensus Remediation Ledger</h1>
                <p class="text-xs text-slate-400 mt-1">Phase-gated 5-stage lifecycle: AST Call-Graph Scan &rarr; Triage &rarr; Competitive Debate &rarr; Web Arbitration &rarr; Rollback Guardrails</p>
            </div>
            <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
                <div class="bg-slate-800/80 px-3 py-1.5 rounded-lg border border-slate-700">
                    <span class="text-slate-400">Created:</span> <span class="text-slate-200">{self.data['created_at'][:19]}</span>
                </div>
                <div class="bg-slate-800/80 px-3 py-1.5 rounded-lg border border-slate-700">
                    <span class="text-slate-400">Updated:</span> <span class="text-slate-200">{self.data['updated_at'][:19]}</span>
                </div>
                <div class="bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 px-3 py-1.5 rounded-lg font-bold">
                    Status: {self.data['status']}
                </div>
            </div>
        </header>

        <!-- KPI Metrics Grid -->
        <section class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 sm:gap-4">
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-slate-400 font-medium">Total Issues</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-white mt-1">{s['total_issues']}</div>
                <div class="text-[10px] text-slate-400 mt-1">Identified across repo</div>
            </div>
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-red-400 font-medium">Vulnerabilities</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-red-400 mt-1">{s['vulnerabilities']}</div>
                <div class="text-[10px] text-slate-400 mt-1">{sev_counts['Critical']} Critical, {sev_counts['High']} High</div>
            </div>
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-amber-400 font-medium">Logic & Bugs</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-amber-400 mt-1">{s['bugs']}</div>
                <div class="text-[10px] text-slate-400 mt-1">Runtime & Leaks</div>
            </div>
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-blue-400 font-medium">Dead Code</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-blue-400 mt-1">{s['dead_code']}</div>
                <div class="text-[10px] text-slate-400 mt-1">Unused symbols & blocks</div>
            </div>
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-emerald-400 font-medium">Resolved</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-emerald-400 mt-1">{s['resolved']}</div>
                <div class="text-[10px] text-slate-400 mt-1">{resolution_rate}% success rate</div>
            </div>
            <div class="bg-slate-800/60 border border-slate-700/60 rounded-xl p-4 shadow-sm backdrop-blur">
                <span class="text-xs text-rose-400 font-medium">Rollbacks Prevented</span>
                <div class="text-2xl sm:text-3xl font-extrabold text-rose-400 mt-1">{s.get('reverted', 0)}</div>
                <div class="text-[10px] text-slate-400 mt-1">AgentGuard triggers</div>
            </div>
        </section>

        <!-- Visual Analytics Charts Row -->
        <section class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
            <!-- Category Chart -->
            <div class="bg-slate-800/70 border border-slate-700/70 rounded-xl p-5 shadow-lg backdrop-blur">
                <div class="flex items-center justify-between mb-3">
                    <h3 class="text-sm font-bold text-slate-200 uppercase tracking-wider">Defect Taxonomy</h3>
                    <span class="text-xs text-slate-400 font-mono">By Category</span>
                </div>
                <div class="chart-container">
                    <canvas id="categoryChart"></canvas>
                </div>
            </div>

            <!-- Severity Chart -->
            <div class="bg-slate-800/70 border border-slate-700/70 rounded-xl p-5 shadow-lg backdrop-blur">
                <div class="flex items-center justify-between mb-3">
                    <h3 class="text-sm font-bold text-slate-200 uppercase tracking-wider">Severity Distribution</h3>
                    <span class="text-xs text-slate-400 font-mono">Risk Profile</span>
                </div>
                <div class="chart-container">
                    <canvas id="severityChart"></canvas>
                </div>
            </div>

            <!-- Triage & Decisions Chart -->
            <div class="bg-slate-800/70 border border-slate-700/70 rounded-xl p-5 shadow-lg backdrop-blur">
                <div class="flex items-center justify-between mb-3">
                    <h3 class="text-sm font-bold text-slate-200 uppercase tracking-wider">Arbiter Strategy Consensus</h3>
                    <span class="text-xs text-slate-400 font-mono">Selected Models</span>
                </div>
                <div class="chart-container">
                    <canvas id="strategyChart"></canvas>
                </div>
            </div>
        </section>

        <!-- Guardrail Lessons (if present) -->
        {guardrails_html}

        <!-- Findings Ledger Controls -->
        <section class="space-y-4">
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-2 border-b border-slate-700/50">
                <div>
                    <h2 class="text-lg font-bold text-white tracking-tight">Audit Findings & Remediation Ledger</h2>
                    <p class="text-xs text-slate-400">Filter and inspect issues, candidate proposals, and arbiter rationales</p>
                </div>

                <!-- Filter Pills -->
                <div class="flex flex-wrap items-center gap-1.5 text-xs">
                    <button onclick="filterIssues('all')" class="filter-btn active px-3 py-1.5 rounded-lg bg-sky-500 text-white font-medium shadow-sm transition">All ({s['total_issues']})</button>
                    <button onclick="filterIssues('vulnerabilities')" class="filter-btn px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-red-400 font-medium border border-slate-700 transition">Vulns ({s['vulnerabilities']})</button>
                    <button onclick="filterIssues('bugs')" class="filter-btn px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-400 font-medium border border-slate-700 transition">Bugs ({s['bugs']})</button>
                    <button onclick="filterIssues('dead_code')" class="filter-btn px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-blue-400 font-medium border border-slate-700 transition">Dead Code ({s['dead_code']})</button>
                    <button onclick="filterIssues('RESOLVED')" class="filter-btn px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-emerald-400 font-medium border border-slate-700 transition">Resolved ({s['resolved']})</button>
                </div>
            </div>

            <!-- Issues Cards Container -->
            <div id="issuesContainer" class="space-y-4">
                {issues_container_html}
            </div>
        </section>

        <!-- Footer -->
        <footer class="pt-6 pb-12 border-t border-slate-800 text-center text-xs text-slate-500">
            <p>Generated automatically by <span class="text-slate-400 font-semibold">consensus-code-repair</span> skill.</p>
            <p class="mt-1">Pairing <span class="text-slate-400">AUDIT_REPORT.md</span> with interactive visual telemetry.</p>
        </footer>

    </div>

    <!-- Chart.js Scripts -->
    <script>
        const catData = {{
            labels: {json.dumps(list(cat_counts.keys()))},
            datasets: [{{
                data: {json.dumps(list(cat_counts.values()))},
                backgroundColor: ['#ef4444', '#f59e0b', '#3b82f6'],
                borderWidth: 0
            }}]
        }};

        const sevData = {{
            labels: {json.dumps(list(sev_counts.keys()))},
            datasets: [{{
                data: {json.dumps(list(sev_counts.values()))},
                backgroundColor: ['#dc2626', '#ea580c', '#eab308', '#2563eb'],
                borderWidth: 0
            }}]
        }};

        const stratData = {{
            labels: {json.dumps(list(winner_counts.keys()))},
            datasets: [{{
                data: {json.dumps(list(winner_counts.values()))},
                backgroundColor: ['#0284c7', '#9333ea', '#10b981', '#64748b'],
                borderWidth: 0
            }}]
        }};

        const commonOptions = {{
            responsive: true,
            maintainAspectRatio: false,
            plugins: {{
                legend: {{
                    position: 'bottom',
                    labels: {{
                        color: '#94a3b8',
                        boxWidth: 12,
                        padding: 14,
                        font: {{ size: 11 }}
                    }}
                }}
            }}
        }};

        // Category Doughnut Chart
        new Chart(document.getElementById('categoryChart'), {{
            type: 'doughnut',
            data: catData,
            options: {{
                ...commonOptions,
                cutout: '68%'
            }}
        }});

        // Severity Bar / Polar Chart
        new Chart(document.getElementById('severityChart'), {{
            type: 'bar',
            data: {{
                labels: sevData.labels,
                datasets: [{{
                    label: 'Issues Count',
                    data: sevData.datasets[0].data,
                    backgroundColor: sevData.datasets[0].backgroundColor,
                    borderRadius: 6
                }}]
            }},
            options: {{
                ...commonOptions,
                plugins: {{ legend: {{ display: false }} }},
                scales: {{
                    x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ display: false }} }},
                    y: {{ ticks: {{ color: '#94a3b8', stepSize: 1 }}, grid: {{ color: '#334155' }} }}
                }}
            }}
        }});

        // Strategy Polar / Bar Chart
        new Chart(document.getElementById('strategyChart'), {{
            type: 'doughnut',
            data: stratData,
            options: {{
                ...commonOptions,
                cutout: '68%'
            }}
        }});

        // Filter Logic
        function filterIssues(criteria) {{
            const buttons = document.querySelectorAll('.filter-btn');
            buttons.forEach(b => {{
                b.classList.remove('bg-sky-500', 'text-white');
                b.classList.add('bg-slate-800', 'text-slate-300');
            }});
            event.target.classList.remove('bg-slate-800', 'text-slate-300');
            event.target.classList.add('bg-sky-500', 'text-white');

            const cards = document.querySelectorAll('.issue-card');
            cards.forEach(c => {{
                if (criteria === 'all') {{
                    c.style.display = 'block';
                }} else if (criteria === 'RESOLVED') {{
                    c.style.display = (c.dataset.status === 'RESOLVED') ? 'block' : 'none';
                }} else {{
                    c.style.display = (c.dataset.category === criteria) ? 'block' : 'none';
                }}
            }});
        }}
    </script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="Consensus Code Repair Report Manager CLI")
    parser.add_argument("--workspace", default=".", help="Workspace directory containing audit_report.json")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    subparsers.add_parser("init", help="Initialize empty audit_report.json, AUDIT_REPORT.md, and AUDIT_REPORT.html")

    p_import = subparsers.add_parser("import", help="Import findings from scan_codebase.py JSON output")
    p_import.add_argument("scan_json", help="Path to scan_findings.json")

    p_add = subparsers.add_parser("add-issue", help="Manually add an auditor-discovered issue")
    p_add.add_argument("--category", required=True, choices=["dead_code", "bugs", "vulnerabilities"])
    p_add.add_argument("--severity", required=True, choices=["Critical", "High", "Medium", "Low"])
    p_add.add_argument("--file", required=True)
    p_add.add_argument("--line", type=int, required=True)
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--details", required=True)
    p_add.add_argument("--tier", default="FULL_DEBATE", choices=["FAST_PATH", "FULL_DEBATE"])

    p_alpha = subparsers.add_parser("propose-alpha", help="Record Proposer Alpha conservative submission")
    p_alpha.add_argument("issue_id")
    p_alpha.add_argument("--desc", required=True)
    p_alpha.add_argument("--diff", default="")
    p_alpha.add_argument("--critique", default="")

    p_beta = subparsers.add_parser("propose-beta", help="Record Proposer Beta structural submission")
    p_beta.add_argument("issue_id")
    p_beta.add_argument("--desc", required=True)
    p_beta.add_argument("--diff", default="")
    p_beta.add_argument("--critique", default="")

    p_arb = subparsers.add_parser("arbitrate", help="Record Arbiter decision, rubric scores, and patch verification")
    p_arb.add_argument("issue_id")
    p_arb.add_argument("--winner", required=True, choices=["alpha", "beta", "hybrid", "fast_path"])
    p_arb.add_argument("--rationale", required=True)
    p_arb.add_argument("--citations", default="", help="Comma-separated list of verified URLs")
    p_arb.add_argument("--patch-notes", required=True)
    p_arb.add_argument("--verify-cmd", default="pytest")
    p_arb.add_argument("--security-score", type=float, default=95.0)
    p_arb.add_argument("--compat-score", type=float, default=90.0)
    p_arb.add_argument("--standards-score", type=float, default=95.0)
    p_arb.add_argument("--maint-score", type=float, default=90.0)

    p_rb = subparsers.add_parser("rollback", help="Record regression rollback and guardrail lesson")
    p_rb.add_argument("issue_id")
    p_rb.add_argument("reason")
    p_rb.add_argument("--guardrail", default="")

    subparsers.add_parser("render", help="Re-render AUDIT_REPORT.md and AUDIT_REPORT.html from audit_report.json")

    args = parser.parse_args()
    manager = ReportManager(args.workspace)

    if args.cmd == "init":
        manager.save()
        print(f"Initialized report at {manager.md_path} and {manager.html_path}")
    elif args.cmd == "import":
        manager.import_scanner_findings(args.scan_json)
        print(f"Imported scanner findings into {manager.md_path} and {manager.html_path}")
    elif args.cmd == "add-issue":
        issue_id = manager.add_issue(
            args.category, args.severity, args.file, args.line, args.title, args.details, args.tier
        )
        print(f"Added {issue_id} to {manager.md_path} and {manager.html_path}")
    elif args.cmd == "propose-alpha":
        manager.record_proposal_alpha(args.issue_id, args.desc, args.diff, args.critique)
        print(f"Recorded Proposal Alpha for {args.issue_id}")
    elif args.cmd == "propose-beta":
        manager.record_proposal_beta(args.issue_id, args.desc, args.diff, args.critique)
        print(f"Recorded Proposal Beta for {args.issue_id}")
    elif args.cmd == "arbitrate":
        manager.record_arbiter_decision(
            args.issue_id,
            args.winner,
            args.rationale,
            args.citations,
            args.patch_notes,
            args.security_score,
            args.compat_score,
            args.standards_score,
            args.maint_score,
            args.verify_cmd
        )
        print(f"Recorded Arbiter resolution for {args.issue_id}")
    elif args.cmd == "rollback":
        manager.record_rollback(args.issue_id, args.reason, args.guardrail)
        print(f"Recorded Rollback & Guardrail for {args.issue_id}")
    elif args.cmd == "render":
        manager.save()
        print(f"Rendered markdown to {manager.md_path} and HTML to {manager.html_path}")


if __name__ == "__main__":
    main()
