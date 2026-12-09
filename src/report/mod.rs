//! Consensus ledger: `audit_report.json` plus rendered `AUDIT_REPORT.md` and `AUDIT_REPORT.html`.

mod html;
mod markdown;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::finding::BlastRadius;

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    #[serde(default)]
    pub total_issues: usize,
    #[serde(default)]
    pub dead_code: usize,
    #[serde(default)]
    pub bugs: usize,
    #[serde(default)]
    pub vulnerabilities: usize,
    #[serde(default)]
    pub fast_path: usize,
    #[serde(default)]
    pub full_debate: usize,
    #[serde(default)]
    pub resolved: usize,
    #[serde(default)]
    pub reverted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailLesson {
    pub issue_id: String,
    pub constraint: String,
    #[serde(default)]
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub strategy: String,
    pub description: String,
    #[serde(default)]
    pub diff: String,
    #[serde(default)]
    pub peer_critique: String,
    #[serde(default)]
    pub timestamp: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RubricScores {
    #[serde(default)]
    pub security_correctness_40: f64,
    #[serde(default)]
    pub regression_compatibility_25: f64,
    #[serde(default)]
    pub industry_standards_20: f64,
    #[serde(default)]
    pub maintainability_15: f64,
    #[serde(default)]
    pub composite_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resolution {
    pub chosen_source: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub rubric_scores: RubricScores,
    #[serde(default)]
    pub timestamp: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebValidation {
    #[serde(default)]
    pub citations: Vec<String>,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatchLog {
    #[serde(default)]
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_cmd: Option<String>,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub timestamp: String,
}

fn default_confidence() -> f64 {
    0.9
}
fn default_tier() -> String {
    "FULL_DEBATE".to_string()
}
fn default_status() -> String {
    "OPEN".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub file: String,
    pub line: u64,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default = "default_tier")]
    pub debate_tier: String,
    #[serde(default)]
    pub blast_radius: BlastRadius,
    pub title: String,
    #[serde(default)]
    pub details: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub proposal_alpha: Option<Proposal>,
    #[serde(default)]
    pub proposal_beta: Option<Proposal>,
    #[serde(default)]
    pub selected_resolution: Option<Resolution>,
    #[serde(default)]
    pub web_validation: Option<WebValidation>,
    #[serde(default)]
    pub patch_log: Option<PatchLog>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportData {
    pub created_at: String,
    pub updated_at: String,
    pub status: String,
    #[serde(default)]
    pub summary: Summary,
    #[serde(default)]
    pub guardrail_lessons: Vec<GuardrailLesson>,
    #[serde(default)]
    pub issues: Vec<Issue>,
}

impl Default for ReportData {
    fn default() -> Self {
        let now = now_iso();
        ReportData {
            created_at: now.clone(),
            updated_at: now,
            status: "INITIALIZED".to_string(),
            summary: Summary::default(),
            guardrail_lessons: Vec::new(),
            issues: Vec::new(),
        }
    }
}

/// Fields for a manually reported issue.
#[derive(Debug, Clone)]
pub struct NewIssue {
    pub category: String,
    pub severity: String,
    pub file: String,
    pub line: u64,
    pub title: String,
    pub details: String,
    pub debate_tier: String,
    pub confidence: f64,
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proposer {
    Alpha,
    Beta,
}

/// Arbiter verdict for one issue.
#[derive(Debug, Clone)]
pub struct Decision {
    pub chosen: String,
    pub rationale: String,
    pub citations: Vec<String>,
    pub patch_details: String,
    pub security: f64,
    pub compatibility: f64,
    pub standards: f64,
    pub maintainability: f64,
    pub verification_cmd: String,
}

pub struct ReportManager {
    pub workspace: PathBuf,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
    pub html_path: PathBuf,
    pub data: ReportData,
}

impl ReportManager {
    /// Opens the ledger in `workspace`, or starts a new one. An existing ledger
    /// that cannot be parsed is an error rather than being silently replaced.
    pub fn open(workspace: &Path) -> Result<Self, String> {
        fs::create_dir_all(workspace)
            .map_err(|e| format!("cannot create workspace {}: {e}", workspace.display()))?;
        let workspace = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        let json_path = workspace.join("audit_report.json");
        let data = if json_path.exists() {
            let text = fs::read_to_string(&json_path)
                .map_err(|e| format!("cannot read {}: {e}", json_path.display()))?;
            serde_json::from_str(&text).map_err(|e| {
                format!(
                    "{} exists but is not a valid ledger ({e}); fix or move it before continuing",
                    json_path.display()
                )
            })?
        } else {
            ReportData::default()
        };
        Ok(ReportManager {
            md_path: workspace.join("AUDIT_REPORT.md"),
            html_path: workspace.join("AUDIT_REPORT.html"),
            json_path,
            workspace,
            data,
        })
    }

    pub fn save(&mut self) -> Result<(), String> {
        self.recalculate_summary();
        self.data.updated_at = now_iso();
        let json = serde_json::to_string_pretty(&self.data).map_err(|e| e.to_string())?;
        let write = |p: &Path, s: &str| {
            fs::write(p, s).map_err(|e| format!("cannot write {}: {e}", p.display()))
        };
        write(&self.json_path, &json)?;
        write(&self.md_path, &markdown::render(&self.data))?;
        write(&self.html_path, &html::render(&self.data))?;
        Ok(())
    }

    fn next_id(&self) -> String {
        format!("ISSUE-{:03}", self.data.issues.len() + 1)
    }

    fn issue_mut(&mut self, id: &str) -> Result<&mut Issue, String> {
        self.data
            .issues
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| format!("issue '{id}' not found in the ledger"))
    }

    /// Imports a `ccr scan` JSON file. Returns how many new issues were added.
    pub fn import_scan(&mut self, scan_json: &Path) -> Result<usize, String> {
        let text = fs::read_to_string(scan_json)
            .map_err(|e| format!("cannot read {}: {e}", scan_json.display()))?;
        let scan: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not valid JSON: {e}", scan_json.display()))?;
        let mut existing: std::collections::HashSet<String> = self
            .data
            .issues
            .iter()
            .map(|i| format!("{}:{}:{}", i.file, i.line, i.title))
            .collect();
        let mut added = 0;
        for item in scan
            .get("findings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let s = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_string);
            let (Some(file), Some(title), Some(category), Some(severity)) =
                (s("file"), s("title"), s("category"), s("severity"))
            else {
                continue;
            };
            let line = item.get("line").and_then(Value::as_u64).unwrap_or(1);
            let key = format!("{file}:{line}:{title}");
            if !existing.insert(key) {
                continue;
            }
            let blast_radius = item
                .get("blast_radius")
                .and_then(|b| serde_json::from_value(b.clone()).ok())
                .unwrap_or(BlastRadius {
                    affected_files_count: 1,
                    referencing_files: Vec::new(),
                });
            let issue = Issue {
                id: self.next_id(),
                category,
                severity,
                file,
                line,
                symbol: s("symbol"),
                confidence: item
                    .get("confidence")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.9),
                debate_tier: s("debate_tier").unwrap_or_else(default_tier),
                blast_radius,
                title,
                details: s("details").unwrap_or_default(),
                status: default_status(),
                language: s("language"),
                rule_id: s("rule_id"),
                proposal_alpha: None,
                proposal_beta: None,
                selected_resolution: None,
                web_validation: None,
                patch_log: None,
            };
            self.data.issues.push(issue);
            added += 1;
        }
        self.data.status = "AUDIT_COMPLETED".to_string();
        self.save()?;
        Ok(added)
    }

    pub fn add_issue(&mut self, n: NewIssue) -> Result<String, String> {
        let id = self.next_id();
        self.data.issues.push(Issue {
            id: id.clone(),
            category: n.category,
            severity: n.severity,
            blast_radius: BlastRadius {
                affected_files_count: 1,
                referencing_files: vec![n.file.clone()],
            },
            file: n.file,
            line: n.line,
            symbol: n.symbol,
            confidence: n.confidence,
            debate_tier: n.debate_tier,
            title: n.title,
            details: n.details,
            status: default_status(),
            language: None,
            rule_id: None,
            proposal_alpha: None,
            proposal_beta: None,
            selected_resolution: None,
            web_validation: None,
            patch_log: None,
        });
        self.save()?;
        Ok(id)
    }

    pub fn record_proposal(
        &mut self,
        id: &str,
        who: Proposer,
        description: &str,
        diff: &str,
        critique: &str,
    ) -> Result<(), String> {
        let issue = self.issue_mut(id)?;
        let proposal = Proposal {
            strategy: match who {
                Proposer::Alpha => "Conservative / Backward-Compatible",
                Proposer::Beta => "Modern Refactoring / Structural Hardening",
            }
            .to_string(),
            description: description.to_string(),
            diff: diff.to_string(),
            peer_critique: critique.to_string(),
            timestamp: now_iso(),
        };
        match who {
            Proposer::Alpha => issue.proposal_alpha = Some(proposal),
            Proposer::Beta => issue.proposal_beta = Some(proposal),
        }
        issue.status = "IN_REVIEW".to_string();
        self.data.status = "PROPOSING".to_string();
        self.save()
    }

    pub fn compute_weighted_score(
        security: f64,
        compatibility: f64,
        standards: f64,
        maintainability: f64,
    ) -> f64 {
        let raw =
            0.40 * security + 0.25 * compatibility + 0.20 * standards + 0.15 * maintainability;
        (raw * 100.0).round() / 100.0
    }

    pub fn record_arbiter_decision(&mut self, id: &str, d: Decision) -> Result<(), String> {
        let composite = Self::compute_weighted_score(
            d.security,
            d.compatibility,
            d.standards,
            d.maintainability,
        );
        let issue = self.issue_mut(id)?;
        let now = now_iso();
        issue.selected_resolution = Some(Resolution {
            chosen_source: d.chosen,
            rationale: d.rationale,
            rubric_scores: RubricScores {
                security_correctness_40: d.security,
                regression_compatibility_25: d.compatibility,
                industry_standards_20: d.standards,
                maintainability_15: d.maintainability,
                composite_score: composite,
            },
            timestamp: now.clone(),
        });
        issue.web_validation = Some(WebValidation {
            citations: d.citations,
            verified: true,
        });
        issue.patch_log = Some(PatchLog {
            applied: true,
            verification_cmd: Some(d.verification_cmd),
            details: d.patch_details,
            timestamp: now,
        });
        issue.status = "RESOLVED".to_string();
        self.update_pipeline_status();
        self.save()
    }

    pub fn record_rollback(
        &mut self,
        id: &str,
        reason: &str,
        guardrail: &str,
    ) -> Result<(), String> {
        let issue = self.issue_mut(id)?;
        issue.status = "REVERTED".to_string();
        issue.patch_log = Some(PatchLog {
            applied: false,
            verification_cmd: None,
            details: format!("Rolled back due to verification failure: {reason}"),
            timestamp: now_iso(),
        });
        if !guardrail.is_empty() {
            self.data.guardrail_lessons.push(GuardrailLesson {
                issue_id: id.to_string(),
                constraint: guardrail.to_string(),
                timestamp: now_iso(),
            });
        }
        self.update_pipeline_status();
        self.save()
    }

    fn update_pipeline_status(&mut self) {
        let issues = &self.data.issues;
        self.data.status = if !issues.is_empty() && issues.iter().all(|i| i.status == "RESOLVED") {
            "PATCHED"
        } else {
            "ARBITRATING"
        }
        .to_string();
    }

    fn recalculate_summary(&mut self) {
        let issues = &self.data.issues;
        let count = |f: &dyn Fn(&Issue) -> bool| issues.iter().filter(|i| f(i)).count();
        self.data.summary = Summary {
            total_issues: issues.len(),
            dead_code: count(&|i| i.category == "dead_code"),
            bugs: count(&|i| i.category == "bugs"),
            vulnerabilities: count(&|i| i.category == "vulnerabilities"),
            fast_path: count(&|i| i.debate_tier == "FAST_PATH"),
            full_debate: count(&|i| i.debate_tier == "FULL_DEBATE"),
            resolved: count(&|i| i.status == "RESOLVED"),
            reverted: count(&|i| i.status == "REVERTED"),
        };
    }
}

/// Formats a number like Python's `str(float)`: `95.0`, `92.85`.
pub(crate) fn num(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e15 {
        format!("{x:.1}")
    } else {
        format!("{x}")
    }
}
