//! `ccr` — consensus-code-repair command line.

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use ccr_core::finding::Severity;
use ccr_core::lang::Language;
use ccr_core::report::{Decision, NewIssue, Proposer, ReportManager};
use ccr_core::scanner::{scan_path, ScanOptions};

#[derive(Parser)]
#[command(
    name = "ccr",
    version,
    about = "Consensus Code Repair: multi-language static audit engine and consensus remediation ledger",
    long_about = "Scans Python, JavaScript/TypeScript, Dart/Flutter, Java, C and C++ (plus secrets in any language) \
                  and maintains the audit_report.json / AUDIT_REPORT.md / AUDIT_REPORT.html ledger used by the \
                  consensus-code-repair agent skill."
)]
struct Cli {
    /// Workspace directory holding audit_report.json (ledger commands).
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum CategoryArg {
    #[value(name = "dead_code")]
    DeadCode,
    #[value(name = "bugs")]
    Bugs,
    #[value(name = "vulnerabilities")]
    Vulnerabilities,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, ValueEnum)]
enum TierArg {
    #[value(name = "FAST_PATH")]
    FastPath,
    #[value(name = "FULL_DEBATE")]
    FullDebate,
}

#[derive(Clone, Copy, ValueEnum)]
enum WinnerArg {
    Alpha,
    Beta,
    Hybrid,
    #[value(name = "fast_path")]
    FastPath,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a directory or file and write findings JSON.
    Scan {
        /// Directory or file to scan.
        #[arg(default_value = ".")]
        target: PathBuf,
        /// Where to write the findings JSON.
        #[arg(default_value = "scan_findings.json")]
        output_file: PathBuf,
        /// Explicit output path (overrides OUTPUT_FILE).
        #[arg(short = 'o', long = "output")]
        output_flag: Option<PathBuf>,
        /// Additional directory name to skip (repeatable).
        #[arg(long = "ignore-dir")]
        ignore_dir: Vec<String>,
        /// Only scan these languages (comma-separated: python,js,ts,dart,java,c,cpp,...).
        #[arg(long = "lang", value_delimiter = ',')]
        lang: Vec<String>,
        /// Exit with status 1 if any finding is at or above this severity (CI gate).
        #[arg(long = "fail-on", value_enum)]
        fail_on: Option<SeverityArg>,
    },
    /// List supported languages and their analysis depth.
    Languages,
    /// Initialize an empty ledger and render the reports.
    Init,
    /// Import findings from `ccr scan` JSON output.
    Import {
        /// Path to scan_findings.json.
        scan_json: PathBuf,
    },
    /// Manually add an auditor-discovered issue.
    AddIssue {
        #[arg(long, value_enum)]
        category: CategoryArg,
        #[arg(long, value_enum)]
        severity: SeverityArg,
        #[arg(long)]
        file: String,
        #[arg(long)]
        line: u64,
        #[arg(long)]
        title: String,
        #[arg(long)]
        details: String,
        #[arg(long, value_enum, default_value = "FULL_DEBATE")]
        tier: TierArg,
        #[arg(long, default_value_t = 0.95)]
        confidence: f64,
        #[arg(long)]
        symbol: Option<String>,
    },
    /// Record Proposer Alpha's conservative submission.
    ProposeAlpha {
        issue_id: String,
        #[arg(long)]
        desc: String,
        #[arg(long, default_value = "")]
        diff: String,
        #[arg(long, default_value = "")]
        critique: String,
    },
    /// Record Proposer Beta's structural submission.
    ProposeBeta {
        issue_id: String,
        #[arg(long)]
        desc: String,
        #[arg(long, default_value = "")]
        diff: String,
        #[arg(long, default_value = "")]
        critique: String,
    },
    /// Record the arbiter decision, rubric scores and patch verification.
    Arbitrate {
        issue_id: String,
        #[arg(long, value_enum)]
        winner: WinnerArg,
        #[arg(long)]
        rationale: String,
        /// Comma-separated list of verified URLs.
        #[arg(long, default_value = "")]
        citations: String,
        #[arg(long = "patch-notes")]
        patch_notes: String,
        /// Command that verified the patch (for example: pytest, npm test, flutter test, mvn test, ctest).
        #[arg(long = "verify-cmd", default_value = "project test suite")]
        verify_cmd: String,
        #[arg(long = "security-score", default_value_t = 95.0)]
        security_score: f64,
        #[arg(long = "compat-score", default_value_t = 90.0)]
        compat_score: f64,
        #[arg(long = "standards-score", default_value_t = 95.0)]
        standards_score: f64,
        #[arg(long = "maint-score", default_value_t = 90.0)]
        maint_score: f64,
    },
    /// Record a regression rollback and an optional guardrail lesson.
    Rollback {
        issue_id: String,
        reason: String,
        #[arg(long, default_value = "")]
        guardrail: String,
    },
    /// Re-render AUDIT_REPORT.md and AUDIT_REPORT.html from audit_report.json.
    Render,
}

fn severity(s: SeverityArg) -> Severity {
    match s {
        SeverityArg::Critical => Severity::Critical,
        SeverityArg::High => Severity::High,
        SeverityArg::Medium => Severity::Medium,
        SeverityArg::Low => Severity::Low,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.cmd {
        Cmd::Scan {
            target,
            output_file,
            output_flag,
            ignore_dir,
            lang,
            fail_on,
        } => {
            let mut opts = ScanOptions::default();
            opts.ignore_dirs.extend(ignore_dir);
            let mut languages = HashSet::new();
            for l in &lang {
                let parsed = Language::from_name(l)
                    .ok_or_else(|| format!("unknown language '{l}' (see `ccr languages`)"))?;
                languages.insert(parsed);
                if parsed == Language::JavaScript {
                    languages.insert(Language::TypeScript);
                }
            }
            opts.languages = languages;
            if !target.exists() {
                return Err(format!("target '{}' does not exist", target.display()));
            }
            let report = scan_path(&target, &opts);
            let output = output_flag.unwrap_or(output_file);
            let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            std::fs::write(&output, json)
                .map_err(|e| format!("cannot write {}: {e}", output.display()))?;

            let langs: Vec<String> = report
                .languages
                .iter()
                .map(|(l, n)| format!("{l}={n}"))
                .collect();
            println!(
                "Scan complete. Found {} potential issues across '{}' ({} files: {}).",
                report.total_issues,
                target.display(),
                report.files_scanned,
                if langs.is_empty() {
                    "none".to_string()
                } else {
                    langs.join(", ")
                }
            );
            println!(
                "Dead Code: {} | Bugs: {} | Vulnerabilities: {}",
                report.dead_code, report.bugs, report.vulnerabilities
            );
            println!(
                "Triage -> Fast-Path: {} | Full Consensus Debate: {}",
                report.fast_path_count, report.full_debate_count
            );
            println!("Report saved to: {}", output.display());

            if let Some(threshold) = fail_on.map(severity) {
                let hits = report
                    .findings
                    .iter()
                    .filter(|f| f.severity <= threshold)
                    .count();
                if hits > 0 {
                    eprintln!(
                        "{hits} finding(s) at or above {} severity.",
                        threshold.as_str()
                    );
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        Cmd::Languages => {
            for l in Language::ALL {
                println!("{:<11} {}", l.name(), l.coverage());
            }
        }
        Cmd::Init => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.save()?;
            println!(
                "Initialized report at {} and {}",
                m.md_path.display(),
                m.html_path.display()
            );
        }
        Cmd::Import { scan_json } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            let added = m.import_scan(&scan_json)?;
            println!(
                "Imported {added} new finding(s) into {} and {}",
                m.md_path.display(),
                m.html_path.display()
            );
        }
        Cmd::AddIssue {
            category,
            severity: sev,
            file,
            line,
            title,
            details,
            tier,
            confidence,
            symbol,
        } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            let id = m.add_issue(NewIssue {
                category: match category {
                    CategoryArg::DeadCode => "dead_code",
                    CategoryArg::Bugs => "bugs",
                    CategoryArg::Vulnerabilities => "vulnerabilities",
                }
                .to_string(),
                severity: severity(sev).as_str().to_string(),
                file,
                line,
                title,
                details,
                debate_tier: match tier {
                    TierArg::FastPath => "FAST_PATH",
                    TierArg::FullDebate => "FULL_DEBATE",
                }
                .to_string(),
                confidence,
                symbol,
            })?;
            println!(
                "Added {id} to {} and {}",
                m.md_path.display(),
                m.html_path.display()
            );
        }
        Cmd::ProposeAlpha {
            issue_id,
            desc,
            diff,
            critique,
        } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.record_proposal(&issue_id, Proposer::Alpha, &desc, &diff, &critique)?;
            println!("Recorded Proposal Alpha for {issue_id}");
        }
        Cmd::ProposeBeta {
            issue_id,
            desc,
            diff,
            critique,
        } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.record_proposal(&issue_id, Proposer::Beta, &desc, &diff, &critique)?;
            println!("Recorded Proposal Beta for {issue_id}");
        }
        Cmd::Arbitrate {
            issue_id,
            winner,
            rationale,
            citations,
            patch_notes,
            verify_cmd,
            security_score,
            compat_score,
            standards_score,
            maint_score,
        } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.record_arbiter_decision(
                &issue_id,
                Decision {
                    chosen: match winner {
                        WinnerArg::Alpha => "alpha",
                        WinnerArg::Beta => "beta",
                        WinnerArg::Hybrid => "hybrid",
                        WinnerArg::FastPath => "fast_path",
                    }
                    .to_string(),
                    rationale,
                    citations: citations
                        .split(',')
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .map(str::to_string)
                        .collect(),
                    patch_details: patch_notes,
                    security: security_score,
                    compatibility: compat_score,
                    standards: standards_score,
                    maintainability: maint_score,
                    verification_cmd: verify_cmd,
                },
            )?;
            println!("Recorded Arbiter resolution for {issue_id}");
        }
        Cmd::Rollback {
            issue_id,
            reason,
            guardrail,
        } => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.record_rollback(&issue_id, &reason, &guardrail)?;
            println!("Recorded Rollback & Guardrail for {issue_id}");
        }
        Cmd::Render => {
            let mut m = ReportManager::open(&cli.workspace)?;
            m.save()?;
            println!(
                "Rendered markdown to {} and HTML to {}",
                m.md_path.display(),
                m.html_path.display()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
