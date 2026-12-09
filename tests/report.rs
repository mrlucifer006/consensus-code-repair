//! Ledger behaviour, ported from the original Python test-suite, plus CLI smoke tests.

use std::fs;
use std::process::Command;

use ccr_core::report::{Decision, NewIssue, Proposer, ReportManager};
use serde_json::Value;

fn issue(category: &str, severity: &str, file: &str, line: u64, title: &str) -> NewIssue {
    NewIssue {
        category: category.into(),
        severity: severity.into(),
        file: file.into(),
        line,
        title: title.into(),
        details: "details".into(),
        debate_tier: "FULL_DEBATE".into(),
        confidence: 0.95,
        symbol: None,
    }
}

fn ledger(dir: &std::path::Path) -> Value {
    serde_json::from_str(&fs::read_to_string(dir.join("audit_report.json")).unwrap()).unwrap()
}

#[test]
fn init_and_empty_render() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    m.save().unwrap();
    let md = fs::read_to_string(&m.md_path).unwrap();
    let html = fs::read_to_string(&m.html_path).unwrap();
    assert!(md.contains("# Project Audit & Consensus Remediation Report"));
    assert!(html.contains("Chart.js"));
    assert!(html.contains("Visual Audit Dashboard"));
    assert!(
        !html.contains("%%"),
        "all template placeholders must be filled"
    );
}

#[test]
fn add_issue_and_proposals() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    let id = m
        .add_issue(issue(
            "vulnerabilities",
            "Critical",
            "app/server.py",
            42,
            "Hardcoded API Secret Key",
        ))
        .unwrap();
    assert_eq!(id, "ISSUE-001");
    m.record_proposal(
        &id,
        Proposer::Alpha,
        "Load secret from env",
        "-SECRET='1'\n+SECRET=env",
        "Minimal diff",
    )
    .unwrap();
    m.record_proposal(
        &id,
        Proposer::Beta,
        "Settings model",
        "+from cfg import settings",
        "Validates at startup",
    )
    .unwrap();
    let data = ledger(dir.path());
    let i = &data["issues"][0];
    assert!(i["proposal_alpha"].is_object());
    assert!(i["proposal_beta"].is_object());
    assert_eq!(i["status"], "IN_REVIEW");
}

#[test]
fn arbitrate_and_scores() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    let id = m
        .add_issue(issue(
            "bugs",
            "High",
            "db/pool.py",
            88,
            "Unclosed connection",
        ))
        .unwrap();
    m.record_arbiter_decision(
        &id,
        Decision {
            chosen: "hybrid".into(),
            rationale: "Alpha's signature with Beta's cleanup.".into(),
            citations: vec!["https://docs.python.org/3/library/contextlib.html".into()],
            patch_details: "Wrapped checkout in a context manager.".into(),
            security: 95.0,
            compatibility: 92.0,
            standards: 96.0,
            maintainability: 90.0,
            verification_cmd: "pytest tests/test_db.py".into(),
        },
    )
    .unwrap();
    let data = ledger(dir.path());
    let i = &data["issues"][0];
    assert_eq!(i["status"], "RESOLVED");
    assert_eq!(i["selected_resolution"]["chosen_source"], "hybrid");
    assert!(
        i["selected_resolution"]["rubric_scores"]["composite_score"]
            .as_f64()
            .unwrap()
            > 90.0
    );
    assert_eq!(data["status"], "PATCHED");
    assert_eq!(
        ReportManager::compute_weighted_score(95.0, 92.0, 96.0, 90.0),
        93.7
    );
}

#[test]
fn rollback_guardrail() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    let id = m
        .add_issue(issue(
            "bugs",
            "Medium",
            "worker.py",
            12,
            "Deadlock on shutdown",
        ))
        .unwrap();
    m.record_rollback(
        &id,
        "Timeout in regression test.",
        "Shutdown timeout must be < 5 seconds.",
    )
    .unwrap();
    let data = ledger(dir.path());
    assert_eq!(data["issues"][0]["status"], "REVERTED");
    assert_eq!(data["guardrail_lessons"].as_array().unwrap().len(), 1);
    assert!(data["guardrail_lessons"][0]["constraint"]
        .as_str()
        .unwrap()
        .contains("< 5 seconds"));
}

#[test]
fn unknown_issue_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    assert!(m.record_rollback("ISSUE-999", "x", "").is_err());
}

#[test]
fn corrupt_ledger_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("audit_report.json"), "{ not json").unwrap();
    assert!(ReportManager::open(dir.path()).is_err());
    assert_eq!(
        fs::read_to_string(dir.path().join("audit_report.json")).unwrap(),
        "{ not json"
    );
}

#[test]
fn html_escapes_untrusted_content() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    m.add_issue(issue("bugs", "Low", "a.js", 1, "<script>alert(1)</script>"))
        .unwrap();
    let html = fs::read_to_string(&m.html_path).unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;"));
}

#[test]
fn loads_ledger_written_by_python_version() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = r#"{
      "created_at": "2026-11-17T10:00:00Z", "updated_at": "2026-11-17T10:00:00Z", "status": "ARBITRATING",
      "summary": {"total_issues": 1, "dead_code": 0, "bugs": 0, "vulnerabilities": 1, "fast_path": 0, "full_debate": 1, "resolved": 0, "reverted": 1},
      "guardrail_lessons": [{"issue_id": "ISSUE-001", "constraint": "keep env defaults", "timestamp": "2026-11-17T10:00:00Z"}],
      "issues": [{"id": "ISSUE-001", "category": "vulnerabilities", "severity": "Critical", "file": "a.py", "line": 3,
        "symbol": null, "confidence": 0.9, "debate_tier": "FULL_DEBATE",
        "blast_radius": {"AffectedFilesCount": 0, "ReferencingFiles": []},
        "title": "Secret", "details": "d", "status": "REVERTED",
        "proposal_alpha": null, "proposal_beta": null, "selected_resolution": null, "web_validation": null,
        "patch_log": {"applied": false, "details": "Rolled back", "timestamp": "2026-11-17T10:00:00Z"}}]
    }"#;
    fs::write(dir.path().join("audit_report.json"), legacy).unwrap();
    let mut m = ReportManager::open(dir.path()).unwrap();
    m.save().unwrap();
    let md = fs::read_to_string(&m.md_path).unwrap();
    assert!(md.contains("REVERTED (ROLLED BACK)"));
    assert!(md.contains("keep env defaults"));
}

// ---------------------------------------------------------------- CLI

fn ccr() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ccr"))
}

#[test]
fn cli_scan_import_render_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("project");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("sample_cli.py"), "import sys\nprint('hello')\n").unwrap();
    fs::write(
        src.join("util.c"),
        "#include <stdio.h>\nvoid f(char *s) { char b[8]; gets(b); }\n",
    )
    .unwrap();
    let findings = dir.path().join("findings.json");

    let out = ccr().arg("scan").arg(&src).arg(&findings).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let data: Value = serde_json::from_str(&fs::read_to_string(&findings).unwrap()).unwrap();
    assert!(data["total_issues"].as_u64().unwrap() >= 2);
    assert!(data["findings"].is_array());
    assert_eq!(data["languages"]["python"], 1);

    let ws = dir.path().join("ws");
    let out = ccr()
        .arg("--workspace")
        .arg(&ws)
        .arg("import")
        .arg(&findings)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ledger = ledger(&ws);
    assert!(ledger["issues"].as_array().unwrap().len() >= 2);
    assert!(ws.join("AUDIT_REPORT.html").exists());

    let out = ccr()
        .args(["--workspace"])
        .arg(&ws)
        .args([
            "arbitrate",
            "ISSUE-001",
            "--winner",
            "alpha",
            "--rationale",
            "r",
            "--patch-notes",
            "p",
            "--citations",
            "https://a,https://b",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(super_ledger_citations(&ws), 2);
}

fn super_ledger_citations(ws: &std::path::Path) -> usize {
    ledger(ws)["issues"][0]["web_validation"]["citations"]
        .as_array()
        .unwrap()
        .len()
}

#[test]
fn cli_fail_on_gate_and_language_filter() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("a.c"),
        "void f(void) { char b[8]; gets(b); }\n",
    )
    .unwrap();
    fs::write(dir.path().join("b.py"), "import os\n").unwrap();
    let out_json = dir.path().join("o.json");

    let gated = ccr()
        .arg("scan")
        .arg(dir.path())
        .arg("-o")
        .arg(&out_json)
        .args(["--fail-on", "critical"])
        .output()
        .unwrap();
    assert!(!gated.status.success());

    let py_only = ccr()
        .arg("scan")
        .arg(dir.path())
        .arg("-o")
        .arg(&out_json)
        .args(["--lang", "py", "--fail-on", "high"])
        .output()
        .unwrap();
    assert!(
        py_only.status.success(),
        "{}",
        String::from_utf8_lossy(&py_only.stderr)
    );
    let data: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(data["files_scanned"], 1);
}
