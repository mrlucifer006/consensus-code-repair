//! Project walker, blast-radius estimation and debate-tier triage.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::Serialize;
use walkdir::WalkDir;

use crate::finding::{BlastRadius, Category, DebateTier, Finding, Severity};
use crate::lang::Language;
use crate::rules;
use crate::source::SourceFile;

pub const DEFAULT_IGNORE_DIRS: [&str; 28] = [
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".idea",
    ".vscode",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".pytest_cache",
    "eggs",
    ".eggs",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    ".dart_tool",
    ".pub-cache",
    "Pods",
    ".gradle",
    "target",
    "obj",
    "vendor",
    "third_party",
];

/// Files larger than this are skipped (generated bundles, data dumps).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub ignore_dirs: HashSet<String>,
    /// Restrict the scan to these languages (empty = all).
    pub languages: HashSet<Language>,
    pub max_file_bytes: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            ignore_dirs: DEFAULT_IGNORE_DIRS.iter().map(|s| s.to_string()).collect(),
            languages: HashSet::new(),
            max_file_bytes: MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub target: String,
    pub files_scanned: usize,
    pub languages: BTreeMap<String, usize>,
    pub total_issues: usize,
    pub dead_code: usize,
    pub bugs: usize,
    pub vulnerabilities: usize,
    pub fast_path_count: usize,
    pub full_debate_count: usize,
    pub findings: Vec<Finding>,
}

struct FileResult {
    rel: String,
    lang: Language,
    findings: Vec<Finding>,
    identifiers: HashSet<String>,
}

fn collect_files(root: &Path, opts: &ScanOptions) -> Vec<(PathBuf, Language)> {
    let wanted = |lang: Language| opts.languages.is_empty() || opts.languages.contains(&lang);
    if root.is_file() {
        return Language::detect(root)
            .filter(|l| wanted(*l))
            .map(|l| vec![(root.to_path_buf(), l)])
            .unwrap_or_default();
    }
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 || !e.file_type().is_dir() {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !name.starts_with('.') && !opts.ignore_dirs.contains(name.as_ref())
        })
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            e.metadata()
                .map(|m| m.len() <= opts.max_file_bytes)
                .unwrap_or(false)
        })
        .filter_map(|e| {
            let lang = Language::detect(e.path())?;
            wanted(lang).then(|| (e.into_path(), lang))
        })
        .collect()
}

fn relative(path: &Path, root: &Path) -> String {
    let base = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Scans one in-memory source text. Useful for tests and editor integrations.
pub fn scan_source(rel: &str, lang: Language, text: &str) -> Vec<Finding> {
    let sf = SourceFile::new(rel, lang, text.to_string());
    rules::analyze(&sf)
}

pub fn scan_path(target: &Path, opts: &ScanOptions) -> ScanReport {
    let root = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let files = collect_files(&root, opts);

    let results: Vec<FileResult> = files
        .par_iter()
        .filter_map(|(path, lang)| {
            let bytes = fs::read(path).ok()?;
            if bytes.contains(&0) {
                return None; // binary
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let rel = relative(path, &root);
            let sf = SourceFile::new(rel.clone(), *lang, text);
            let findings = rules::analyze(&sf);
            let identifiers = if *lang == Language::Config {
                HashSet::new()
            } else {
                sf.identifiers()
            };
            Some(FileResult {
                rel,
                lang: *lang,
                findings,
                identifiers,
            })
        })
        .collect();

    let mut languages: BTreeMap<String, usize> = BTreeMap::new();
    for r in &results {
        *languages.entry(r.lang.name().to_string()).or_default() += 1;
    }

    let mut findings: Vec<Finding> = results
        .iter()
        .flat_map(|r| r.findings.iter().cloned())
        .collect();
    let wanted_symbols: HashSet<&str> = findings
        .iter()
        .filter_map(|f| f.symbol.as_deref())
        .collect();
    let mut symbol_files: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for r in &results {
        for s in &wanted_symbols {
            if r.identifiers.contains(*s) {
                symbol_files.entry(s).or_default().insert(r.rel.as_str());
            }
        }
    }
    let symbol_files: HashMap<String, Vec<String>> = symbol_files
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.into_iter().map(str::to_string).collect()))
        .collect();
    assign_triage(&mut findings, &symbol_files);

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let count = |c: Category| findings.iter().filter(|f| f.category == c).count();
    let tier = |t: DebateTier| findings.iter().filter(|f| f.debate_tier == Some(t)).count();
    ScanReport {
        tool: "consensus-code-repair",
        version: env!("CARGO_PKG_VERSION"),
        target: target.to_string_lossy().into_owned(),
        files_scanned: results.len(),
        languages,
        total_issues: findings.len(),
        dead_code: count(Category::DeadCode),
        bugs: count(Category::Bugs),
        vulnerabilities: count(Category::Vulnerabilities),
        fast_path_count: tier(DebateTier::FastPath),
        full_debate_count: tier(DebateTier::FullDebate),
        findings,
    }
}

/// Blast radius = files that reference the finding's symbol. Low-severity,
/// high-confidence dead code confined to at most one file takes the fast path;
/// everything else goes to the full proposer debate.
pub fn assign_triage(findings: &mut [Finding], symbol_files: &HashMap<String, Vec<String>>) {
    for f in findings.iter_mut() {
        let referencing: Vec<String> = f
            .symbol
            .as_ref()
            .and_then(|s| symbol_files.get(s))
            .cloned()
            .unwrap_or_default();
        let count = referencing.len();
        f.blast_radius = Some(BlastRadius {
            affected_files_count: count,
            referencing_files: referencing.into_iter().take(10).collect(),
        });
        f.debate_tier = Some(
            if f.category == Category::DeadCode
                && f.severity == Severity::Low
                && f.confidence >= 0.85
                && count <= 1
            {
                DebateTier::FastPath
            } else {
                DebateTier::FullDebate
            },
        );
    }
}
