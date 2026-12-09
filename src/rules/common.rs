//! Shared rule machinery: declarative pattern rules, secret detection, and the
//! structural checks every brace language shares.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Match, Regex};

use crate::finding::{Category, Finding, Severity};
use crate::lexer::is_ident_byte;
use crate::source::{find_matching, SourceFile, View};

pub type Filter = fn(&SourceFile, &str, &Match) -> bool;

/// A regex rule evaluated against one view of a file.
pub struct PatternRule {
    pub id: &'static str,
    pub view: View,
    pub re: Regex,
    pub category: Category,
    pub severity: Severity,
    pub confidence: f64,
    pub title: &'static str,
    pub details: &'static str,
    /// Skip matches preceded by `.` (method calls such as `model.eval()`).
    pub skip_member: bool,
    pub filter: Option<Filter>,
}

#[allow(clippy::too_many_arguments)]
pub fn rule(
    id: &'static str,
    view: View,
    pattern: &str,
    category: Category,
    severity: Severity,
    confidence: f64,
    title: &'static str,
    details: &'static str,
) -> PatternRule {
    PatternRule {
        id,
        view,
        re: Regex::new(pattern).unwrap_or_else(|e| panic!("invalid regex for rule {id}: {e}")),
        category,
        severity,
        confidence,
        title,
        details,
        skip_member: false,
        filter: None,
    }
}

impl PatternRule {
    pub fn no_member(mut self) -> Self {
        self.skip_member = true;
        self
    }

    pub fn when(mut self, f: Filter) -> Self {
        self.filter = Some(f);
        self
    }
}

pub fn apply(sf: &SourceFile, rules: &[PatternRule], out: &mut Vec<Finding>) {
    for r in rules {
        let text = sf.view(r.view);
        for m in r.re.find_iter(text) {
            if r.skip_member && m.start() > 0 && text.as_bytes()[m.start() - 1] == b'.' {
                continue;
            }
            if let Some(f) = r.filter {
                if !f(sf, text, &m) {
                    continue;
                }
            }
            out.push(Finding::new(
                sf,
                r.id,
                r.category,
                r.severity,
                sf.line_of(m.start()),
                r.confidence,
                r.title,
                r.details,
            ));
        }
    }
}

/// Arguments of the call whose `(` ends match `m`, up to the matching `)`.
pub fn call_args<'t>(text: &'t str, m: &Match) -> &'t str {
    let open = m.end().saturating_sub(1);
    if text.as_bytes().get(open) != Some(&b'(') {
        return &text[m.end()..text.len().min(m.end() + 300)];
    }
    let close = find_matching(text, open).unwrap_or(text.len());
    &text[open + 1..close]
}

/// Compiles a per-variable regex: every `VAR` in `template` becomes the escaped name.
pub fn var_regex(template: &str, var: &str) -> Regex {
    Regex::new(&template.replace("VAR", &regex::escape(var))).expect("valid variable regex")
}

pub fn is_local_url(url: &str) -> bool {
    let rest = url.trim_start_matches("http://");
    ["localhost", "127.0.0.1", "10.0.2.2", "0.0.0.0", "[::1]"]
        .iter()
        .any(|h| rest.starts_with(h))
}

// ---------------------------------------------------------------------------
// Secrets (every language and config file)
// ---------------------------------------------------------------------------

const SECRET_TITLE: &str = "Sensitive Information / Hardcoded Secret Disclosure";

static SECRET_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule(
            "secret.assignment",
            View::NoComments,
            r#"(?i)(?:api[_-]?key|secret|passw(?:or)?d|pwd|auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|credentials?)[A-Za-z0-9_-]{0,24}["']?\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{8,}["']"#,
            V,
            Severity::Critical,
            0.9,
            SECRET_TITLE,
            "Hardcoded credential, API key, or secret assignment detected. Load it from the environment or a secrets manager and rotate the exposed value.",
        )
        .when(not_placeholder),
        rule(
            "secret.private-key",
            View::Raw,
            r"BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|PGP\s+)?PRIVATE\s+KEY",
            V,
            Severity::Critical,
            0.95,
            SECRET_TITLE,
            "Embedded cryptographic private key block found. Remove it from source control and rotate the key.",
        ),
        rule(
            "secret.vcs-token",
            View::Raw,
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|glpat-[A-Za-z0-9\-_]{20,})",
            V,
            Severity::Critical,
            0.95,
            SECRET_TITLE,
            "VCS personal access token (GitHub/GitLab) detected. Revoke it immediately.",
        ),
        rule(
            "secret.aws-key",
            View::Raw,
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            V,
            Severity::Critical,
            0.95,
            SECRET_TITLE,
            "AWS access key ID detected. Deactivate the key in IAM and use role-based credentials.",
        ),
        rule(
            "secret.jwt",
            View::Raw,
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            V,
            Severity::Critical,
            0.9,
            SECRET_TITLE,
            "Hardcoded JWT bearer token detected.",
        ),
        rule(
            "secret.slack-token",
            View::Raw,
            r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
            V,
            Severity::Critical,
            0.95,
            SECRET_TITLE,
            "Slack API token detected. Revoke it and load tokens from the environment.",
        ),
        rule(
            "secret.stripe-key",
            View::Raw,
            r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}",
            V,
            Severity::Critical,
            0.95,
            SECRET_TITLE,
            "Live Stripe secret key detected. Roll the key in the Stripe dashboard.",
        ),
        rule(
            "secret.google-api-key",
            View::Raw,
            r"\bAIza[0-9A-Za-z\-_]{35}\b",
            V,
            Severity::Medium,
            0.8,
            SECRET_TITLE,
            "Google API key detected. Client-side keys (for example Firebase) are not secret, but they must be restricted by app, API and referrer in the Cloud console.",
        ),
    ]
});

fn not_placeholder(_: &SourceFile, _: &str, m: &Match) -> bool {
    let t = m.as_str().to_ascii_lowercase();
    ![
        "example",
        "placeholder",
        "your_",
        "your-",
        "yourkey",
        "xxxxxx",
        "changeme",
        "change_me",
        "dummy",
        "sample",
        "redacted",
        "replace",
        "<",
        ">",
        "********",
    ]
    .iter()
    .any(|p| t.contains(p))
}

pub fn secrets(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &SECRET_RULES, out);
}

// ---------------------------------------------------------------------------
// Shared brace-language checks
// ---------------------------------------------------------------------------

pub static CLIKE_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![
        rule(
            "clike.dead-branch",
            View::Code,
            r"\bif\s*\(\s*(?:false|0|null|nullptr|NULL|undefined)\s*\)",
            Category::DeadCode,
            Severity::Low,
            0.95,
            "Invariant dead branch ('if (false)')",
            "Conditional branch predicate is a constant falsy value and will never execute.",
        ),
        rule(
            "clike.empty-catch",
            View::Code,
            r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}",
            Category::Bugs,
            Severity::Medium,
            0.85,
            "Empty catch block silently swallows exceptions",
            "Exceptions are caught and discarded without logging, telemetry, or fallback. Handle, log, or rethrow; if ignoring is intentional, say why in a comment.",
        )
        // A comment inside the block documents an intentional ignore.
        .when(|sf, _, m| {
            let line_end = sf.raw[m.end()..].find('\n').map(|i| m.end() + i).unwrap_or(sf.raw.len());
            let span = &sf.raw[m.start()..line_end];
            !span.contains("//") && !span.contains("/*")
        }),
    ]
});

/// `if (x = y)` in languages where it compiles (C, C++, JS/TS).
pub static ASSIGN_IN_CONDITION: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![rule(
        "clike.assign-in-condition",
        View::Code,
        r"\b(?:if|while)\s*\(\s*[A-Za-z_$][\w$]*(?:(?:\.|->)[A-Za-z_$][\w$]*)*(?:\[[^\]]*\])?\s*=[^=>]",
        Category::Bugs,
        Severity::Medium,
        0.8,
        "Assignment used as a condition ('if (x = y)')",
        "A single '=' inside a condition assigns instead of comparing. Use '=='/'===' or wrap an intentional assignment in an extra pair of parentheses.",
    )]
});

static TERMINATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:return|throw|break|continue|goto)\b").unwrap());

/// Statements that directly follow `return`/`throw`/`break`/`continue`/`goto`
/// in the same block. One finding per block.
pub fn unreachable_code(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = sf.code.as_bytes();
    let mut seen_blocks = HashSet::new();
    for m in TERMINATOR.find_iter(&sf.code) {
        let s = m.start();
        if s > 0 && matches!(code[s - 1], b'.' | b'$' | b'#') {
            continue;
        }
        if sf.paren_depth_at(s) > 0 {
            continue;
        }
        let statement_start = match prev_non_ws(code, s) {
            None => true,
            Some(p) => match code[p] {
                b'{' | b';' | b'}' => true,
                b':' => is_label_colon(code, p),
                _ => false,
            },
        };
        if !statement_start {
            continue;
        }
        let Some(semi) = statement_end(code, m.end()) else {
            continue;
        };
        let Some(next) = next_non_ws(code, semi + 1) else {
            continue;
        };
        if matches!(code[next], b'}' | b'#' | b';') {
            continue;
        }
        let word = word_at(&sf.code, next);
        if matches!(word, "case" | "default" | "function" | "else") || is_label(code, next) {
            continue;
        }
        let block_key = sf.innermost_block(s).map(|b| b.open).unwrap_or(usize::MAX);
        if !seen_blocks.insert(block_key) {
            continue;
        }
        let symbol = sf.function_scope(s).and_then(|b| b.name.clone());
        let kw = m.as_str();
        let line = sf.line_of(next);
        let where_ = symbol
            .as_ref()
            .map(|n| format!(" in '{n}()'"))
            .unwrap_or_default();
        out.push(
            Finding::new(
                sf,
                "clike.unreachable",
                Category::DeadCode,
                Severity::Low,
                line,
                0.9,
                format!("Unreachable code after '{kw}'{where_}"),
                format!(
                    "Statement at line {line} immediately follows an unconditional '{kw}' in the same block and can never execute."
                ),
            )
            .with_symbol(symbol),
        );
    }
}

fn prev_non_ws(b: &[u8], pos: usize) -> Option<usize> {
    (0..pos).rev().find(|&k| !b[k].is_ascii_whitespace())
}

fn next_non_ws(b: &[u8], pos: usize) -> Option<usize> {
    (pos..b.len()).find(|&k| !b[k].is_ascii_whitespace())
}

fn word_at(text: &str, pos: usize) -> &str {
    let b = text.as_bytes();
    let mut e = pos;
    while e < b.len() && is_ident_byte(b[e]) {
        e += 1;
    }
    &text[pos..e]
}

/// `case X:`, `default:` or a goto label before a statement.
fn is_label_colon(b: &[u8], colon: usize) -> bool {
    if colon > 0 && b[colon - 1] == b':' {
        return false;
    }
    let mut k = colon;
    while k > 0 && !matches!(b[k - 1], b';' | b'{' | b'}') {
        k -= 1;
    }
    let text = String::from_utf8_lossy(&b[k..colon]);
    let t = text.trim();
    t.starts_with("case ") || t == "default" || (!t.is_empty() && t.bytes().all(is_ident_byte))
}

fn is_label(b: &[u8], pos: usize) -> bool {
    let mut e = pos;
    while e < b.len() && is_ident_byte(b[e]) {
        e += 1;
    }
    if e == pos {
        return false;
    }
    let Some(n) = next_non_ws(b, e) else {
        return false;
    };
    b[n] == b':' && b.get(n + 1) != Some(&b':')
}

/// Offset of the `;` ending the statement that starts at `from`, if it ends within the block.
fn statement_end(b: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (k, &c) in b.iter().enumerate().skip(from) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            b'}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return Some(k),
            _ => {}
        }
    }
    None
}
