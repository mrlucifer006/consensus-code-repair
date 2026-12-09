//! Dart / Flutter rule pack.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::common::{
    apply, is_local_url, rule, unreachable_code, var_regex, PatternRule, CLIKE_RULES,
};
use crate::finding::{Category, Finding, Severity};
use crate::source::{blank_ranges, count_word, find_matching, ident_counts, SourceFile, View};

static RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("dart.bad-certificate-callback", View::Code,
            r"\bbadCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true\b|\{\s*return\s+true\s*;\s*\})",
            V, Severity::High, 0.95,
            "TLS certificate verification disabled (badCertificateCallback)",
            "badCertificateCallback returning true accepts any certificate, including an attacker's (MITM). Remove it or pin the expected certificate."),
        rule("dart.run-in-shell", View::Code, r"\brunInShell\s*:\s*true\b", V, Severity::High, 0.85,
            "Command injection risk: Process.run with runInShell: true",
            "runInShell: true passes arguments through the system shell. Call the executable directly with an argument list."),
        rule("dart.weak-hash", View::Code, r"\b(?:md5|sha1)\.convert\s*\(", V, Severity::Medium, 0.85,
            "Weak hash function (MD5/SHA-1)",
            "MD5/SHA-1 are broken for security use. Use sha256 (package:crypto) or a password KDF."),
        rule("dart.cleartext-http", View::NoComments,
            r#"\b(?:Uri\.parse|http\.(?:get|post|put|patch|delete|head|read)|\w+\.(?:getUrl|postUrl|openUrl)|\w+\.(?:get|post|put|patch|delete))\s*\(\s*(?:Uri\.parse\s*\(\s*)?["']http://[^"'\s]*"#,
            V, Severity::Medium, 0.75,
            "Cleartext HTTP request",
            "Requests over http:// can be read and modified in transit, and are blocked by default on Android 9+ and iOS ATS. Use https://.")
            .when(|_, _, m| {
                let s = m.as_str();
                s.find("http://").map(|i| !is_local_url(&s[i..])).unwrap_or(false)
            }),
        rule("dart.sensitive-shared-preferences", View::NoComments,
            r#"(?i)\.set(?:String|StringList)\s*\(\s*["'][^"']*(?:token|password|passwd|secret|pin|jwt|session)"#,
            V, Severity::Medium, 0.8,
            "Sensitive data stored in SharedPreferences",
            "SharedPreferences is unencrypted plain storage. Store tokens and credentials with flutter_secure_storage (Keychain/Keystore)."),
        rule("dart.sql-injection", View::NoComments,
            r#"\.(?:rawQuery|rawInsert|rawUpdate|rawDelete|execute)\s*\(\s*(?:["'][^"'\n]*\$|["'][^"'\n]*["']\s*\+)"#,
            V, Severity::High, 0.85,
            "SQL injection via string interpolation",
            "SQL built with string interpolation or concatenation. Use '?' placeholders with the arguments list (sqflite/drift)."),
        rule("dart.inline-controller", View::Code,
            r"\bcontroller\s*:\s*(?:TextEditingController|ScrollController|PageController|TabController)\s*\(",
            Category::Bugs, Severity::Medium, 0.75,
            "Controller created inline in the widget tree",
            "A controller constructed inside build() is recreated on every rebuild (losing state) and never disposed. Create it in initState and dispose it in dispose()."),
    ]
});

static IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*import\s+["']([^"']+)["']\s*(?:deferred\s+)?(?:as\s+([A-Za-z_]\w*))?([^;]*);"#).unwrap()
});
static DOC_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([A-Za-z_][\w.]*)\]").unwrap());
static PRIVATE_MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:static\s+|external\s+)?(?:[A-Za-z_][\w<>?,\[\]]*\s+)?(_[A-Za-z0-9]\w*)\s*(?:<[^>()]*>)?\s*\(").unwrap()
});
static PRIVATE_CLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:class|mixin|enum|extension)\s+(_[A-Za-z]\w*)").unwrap());
static PART_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*part\s+(?:of\b|["'])"#).unwrap());
static CONTROLLER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*(?:new\s+)?(TextEditingController|AnimationController|ScrollController|PageController|TabController|FocusNode|StreamController|VideoPlayerController|TransformationController|DraggableScrollableController)\b(?:<[^>]*>)?(?:\.[A-Za-z_]\w*)?\s*\(").unwrap()
});
static SUBSCRIPTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=([^=>;][^;]*?)\.listen\s*\(").unwrap());
static TIMER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*Timer\.periodic\s*\(").unwrap());
/// Ownership handed elsewhere: returned, stored in a collection, or assigned to a field.
const TRANSFER: &str =
    r"\breturn\s+VAR\b|\.(?:add|addAll|insert)\s*\(\s*VAR\s*\)|\bthis\.\w+\s*=\s*VAR\b";

static ASYNC_GAP_TOKENS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bawait\b|\bmounted\b|\bsetState\s*\(|\bcontext\b").unwrap());

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &RULES, out);
    apply(sf, &CLIKE_RULES, out);
    unreachable_code(sf, out);
    imports(sf, out);
    private_members(sf, out);
    lifecycle_leaks(sf, out);
    let is_test = sf.rel.ends_with("_test.dart")
        || sf.rel.starts_with("test/")
        || sf.rel.contains("/test/")
        || sf.rel.starts_with("integration_test/")
        || sf.rel.contains("/integration_test/");
    if sf.raw.contains("package:flutter/") && !is_test {
        async_gaps(sf, out);
    }
}

fn imports(sf: &SourceFile, out: &mut Vec<Finding>) {
    let mut ranges = Vec::new();
    let mut entries = Vec::new();
    let mut first_seen: HashMap<String, usize> = HashMap::new();
    for c in IMPORT_RE.captures_iter(&sf.no_comments) {
        let m = c.get(0).expect("match");
        ranges.push((m.start(), m.end()));
        let line = sf.line_of(m.start() + (m.as_str().len() - m.as_str().trim_start().len()));
        let uri = c[1].to_string();
        if let Some(&first) = first_seen.get(&uri) {
            out.push(Finding::new(
                sf,
                "dart.duplicate-import",
                Category::DeadCode,
                Severity::Low,
                line,
                0.98,
                format!("Duplicate import '{uri}'"),
                format!("'{uri}' is already imported at line {first}."),
            ));
        } else {
            first_seen.insert(uri.clone(), line);
        }
        let prefix = c.get(2).map(|p| p.as_str().to_string());
        let combinators = c.get(3).map(|x| x.as_str()).unwrap_or("");
        let shown: Vec<String> = combinators
            .find("show")
            .map(|i| {
                let rest = &combinators[i + 4..];
                let rest = rest.split("hide").next().unwrap_or(rest);
                rest.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        entries.push((uri, line, prefix, shown));
    }
    if entries.is_empty() {
        return;
    }
    let rest = blank_ranges(&sf.code, &ranges);
    let mut counts = ident_counts(&rest);
    // The analyzer counts `[Name]` references in doc comments as uses of an import.
    for line in sf.raw.lines().filter(|l| l.trim_start().starts_with("///")) {
        for c in DOC_REF.captures_iter(line) {
            for id in c.get(1).map(|g| g.as_str()).unwrap_or("").split('.') {
                *counts.entry(id).or_insert(0) += 1;
            }
        }
    }
    for (uri, line, prefix, shown) in entries {
        if let Some(p) = prefix {
            if !counts.contains_key(p.as_str()) {
                out.push(
                    Finding::new(
                        sf,
                        "dart.unused-import",
                        Category::DeadCode,
                        Severity::Low,
                        line,
                        0.92,
                        format!("Unused import prefix '{p}' ({uri})"),
                        format!(
                            "'{uri}' is imported as '{p}' at line {line} but '{p}.' is never used."
                        ),
                    )
                    .with_symbol(Some(p)),
                );
            }
        }
        for name in shown {
            if !counts.contains_key(name.as_str()) {
                out.push(
                    Finding::new(sf, "dart.unused-import", Category::DeadCode, Severity::Low, line, 0.92,
                        format!("Unused import '{name}'"),
                        format!("'{name}' is listed in the show combinator of '{uri}' (line {line}) but never referenced."))
                    .with_symbol(Some(name)),
                );
            }
        }
    }
}

fn private_members(sf: &SourceFile, out: &mut Vec<Finding>) {
    if PART_RE.is_match(&sf.code) {
        return; // Library-private names may be used from other part files.
    }
    let code = &sf.code;
    for c in PRIVATE_MEMBER.captures_iter(code) {
        let m = c.get(0).expect("match");
        let name = c.get(1).expect("name");
        let Some(close) = find_matching(code, m.end() - 1) else {
            continue;
        };
        let after = code[close + 1..].trim_start();
        let is_definition = after.starts_with('{')
            || after.starts_with("=>")
            || after.starts_with("async")
            || after.starts_with("sync");
        if !is_definition || count_word(code, name.as_str()) >= 2 {
            continue;
        }
        let line = sf.line_of(name.start());
        out.push(
            Finding::new(sf, "dart.orphan-private", Category::DeadCode, Severity::Medium, line, 0.8,
                format!("Orphan private member '{}()'", name.as_str()),
                format!("Library-private '{}()' is defined at line {line} but never referenced in this library.", name.as_str()))
            .with_symbol(Some(name.as_str().to_string())),
        );
    }
    for c in PRIVATE_CLASS.captures_iter(code) {
        let name = c.get(1).expect("name");
        if count_word(code, name.as_str()) < 2 {
            let line = sf.line_of(name.start());
            out.push(
                Finding::new(sf, "dart.orphan-private-type", Category::DeadCode, Severity::Medium, line, 0.8,
                    format!("Unused private type '{}'", name.as_str()),
                    format!("Library-private type '{}' (line {line}) is never referenced in this library.", name.as_str()))
                .with_symbol(Some(name.as_str().to_string())),
            );
        }
    }
}

fn lifecycle_leaks(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    let report = |var: &str, kind: &str, release: &str, pos: usize, out: &mut Vec<Finding>| {
        let line = sf.line_of(pos);
        out.push(
            Finding::new(sf, "dart.lifecycle-leak", Category::Bugs, Severity::High, line, 0.8,
                format!("Potential resource leak on '{var}' ({kind})"),
                format!("'{var}' holds a {kind} that is never released with '.{release}()'. Release it in State.dispose() (or when the owner closes) to avoid leaking listeners, tickers and memory."))
            .with_symbol(Some(var.to_string())),
        );
    };
    for c in CONTROLLER_RE.captures_iter(code) {
        let var = &c[1];
        let kind = &c[2];
        if !var_regex(
            &format!(r"\bVAR\s*[?!]?\s*\.\s*(?:dispose|close|cancel)\b|{TRANSFER}"),
            var,
        )
        .is_match(code)
        {
            let release = if kind == "StreamController" {
                "close"
            } else {
                "dispose"
            };
            report(var, kind, release, c.get(1).expect("var").start(), out);
        }
    }
    for c in SUBSCRIPTION_RE.captures_iter(code) {
        let var = &c[1];
        if !var_regex(&format!(r"\bVAR\s*[?!]?\s*\.\s*cancel\b|{TRANSFER}"), var).is_match(code) {
            report(
                var,
                "StreamSubscription",
                "cancel",
                c.get(1).expect("var").start(),
                out,
            );
        }
    }
    for c in TIMER_RE.captures_iter(code) {
        let var = &c[1];
        if !var_regex(&format!(r"\bVAR\s*[?!]?\s*\.\s*cancel\b|{TRANSFER}"), var).is_match(code) {
            report(
                var,
                "Timer.periodic",
                "cancel",
                c.get(1).expect("var").start(),
                out,
            );
        }
    }
}

/// `setState` / `BuildContext` used after an `await` without a `mounted` check.
fn async_gaps(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    let mut reported = HashSet::new();
    for block in sf
        .blocks
        .iter()
        .filter(|b| b.is_function && b.header.contains("async"))
    {
        let (start, end) = (block.open + 1, block.close.min(code.len()));
        // Uses count only after the statement containing the first unguarded await.
        let mut gap_from: Option<usize> = None;
        for m in ASYNC_GAP_TOKENS.find_iter(&code[start..end]) {
            let pos = start + m.start();
            match m.as_str() {
                "await" => {
                    if gap_from.is_none() {
                        gap_from = Some(statement_end(code, pos, end));
                    }
                }
                "mounted" => gap_from = None,
                "context" if code[start + m.end()..].trim_start().starts_with(".mounted") => {
                    gap_from = None
                }
                tok => {
                    let Some(gap) = gap_from else { continue };
                    if pos <= gap {
                        continue;
                    }
                    // `builder: (context) { ... }` rebinds `context` to a fresh, valid value.
                    let rebound = tok == "context"
                        && sf.blocks.iter().any(|b| {
                            b.is_function
                                && b.open > block.open
                                && b.header_start <= pos
                                && pos < b.close
                                && count_word(&b.header, "context") > 0
                        });
                    if rebound {
                        continue;
                    }
                    let line = sf.line_of(pos);
                    if !reported.insert(line) {
                        break;
                    }
                    let what = if tok.starts_with("setState") {
                        "setState()"
                    } else {
                        "BuildContext"
                    };
                    out.push(
                        Finding::new(sf, "dart.async-gap", Category::Bugs, Severity::Medium, line, 0.75,
                            format!("{what} used across an async gap"),
                            format!("{what} is used after an 'await' without checking 'mounted' (or 'context.mounted'). If the widget was disposed meanwhile this throws or targets a stale tree. Add 'if (!mounted) return;' after the await."))
                        .with_symbol(block.name.clone()),
                    );
                    break;
                }
            }
        }
    }
}

/// End of the statement that contains `pos` (the `;`, or the enclosing block's end).
fn statement_end(code: &str, pos: usize, limit: usize) -> usize {
    let mut depth = 0i32;
    for (k, c) in code.bytes().enumerate().take(limit).skip(pos) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return k;
                }
            }
            b';' if depth == 0 => return k,
            _ => {}
        }
    }
    limit
}
