//! JavaScript / TypeScript rule pack (also covers JSX and TSX).

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::common::{
    apply, is_local_url, rule, unreachable_code, PatternRule, ASSIGN_IN_CONDITION, CLIKE_RULES,
};
use crate::finding::{Category, Finding, Severity};
use crate::source::{blank_ranges, count_word, identifiers, SourceFile, View};

static RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("js.eval", View::Code, r"\beval\s*\(", V, Severity::Critical, 0.9,
            "Arbitrary code execution: eval()",
            "eval() executes arbitrary strings as code. Parse data with JSON.parse or use a lookup table.").no_member(),
        rule("js.new-function", View::Code, r"\bnew\s+Function\s*\(", V, Severity::High, 0.85,
            "Dynamic code execution: new Function()",
            "new Function() compiles strings into code (same risk as eval)."),
        rule("js.string-timer", View::NoComments, r#"\bset(?:Timeout|Interval)\s*\(\s*["'`]"#, V, Severity::High, 0.85,
            "Implied eval: string passed to setTimeout/setInterval",
            "Passing a string to setTimeout/setInterval evaluates it as code. Pass a function instead."),
        rule("js.inner-html", View::NoComments, r"\.(?:innerHTML|outerHTML)\s*\+?=\s*", V, Severity::High, 0.8,
            "XSS risk: assignment to innerHTML/outerHTML",
            "Assigning dynamic content to innerHTML/outerHTML enables DOM XSS. Use textContent, or sanitize with a vetted library (DOMPurify).")
            .when(|_, text, m| {
                let rest = text[m.end()..].trim_start();
                !(rest.starts_with("''") || rest.starts_with("\"\"") || rest.starts_with("``"))
            }),
        rule("js.insert-adjacent-html", View::Code, r"\.insertAdjacentHTML\s*\(", V, Severity::Medium, 0.75,
            "XSS risk: insertAdjacentHTML()",
            "insertAdjacentHTML parses its argument as HTML. Make sure the content is static or sanitized."),
        rule("js.document-write", View::Code, r"\bdocument\.write(?:ln)?\s*\(", V, Severity::Medium, 0.8,
            "XSS risk: document.write()",
            "document.write() injects raw HTML into the page and blocks parsing."),
        rule("js.dangerously-set-inner-html", View::Code, r"\bdangerouslySetInnerHTML\b", V, Severity::Medium, 0.75,
            "XSS risk: dangerouslySetInnerHTML",
            "React's dangerouslySetInnerHTML bypasses escaping. Sanitize the HTML or render it as text."),
        rule("js.command-injection", View::NoComments,
            r#"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"'\n]*["']\s*\+|[A-Za-z_$][\w$]*\s*\+)"#,
            V, Severity::Critical, 0.88,
            "Command injection risk: child_process.exec with dynamic input",
            "A shell command is built from interpolated or concatenated input. Use execFile/spawn with an argument array and no shell.")
            .when(|sf, text, m| {
                if !sf.no_comments.contains("child_process") {
                    return false;
                }
                let b = text.as_bytes();
                if m.start() > 0 && b[m.start() - 1] == b'.' {
                    let before = &text[..m.start() - 1];
                    let obj: String = before.chars().rev().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
                    let obj: String = obj.chars().rev().collect();
                    return obj.contains("child") || obj == "cp" || obj == "proc";
                }
                true
            }),
        rule("js.spawn-shell", View::Code, r"\bshell\s*:\s*true\b", V, Severity::High, 0.8,
            "Command injection risk: spawn/execFile with shell: true",
            "shell: true re-enables shell parsing of arguments. Remove it and pass arguments as an array.")
            .when(|sf, _, _| sf.no_comments.contains("child_process")),
        rule("js.tls-reject-unauthorized", View::Code, r"\brejectUnauthorized\s*:\s*false\b", V, Severity::High, 0.92,
            "TLS certificate verification disabled",
            "rejectUnauthorized: false accepts any certificate (MITM risk)."),
        rule("js.tls-env-disabled", View::NoComments, r#"NODE_TLS_REJECT_UNAUTHORIZED[^\n]*["']0["']"#, V, Severity::High, 0.92,
            "TLS verification disabled process-wide",
            "NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate checks for every HTTPS request in the process."),
        rule("js.weak-hash", View::NoComments, r#"(?i)\bcreateHash\s*\(\s*["'](?:md5|sha1|md4)["']"#, V, Severity::Medium, 0.85,
            "Weak hash function (MD5/SHA-1)",
            "MD5/SHA-1 are broken for security use. Use SHA-256, or bcrypt/scrypt/argon2 for passwords."),
        rule("js.sql-injection", View::NoComments,
            r#"\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|["'][^"'\n]*["']\s*\+)"#,
            V, Severity::High, 0.85,
            "SQL injection via string interpolation",
            "A SQL string is built with interpolation or concatenation. Use parameterized queries or a tagged sql`` template."),
        rule("js.sensitive-web-storage", View::NoComments,
            r#"(?i)\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`][^"'`]*(?:token|password|secret|jwt)"#,
            V, Severity::Medium, 0.8,
            "Sensitive data stored in Web Storage",
            "localStorage/sessionStorage is readable by any script on the page (XSS exfiltration). Prefer HttpOnly cookies for session tokens."),
        rule("js.cleartext-http", View::NoComments,
            r#"\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|\$\.(?:get|post|ajax)|got|request)\s*\(\s*["'`](http://[^"'`\s]*)"#,
            V, Severity::Medium, 0.75,
            "Cleartext HTTP request",
            "Requests over http:// can be read and modified in transit. Use https://.")
            .when(|_, text, m| {
                let s = m.as_str();
                s.find("http://").map(|i| !is_local_url(&s[i..])).unwrap_or(false) && !text.is_empty()
            }),
        rule("js.debugger", View::Code, r"(?m)^\s*debugger\s*;?\s*$", Category::Bugs, Severity::Low, 0.95,
            "Leftover 'debugger' statement",
            "A debugger statement pauses execution whenever devtools are open. Remove it before shipping."),
        rule("js.interval-not-cleared", View::Code, r"\bsetInterval\s*\(", Category::Bugs, Severity::Medium, 0.7,
            "Interval timer is never cleared",
            "setInterval is used but clearInterval never appears in this file, so the timer (and everything it captures) lives forever.")
            .when(|sf, _, _| !sf.code.contains("clearInterval")),
    ]
});

static ES_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*import\s+(type\s+)?([A-Za-z_$][\w$]*)?\s*,?\s*(?:\{([^}]*)\}|\*\s*as\s+([A-Za-z_$][\w$]*))?\s*from\s*["']"#).unwrap()
});
static REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]*)\})\s*=\s*require\s*\(")
        .unwrap()
});
static TOP_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(").unwrap()
});
static MODULE_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:import|export)\b|\brequire\s*\(|\bmodule\.exports\b|\bexports\.")
        .unwrap()
});

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &RULES, out);
    apply(sf, &CLIKE_RULES, out);
    apply(sf, &ASSIGN_IN_CONDITION, out);
    unreachable_code(sf, out);
    unused_imports(sf, out);

    // Unreferenced top-level functions in ES/CommonJS modules.
    if MODULE_MARKER.is_match(&sf.code) {
        for c in TOP_FUNCTION.captures_iter(&sf.code) {
            let m = c.get(1).expect("group 1");
            let name = m.as_str();
            if count_word(&sf.code, name) < 2 {
                let line = sf.line_of(m.start());
                out.push(
                    Finding::new(sf, "js.unreferenced-function", Category::DeadCode, Severity::Medium, line, 0.7,
                        format!("Unreferenced function '{name}()'"),
                        format!("Module-private function '{name}()' (line {line}) is neither exported nor referenced in this module."))
                    .with_symbol(Some(name.to_string())),
                );
            }
        }
    }
}

fn bound_names(list: &str) -> Vec<String> {
    list.split(',')
        .filter_map(|p| {
            let p = p.trim().trim_start_matches("...").trim();
            let p = p.strip_prefix("type ").unwrap_or(p).trim();
            if p.is_empty() {
                return None;
            }
            let bound = if let Some((_, alias)) = p.split_once(" as ") {
                alias
            } else if let Some((_, alias)) = p.split_once(':') {
                alias.split('=').next().unwrap_or(alias)
            } else {
                p.split('=').next().unwrap_or(p)
            };
            let bound = bound.trim();
            (!bound.is_empty()).then(|| bound.to_string())
        })
        .collect()
}

fn unused_imports(sf: &SourceFile, out: &mut Vec<Finding>) {
    let mut imports: Vec<(String, usize)> = Vec::new();
    let mut ranges = Vec::new();
    for c in ES_IMPORT.captures_iter(&sf.code) {
        let m = c.get(0).expect("match");
        ranges.push((m.start(), m.end()));
        let line = sf.line_of(m.start() + (m.as_str().len() - m.as_str().trim_start().len()));
        if let Some(d) = c.get(2) {
            imports.push((d.as_str().to_string(), line));
        }
        if let Some(list) = c.get(3) {
            imports.extend(bound_names(list.as_str()).into_iter().map(|n| (n, line)));
        }
        if let Some(ns) = c.get(4) {
            imports.push((ns.as_str().to_string(), line));
        }
    }
    for c in REQUIRE.captures_iter(&sf.code) {
        let m = c.get(0).expect("match");
        ranges.push((m.start(), m.end()));
        let line = sf.line_of(m.start());
        if let Some(d) = c.get(1) {
            imports.push((d.as_str().to_string(), line));
        }
        if let Some(list) = c.get(2) {
            imports.extend(bound_names(list.as_str()).into_iter().map(|n| (n, line)));
        }
    }
    if imports.is_empty() {
        return;
    }
    let rest = blank_ranges(&sf.code, &ranges);
    let used: HashSet<&str> = identifiers(&rest).collect();
    for (name, line) in imports {
        if name == "React" || used.contains(name.as_str()) {
            continue;
        }
        out.push(
            Finding::new(
                sf,
                "js.unused-import",
                Category::DeadCode,
                Severity::Low,
                line,
                0.9,
                format!("Unused import '{name}'"),
                format!(
                    "Symbol '{name}' is imported at line {line} but never referenced in {}.",
                    sf.rel
                ),
            )
            .with_symbol(Some(name)),
        );
    }
}
