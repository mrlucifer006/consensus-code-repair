//! Python rule pack (indentation-aware, works on logical lines).

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::common::{apply, call_args, rule, var_regex, PatternRule};
use crate::finding::{Category, Finding, Severity};
use crate::source::{blank_ranges, count_word, find_matching, identifiers, SourceFile, View};

static RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("py.os-system", View::Code, r"\bos\.system\s*\(", V, Severity::High, 0.92,
            "Command injection risk: os.system()",
            "os.system() execution detected (command injection risk; prefer subprocess.run with an argument list and shell=False)."),
        rule("py.subprocess-shell", View::Code,
            r"\bsubprocess\.(?:Popen|call|run|check_output|check_call)\s*\(", V, Severity::Critical, 0.92,
            "Command injection risk: subprocess with shell=True",
            "subprocess invoked with shell=True (arbitrary command injection risk). Pass an argument list with shell=False.")
            .when(|_, text, m| Regex::new(r"\bshell\s*=\s*True\b").unwrap().is_match(call_args(text, m))),
        rule("py.eval", View::Code, r"\beval\s*\(", V, Severity::Critical, 0.9,
            "Arbitrary code execution: eval()",
            "Use of eval() detected (arbitrary code execution risk; use ast.literal_eval for safe parsing).").no_member(),
        rule("py.exec", View::Code, r"\bexec\s*\(", V, Severity::Critical, 0.9,
            "Arbitrary code execution: exec()",
            "Use of exec() detected (arbitrary code execution risk).").no_member(),
        rule("py.insecure-deserialization", View::Code,
            r"\b(?:pickle|cPickle|_pickle|dill|marshal|jsonpickle)\.loads?\s*\(|\bshelve\.open\s*\(", V, Severity::Critical, 0.9,
            "Insecure deserialization (pickle/dill/marshal/shelve)",
            "Insecure deserialization via pickle/dill/marshal/shelve (arbitrary code execution risk on untrusted input). Use JSON or a schema-validated format."),
        rule("py.yaml-load", View::Code, r"\byaml\.(?:load|load_all)\s*\(", V, Severity::Critical, 0.9,
            "Unsafe yaml.load() without SafeLoader",
            "Unsafe yaml.load() without SafeLoader (use yaml.safe_load to prevent RCE).")
            .when(|_, text, m| !call_args(text, m).contains("SafeLoader")),
        rule("py.yaml-unsafe-load", View::Code, r"\byaml\.unsafe_load(?:_all)?\s*\(", V, Severity::Critical, 0.95,
            "Unsafe yaml.unsafe_load()",
            "yaml.unsafe_load() constructs arbitrary Python objects. Use yaml.safe_load."),
        rule("py.flask-debug-public", View::NoComments, r"\bapp\.run\s*\(", V, Severity::Critical, 0.9,
            "Debug web server bound to a public interface",
            "Web server running with debug=True bound to public interface 0.0.0.0 (debugger RCE risk).")
            .when(|_, text, m| {
                let a = call_args(text, m);
                Regex::new(r"\bdebug\s*=\s*True\b").unwrap().is_match(a) && a.contains("0.0.0.0")
            }),
        rule("py.sql-injection", View::NoComments,
            r#"(?i)\b(?:execute|executemany|executescript|raw)\s*\(\s*(?:f["']|["'][^"'\n]*(?:%s|\{[^}]*\})[^"'\n]*["']\s*(?:%|\.format\s*\()|["'][^"'\n]*["']\s*\+)"#,
            V, Severity::High, 0.88,
            "SQL injection via string interpolation",
            "Potential SQL injection via string interpolation/formatting inside query execution. Use parameterized queries (cursor.execute(sql, params))."),
        rule("py.weak-hash", View::Code, r"\b(?:md5|sha1)\s*\(", V, Severity::Medium, 0.85,
            "Weak hash function (MD5/SHA-1)",
            "Weak cryptographic hash function (MD5/SHA1) used; prefer SHA-256 or bcrypt/argon2 for passwords."),
        rule("py.tls-verify-disabled", View::Code, r"\bverify\s*=\s*False\b", V, Severity::High, 0.9,
            "TLS certificate verification disabled",
            "TLS/SSL certificate verification disabled (verify=False exposes connection to MITM attacks)."),
        rule("py.unverified-ssl-context", View::Code, r"\bssl\._create_unverified_context\s*\(|\bCERT_NONE\b", V, Severity::High, 0.9,
            "Unverified SSL context",
            "An SSL context without certificate verification exposes connections to MITM attacks."),
        rule("py.mktemp", View::Code, r"\btempfile\.mktemp\s*\(", V, Severity::Medium, 0.9,
            "Insecure temporary file (tempfile.mktemp)",
            "tempfile.mktemp() is race-prone (symlink attacks). Use tempfile.mkstemp() or NamedTemporaryFile."),
        rule("py.jinja-autoescape", View::Code, r"\bautoescape\s*=\s*False\b", V, Severity::Medium, 0.85,
            "Template autoescaping disabled",
            "autoescape=False renders untrusted data as raw HTML (XSS risk)."),
    ]
});

static DEF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(").unwrap());
static IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^import\s+(.+)$").unwrap());
static FROM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^from\s+(\S+)\s+import\s+(.+)$").unwrap());
static TERMINATOR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(return|raise|break|continue)\b").unwrap());
static DEAD_IF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:el)?if\s+(False|0|None|""|'')\s*:"#).unwrap());
static BARE_EXCEPT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^except\s*:").unwrap());
static BROAD_EXCEPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^except\s*\(?\s*(?:Exception|BaseException)\s*\)?\s*(?:as\s+\w+\s*)?:\s*(.*)$")
        .unwrap()
});
static LEAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z_]\w*)\s*=\s*(?:[\w.]+\.)?(open|socket|connect|create_connection|urlopen|VideoCapture|AudioStream|TemporaryFile|NamedTemporaryFile|Popen)\s*\(").unwrap()
});

/// A logical line: physical lines joined across brackets, backslashes and strings.
struct LLine {
    line: usize,
    indent: usize,
    text: String,
    start: usize,
    end: usize,
}

struct Def {
    idx: usize,
    end_idx: usize,
    name: String,
    params: String,
    decorated: bool,
}

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &RULES, out);
    let lines = logical_lines(sf);
    let defs = collect_defs(&lines);

    let enclosing = |i: usize| -> Option<&Def> {
        defs.iter()
            .filter(|d| d.idx < i && i < d.end_idx)
            .max_by_key(|d| d.idx)
    };

    // Mutable default arguments.
    for d in &defs {
        for default in split_top_level(&d.params)
            .iter()
            .filter_map(|p| param_default(p))
        {
            let kind = if default.starts_with('[') || default.starts_with("list(") {
                "List"
            } else if default.starts_with("set(") {
                "Set"
            } else if default.starts_with('{')
                || default.starts_with("dict(")
                || default.starts_with("defaultdict(")
            {
                "Dict"
            } else {
                continue;
            };
            out.push(
                Finding::new(sf, "py.mutable-default", Category::Bugs, Severity::Medium, lines[d.idx].line, 0.95,
                    format!("Mutable default argument in '{}()'", d.name),
                    format!("Function '{}' defines a mutable default argument ({kind}), which persists state across invocations. Default to None and initialize inside the body.", d.name))
                .with_symbol(Some(d.name.clone())),
            );
        }
    }

    for (i, l) in lines.iter().enumerate() {
        let t = l.text.as_str();
        // Unreachable statements after return/raise/break/continue.
        if let Some(c) = TERMINATOR_RE.captures(t) {
            if let Some(next) = lines.get(i + 1) {
                if next.indent == l.indent && !next.text.starts_with('@') {
                    {
                        let kw = &c[1];
                        let sym = enclosing(i).map(|d| d.name.clone());
                        let where_ = sym
                            .as_ref()
                            .map(|n| format!(" in '{n}()'"))
                            .unwrap_or_default();
                        out.push(
                            Finding::new(sf, "py.unreachable", Category::DeadCode, Severity::Low, next.line, 0.98,
                                format!("Unreachable code after {kw}{where_}"),
                                format!("Statement at line {} immediately follows '{kw}' and can never execute.", next.line))
                            .with_symbol(sym),
                        );
                    }
                }
            }
        }
        if let Some(c) = DEAD_IF_RE.captures(t) {
            out.push(Finding::new(
                sf,
                "py.dead-branch",
                Category::DeadCode,
                Severity::Low,
                l.line,
                0.95,
                format!("Invariant dead branch ('if {}:')", &c[1]),
                "Conditional branch predicate is a constant falsy value and will never execute.",
            ));
        }
        if BARE_EXCEPT_RE.is_match(t) {
            out.push(Finding::new(sf, "py.bare-except", Category::Bugs, Severity::Medium, l.line, 0.92,
                "Bare 'except:' clause catches BaseException",
                "Bare 'except:' catches SystemExit, KeyboardInterrupt, and GeneratorExit, masking critical signals. Catch 'Exception' or specific error classes instead."));
        } else if let Some(c) = BROAD_EXCEPT_RE.captures(t) {
            let inline = c[1].trim();
            let silent = if !inline.is_empty() {
                is_noop(inline)
            } else {
                let body: Vec<&LLine> = lines[i + 1..]
                    .iter()
                    .take_while(|x| x.indent > l.indent)
                    .collect();
                body.len() == 1 && is_noop(&body[0].text)
            };
            if silent {
                out.push(Finding::new(sf, "py.silent-except", Category::Bugs, Severity::Medium, l.line, 0.9,
                    "Silent exception swallowing ('except Exception: pass')",
                    "Exceptions are caught and silently ignored without logging, telemetry, or fallback."));
            }
        }
        // Resource leaks inside functions.
        if let Some(c) = LEAK_RE.captures(t) {
            if let Some(d) = enclosing(i) {
                let var = &c[1];
                let acquire = &c[2];
                let scope = &sf.code[lines[d.idx].start..lines[d.end_idx - 1].end];
                let released = var_regex(
                    r"\bVAR\s*\.\s*(?:close|release|shutdown|disconnect|terminate|kill|wait|communicate|__exit__)\s*\(|\breturn\b[^\n]*\bVAR\b|\byield\b[^\n]*\bVAR\b|\bwith\b[^\n]*\bVAR\b|\bclosing\s*\(\s*VAR\b|\bself\.\w+\s*=\s*VAR\b|\.(?:append|add|enter_context|push)\s*\(\s*VAR\s*\)",
                    var,
                )
                .is_match(scope);
                if !released {
                    let release = match acquire {
                        "VideoCapture" => "release",
                        "Popen" => "wait",
                        _ => "close",
                    };
                    out.push(
                        Finding::new(sf, "py.resource-leak", Category::Bugs, Severity::High, l.line, 0.85,
                            format!("Potential resource leak on '{var}' ({acquire})"),
                            format!("Resource '{var}' acquired via '{acquire}()' in '{}()' is never explicitly closed via '.{release}()' or managed with a 'with' block.", d.name))
                        .with_symbol(Some(d.name.clone())),
                    );
                }
            }
        }
    }

    unused_imports(sf, &lines, out);

    // Orphan private functions.
    let string_ids = sf.string_identifiers();
    for d in &defs {
        let n = &d.name;
        let private = n.starts_with('_') && !n.starts_with("__") && !n.ends_with('_');
        // Only module-level helpers: private methods are often hooks called by base classes elsewhere.
        let module_level = lines[d.idx].indent == 0;
        if private
            && module_level
            && !d.decorated
            && count_word(&sf.code, n) < 2
            && !string_ids.contains(n)
        {
            out.push(
                Finding::new(sf, "py.orphan-private", Category::DeadCode, Severity::Medium, lines[d.idx].line, 0.82,
                    format!("Orphan private function '{n}()'"),
                    format!("Private helper '{n}()' is defined at line {} without decorators and has zero call sites in this module.", lines[d.idx].line))
                .with_symbol(Some(n.clone())),
            );
        }
    }
}

fn unused_imports(sf: &SourceFile, lines: &[LLine], out: &mut Vec<Finding>) {
    if sf.file_name() == "__init__.py" {
        return;
    }
    let mut imports: Vec<(String, usize)> = Vec::new();
    let mut ranges = Vec::new();
    for l in lines {
        let t = l.text.as_str();
        if let Some(c) = IMPORT_RE.captures(t) {
            ranges.push((l.start, l.end));
            for part in c[1].split(',') {
                let part = part.trim();
                let bound = match part.split_once(" as ") {
                    Some((_, alias)) => alias.trim(),
                    None => part.split('.').next().unwrap_or("").trim(),
                };
                if !bound.is_empty() {
                    imports.push((bound.to_string(), l.line));
                }
            }
        } else if let Some(c) = FROM_RE.captures(t) {
            ranges.push((l.start, l.end));
            if &c[1] == "__future__" {
                continue;
            }
            let names = c[2].replace(['(', ')'], " ");
            for part in names.split(',') {
                let part = part.trim();
                if part.is_empty() || part == "*" {
                    continue;
                }
                let bound = match part.split_once(" as ") {
                    Some((_, alias)) => alias.trim(),
                    None => part,
                };
                imports.push((bound.to_string(), l.line));
            }
        }
    }
    if imports.is_empty() {
        return;
    }
    let rest = blank_ranges(&sf.code, &ranges);
    let mut used: HashSet<&str> = identifiers(&rest).collect();
    let string_ids = sf.string_identifiers();
    used.extend(string_ids.iter().map(String::as_str));
    for (name, line) in imports {
        if !name.starts_with('_') && !used.contains(name.as_str()) {
            out.push(
                Finding::new(
                    sf,
                    "py.unused-import",
                    Category::DeadCode,
                    Severity::Low,
                    line,
                    0.95,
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
}

fn is_noop(text: &str) -> bool {
    let t = text.trim();
    t == "pass"
        || t == "..."
        || ((t.starts_with('"') || t.starts_with('\''))
            && t.trim_matches(['"', '\'', ' ']).is_empty())
}

fn logical_lines(sf: &SourceFile) -> Vec<LLine> {
    let code = &sf.code;
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut cur: Option<LLine> = None;
    let mut pos = 0usize;
    for (idx, raw_line) in code.split_inclusive('\n').enumerate() {
        let start = pos;
        pos += raw_line.len();
        let line = raw_line.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim();
        if cur.is_none() {
            if trimmed.is_empty() {
                continue;
            }
            let indent = line
                .bytes()
                .take_while(|c| *c == b' ' || *c == b'\t')
                .map(|c| if c == b'\t' { 8 } else { 1 })
                .sum();
            cur = Some(LLine {
                line: idx + 1,
                indent,
                text: String::new(),
                start,
                end: pos,
            });
        }
        let c = cur.as_mut().expect("logical line in progress");
        let piece = trimmed.trim_end_matches('\\').trim_end();
        if !piece.is_empty() {
            if !c.text.is_empty() {
                c.text.push(' ');
            }
            c.text.push_str(piece);
        }
        c.end = pos;
        for ch in line.bytes() {
            match ch {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
        let newline_pos = start + line.len();
        let continued = trimmed.ends_with('\\') || sf.in_string(newline_pos);
        if depth == 0 && !continued {
            out.push(cur.take().expect("logical line in progress"));
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out
}

fn collect_defs(lines: &[LLine]) -> Vec<Def> {
    let mut defs = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let Some(c) = DEF_RE.captures(&l.text) else {
            continue;
        };
        let name = c[1].to_string();
        let open_in_text = c.get(0).map(|m| m.end() - 1).unwrap_or(0);
        let params = find_matching(&l.text, open_in_text)
            .map(|close| l.text[open_in_text + 1..close].to_string())
            .unwrap_or_default();
        let end_idx = lines[i + 1..]
            .iter()
            .position(|x| x.indent <= l.indent)
            .map(|p| i + 1 + p)
            .unwrap_or(lines.len());
        let decorated =
            i > 0 && lines[i - 1].text.starts_with('@') && lines[i - 1].indent == l.indent;
        defs.push(Def {
            idx: i,
            end_idx,
            name,
            params,
            decorated,
        });
    }
    defs
}

fn split_top_level(params: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in params.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&params[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&params[start..]);
    parts
}

/// The default value of `name: ann = default`, if any.
fn param_default(param: &str) -> Option<&str> {
    let b = param.as_bytes();
    let mut depth = 0i32;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { b' ' };
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                if !matches!(prev, b'=' | b'!' | b'<' | b'>') && next != b'=' {
                    return Some(param[i + 1..].trim());
                }
            }
            _ => {}
        }
    }
    None
}
