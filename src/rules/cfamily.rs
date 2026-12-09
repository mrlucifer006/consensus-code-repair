//! C and C++ rule pack.

use std::sync::LazyLock;

use regex::Regex;

use super::common::{
    apply, rule, unreachable_code, var_regex, PatternRule, ASSIGN_IN_CONDITION, CLIKE_RULES,
};
use crate::finding::{Category, Finding, Severity};
use crate::source::{count_word, find_matching, SourceFile, View};

static RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("c.gets", View::Code, r"\bgets\s*\(", V, Severity::Critical, 0.95,
            "Buffer overflow: gets()",
            "gets() cannot bound its input and was removed in C11. Use fgets(buf, sizeof buf, stdin).").no_member(),
        rule("c.unbounded-copy", View::Code, r"\b(?:strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat|stpcpy|lstrcpy|lstrcat)\s*\(", V, Severity::High, 0.85,
            "Buffer overflow risk: unbounded string copy",
            "strcpy/strcat/sprintf do not check the destination size. Use snprintf, strlcpy/strlcat, or std::string.").no_member(),
        rule("c.scanf-unbounded", View::NoComments, r#"\b(?:scanf|fscanf|sscanf|wscanf)\s*\([^;]*?"[^"]*%s"#, V, Severity::High, 0.85,
            "Buffer overflow risk: scanf(\"%s\") without a width",
            "%s without a field width reads unbounded input. Use a width such as %63s, or fgets."),
        rule("c.format-string", View::Code,
            r"\b(?:printf|vprintf|syslog|wprintf)\s*\(\s*[A-Za-z_][\w.\->\[\]]*\s*\)|\b(?:fprintf|vfprintf|dprintf)\s*\(\s*\w+\s*,\s*[A-Za-z_][\w.\->\[\]]*\s*\)|\bsyslog\s*\(\s*\w+\s*,\s*[A-Za-z_][\w.\->\[\]]*\s*\)|\bsnprintf\s*\(\s*\w+\s*,\s*[^,]+,\s*[A-Za-z_][\w.\->\[\]]*\s*\)",
            V, Severity::High, 0.85,
            "Format string vulnerability",
            "A non-literal value is used as the format string. Attacker-controlled input can read or write memory via %n/%x. Use printf(\"%s\", value).").no_member(),
        rule("c.command-execution", View::Code, r"\b(?:system|popen|_popen|_wsystem)\s*\(", V, Severity::High, 0.75,
            "Command execution via system()/popen()",
            "system()/popen() run a shell. If any part of the command comes from input this is command injection. Prefer execv/posix_spawn with an argument vector.").no_member(),
        rule("c.insecure-temp-file", View::Code, r"\b(?:mktemp|tmpnam|tempnam)\s*\(", V, Severity::Medium, 0.9,
            "Insecure temporary file name",
            "mktemp/tmpnam/tempnam are race-prone (symlink attacks). Use mkstemp().").no_member(),
        rule("c.alloca", View::Code, r"\balloca\s*\(", Category::Bugs, Severity::Medium, 0.8,
            "Stack allocation with alloca()",
            "alloca() has no failure reporting; a large or attacker-influenced size overflows the stack. Use malloc or a fixed-size buffer.").no_member(),
        rule("cpp.auto-ptr", View::Code, r"\bstd::auto_ptr\s*<", Category::Bugs, Severity::Medium, 0.95,
            "Use of removed std::auto_ptr",
            "std::auto_ptr has broken copy semantics and was removed in C++17. Use std::unique_ptr."),
        rule("c.if-zero", View::Code, r"(?m)^[ \t]*#[ \t]*if[ \t]+0\b", Category::DeadCode, Severity::Low, 0.95,
            "Dead code disabled with '#if 0'",
            "This block is excluded by the preprocessor and never compiled. Delete it (version control keeps history)."),
    ]
});

static MACRO_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Z][A-Z0-9_]{2,}\s*\(([^()]*)\)").unwrap());
static ALLOC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*(?:\(\s*[\w\s\*]+\)\s*)?(malloc|calloc|realloc|strdup|strndup|fopen|fdopen|tmpfile|opendir|popen)\s*\(").unwrap()
});
static NEW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*new\s+(?:\(\s*std::nothrow\s*\)\s*)?[A-Za-z_][\w:]*(?:<[^;]*?>)?\s*(\[|\(|\{|;)").unwrap()
});
static RELEASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(free|delete)\s*(\[\s*\])?\s*\(?\s*([A-Za-z_]\w*)\s*\)?\s*;").unwrap()
});
static EXIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:return|goto|break|continue|throw|exit|_exit|abort|longjmp)\b").unwrap()
});

const TRANSFER: &str = r"\breturn\b[^;]*\bVAR\b|(?:->|\.)\s*\w+\s*=\s*VAR\s*;|\*\s*\w+\s*=\s*VAR\s*;|\w+\s*\[[^\]]*\]\s*=\s*VAR\s*;|=\s*VAR\s*;";

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &RULES, out);
    apply(sf, &CLIKE_RULES, out);
    apply(sf, &ASSIGN_IN_CONDITION, out);
    unreachable_code(sf, out);
    unused_static_functions(sf, out);
    c_allocation_leaks(sf, out);
    cpp_new_leaks(sf, out);
    use_after_free(sf, out);
}

fn is_member_target(code: &str, var_start: usize) -> bool {
    let before = code[..var_start].trim_end();
    before.ends_with("->") || before.ends_with('.')
}

fn unused_static_functions(sf: &SourceFile, out: &mut Vec<Finding>) {
    let name = sf.file_name();
    if [".h", ".hpp", ".hh", ".hxx", ".h++"]
        .iter()
        .any(|e| name.ends_with(e))
    {
        return;
    }
    for b in sf.blocks.iter().filter(|b| b.is_function && b.depth == 0) {
        let header = b.header.trim_start();
        let header = header
            .strip_prefix("template")
            .map(|h| h.split_once('>').map(|(_, r)| r.trim_start()).unwrap_or(h))
            .unwrap_or(header);
        if !header.starts_with("static ") {
            continue;
        }
        let Some(fname) = &b.name else { continue };
        if fname == "main" || count_word(&sf.code, fname) >= 2 || macro_generated(&sf.code, fname) {
            continue;
        }
        let pos = sf.code[..b.open].rfind(fname.as_str()).unwrap_or(b.open);
        let line = sf.line_of(pos);
        out.push(
            Finding::new(sf, "c.unused-static-function", Category::DeadCode, Severity::Medium, line, 0.85,
                format!("Unused static function '{fname}()'"),
                format!("'{fname}()' has internal linkage (static) and is never called in this translation unit."))
            .with_symbol(Some(fname.clone())),
        );
    }
}

/// True when an ALL-CAPS macro call takes an argument that prefixes `name`
/// (GObject's G_DEFINE_TYPE(Foo, foo, ...) references foo_class_init via token pasting).
fn macro_generated(code: &str, name: &str) -> bool {
    MACRO_CALL.captures_iter(code).any(|c| {
        c[1].split(',').map(str::trim).any(|arg| {
            !arg.is_empty()
                && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && name.starts_with(&format!("{arg}_"))
        })
    })
}

fn c_allocation_leaks(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    for c in ALLOC_RE.captures_iter(code) {
        let var_m = c.get(1).expect("var");
        let var = var_m.as_str();
        let func = &c[2];
        if is_member_target(code, var_m.start()) {
            continue;
        }
        let Some(scope) = sf.function_scope(var_m.start()) else {
            continue;
        };
        let body = &code[scope.open..scope.close.min(code.len())];
        let release = match func {
            "fopen" | "fdopen" | "tmpfile" => "fclose",
            "opendir" => "closedir",
            "popen" => "pclose",
            _ => "free",
        };
        let release_re = if release == "free" {
            r"\b(?:free|g_free|kfree|av_free)\s*\(\s*(?:\([^)]*\)\s*)?VAR\s*\)".to_string()
        } else {
            format!(r"\b{release}\s*\(\s*VAR\s*\)")
        };
        let released =
            var_regex(&release_re, var).is_match(body) || var_regex(TRANSFER, var).is_match(body);
        if !released {
            let line = sf.line_of(var_m.start());
            out.push(
                Finding::new(sf, "c.resource-leak", Category::Bugs, Severity::High, line, 0.75,
                    format!("Potential resource leak on '{var}' ({func})"),
                    format!("'{var}' is acquired with {func}() in '{}' but never released with {release}(), returned, or stored elsewhere.", scope.name.as_deref().unwrap_or("this function")))
                .with_symbol(scope.name.clone()),
            );
        }
        // malloc'd memory released with delete.
        if release == "free" && var_regex(r"\bdelete\s*(?:\[\s*\])?\s*VAR\s*;", var).is_match(body)
        {
            let line = sf.line_of(var_m.start());
            out.push(
                Finding::new(sf, "cpp.alloc-dealloc-mismatch", Category::Bugs, Severity::High, line, 0.85,
                    format!("Allocation/deallocation mismatch on '{var}'"),
                    format!("'{var}' is allocated with {func}() but released with delete. Memory from malloc-family functions must be released with free()."))
                .with_symbol(scope.name.clone()),
            );
        }
    }
}

fn cpp_new_leaks(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    for c in NEW_RE.captures_iter(code) {
        let var_m = c.get(1).expect("var");
        let var = var_m.as_str();
        let opener = c.get(2).expect("opener");
        let is_array = opener.as_str() == "[";
        if is_member_target(code, var_m.start()) {
            continue;
        }
        // Qt-style parent ownership: new QWidget(this) / new QLabel(parent)
        if opener.as_str() == "(" {
            if let Some(close) = find_matching(code, opener.start()) {
                let args = &code[opener.start() + 1..close];
                if args.contains("this") || args.contains("parent") {
                    continue;
                }
            }
        }
        let Some(scope) = sf.function_scope(var_m.start()) else {
            continue;
        };
        let body = &code[scope.open..scope.close.min(code.len())];
        let line = sf.line_of(var_m.start());
        let delete_scalar = var_regex(r"\bdelete\s+VAR\s*;", var).is_match(body);
        let delete_array = var_regex(r"\bdelete\s*\[\s*\]\s*VAR\s*;", var).is_match(body);
        if is_array && delete_scalar {
            out.push(
                Finding::new(sf, "cpp.new-delete-mismatch", Category::Bugs, Severity::High, line, 0.9,
                    format!("Mismatched new[]/delete on '{var}'"),
                    format!("'{var}' is allocated with new[] but released with delete (undefined behaviour). Use delete[] or std::vector/std::unique_ptr<T[]>."))
                .with_symbol(scope.name.clone()),
            );
        } else if !is_array && delete_array {
            out.push(
                Finding::new(sf, "cpp.new-delete-mismatch", Category::Bugs, Severity::High, line, 0.85,
                    format!("Mismatched new/delete[] on '{var}'"),
                    format!("'{var}' is allocated with scalar new but released with delete[] (undefined behaviour)."))
                .with_symbol(scope.name.clone()),
            );
        }
        let owned_elsewhere = var_regex(TRANSFER, var).is_match(body)
            || var_regex(
                r"\b(?:reset|unique_ptr<[^>]*>|shared_ptr<[^>]*>|push_back|emplace_back|insert|append|emplace|addWidget|addItem|setLayout|add|attach)\s*\(\s*VAR\b",
                var,
            )
            .is_match(body);
        if !delete_scalar && !delete_array && !owned_elsewhere {
            out.push(
                Finding::new(sf, "cpp.memory-leak", Category::Bugs, Severity::High, line, 0.7,
                    format!("Potential memory leak on '{var}' (new)"),
                    format!("'{var}' is allocated with new in '{}' but never deleted, returned, or handed to an owner. Prefer std::unique_ptr / std::make_unique.", scope.name.as_deref().unwrap_or("this function")))
                .with_symbol(scope.name.clone()),
            );
        }
    }
}

fn use_after_free(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    for c in RELEASE_RE.captures_iter(code) {
        let m = c.get(0).expect("match");
        let var = &c[3];
        let op = &c[1];
        if op == "delete" && var == "this" {
            continue;
        }
        let Some(scope) = sf.function_scope(m.start()) else {
            continue;
        };
        // A release inside a nested block that then leaves (return/goto/break...) is on
        // a different path from the code after the block.
        if let Some(block) = sf
            .innermost_block(m.start())
            .filter(|b| b.open != scope.open)
        {
            let tail = &code[m.end()..block.close.min(code.len())];
            if EXIT_RE.is_match(tail) {
                continue;
            }
            // Releases inside loops are typically followed by reassignment on the next iteration.
            let header = block.header.trim_start();
            if header.starts_with("for") || header.starts_with("while") || header.starts_with("do")
            {
                continue;
            }
        }
        let region = &code[m.end()..scope.close.min(code.len())];
        let events = var_regex(
            r"(?P<reassign>\bVAR\s*=[^=])|(?P<release>\b(?:free|delete)\s*(?:\[\s*\])?\s*\(?\s*VAR\s*\)?\s*;)|(?P<use>\bVAR\s*(?:->|\[)|\*\s*VAR\b)",
            var,
        );
        let Some(ev) = events.captures(region) else {
            continue;
        };
        let line = sf.line_of(m.end() + ev.get(0).expect("event").start());
        if ev.name("release").is_some() {
            out.push(
                Finding::new(sf, "c.double-free", Category::Bugs, Severity::Critical, line, 0.8,
                    format!("Double free of '{var}'"),
                    format!("'{var}' is released again at line {line} after being released at line {} with no reassignment in between (heap corruption).", sf.line_of(m.start())))
                .with_symbol(scope.name.clone()),
            );
        } else if ev.name("use").is_some() {
            out.push(
                Finding::new(sf, "c.use-after-free", Category::Bugs, Severity::High, line, 0.8,
                    format!("Use after free of '{var}'"),
                    format!("'{var}' is dereferenced at line {line} after being released at line {}. Set the pointer to NULL after freeing or restructure ownership.", sf.line_of(m.start())))
                .with_symbol(scope.name.clone()),
            );
        }
    }
}
