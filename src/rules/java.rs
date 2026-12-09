//! Java rule pack.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::common::{apply, rule, unreachable_code, var_regex, PatternRule, CLIKE_RULES};
use crate::finding::{Category, Finding, Severity};
use crate::source::{blank_ranges, count_word, find_matching, identifiers, SourceFile, View};

static RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("java.runtime-exec", View::Code, r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(", V, Severity::High, 0.85,
            "Command execution via Runtime.exec()",
            "Runtime.exec() with a single command string is tokenized naively and easy to inject into. Use ProcessBuilder with a fixed argument list and validate inputs."),
        rule("java.sql-injection", View::NoComments,
            r#"\.(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForList|queryForObject|update)\s*\(\s*(?:"[^"\n]*"\s*\+|[A-Za-z_]\w*\s*\+|String\.format\s*\()"#,
            V, Severity::High, 0.88,
            "SQL injection via string concatenation",
            "A SQL/JPQL string is assembled by concatenation or String.format. Use PreparedStatement placeholders or named parameters."),
        rule("java.insecure-deserialization", View::Code, r"\bnew\s+(?:ObjectInputStream|XMLDecoder)\s*\(|\benableDefaultTyping\s*\(", V, Severity::High, 0.8,
            "Insecure deserialization",
            "Deserializing untrusted data with ObjectInputStream/XMLDecoder (or Jackson default typing) can execute gadget chains. Use a data format such as JSON with explicit types, or an ObjectInputFilter allow-list."),
        rule("java.weak-hash", View::NoComments, r#"(?i)MessageDigest\.getInstance\s*\(\s*"(?:MD2|MD5|SHA-?1)""#, V, Severity::Medium, 0.9,
            "Weak hash function (MD5/SHA-1)",
            "MD5/SHA-1 are broken for security use. Use SHA-256, or PBKDF2/bcrypt/argon2 for passwords."),
        rule("java.weak-cipher", View::NoComments,
            r#"Cipher\.getInstance\s*\(\s*"(?:(?:DES|DESede|RC2|RC4|Blowfish)[^"]*|AES|[^"]*/ECB/[^"]*)""#,
            V, Severity::High, 0.9,
            "Weak cipher or ECB mode",
            "DES/RC4/Blowfish are weak, and \"AES\" alone defaults to ECB, which leaks plaintext patterns. Use AES/GCM/NoPadding with a random IV."),
        rule("java.trust-all-certificates", View::Code,
            r"\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}", V, Severity::High, 0.9,
            "TLS certificate validation disabled (trust-all TrustManager)",
            "An empty checkServerTrusted accepts every certificate (MITM). Use the platform default TrustManager or certificate pinning."),
        rule("java.hostname-verifier", View::Code,
            r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bNoopHostnameVerifier\b|\bsetHostnameVerifier\s*\(\s*\(?[^)]*\)?\s*->\s*true\b",
            V, Severity::High, 0.9,
            "TLS hostname verification disabled",
            "Accepting any hostname lets an attacker present a valid certificate for a different domain."),
        rule("java.xxe", View::Code,
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\.newInstance\s*\(",
            V, Severity::Medium, 0.75,
            "XML parser without XXE hardening",
            "The XML factory is created without disabling DTDs/external entities, enabling XXE (file disclosure, SSRF). Set disallow-doctype-decl or the ACCESS_EXTERNAL_* properties.")
            .when(|sf, _, _| {
                !["disallow-doctype-decl", "FEATURE_SECURE_PROCESSING", "ACCESS_EXTERNAL_DTD", "SUPPORT_DTD", "external-general-entities", "setExpandEntityReferences"]
                    .iter()
                    .any(|t| sf.no_comments.contains(t))
            }),
        rule("java.string-reference-equality", View::Code, r#"(?:==|!=)\s*"|"\s*(?:==|!=)"#, Category::Bugs, Severity::Medium, 0.85,
            "String compared with '==' instead of equals()",
            "'==' compares object identity, not content, so equal strings can compare unequal. Use \"literal\".equals(value) or Objects.equals."),
    ]
});

static IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*import\s+(static\s+)?([A-Za-z_][\w.]*?)(\.\*)?\s*;").unwrap()
});
static PRIVATE_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*((?:@[\w.]+(?:\([^)]*\))?\s+)*)private\s+(?:(?:static|final|synchronized|strictfp)\s+)*(?:<[^>]*>\s+)?[\w.<>\[\],?\s]*?\b([a-z_$][\w$]*)\s*\(").unwrap()
});
static RESOURCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*(?:new\s+(FileInputStream|FileOutputStream|FileReader|FileWriter|BufferedReader|BufferedWriter|InputStreamReader|OutputStreamWriter|PrintWriter|PrintStream|RandomAccessFile|ZipFile|JarFile|ZipInputStream|ZipOutputStream|Socket|ServerSocket|DatagramSocket|ObjectInputStream|ObjectOutputStream)\s*\(|(?:[A-Za-z_][\w.]*)\.(getConnection|prepareStatement|createStatement|prepareCall|executeQuery|newInputStream|newOutputStream|newBufferedReader|newBufferedWriter)\s*\()").unwrap()
});
static JAVADOC_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\{@(?:link|linkplain|value)\s+|@(?:see|throws|exception)\s+)([A-Za-z_][\w.#]*)")
        .unwrap()
});
static TRY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btry\s*\(").unwrap());

const JVM_HOOKS: [&str; 5] = [
    "readObject",
    "writeObject",
    "readResolve",
    "writeReplace",
    "readObjectNoData",
];

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    apply(sf, &RULES, out);
    apply(sf, &CLIKE_RULES, out);
    unreachable_code(sf, out);
    unused_imports(sf, out);
    unused_private_methods(sf, out);
    resource_leaks(sf, out);
}

fn unused_imports(sf: &SourceFile, out: &mut Vec<Finding>) {
    let mut ranges = Vec::new();
    let mut imports = Vec::new();
    for c in IMPORT_RE.captures_iter(&sf.code) {
        let m = c.get(0).expect("match");
        ranges.push((m.start(), m.end()));
        if c.get(3).is_some() {
            continue;
        }
        let path = &c[2];
        let name = path.rsplit('.').next().unwrap_or(path).to_string();
        let line = sf.line_of(m.start() + (m.as_str().len() - m.as_str().trim_start().len()));
        imports.push((name, line));
    }
    if imports.is_empty() {
        return;
    }
    let rest = blank_ranges(&sf.code, &ranges);
    let mut used: HashSet<&str> = identifiers(&rest).collect();
    // Javadoc references ({@link X}, @see X, @throws X) count as uses, as in Checkstyle and IDEs.
    for c in JAVADOC_REF.captures_iter(&sf.raw) {
        used.extend(c.get(1).map(|g| g.as_str()).unwrap_or("").split(['.', '#']));
    }
    for (name, line) in imports {
        if !used.contains(name.as_str()) {
            out.push(
                Finding::new(
                    sf,
                    "java.unused-import",
                    Category::DeadCode,
                    Severity::Low,
                    line,
                    0.9,
                    format!("Unused import '{name}'"),
                    format!(
                        "'{name}' is imported at line {line} but never referenced in {} .",
                        sf.rel
                    ),
                )
                .with_symbol(Some(name)),
            );
        }
    }
}

fn unused_private_methods(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    for c in PRIVATE_METHOD.captures_iter(code) {
        if !c[1].trim().is_empty() {
            continue; // Annotated: frameworks may call it reflectively.
        }
        let m = c.get(0).expect("match");
        let name = c.get(2).expect("name");
        if JVM_HOOKS.contains(&name.as_str()) {
            continue;
        }
        let Some(close) = find_matching(code, m.end() - 1) else {
            continue;
        };
        let after = code[close + 1..].trim_start();
        if !(after.starts_with('{') || after.starts_with("throws")) {
            continue;
        }
        if count_word(code, name.as_str()) < 2 {
            let line = sf.line_of(name.start());
            out.push(
                Finding::new(sf, "java.unused-private-method", Category::DeadCode, Severity::Medium, line, 0.82,
                    format!("Unused private method '{}()'", name.as_str()),
                    format!("Private method '{}()' (line {line}) has no call sites or method references in this class.", name.as_str()))
                .with_symbol(Some(name.as_str().to_string())),
            );
        }
    }
}

/// True when `pos` sits inside the resource specification of a `try ( ... )`.
fn in_try_with_resources(code: &str, pos: usize) -> bool {
    let window_start = pos.saturating_sub(800);
    TRY_RE.find_iter(&code[window_start..pos]).any(|t| {
        let open = window_start + t.end() - 1;
        find_matching(code, open)
            .map(|close| close > pos)
            .unwrap_or(false)
    })
}

fn resource_leaks(sf: &SourceFile, out: &mut Vec<Finding>) {
    let code = &sf.code;
    for c in RESOURCE_RE.captures_iter(code) {
        let var_m = c.get(1).expect("var");
        let var = var_m.as_str();
        let kind = c
            .get(2)
            .or_else(|| c.get(3))
            .map(|k| k.as_str())
            .unwrap_or("resource");
        if in_try_with_resources(code, var_m.start()) {
            continue;
        }
        let Some(scope) = sf.function_scope(var_m.start()) else {
            continue;
        };
        let body = &code[scope.open..scope.close.min(code.len())];
        let released = var_regex(
            r"\bVAR\s*\.\s*close\s*\(|\breturn\s+VAR\b|\bnew\s+\w+(?:<[^>]*>)?\s*\(\s*VAR\b|\bthis\.\w+\s*=\s*VAR\b|\btry\s*\(\s*VAR\b|\bclose(?:Quietly)?\s*\(\s*VAR\s*\)",
            var,
        )
        .is_match(body);
        if !released {
            let line = sf.line_of(var_m.start());
            out.push(
                Finding::new(sf, "java.resource-leak", Category::Bugs, Severity::High, line, 0.8,
                    format!("Potential resource leak on '{var}' ({kind})"),
                    format!("'{var}' is opened via {kind} in '{}' but is never closed and is not declared in a try-with-resources block.", scope.name.as_deref().unwrap_or("this method")))
                .with_symbol(scope.name.clone()),
            );
        }
    }
}
