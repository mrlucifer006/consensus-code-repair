use std::path::Path;

use crate::lexer::Flavor;

/// Every language the scanner recognises.
///
/// The first seven have deep, language-specific rule packs. The rest get the
/// universal secret detectors plus cross-file symbol indexing for blast-radius
/// estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Language {
    Python,
    JavaScript,
    TypeScript,
    Dart,
    Java,
    C,
    Cpp,
    Kotlin,
    Go,
    Rust,
    CSharp,
    Swift,
    Scala,
    Php,
    Ruby,
    Shell,
    Config,
}

impl Language {
    pub const ALL: [Language; 17] = [
        Language::Python,
        Language::JavaScript,
        Language::TypeScript,
        Language::Dart,
        Language::Java,
        Language::C,
        Language::Cpp,
        Language::Kotlin,
        Language::Go,
        Language::Rust,
        Language::CSharp,
        Language::Swift,
        Language::Scala,
        Language::Php,
        Language::Ruby,
        Language::Shell,
        Language::Config,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Language::Python => "python",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Dart => "dart",
            Language::Java => "java",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::Kotlin => "kotlin",
            Language::Go => "go",
            Language::Rust => "rust",
            Language::CSharp => "csharp",
            Language::Swift => "swift",
            Language::Scala => "scala",
            Language::Php => "php",
            Language::Ruby => "ruby",
            Language::Shell => "shell",
            Language::Config => "config",
        }
    }

    /// Parses a language name or a common alias (`py`, `js`, `ts`, `flutter`, `c++`, ...).
    pub fn from_name(s: &str) -> Option<Language> {
        let s = s.trim().to_ascii_lowercase();
        let lang = match s.as_str() {
            "python" | "py" => Language::Python,
            "javascript" | "js" | "jsx" | "node" => Language::JavaScript,
            "typescript" | "ts" | "tsx" => Language::TypeScript,
            "dart" | "flutter" => Language::Dart,
            "java" => Language::Java,
            "c" => Language::C,
            "cpp" | "c++" | "cxx" | "cc" => Language::Cpp,
            "kotlin" | "kt" => Language::Kotlin,
            "go" | "golang" => Language::Go,
            "rust" | "rs" => Language::Rust,
            "csharp" | "c#" | "cs" => Language::CSharp,
            "swift" => Language::Swift,
            "scala" => Language::Scala,
            "php" => Language::Php,
            "ruby" | "rb" => Language::Ruby,
            "shell" | "sh" | "bash" => Language::Shell,
            "config" => Language::Config,
            _ => return None,
        };
        Some(lang)
    }

    /// True for languages with a dedicated deep-analysis rule pack.
    pub fn has_deep_rules(self) -> bool {
        matches!(
            self,
            Language::Python
                | Language::JavaScript
                | Language::TypeScript
                | Language::Dart
                | Language::Java
                | Language::C
                | Language::Cpp
        )
    }

    /// Brace-delimited languages whose block structure the engine models.
    pub fn is_brace_language(self) -> bool {
        matches!(
            self,
            Language::JavaScript
                | Language::TypeScript
                | Language::Dart
                | Language::Java
                | Language::C
                | Language::Cpp
        )
    }

    pub fn flavor(self) -> Flavor {
        match self {
            Language::Python => Flavor::Python,
            Language::JavaScript | Language::TypeScript => Flavor::JavaScript,
            Language::Dart => Flavor::Dart,
            Language::Java => Flavor::Java,
            Language::C | Language::Cpp => Flavor::CFamily,
            Language::Kotlin
            | Language::Go
            | Language::Rust
            | Language::CSharp
            | Language::Swift
            | Language::Scala
            | Language::Php => Flavor::GenericSlash,
            Language::Ruby | Language::Shell => Flavor::GenericHash,
            Language::Config => Flavor::None,
        }
    }

    /// Detects the language from a file path, or `None` when the file should not be scanned.
    pub fn detect(path: &Path) -> Option<Language> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();

        // Generated or bundled artefacts: findings there are noise.
        const SKIP_SUFFIXES: [&str; 9] = [
            ".min.js",
            ".bundle.js",
            ".d.ts",
            ".g.dart",
            ".freezed.dart",
            ".mocks.dart",
            ".pb.dart",
            ".gr.dart",
            ".config.dart",
        ];
        if SKIP_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            return None;
        }
        if name == ".env" || name.starts_with(".env.") {
            return Some(Language::Config);
        }

        let ext = name.rsplit_once('.').map(|(_, e)| e)?;
        let lang = match ext {
            "py" | "pyw" => Language::Python,
            "js" | "mjs" | "cjs" | "jsx" => Language::JavaScript,
            "ts" | "mts" | "cts" | "tsx" => Language::TypeScript,
            "dart" => Language::Dart,
            "java" => Language::Java,
            "c" | "h" => Language::C,
            "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" | "h++" | "ipp" | "tpp" | "ino" => {
                Language::Cpp
            }
            "kt" | "kts" => Language::Kotlin,
            "go" => Language::Go,
            "rs" => Language::Rust,
            "cs" => Language::CSharp,
            "swift" => Language::Swift,
            "scala" | "sc" => Language::Scala,
            "php" => Language::Php,
            "rb" => Language::Ruby,
            "sh" | "bash" | "zsh" | "ps1" => Language::Shell,
            "json" | "yaml" | "yml" | "toml" | "ini" | "cfg" | "conf" | "properties" | "xml"
            | "plist" | "gradle" | "env" | "tfvars" => Language::Config,
            _ => return None,
        };
        Some(lang)
    }

    /// One-line description of the analysis depth, for `ccr languages`.
    pub fn coverage(self) -> &'static str {
        match self {
            Language::Python => "deep: imports, mutable defaults, unreachable code, except handling, resource leaks, injection/deserialization/TLS rules",
            Language::JavaScript | Language::TypeScript => "deep: imports, unreachable code, empty catch, eval/XSS/child_process/SQL/TLS rules, timers",
            Language::Dart => "deep (Flutter-aware): imports, private members, controller/subscription leaks, async-gap BuildContext, TLS/shell/SQL rules",
            Language::Java => "deep: imports, private methods, resource leaks, empty catch, SQL/deserialization/crypto/TLS/XXE rules",
            Language::C | Language::Cpp => "deep: unsafe libc calls, format strings, leaks, use-after-free, double free, new/delete mismatch, static dead code",
            Language::Config => "secrets, Android manifest and iOS plist hardening",
            _ => "universal: hardcoded secrets and tokens, cross-file symbol index",
        }
    }
}
