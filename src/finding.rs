use serde::{Deserialize, Serialize};

use crate::source::SourceFile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    DeadCode,
    Bugs,
    Vulnerabilities,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::DeadCode => "dead_code",
            Category::Bugs => "bugs",
            Category::Vulnerabilities => "vulnerabilities",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BlastRadius {
    #[serde(rename = "AffectedFilesCount", default)]
    pub affected_files_count: usize,
    #[serde(rename = "ReferencingFiles", default)]
    pub referencing_files: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebateTier {
    #[serde(rename = "FAST_PATH")]
    FastPath,
    #[serde(rename = "FULL_DEBATE")]
    FullDebate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub symbol: Option<String>,
    pub confidence: f64,
    pub title: String,
    pub details: String,
    pub language: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<BlastRadius>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debate_tier: Option<DebateTier>,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sf: &SourceFile,
        rule_id: &str,
        category: Category,
        severity: Severity,
        line: usize,
        confidence: f64,
        title: impl Into<String>,
        details: impl Into<String>,
    ) -> Self {
        Finding {
            category,
            severity,
            file: sf.rel.clone(),
            line,
            symbol: None,
            confidence,
            title: title.into(),
            details: details.into(),
            language: sf.lang.name().to_string(),
            rule_id: rule_id.to_string(),
            blast_radius: None,
            debate_tier: None,
        }
    }

    pub fn with_symbol(mut self, symbol: Option<String>) -> Self {
        self.symbol = symbol;
        self
    }
}
