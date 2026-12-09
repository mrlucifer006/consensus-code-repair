//! Core library for `ccr`, the consensus-code-repair engine.
//!
//! * [`scanner`] walks a project, detects each file's language and runs the
//!   language-specific rule packs in [`rules`] over a comment- and
//!   string-aware view of the source produced by [`lexer`].
//! * [`report`] maintains the consensus ledger (`audit_report.json`) and renders
//!   `AUDIT_REPORT.md` and the interactive `AUDIT_REPORT.html` dashboard.

pub mod finding;
pub mod lang;
pub mod lexer;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod source;
