//! Rule packs. [`analyze`] runs the universal rules and the pack for the file's language.

pub mod cfamily;
pub mod common;
pub mod config;
pub mod dart;
pub mod java;
pub mod javascript;
pub mod python;

use std::collections::HashSet;

use crate::finding::Finding;
use crate::lang::Language;
use crate::source::SourceFile;

pub fn analyze(sf: &SourceFile) -> Vec<Finding> {
    let mut out = Vec::new();
    common::secrets(sf, &mut out);
    match sf.lang {
        Language::Python => python::analyze(sf, &mut out),
        Language::JavaScript | Language::TypeScript => javascript::analyze(sf, &mut out),
        Language::Dart => dart::analyze(sf, &mut out),
        Language::Java => java::analyze(sf, &mut out),
        Language::C | Language::Cpp => cfamily::analyze(sf, &mut out),
        Language::Config => config::analyze(sf, &mut out),
        _ => {}
    }
    let mut seen = HashSet::new();
    out.retain(|f| seen.insert((f.line, f.rule_id.clone(), f.symbol.clone())));
    out
}
