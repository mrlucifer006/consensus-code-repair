use std::collections::{HashMap, HashSet};

use crate::lang::Language;
use crate::lexer::{self, apply_mask, is_ident_byte};

/// Which textual view of a file a rule runs against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Comments and string contents blanked: only executable code remains.
    Code,
    /// Comments blanked, string literals intact.
    NoComments,
    /// The file exactly as read.
    Raw,
}

/// A `{ ... }` block in a brace language.
#[derive(Debug, Clone)]
pub struct Block {
    /// Start of the header text (signature, condition) preceding `{`.
    pub header_start: usize,
    pub open: usize,
    pub close: usize,
    pub depth: usize,
    pub header: String,
    pub is_function: bool,
    pub name: Option<String>,
}

pub struct SourceFile {
    pub rel: String,
    pub lang: Language,
    pub raw: String,
    pub no_comments: String,
    pub code: String,
    pub strings: Vec<(usize, String)>,
    pub string_spans: Vec<(usize, usize)>,
    pub blocks: Vec<Block>,
    line_starts: Vec<usize>,
    paren_depth: Vec<u16>,
}

impl SourceFile {
    pub fn new(rel: impl Into<String>, lang: Language, raw: String) -> Self {
        let lexed = lexer::lex(&raw, lang.flavor());
        let no_comments = apply_mask(&raw, &[&lexed.comments]);
        let code = apply_mask(&raw, &[&lexed.comments, &lexed.masked_strings]);
        let mut line_starts = vec![0];
        line_starts.extend(
            raw.bytes()
                .enumerate()
                .filter(|(_, c)| *c == b'\n')
                .map(|(i, _)| i + 1),
        );
        let (blocks, paren_depth) = if lang.is_brace_language() {
            structure(&code)
        } else {
            (Vec::new(), Vec::new())
        };
        SourceFile {
            rel: rel.into(),
            lang,
            raw,
            no_comments,
            code,
            strings: lexed.strings,
            string_spans: lexed.string_spans,
            blocks,
            line_starts,
            paren_depth,
        }
    }

    pub fn view(&self, v: View) -> &str {
        match v {
            View::Code => &self.code,
            View::NoComments => &self.no_comments,
            View::Raw => &self.raw,
        }
    }

    /// 1-based line number of a byte offset.
    pub fn line_of(&self, pos: usize) -> usize {
        match self.line_starts.binary_search(&pos) {
            Ok(i) => i + 1,
            Err(i) => i,
        }
    }

    pub fn file_name(&self) -> &str {
        self.rel.rsplit('/').next().unwrap_or(&self.rel)
    }

    /// True if `pos` lies inside a string literal.
    pub fn in_string(&self, pos: usize) -> bool {
        let idx = self.string_spans.partition_point(|&(s, _)| s <= pos);
        idx > 0 && {
            let (s, e) = self.string_spans[idx - 1];
            pos > s && pos < e
        }
    }

    pub fn paren_depth_at(&self, pos: usize) -> u16 {
        self.paren_depth.get(pos).copied().unwrap_or(0)
    }

    /// Identifiers appearing in executable code.
    pub fn identifiers(&self) -> HashSet<String> {
        identifiers(&self.code).map(str::to_string).collect()
    }

    /// Outermost function-like block containing `pos`.
    pub fn function_scope(&self, pos: usize) -> Option<&Block> {
        self.blocks
            .iter()
            .filter(|b| b.is_function && b.open < pos && pos < b.close)
            .min_by_key(|b| b.open)
    }

    /// Innermost block of any kind containing `pos`.
    pub fn innermost_block(&self, pos: usize) -> Option<&Block> {
        self.blocks
            .iter()
            .filter(|b| b.open < pos && pos < b.close)
            .max_by_key(|b| b.open)
    }

    /// Identifiers that appear inside short, identifier-like string literals
    /// (`__all__` entries, string type annotations, reflection names).
    pub fn string_identifiers(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for (_, s) in &self.strings {
            if s.len() < 200
                && !s.is_empty()
                && s.bytes().all(|c| {
                    is_ident_byte(c) || matches!(c, b'.' | b'[' | b']' | b',' | b' ' | b'|')
                })
            {
                out.extend(identifiers(s).map(str::to_string));
            }
        }
        out
    }
}

/// Iterates the identifiers in `text` (ASCII identifiers; numbers are skipped).
pub fn identifiers(text: &str) -> impl Iterator<Item = &str> {
    let b = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < b.len() {
            if is_ident_byte(b[i]) && (i == 0 || !is_ident_byte(b[i - 1])) {
                let s = i;
                while i < b.len() && is_ident_byte(b[i]) {
                    i += 1;
                }
                if !b[s].is_ascii_digit() {
                    return Some(&text[s..i]);
                }
            } else {
                i += 1;
            }
        }
        None
    })
}

pub fn ident_counts(text: &str) -> HashMap<&str, usize> {
    let mut m = HashMap::new();
    for id in identifiers(text) {
        *m.entry(id).or_insert(0) += 1;
    }
    m
}

/// Whole-word occurrences of `word` in `text`.
pub fn count_word(text: &str, word: &str) -> usize {
    let b = text.as_bytes();
    text.match_indices(word)
        .filter(|(i, _)| {
            let before = *i == 0 || !is_ident_byte(b[i - 1]);
            let end = i + word.len();
            let after = end >= b.len() || !is_ident_byte(b[end]);
            before && after
        })
        .count()
}

/// Offset of the bracket closing the one at `open` (`(`, `[` or `{`).
pub fn find_matching(text: &str, open: usize) -> Option<usize> {
    let b = text.as_bytes();
    let (o, c) = match b.get(open)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (k, &ch) in b.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return Some(k);
            }
        }
    }
    None
}

/// Replaces the given byte ranges of `text` with spaces (newlines kept).
pub fn blank_ranges(text: &str, ranges: &[(usize, usize)]) -> String {
    apply_mask(text, &[ranges])
}

fn structure(code: &str) -> (Vec<Block>, Vec<u16>) {
    let b = code.as_bytes();
    let mut paren_depth = vec![0u16; b.len()];
    let mut blocks = Vec::new();
    let mut stack: Vec<(usize, u16)> = Vec::new();
    let mut parens: u16 = 0;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'{' => {
                stack.push((i, parens));
                parens = 0;
            }
            b'}' => {
                if let Some((open, saved)) = stack.pop() {
                    blocks.push(make_block(code, open, i, stack.len()));
                    parens = saved;
                }
            }
            b'(' | b'[' => parens = parens.saturating_add(1),
            b')' | b']' => parens = parens.saturating_sub(1),
            _ => {}
        }
        paren_depth[i] = parens;
    }
    while let Some((open, _)) = stack.pop() {
        let depth = stack.len();
        blocks.push(make_block(code, open, b.len(), depth));
    }
    blocks.sort_by_key(|blk| blk.open);
    (blocks, paren_depth)
}

fn make_block(code: &str, open: usize, close: usize, depth: usize) -> Block {
    let (header_start, header) = block_header(code, open);
    let is_function = is_function_header(&header);
    let name = if is_function {
        function_name(&header)
    } else {
        None
    };
    Block {
        header_start,
        open,
        close,
        depth,
        header,
        is_function,
        name,
    }
}

/// The text before `{`, back to the previous statement boundary at the same nesting.
fn block_header(code: &str, open: usize) -> (usize, String) {
    let b = code.as_bytes();
    let mut k = open;
    let mut depth: i32 = 0;
    let limit = open.saturating_sub(600);
    while k > limit {
        let c = b[k - 1];
        match c {
            b')' | b']' => depth += 1,
            b'(' | b'[' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            b';' | b'{' | b'}' if depth == 0 => break,
            _ => {}
        }
        k -= 1;
    }
    let raw = &code[k..open];
    let mut out = String::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(t);
    }
    (k, out)
}

const CONTROL_WORDS: [&str; 14] = [
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "else",
    "do",
    "try",
    "synchronized",
    "foreach",
    "using",
    "lock",
    "with",
    "when",
];

pub fn is_function_header(header: &str) -> bool {
    let first = identifiers(header).next().unwrap_or("");
    if header.is_empty() || CONTROL_WORDS.contains(&first) {
        return false;
    }
    let mut h = header.trim().to_string();
    loop {
        let before = h.len();
        for suffix in ["=>", "->"] {
            if let Some(s) = h.strip_suffix(suffix) {
                h = s.trim_end().to_string();
            }
        }
        for word in [
            "const", "noexcept", "override", "final", "async", "async*", "sync*", "mutable",
            "volatile", "&", "&&",
        ] {
            if let Some(s) = h.strip_suffix(word) {
                let ok = s.is_empty()
                    || !is_ident_byte(*s.as_bytes().last().unwrap_or(&b' '))
                    || word == "&"
                    || word == "&&";
                if ok {
                    h = s.trim_end().to_string();
                }
            }
        }
        // Java `throws X, Y`, C++ trailing return `-> T`, TS return annotation `): T`.
        if let Some(idx) = h.rfind(" throws ") {
            if h[idx + 8..]
                .bytes()
                .all(|c| is_ident_byte(c) || b"., <>".contains(&c))
            {
                h.truncate(idx);
            }
        }
        if let Some(idx) = h.rfind("->") {
            if h[idx + 2..]
                .bytes()
                .all(|c| is_ident_byte(c) || b":<>,*& ".contains(&c))
            {
                h.truncate(idx);
                h = h.trim_end().to_string();
            }
        }
        if let Some(idx) = h.rfind("):") {
            if !h[idx + 2..].contains(['(', ')', '{', '}', ';', '=']) {
                h.truncate(idx + 1);
            }
        }
        h = h.trim_end().to_string();
        if h.len() == before {
            break;
        }
    }
    h.ends_with(')')
}

fn function_name(header: &str) -> Option<String> {
    const NOT_NAMES: [&str; 6] = ["function", "async", "return", "new", "await", "static"];
    let close = header.rfind(')')?;
    // Find the `(` matching the last `)`.
    let b = header.as_bytes();
    let mut depth = 0i32;
    let mut open = None;
    for k in (0..=close).rev() {
        match b[k] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    open = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    let open = open?;
    let before = header[..open].trim_end();
    let before = strip_generics(before);
    let name_start = before
        .bytes()
        .rposition(|c| !is_ident_byte(c))
        .map(|p| p + 1)
        .unwrap_or(0);
    let name = &before[name_start..];
    if !name.is_empty() && !NOT_NAMES.contains(&name) && !name.as_bytes()[0].is_ascii_digit() {
        return Some(name.to_string());
    }
    // `const handler = (...) =>` / `handler: function (...)`
    let mut last = None;
    for id in identifiers(before) {
        if !NOT_NAMES.contains(&id) && !matches!(id, "const" | "let" | "var" | "final") {
            last = Some(id);
        }
    }
    last.map(str::to_string)
}

fn strip_generics(s: &str) -> &str {
    if !s.ends_with('>') {
        return s;
    }
    let b = s.as_bytes();
    let mut depth = 0i32;
    for k in (0..b.len()).rev() {
        match b[k] {
            b'>' => depth += 1,
            b'<' => {
                depth -= 1;
                if depth == 0 {
                    return s[..k].trim_end();
                }
            }
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_headers() {
        assert!(is_function_header("public static void main(String[] args)"));
        assert!(is_function_header("Future<void> _load() async"));
        assert!(is_function_header("const f = (a, b) =>"));
        assert!(is_function_header("void f() const noexcept"));
        assert!(is_function_header("function g(a: number): Promise<void>"));
        assert!(is_function_header(
            "void read() throws IOException, SQLException"
        ));
        assert!(!is_function_header("if (x > 0)"));
        assert!(!is_function_header("else if (x)"));
        assert!(!is_function_header("class Foo extends Bar"));
        assert!(!is_function_header("try (InputStream in = open())"));
        assert_eq!(
            function_name("int add(int a, int b)").as_deref(),
            Some("add")
        );
        assert_eq!(
            function_name("const handler = async (e) =>").as_deref(),
            Some("handler")
        );
        assert_eq!(
            function_name("std::vector<int> Foo::items<T>(int n)").as_deref(),
            Some("items")
        );
    }

    #[test]
    fn line_numbers() {
        let sf = SourceFile::new("a.py", Language::Python, "a\nb\nc".to_string());
        assert_eq!(sf.line_of(0), 1);
        assert_eq!(sf.line_of(2), 2);
        assert_eq!(sf.line_of(4), 3);
    }
}
