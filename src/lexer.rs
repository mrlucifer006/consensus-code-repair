//! A small, language-aware lexer that locates comments and string literals.
//!
//! The scanner never parses a full grammar. Instead it masks comments and string
//! contents with spaces (newlines are kept, so byte offsets and line numbers stay
//! exact) and runs structural rules over the remaining code. String
//! interpolations (`f"{x}"`, `'${x}'`, `` `${x}` ``) are left unmasked because
//! they contain real code that references symbols.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// No comment or string syntax: the file is analysed raw (config files).
    None,
    Python,
    JavaScript,
    Dart,
    Java,
    CFamily,
    /// `//` and `/* */` comments, `"` strings, triple quotes, Go-style raw backticks.
    GenericSlash,
    /// `#` comments with `'` and `"` strings (Ruby, shell).
    GenericHash,
}

#[derive(Debug, Default, Clone)]
pub struct Lexed {
    /// Byte ranges covered by comments.
    pub comments: Vec<(usize, usize)>,
    /// Byte ranges of string-literal content that is masked in the code view.
    pub masked_strings: Vec<(usize, usize)>,
    /// Full extent of each string literal, delimiters included.
    pub string_spans: Vec<(usize, usize)>,
    /// Start offset and raw content of each string literal.
    pub strings: Vec<(usize, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interp {
    None,
    Python,
    Dart,
    Js,
}

pub fn lex(src: &str, flavor: Flavor) -> Lexed {
    let mut lx = Lexer {
        b: src.as_bytes(),
        flavor,
        out: Lexed::default(),
    };
    if flavor != Flavor::None {
        lx.run(0, false);
    }
    lx.out.string_spans.sort_unstable();
    lx.out
}

pub fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

struct Lexer<'a> {
    b: &'a [u8],
    flavor: Flavor,
    out: Lexed,
}

impl Lexer<'_> {
    /// Scans from `i`. In `expr_mode` (inside a JS template `${ }`), returns the
    /// offset of the closing brace.
    fn run(&mut self, mut i: usize, expr_mode: bool) -> usize {
        let n = self.b.len();
        let mut depth = 0usize;
        while i < n {
            let c = self.b[i];
            if expr_mode {
                if c == b'{' {
                    depth += 1;
                } else if c == b'}' {
                    if depth == 0 {
                        return i;
                    }
                    depth -= 1;
                }
            }
            if let Some(end) = self.try_comment(i) {
                i = end;
                continue;
            }
            if let Some(end) = self.try_string(i) {
                i = end;
                continue;
            }
            if let Some(end) = self.try_regex(i) {
                i = end;
                continue;
            }
            i += 1;
        }
        n
    }

    fn try_comment(&mut self, i: usize) -> Option<usize> {
        let rest = &self.b[i..];
        let (line, block, nested): (Option<&[u8]>, bool, bool) = match self.flavor {
            Flavor::Python | Flavor::GenericHash => (Some(b"#"), false, false),
            Flavor::Dart => (Some(b"//"), true, true),
            Flavor::JavaScript | Flavor::Java | Flavor::CFamily | Flavor::GenericSlash => {
                (Some(b"//"), true, false)
            }
            Flavor::None => (None, false, false),
        };
        if let Some(lc) = line {
            if rest.starts_with(lc) {
                let end = memchr(b'\n', self.b, i).unwrap_or(self.b.len());
                self.out.comments.push((i, end));
                return Some(end);
            }
        }
        if block && rest.starts_with(b"/*") {
            let n = self.b.len();
            let mut j = i + 2;
            let mut d = 1usize;
            while j < n {
                if nested && self.b[j..].starts_with(b"/*") {
                    d += 1;
                    j += 2;
                    continue;
                }
                if self.b[j..].starts_with(b"*/") {
                    d -= 1;
                    j += 2;
                    if d == 0 {
                        break;
                    }
                    continue;
                }
                j += 1;
            }
            let end = j.min(n);
            self.out.comments.push((i, end));
            return Some(end);
        }
        None
    }

    fn quotes(&self) -> &'static [u8] {
        match self.flavor {
            Flavor::None => b"",
            Flavor::JavaScript => b"'\"`",
            Flavor::GenericSlash => b"\"`",
            _ => b"'\"",
        }
    }

    fn try_string(&mut self, i: usize) -> Option<usize> {
        let b = self.b;
        let n = b.len();
        let c = b[i];

        if self.flavor == Flavor::CFamily && c == b'R' && i + 1 < n && b[i + 1] == b'"' {
            if let Some(end) = self.cpp_raw_string(i) {
                return Some(end);
            }
        }
        if !self.quotes().contains(&c) {
            return None;
        }
        // C++14 digit separators: 1'000'000
        if c == b'\'' && self.flavor == Flavor::CFamily && self.is_digit_separator(i) {
            return None;
        }

        let prefix = self.string_prefix(i);
        let no_escape = (self.flavor == Flavor::Dart && prefix.contains('r'))
            || (self.flavor == Flavor::GenericSlash && c == b'`');
        let triple_capable = matches!(
            self.flavor,
            Flavor::Python | Flavor::Dart | Flavor::GenericSlash
        ) || (self.flavor == Flavor::Java && c == b'"');
        let triple = triple_capable && c != b'`' && b[i..].starts_with(&[c, c, c]);
        let qlen = if triple { 3 } else { 1 };
        let multiline = triple || c == b'`';
        let interp = match self.flavor {
            Flavor::Python if prefix.contains('f') => Interp::Python,
            Flavor::Dart if !no_escape => Interp::Dart,
            Flavor::JavaScript if c == b'`' => Interp::Js,
            _ => Interp::None,
        };

        let content_start = i + qlen;
        let mut j = content_start;
        let mut seg = j;
        loop {
            if j >= n {
                self.mask(seg, n);
                self.record(i, content_start, n, n);
                return Some(n);
            }
            let ch = b[j];
            if ch == b'\\' && !no_escape {
                j += 2;
                continue;
            }
            if ch == b'\n' && !multiline {
                self.mask(seg, j);
                self.record(i, content_start, j, j);
                return Some(j);
            }
            if ch == c && (!triple || b[j..].starts_with(&[c, c, c])) {
                self.mask(seg, j);
                self.record(i, content_start, j, j + qlen);
                return Some(j + qlen);
            }
            match interp {
                Interp::Python if ch == b'{' => {
                    if j + 1 < n && b[j + 1] == b'{' {
                        j += 2;
                        continue;
                    }
                    self.mask(seg, j + 1);
                    let e = match_brace(b, j + 1);
                    seg = e;
                    j = e + 1;
                    continue;
                }
                Interp::Dart if ch == b'$' && j + 1 < n => {
                    if b[j + 1] == b'{' {
                        self.mask(seg, j + 2);
                        let e = match_brace(b, j + 2);
                        seg = e;
                        j = e + 1;
                        continue;
                    }
                    if b[j + 1].is_ascii_alphabetic() || b[j + 1] == b'_' {
                        self.mask(seg, j + 1);
                        let mut k = j + 1;
                        while k < n && (b[k].is_ascii_alphanumeric() || b[k] == b'_') {
                            k += 1;
                        }
                        seg = k;
                        j = k;
                        continue;
                    }
                }
                Interp::Js if ch == b'$' && j + 1 < n && b[j + 1] == b'{' => {
                    self.mask(seg, j + 2);
                    let e = self.run(j + 2, true);
                    seg = e;
                    j = e + 1;
                    continue;
                }
                _ => {}
            }
            j += 1;
        }
    }

    /// Lower-cased string prefix (`r`, `f`, `rb`, ...) when valid for the flavor.
    fn string_prefix(&self, i: usize) -> String {
        let b = self.b;
        let mut k = i;
        while k > 0 && b[k - 1].is_ascii_alphabetic() && i - k < 3 {
            k -= 1;
        }
        if k > 0 && is_ident_byte(b[k - 1]) {
            return String::new();
        }
        let p = String::from_utf8_lossy(&b[k..i]).to_ascii_lowercase();
        let valid = match self.flavor {
            Flavor::Python => matches!(
                p.as_str(),
                "r" | "u" | "f" | "b" | "br" | "rb" | "fr" | "rf"
            ),
            Flavor::Dart => p == "r",
            _ => false,
        };
        if valid {
            p
        } else {
            String::new()
        }
    }

    fn is_digit_separator(&self, i: usize) -> bool {
        let b = self.b;
        if i == 0 || !b[i - 1].is_ascii_alphanumeric() {
            return false;
        }
        let mut k = i;
        while k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'\'' || b[k - 1] == b'.') {
            k -= 1;
        }
        b[k].is_ascii_digit()
    }

    fn cpp_raw_string(&mut self, i: usize) -> Option<usize> {
        let b = self.b;
        let n = b.len();
        // Optional encoding prefix (u8R, uR, UR, LR) must start at an identifier boundary.
        let mut k = i;
        while k > 0 && b[k - 1].is_ascii_alphanumeric() && i - k < 2 {
            k -= 1;
        }
        let prefix = &b[k..i];
        if !matches!(prefix, b"" | b"u8" | b"u" | b"U" | b"L") || (k > 0 && is_ident_byte(b[k - 1]))
        {
            return None;
        }
        let open = i + 2;
        let mut p = open;
        while p < n && p - open <= 16 && b[p] != b'(' {
            if matches!(b[p], b' ' | b'\\' | b'"' | b')' | b'\n') {
                return None;
            }
            p += 1;
        }
        if p >= n || b[p] != b'(' {
            return None;
        }
        let mut closing = Vec::with_capacity(p - open + 2);
        closing.push(b')');
        closing.extend_from_slice(&b[open..p]);
        closing.push(b'"');
        let content_start = p + 1;
        let close = find_sub(b, content_start, &closing);
        match close {
            Some(q) => {
                self.mask(content_start, q);
                self.record(i, content_start, q, q + closing.len());
                Some(q + closing.len())
            }
            None => {
                self.mask(content_start, n);
                self.record(i, content_start, n, n);
                Some(n)
            }
        }
    }

    fn try_regex(&mut self, i: usize) -> Option<usize> {
        let b = self.b;
        let n = b.len();
        if self.flavor != Flavor::JavaScript || b[i] != b'/' {
            return None;
        }
        if i + 1 < n && (b[i + 1] == b'/' || b[i + 1] == b'*') {
            return None;
        }
        if !self.regex_allowed(i) {
            return None;
        }
        let mut j = i + 1;
        let mut in_class = false;
        while j < n {
            match b[j] {
                b'\\' => {
                    j += 2;
                    continue;
                }
                b'\n' => return None,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => break,
                _ => {}
            }
            j += 1;
        }
        if j >= n {
            return None;
        }
        self.mask(i + 1, j);
        self.record(i, i + 1, j, j + 1);
        let mut end = j + 1;
        while end < n && b[end].is_ascii_alphabetic() {
            end += 1;
        }
        Some(end)
    }

    fn regex_allowed(&self, i: usize) -> bool {
        let b = self.b;
        let mut k = i;
        while k > 0 && b[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k == 0 {
            return true;
        }
        let p = b[k - 1];
        if b"(,=:[!&|?{};+-*%~^".contains(&p) {
            return true;
        }
        if is_ident_byte(p) {
            let mut s = k;
            while s > 0 && is_ident_byte(b[s - 1]) {
                s -= 1;
            }
            return matches!(
                &b[s..k],
                b"return"
                    | b"typeof"
                    | b"case"
                    | b"do"
                    | b"else"
                    | b"in"
                    | b"of"
                    | b"new"
                    | b"delete"
                    | b"void"
                    | b"throw"
                    | b"yield"
                    | b"await"
            );
        }
        false
    }

    fn mask(&mut self, a: usize, b: usize) {
        let b = b.min(self.b.len());
        if b > a {
            self.out.masked_strings.push((a, b));
        }
    }

    fn record(&mut self, start: usize, cs: usize, ce: usize, end: usize) {
        let n = self.b.len();
        let (cs, ce) = (cs.min(n), ce.min(n));
        let content = if ce > cs {
            String::from_utf8_lossy(&self.b[cs..ce]).into_owned()
        } else {
            String::new()
        };
        self.out.strings.push((start, content));
        self.out.string_spans.push((start, end.min(n)));
    }
}

fn memchr(needle: u8, hay: &[u8], from: usize) -> Option<usize> {
    hay[from..]
        .iter()
        .position(|&c| c == needle)
        .map(|p| p + from)
}

fn find_sub(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Offset of the `}` closing a brace whose body starts at `start`, or the input length.
fn match_brace(b: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    for (k, &c) in b.iter().enumerate().skip(start) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                if depth == 0 {
                    return k;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    b.len()
}

/// Replaces every non-newline byte in `ranges` with a space.
pub fn apply_mask(src: &str, ranges: &[&[(usize, usize)]]) -> String {
    let mut bytes = src.as_bytes().to_vec();
    let len = bytes.len();
    for set in ranges {
        for &(a, b) in set.iter() {
            let (a, b) = (a.min(len), b.min(len));
            for x in &mut bytes[a..b] {
                if *x != b'\n' && *x != b'\r' {
                    *x = b' ';
                }
            }
        }
    }
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_view(src: &str, f: Flavor) -> String {
        let l = lex(src, f);
        apply_mask(src, &[&l.comments, &l.masked_strings])
    }

    #[test]
    fn python_comments_and_fstrings() {
        let v = code_view("x = f\"{os.sep}abc\"  # os here\n", Flavor::Python);
        assert!(v.contains("os.sep"));
        assert!(!v.contains("abc"));
        assert!(!v.contains("here"));
        assert_eq!(v.len(), "x = f\"{os.sep}abc\"  # os here\n".len());
    }

    #[test]
    fn python_triple_quotes_span_lines() {
        let src = "s = \"\"\"line1\nimport os\n\"\"\"\ny = 1\n";
        let v = code_view(src, Flavor::Python);
        assert!(!v.contains("import"));
        assert_eq!(v.lines().count(), src.lines().count());
    }

    #[test]
    fn js_templates_keep_expressions() {
        let v = code_view(
            "const a = `hi ${path.join(x, '/')} there`; // c\n",
            Flavor::JavaScript,
        );
        assert!(v.contains("path.join(x,"));
        assert!(!v.contains("there"));
    }

    #[test]
    fn js_regex_literal_masked() {
        let v = code_view(
            "const r = /a'b\"c/g; const z = a / b / c;\n",
            Flavor::JavaScript,
        );
        assert!(v.contains("const z = a / b / c;"));
    }

    #[test]
    fn dart_interpolation_and_nested_comments() {
        let v = code_view(
            "/* a /* b */ still */ var s = 'v ${p.x} $name end';\n",
            Flavor::Dart,
        );
        assert!(!v.contains("still"));
        assert!(v.contains("p.x"));
        assert!(v.contains("name"));
        assert!(!v.contains("end"));
    }

    #[test]
    fn cpp_raw_strings_and_digit_separators() {
        let v = code_view(
            "auto s = R\"x(a \" b)x\"; int n = 1'000'000; char c = 'q';\n",
            Flavor::CFamily,
        );
        assert!(v.contains("int n = 1'000'000;"));
        assert!(!v.contains(" b)"));
        assert!(!v.contains('q'));
    }
}
