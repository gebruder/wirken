//! Sites where the meaning of a value is at stake, found from the code's
//! own shape, which the lifetime review's walk reviews beside its own:
//!
//! - a call result tested for truth (`if (r)`, `if (!r)`) where the target
//!   itself treats the callee as returning a negative value on error;
//! - a length or size cast to a smaller or signed type;
//! - a C-string function on a field the target keeps a length beside;
//! - a `switch` mapping one set of constants to another with a default or
//!   a shared arm.
//!
//! What the target treats as negative on error and which fields carry a
//! length are read from the target, not from a list.

use super::lyrik_lifetime::{Site, SiteKind, functions, mask};
use std::collections::HashSet;
use std::path::Path;

/// What the target's own code says, read once per review.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// Functions the target treats as returning a negative value on error:
    /// one whose body returns a negative literal or constant, or whose
    /// result the target compares `< 0`, `<= 0` or `== -1`.
    pub negative: HashSet<String>,
    /// Pointer fields declared with a length beside them (`name` and
    /// `name_len`, `name_size`, `namelen`, `name_length` within three lines).
    pub length_fields: HashSet<String>,
}

/// The most directory entries walked, and bytes read from one file.
const MAX_ENTRIES: usize = 60_000;
const MAX_BYTES: u64 = 2 << 20;

/// The facts of every C source and header in `target`, dot directories
/// skipped.
pub fn facts(target: &Path) -> Facts {
    let mut out = Facts::default();
    let mut stack = vec![target.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return out;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                if !name.starts_with('.') {
                    stack.push(e.path());
                }
            } else if kind.is_file()
                && (name.ends_with(".c") || name.ends_with(".h") || name.ends_with(".c.in"))
                && e.metadata().is_ok_and(|m| m.len() <= MAX_BYTES)
                && let Ok(text) = std::fs::read_to_string(e.path())
            {
                learn(&text, &mut out);
            }
        }
    }
    out
}

/// `s` from byte `i`, empty where `i` is past the end or inside a character.
pub(super) fn from(s: &str, i: usize) -> &str {
    s.get(i..).unwrap_or_default()
}

/// `s` up to byte `i`.
pub(super) fn upto(s: &str, i: usize) -> &str {
    s.get(..i).unwrap_or_default()
}

/// `s` from byte `a` up to byte `b`.
pub(super) fn span(s: &str, a: usize, b: usize) -> &str {
    s.get(a..b).unwrap_or_default()
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A line with its spaces dropped, except one between two identifier
/// characters: `if (ret)` is `if(ret)`, `return strlen(x)` stays as it is.
fn compact(line: &str) -> String {
    let mut out = String::new();
    let mut pending = false;
    for c in line.chars() {
        if c.is_whitespace() {
            pending = true;
            continue;
        }
        if pending && is_ident(c) && out.chars().last().is_some_and(is_ident) {
            out.push(' ');
        }
        pending = false;
        out.push(c);
    }
    out
}

/// The identifier at byte `start` of `s`, past one space.
fn ident_after(s: &str, start: usize) -> &str {
    let start = if from(s, start).starts_with(' ') {
        start + 1
    } else {
        start
    };
    ident_at(s, start)
}

/// The identifier that ends just before byte `end` of `s`.
fn ident_before(s: &str, end: usize) -> &str {
    let head = upto(s, end);
    let start = head
        .char_indices()
        .rev()
        .take_while(|(_, c)| is_ident(*c))
        .last()
        .map_or(end, |(i, _)| i);
    from(head, start)
}

/// The identifier that starts at byte `start` of `s`.
fn ident_at(s: &str, start: usize) -> &str {
    let tail = from(s, start);
    let len = tail.chars().take_while(|c| is_ident(*c)).count();
    upto(tail, len)
}

const KEYWORDS: &[&str] = &[
    "if", "while", "for", "switch", "return", "sizeof", "defined",
];

/// The callee of `name(...)` whose `)` is at byte `close` of `s`.
fn callee_before_paren(s: &str, close: usize) -> Option<&str> {
    let mut depth = 0i32;
    for (i, c) in upto(s, close + 1).char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    let name = ident_before(s, i);
                    return (!name.is_empty() && !KEYWORDS.contains(&name)).then_some(name);
                }
            }
            _ => {}
        }
    }
    None
}

/// `var = callee(` in a compact line: the variable and the callee, where
/// the `=` is an assignment.
fn assignment_call(c: &str) -> Option<(&str, &str)> {
    let bytes = c.as_bytes();
    for (i, ch) in c.char_indices() {
        if ch != '=' {
            continue;
        }
        let prev = if i > 0 { bytes[i - 1] as char } else { ' ' };
        let next = bytes.get(i + 1).map_or(' ', |b| *b as char);
        if matches!(
            prev,
            '=' | '!' | '<' | '>' | '+' | '-' | '*' | '/' | '|' | '&'
        ) || next == '='
        {
            continue;
        }
        let var = ident_before(c, i);
        // Skip casts: `x=(int)f(`.
        let mut j = i + 1;
        while from(c, j).starts_with('(') {
            j += from(c, j).find(')')? + 1;
        }
        let callee = ident_at(c, j);
        if !var.is_empty()
            && !callee.is_empty()
            && from(c, j + callee.len()).starts_with('(')
            && !KEYWORDS.contains(&callee)
        {
            return Some((var, callee));
        }
        return None;
    }
    None
}

fn learn(text: &str, facts: &mut Facts) {
    let masked = mask(text);
    let lines: Vec<String> = masked.lines().map(compact).collect();
    for f in functions(&masked) {
        let body = lines
            .get(f.body.saturating_sub(1)..f.end.min(lines.len()))
            .unwrap_or_default();
        if body.iter().any(|l| {
            l.match_indices("return-")
                .chain(l.match_indices("return(-"))
                .any(|(i, m)| {
                    from(l, i + m.len())
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
                })
        }) {
            facts.negative.insert(f.name.clone());
        }
    }
    for (n, l) in lines.iter().enumerate() {
        for op in ["<=0", "<0", "==-1"] {
            for (i, _) in l.match_indices(op) {
                let after = from(l, i + op.len()).chars().next();
                if after.is_some_and(is_ident) || (op == "<0" && upto(l, i).ends_with('<')) {
                    continue;
                }
                if upto(l, i).ends_with(')') {
                    if let Some(callee) = callee_before_paren(l, i - 1) {
                        facts.negative.insert(callee.to_string());
                    }
                    continue;
                }
                let var = ident_before(l, i);
                if var.is_empty() {
                    continue;
                }
                for prev in lines[n.saturating_sub(4)..=n].iter().rev() {
                    if let Some((v, callee)) = assignment_call(prev)
                        && v == var
                    {
                        facts.negative.insert(callee.to_string());
                        break;
                    }
                }
            }
        }
        // `type *name;` with a length beside it.
        if l.ends_with(';') && l.contains('*') && !l.contains('(') {
            let name = ident_before(l, l.len() - 1);
            if name.is_empty() || !upto(l, l.len() - 1 - name.len()).ends_with('*') {
                continue;
            }
            let near = lines[n.saturating_sub(3)..(n + 4).min(lines.len())].join("\n");
            let has_len = ["_len;", "len;", "_size;", "_length;"].iter().any(|s| {
                near.match_indices(&format!("{name}{s}"))
                    .any(|(i, _)| !upto(&near, i).chars().last().is_some_and(is_ident))
            });
            if has_len {
                facts.length_fields.insert(name.to_string());
            }
        }
    }
}

const NARROW: &[&str] = &[
    "(int)",
    "(unsigned int)",
    "(unsigned)",
    "(short)",
    "(unsigned short)",
    "(char)",
    "(unsigned char)",
    "(uint8_t)",
    "(uint16_t)",
    "(int8_t)",
    "(int16_t)",
];

const C_STRING: &[&str] = &[
    "strlen", "strcmp", "strcpy", "strcat", "strchr", "strrchr", "strstr", "strdup", "atoi",
];

/// Whether an identifier names a length.
fn names_length(id: &str) -> bool {
    let l = id.to_ascii_lowercase();
    l.contains("len")
        || l.contains("size")
        || l.contains("count")
        || l.contains("bytes")
        || l.ends_with("_n")
}

fn site(
    path: &str,
    line: usize,
    kind: SiteKind,
    callee: &str,
    function: &str,
    holder: Option<String>,
) -> Site {
    Site {
        file: path.to_string(),
        line,
        kind,
        callee: callee.to_string(),
        function: Some(function.to_string()),
        holder,
        sources: Vec::new(),
        shares: None,
        struct_type: None,
        paths: Vec::new(),
        reentry_paths: Vec::new(),
        reentry_paths_unlisted: 0,
    }
}

/// The value sites of one C source, `path` being its name in the target.
pub fn sites(path: &str, text: &str, facts: &Facts) -> Vec<Site> {
    let masked = mask(text);
    let lines: Vec<String> = masked.lines().map(compact).collect();
    let mut out = Vec::new();
    for f in functions(&masked) {
        let lo = f.body.saturating_sub(1);
        let hi = f.end.min(lines.len());
        for n in lo..hi {
            let l = &lines[n];
            if l.starts_with('#') {
                continue;
            }
            let line = n + 1;
            // A call result tested for truth.
            for (i, _) in l.match_indices("if(") {
                let mut j = i + 3;
                if from(l, j).starts_with('!') {
                    j += 1;
                }
                let callee = ident_at(l, j);
                if !callee.is_empty()
                    && from(l, j + callee.len()).starts_with('(')
                    && facts.negative.contains(callee)
                {
                    out.push(site(
                        path,
                        line,
                        SiteKind::NegativeTruthTest,
                        callee,
                        &f.name,
                        None,
                    ));
                }
            }
            if let Some((var, callee)) = assignment_call(l)
                && facts.negative.contains(callee)
            {
                let tests = [
                    format!("if({var})"),
                    format!("if(!{var})"),
                    format!("if({var}&&"),
                    format!("if({var}||"),
                    format!("({var})?"),
                ];
                if let Some(k) = (n + 1..(n + 5).min(hi)).find(|&k| {
                    tests.iter().any(|t| lines[k].contains(t.as_str()))
                        || lines[k].starts_with(&format!("{var}?"))
                }) {
                    out.push(site(
                        path,
                        k + 1,
                        SiteKind::NegativeTruthTest,
                        callee,
                        &f.name,
                        Some(var.to_string()),
                    ));
                }
            }
            // A length narrowed.
            for cast in NARROW {
                for (i, _) in l.match_indices(cast) {
                    let rest: String = from(l, i + cast.len())
                        .chars()
                        .take_while(|c| !matches!(c, ';' | ','))
                        .take(60)
                        .collect();
                    let first = ident_at(&rest, rest.find(|c: char| is_ident(c)).unwrap_or(0));
                    if !first.is_empty() && names_length(first) {
                        out.push(site(
                            path,
                            line,
                            SiteKind::Narrowing,
                            cast,
                            &f.name,
                            Some(first.to_string()),
                        ));
                    }
                }
            }
            if l.starts_with("int ") && l.contains("=strlen(") {
                out.push(site(
                    path,
                    line,
                    SiteKind::Narrowing,
                    "strlen",
                    &f.name,
                    None,
                ));
            }
            // A C-string function on a field with a length beside it.
            for func in C_STRING {
                for (i, _) in l.match_indices(&format!("{func}(")) {
                    if upto(l, i).chars().last().is_some_and(is_ident) {
                        continue;
                    }
                    let a = i + func.len() + 1;
                    let obj = ident_at(l, a);
                    let after = from(l, a + obj.len());
                    let field_at = if after.starts_with("->") {
                        a + obj.len() + 2
                    } else if after.starts_with('.') {
                        a + obj.len() + 1
                    } else {
                        continue;
                    };
                    let field = ident_at(l, field_at);
                    if !obj.is_empty() && facts.length_fields.contains(field) {
                        out.push(site(
                            path,
                            line,
                            SiteKind::CStringOnLength,
                            func,
                            &f.name,
                            Some(span(l, a, field_at + field.len()).to_string()),
                        ));
                    }
                }
            }
            // A mapping from one set of constants to another.
            if l.starts_with("switch(") || l.contains("{switch(") || l.contains(";switch(") {
                let body = lines[n..hi].join("\n");
                if let Some(open) = body.find('{') {
                    let mut depth = 0i32;
                    let mut end = None;
                    for (i, c) in from(&body, open).char_indices() {
                        match c {
                            '{' => depth += 1,
                            '}' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = Some(open + i);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(end) = end
                        && is_mapping(span(&body, open, end))
                    {
                        out.push(site(
                            path,
                            line,
                            SiteKind::CodeMapping,
                            "switch",
                            &f.name,
                            None,
                        ));
                    }
                }
            }
        }
    }
    out.sort_by_key(|s| (s.line, s.kind));
    out.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
    out
}

/// A constant by its spelling: capitals, digits and `_`, three or more.
fn is_constant(s: &str) -> bool {
    s.len() >= 3
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A switch body, compact, that maps constants to constants: two or more
/// constant labels, two or more arms that set or return a constant, and a
/// default or labels that share an arm.
fn is_mapping(body: &str) -> bool {
    let labels: Vec<&str> = body
        .match_indices("case")
        .filter(|(i, _)| !upto(body, *i).chars().last().is_some_and(is_ident))
        .map(|(i, _)| ident_after(body, i + 4))
        .filter(|l| is_constant(l))
        .collect();
    let arms = body
        .match_indices('=')
        .filter(|(i, _)| {
            let c = ident_at(body, i + 1);
            is_constant(c) && from(body, i + 1 + c.len()).starts_with(';')
        })
        .count()
        + body
            .match_indices("return")
            .filter(|(i, _)| {
                let c = ident_after(body, i + 6);
                is_constant(c) && from(body, i + 7 + c.len()).starts_with(';')
            })
            .count();
    let shared = body
        .split('\n')
        .collect::<Vec<_>>()
        .windows(2)
        .any(|w| w[0].starts_with("case") && w[0].ends_with(':') && w[1].starts_with("case"));
    labels.len() >= 2 && arms >= 2 && (body.contains("default:") || shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call result tested for truth where the target compares the same
    /// callee `<= 0` elsewhere: openssl's rsasve_generate.
    #[test]
    fn a_truth_test_of_a_callee_the_target_treats_as_negative_on_error() {
        let mut facts = Facts::default();
        learn(
            "int f(void)\n{\n    int n;\n    n = RSA_public_encrypt(1, a, b, r, 3);\n    if (n <= 0)\n        return 0;\n    return 1;\n}\n",
            &mut facts,
        );
        learn("int g(void)\n{\n    return -1;\n}\n", &mut facts);
        assert!(facts.negative.contains("RSA_public_encrypt"));
        assert!(facts.negative.contains("g"));
        let src = "static int gen(void)\n{\n    int ret;\n    ret = RSA_public_encrypt((int)nlen, secret, out, rsa,\n                             RSA_NO_PADDING);\n    if (ret) {\n        ret = 1;\n    }\n    if (!g())\n        return 0;\n    if (ok())\n        return 0;\n    return ret;\n}\n";
        let s = sites("k.c", src, &facts);
        let truth: Vec<(usize, &str)> = s
            .iter()
            .filter(|x| x.kind == SiteKind::NegativeTruthTest)
            .map(|x| (x.line, x.callee.as_str()))
            .collect();
        assert_eq!(truth, vec![(6, "RSA_public_encrypt"), (9, "g")]);
        // The cast of a length to int is a narrowing.
        assert!(
            s.iter()
                .any(|x| x.kind == SiteKind::Narrowing && x.line == 4)
        );
    }

    /// strlen on a field the target declares with its length beside it:
    /// gnutls's PSK username.
    #[test]
    fn a_c_string_function_on_a_field_with_a_length() {
        let mut facts = Facts::default();
        learn(
            "typedef struct psk_auth_info_st {\n\tchar *username;\n\tuint16_t username_len;\n\tchar *hint;\n} psk_auth_info_st;\n",
            &mut facts,
        );
        assert!(facts.length_fields.contains("username"));
        assert!(!facts.length_fields.contains("hint"));
        let src = "static int kx(void)\n{\n\tret = lookup(session, info->username,\n\t\t\tstrlen(info->username), &pwd);\n\tn = strlen(info->hint);\n\treturn ret;\n}\n";
        let s = sites("rsa_psk.c", src, &facts);
        let found: Vec<(usize, &str)> = s
            .iter()
            .filter(|x| x.kind == SiteKind::CStringOnLength)
            .map(|x| (x.line, x.holder.as_deref().unwrap()))
            .collect();
        assert_eq!(found, vec![(4, "info->username")]);
    }

    /// A switch from one library's codes to the caller's, with a shared
    /// arm and a default: curl's libssh known-hosts mapping.
    #[test]
    fn a_switch_mapping_codes_with_a_shared_arm() {
        let src = "static int known(void)\n{\n  switch(vstate) {\n  case SSH_KNOWN_HOSTS_OK:\n    keymatch = CURLKHMATCH_OK;\n    break;\n  case SSH_KNOWN_HOSTS_OTHER:\n  case SSH_KNOWN_HOSTS_NOT_FOUND:\n    keymatch = CURLKHMATCH_MISSING;\n    break;\n  default:\n    keymatch = CURLKHMATCH_MISMATCH;\n    break;\n  }\n  switch(n) {\n  case 1:\n    x = 2;\n    break;\n  }\n  return 0;\n}\n";
        let s = sites("libssh.c", src, &Facts::default());
        let maps: Vec<usize> = s
            .iter()
            .filter(|x| x.kind == SiteKind::CodeMapping)
            .map(|x| x.line)
            .collect();
        assert_eq!(maps, vec![3]);
    }
}
