//! Sites where code leaves out something the code beside it has, which the
//! lifetime review's walk reviews beside its own, in C, PHP and JavaScript:
//!
//! - an operation used without the check that most of its uses make, a
//!   handler that reads only some of the identifiers it is given, and a test
//!   that names some members of an enumeration;
//! - a value written into markup, a header, a query or a line-based format
//!   with no encoder for that place, in PHP and JavaScript, and in C where
//!   the line is written piece by piece;
//! - the result of a lookup that can return nothing, used or passed on
//!   without being refused.
//!
//! Which functions encode, which lookups can return nothing and which checks
//! an operation has elsewhere are read from the target, not from a list.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::lyrik_lifetime::{Site, SiteKind, functions, is_c, mask};
use super::lyrik_shapes::{from, span, upto};
use super::lyrik_siblings::{self, Lang, Tok};

/// A named function of any of the languages, with its tokens.
struct Func<'t, 'a> {
    name: String,
    start: usize,
    params: Vec<&'a str>,
    body: &'t [Tok<'a>],
}

/// A file's tokens, operators joined. In PHP a closing tag ends a statement
/// and `<?=` is an `echo`.
fn tokens<'a>(path: &str, text: &'a str) -> Vec<Tok<'a>> {
    let Some(lang) = lyrik_siblings::lang(path) else {
        return super::lyrik_usage::tokens(text)
            .into_iter()
            .map(|t| Tok {
                s: t.s,
                line: t.line,
            })
            .collect();
    };
    let base = text.as_ptr() as usize;
    let mut out: Vec<Tok> = Vec::new();
    let mut last = 0;
    for t in lyrik_siblings::tokens(text, lang) {
        let i = (t.s.as_ptr() as usize).saturating_sub(base);
        let between = span(text, last, i);
        if lang == Lang::Php {
            if between.contains("?>") {
                out.push(Tok { s: ";", ..t });
            }
            if between.trim_end().ends_with("<?=") {
                out.push(Tok { s: "echo", ..t });
            }
        }
        let end = i + t.s.len();
        if let Some(p) = out.last_mut()
            && last == i
            && p.s != ";"
        {
            let start = i - p.s.len();
            let both = span(text, start, end);
            if [
                "==", "===", "!=", "!==", "&&", "||", "?.", "??", ".=", "+=", "..", "...", "<=",
                ">=",
            ]
            .contains(&both)
            {
                p.s = both;
                last = end;
                continue;
            }
        }
        out.push(t);
        last = end;
    }
    out
}

fn at<'a>(t: &[Tok<'a>], i: usize) -> &'a str {
    t.get(i).map_or("", |t| t.s)
}

fn before<'a>(t: &[Tok<'a>], i: usize) -> &'a str {
    i.checked_sub(1).map_or("", |i| at(t, i))
}

fn is_word(s: &str) -> bool {
    s.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$')
}

fn is_literal(s: &str) -> bool {
    s.starts_with(['"', '\'', '`']) || s.starts_with(|c: char| c.is_ascii_digit())
}

fn is_constant(s: &str) -> bool {
    s.len() >= 2
        && s.starts_with(|c: char| c.is_ascii_uppercase())
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn contains_any(name: &str, parts: &[&str]) -> bool {
    let l = name.to_ascii_lowercase();
    parts.iter().any(|p| l.contains(p))
}

/// One past the close of the bracket that opens at `i`.
fn past(t: &[Tok], i: usize) -> usize {
    let mut depth = 0i32;
    for (k, tok) in t.iter().enumerate().skip(i) {
        match tok.s {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth <= 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    t.len()
}

/// `t` split at `seps` outside brackets.
fn split<'t, 'a>(t: &'t [Tok<'a>], seps: &[&str]) -> Vec<&'t [Tok<'a>]> {
    let (mut out, mut start, mut depth) = (Vec::new(), 0, 0i32);
    for (k, tok) in t.iter().enumerate() {
        match tok.s {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            s if depth == 0 && seps.contains(&s) => {
                out.push(&t[start..k]);
                start = k + 1;
            }
            _ => {}
        }
    }
    out.push(&t[start..]);
    out
}

fn text_of(t: &[Tok]) -> String {
    t.iter().map(|t| t.s).collect()
}

const KEYWORDS: [&str; 24] = [
    "if", "for", "while", "switch", "return", "sizeof", "catch", "foreach", "function", "elseif",
    "array", "isset", "empty", "echo", "print", "list", "typeof", "await", "new", "else", "do",
    "case", "exit", "die",
];

/// A call: where its `(` is, and what is called, with the object it is
/// called on when that is one word.
fn call_at<'a>(t: &[Tok<'a>], open: usize) -> Option<(&'a str, String)> {
    let name = (at(t, open) == "(").then(|| before(t, open))?;
    if !is_word(name) || KEYWORDS.contains(&name) {
        return None;
    }
    let i = open.checked_sub(1)?;
    let on = [".", "->", "::", "?."].contains(&before(t, i));
    let full = if on && i >= 2 && is_word(at(t, i - 2)) {
        format!("{}{}{}", at(t, i - 2), at(t, i - 1), name)
    } else {
        name.to_string()
    };
    Some((name, full))
}

fn calls<'a>(t: &[Tok<'a>]) -> Vec<(usize, &'a str, String)> {
    (1..t.len())
        .filter_map(|i| call_at(t, i).map(|(n, f)| (i, n, f)))
        .collect()
}

/// The functions of a file, those a name can be given.
fn funcs<'t, 'a>(path: &str, text: &str, t: &'t [Tok<'a>]) -> Vec<Func<'t, 'a>> {
    let spans: Vec<(String, usize, usize)> = if is_c(path) {
        functions(&mask(text))
            .into_iter()
            .map(|f| (f.name, f.start, f.end))
            .collect()
    } else {
        lyrik_siblings::functions(path, text)
            .into_iter()
            .map(|f| (f.name, f.start, f.end))
            .collect()
    };
    spans
        .into_iter()
        .map(|(name, start, end)| {
            let a = t.partition_point(|t| t.line < start);
            let b = t.partition_point(|t| t.line <= end);
            let all = t.get(a..b).unwrap_or_default();
            // The parameters: the last bracket before the body's brace.
            let brace = all
                .iter()
                .enumerate()
                .position(|(k, x)| x.s == "{" && [")", "=>"].contains(&before(all, k)))
                .unwrap_or(0);
            let open = (0..brace).rfind(|k| at(all, *k) == "(" && past(all, *k) + 1 >= brace);
            let params = open
                .map(|o| {
                    split(
                        &all[o + 1..past(all, o).saturating_sub(1).max(o + 1)],
                        &[","],
                    )
                    .iter()
                    .filter_map(|p| {
                        p.iter()
                            .take_while(|x| x.s != "=")
                            .filter(|x| is_word(x.s))
                            .last()
                            .map(|x| x.s)
                    })
                    .collect()
                })
                .unwrap_or_default();
            Func {
                name,
                start,
                params,
                body: all.get(brace..).unwrap_or_default(),
            }
        })
        .collect()
}

/// The words of a name in camel or snake case, in small letters.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![String::new()];
    let mut low = false;
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && low) {
            out.push(String::new());
        }
        low = c.is_lowercase() || c.is_ascii_digit();
        if c.is_alphanumeric()
            && let Some(w) = out.last_mut()
        {
            w.extend(c.to_lowercase());
        }
    }
    out.retain(|w| !w.is_empty());
    out
}

/// Whether a function's name says it checks something.
fn checks(name: &str) -> bool {
    let w = words(name);
    let starts = w
        .iter()
        .take(2)
        .any(|w| ["is", "has", "can", "may"].contains(&w.as_str()));
    (starts
        || w.iter().any(|w| {
            [
                "check", "verif", "valid", "allow", "auth", "permi", "access", "csrf", "ensure",
                "require", "assert",
            ]
            .iter()
            .any(|p| w.starts_with(p))
        }))
        && !w.iter().any(|w| {
            ["log", "print", "debug", "assert", "exception", "error"].contains(&w.as_str())
        })
}

fn looks_up(name: &str) -> bool {
    contains_any(
        name,
        &[
            "find", "lookup", "search", "locate", "_get0_", "_value", "get", "fetch", "query",
        ],
    ) && !contains_any(name, &["print", "log", "getenv", "length", "size"])
}

/// Where code tests `what`, tokens in a row, for having a value, and
/// whether that test takes every empty value.
fn tests(t: &[Tok], what: &[&str]) -> Vec<(usize, bool)> {
    let n = what.len();
    (0..t.len().saturating_sub(n.saturating_sub(1)))
        .filter(|i| {
            (0..n).all(|k| at(t, i + k) == what[k])
                && ![".", "->", "::", "?."].contains(&before(t, *i))
        })
        .filter_map(|i| {
            let (prev, next) = (before(t, i), at(t, i + n));
            let to = at(t, i + n + 1);
            if ["===", "!=="].contains(&next) && ["undefined", "null"].contains(&to) {
                return Some((i, false));
            }
            let any = ["==", "!=", "===", "!==", "?", "??", "?."].contains(&next)
                || ["!", "==", "!="].contains(&prev)
                || ["&&", "||"].contains(&next)
                || ([")", "&&", "||"].contains(&next) && ["&&", "||"].contains(&prev))
                || (next == ")"
                    && prev == "("
                    && contains_any(
                        before(t, i - 1),
                        &[
                            "if",
                            "while",
                            "empty",
                            "isset",
                            "is_",
                            "count",
                            "assert",
                            "has",
                            "check",
                            "instanceof",
                        ],
                    ))
                || next == "instanceof";
            any.then_some((i, true))
        })
        .collect()
}

/// An assignment from a call alone: the tokens assigned, the call's `(`, its
/// name, and what comes after it.
struct Lookup<'a> {
    to: Vec<&'a str>,
    line: usize,
    open: usize,
    full: String,
    name: &'a str,
    end: usize,
}

fn lookups<'a>(t: &[Tok<'a>]) -> Vec<Lookup<'a>> {
    let mut out = Vec::new();
    for (i, tok) in t.iter().enumerate() {
        if tok.s != "=" {
            continue;
        }
        let mut k = i + 1;
        while ["await", "(", "@", "&"].contains(&at(t, k)) {
            // A cast.
            k = if at(t, k) == "(" && ["*", ")"].contains(&before(t, past(t, k) - 1)) {
                past(t, k)
            } else if at(t, k) == "(" {
                break;
            } else {
                k + 1
            };
        }
        // `a.b.c(`
        let mut j = k;
        while is_word(at(t, j)) && [".", "->", "::", "?."].contains(&at(t, j + 1)) {
            j += 2;
        }
        let Some((name, full)) = is_word(at(t, j)).then(|| call_at(t, j + 1)).flatten() else {
            continue;
        };
        if !looks_up(name) {
            continue;
        }
        let end = past(t, j + 1);
        // The place assigned: a word, or a field of one.
        let mut s = i;
        while s > 0 && (is_word(before(t, s)) || [".", "->"].contains(&before(t, s))) {
            let word = is_word(before(t, s));
            if word && s < i && ![".", "->"].contains(&at(t, s)) {
                break;
            }
            s -= 1;
        }
        let to: Vec<&str> = t[s..i].iter().map(|t| t.s).collect();
        if to.is_empty() {
            continue;
        }
        out.push(Lookup {
            to,
            line: tok.line,
            open: j + 1,
            full,
            name,
            end,
        });
    }
    out
}

/// What the target's own code says.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// Per enumeration constant, its enumeration and how many it has.
    enums: HashMap<String, (usize, usize)>,
    next_enum: usize,
    /// Per operation, the checks made ahead of it in each function that
    /// uses it.
    uses: BTreeMap<String, Vec<BTreeSet<String>>>,
    /// Per lookup, how many uses of its result test it, and how many there
    /// are.
    tested: HashMap<String, (usize, usize)>,
    /// Functions that encode for markup, and what each function calls.
    calls: HashMap<String, Vec<HashSet<String>>>,
    encoders: HashSet<String>,
}

/// The functions that encode a value for some place, by the languages' own
/// libraries.
const ENCODERS: [&str; 9] = [
    "htmlspecialchars",
    "htmlentities",
    "json_encode",
    "urlencode",
    "rawurlencode",
    "http_build_query",
    "encodeURIComponent",
    "strip_tags",
    "intval",
];

fn skipped(path: &str) -> bool {
    path.ends_with(".min.js")
        || path.split('/').any(|p| {
            [
                "test",
                "tests",
                "fuzz",
                "vendor",
                "node_modules",
                "third_party",
                "dist",
            ]
            .contains(&p)
        })
}

/// The checks `t` makes, each with where: a call in an `if`, or a call that
/// is a statement of its own.
fn guards(t: &[Tok]) -> Vec<(usize, String)> {
    let mut tested = vec![false; t.len()];
    for i in 0..t.len() {
        if ["if", "elseif", "while"].contains(&t[i].s) && at(t, i + 1) == "(" {
            let end = past(t, i + 1);
            tested.get_mut(i + 1..end).unwrap_or_default().fill(true);
        }
    }
    calls(t)
        .into_iter()
        .filter(|(i, name, _)| {
            checks(name)
                && (tested.get(*i) == Some(&true)
                    || at(t, past(t, *i)) == ";"
                        && !t[..*i]
                            .iter()
                            .rev()
                            .take_while(|x| ![";", "{", "}"].contains(&x.s))
                            .any(|x| ["=", "return", "("].contains(&x.s)))
        })
        .map(|(i, name, _)| (i, name.to_string()))
        .collect()
}

impl Facts {
    /// Take in one file of the target.
    pub fn learn(&mut self, path: &str, text: &str) {
        // Minified code has no lines to speak of.
        if skipped(path) || text.len() > 200 * (text.matches('\n').count() + 20) {
            return;
        }
        let t = tokens(path, text);
        if is_c(path) {
            for i in 0..t.len() {
                let open = if at(&t, i) != "enum" {
                    continue;
                } else if at(&t, i + 1) == "{" {
                    i + 1
                } else if at(&t, i + 2) == "{" {
                    i + 2
                } else {
                    continue;
                };
                let end = past(&t, open).saturating_sub(1).max(open + 1);
                let names: Vec<&str> = split(&t[open + 1..end], &[","])
                    .iter()
                    .filter_map(|m| m.first().map(|t| t.s))
                    .filter(|m| is_word(m))
                    .collect();
                self.next_enum += 1;
                for m in &names {
                    self.enums
                        .insert(m.to_string(), (self.next_enum, names.len()));
                }
            }
        }
        for f in funcs(path, text, &t) {
            let made = guards(f.body);
            let mut seen = HashSet::new();
            for (i, name, full) in calls(f.body) {
                if !checks(name)
                    && name.len() > 4
                    && !name.contains("construct")
                    && seen.insert(full.clone())
                {
                    self.uses.entry(full).or_default().push(
                        made.iter()
                            .filter(|(g, _)| *g < i)
                            .map(|(_, n)| n.clone())
                            .collect(),
                    );
                }
            }
            for l in lookups(f.body) {
                let n = self.tested.entry(l.name.to_string()).or_default();
                n.0 += usize::from(!tests(&f.body[l.end..], &l.to).is_empty());
                n.1 += 1;
            }
            if !is_c(path) {
                let word = f.name.rsplit([' ', '.']).next().unwrap_or_default();
                self.calls.entry(word.to_string()).or_default().push(
                    calls(f.body)
                        .iter()
                        .map(|(_, n, _)| n.to_string())
                        .collect(),
                );
            }
        }
    }

    pub fn settle(&mut self) {
        self.encoders = ENCODERS.iter().map(|s| s.to_string()).collect();
        for _ in 0..3 {
            let more: Vec<String> = self
                .calls
                .iter()
                // A function that does little but encode.
                .filter(|(_, d)| {
                    d.iter()
                        .any(|c| c.len() <= 4 && c.iter().any(|c| self.encoders.contains(c)))
                })
                .map(|(n, _)| n.clone())
                .collect();
            self.encoders.extend(more);
        }
        self.calls.clear();
        // Only an operation most uses of which share a check says anything.
        self.uses.retain(|_, u| u.len() >= 4);
    }

    /// The check at least three in four uses of `op`, and three of them,
    /// make, with those counts.
    fn usual(&self, op: &str) -> Vec<(&str, usize, usize)> {
        let Some(uses) = self.uses.get(op) else {
            return Vec::new();
        };
        let mut n: BTreeMap<&str, usize> = BTreeMap::new();
        for g in uses.iter().flatten() {
            *n.entry(g).or_default() += 1;
        }
        n.into_iter()
            .filter(|(_, k)| *k >= 3 && *k < uses.len() && k * 4 >= uses.len() * 3)
            .map(|(g, k)| (g, k, uses.len()))
            .collect()
    }

    fn encodes(&self, name: &str) -> bool {
        self.encoders.contains(name)
            || contains_any(
                name,
                &["escape", "encode", "sanitiz", "html", "attr", "quote"],
            )
    }

    /// Whether the value `v` needs an encoder and shows none.
    fn bare(&self, v: &[Tok], body: &[Tok], deep: bool) -> bool {
        let v = match v {
            [a, .., b] if a.s == "(" && b.s == ")" && past(v, 0) == v.len() => &v[1..v.len() - 1],
            _ => v,
        };
        let Some(first) = v.first() else {
            return false;
        };
        // `test ? a : b`
        if let [_, rest] = split(v, &["?"])[..] {
            return split(rest, &[":"])
                .into_iter()
                .any(|a| self.bare(a, body, deep));
        }
        if first.s == "(" && ["int", "float", "bool", "integer"].contains(&at(v, 1)) {
            return false;
        }
        // A comparison is true or false.
        if v.iter().any(|t| ["==", "===", "!=", "!=="].contains(&t.s)) {
            return false;
        }
        let parts = split(v, &[".", "+"]);
        if first.s.starts_with(['"', '\'', '`']) && parts.len() > 1 {
            return parts.into_iter().any(|p| self.bare(p, body, deep));
        }
        if first.s.starts_with('"') {
            return first.s.contains('$') && first.s.contains('<');
        }
        if is_literal(first.s) || is_constant(first.s) || !is_word(first.s) {
            return false;
        }
        let called = calls(v);
        if called.iter().any(|(_, n, _)| {
            self.encodes(n)
                || contains_any(
                    n,
                    &[
                        "count",
                        "strlen",
                        "sizeof",
                        "number_format",
                        "date",
                        "round",
                        "floor",
                        "abs",
                        "size",
                        "length",
                        "parseint",
                        "tofixed",
                        "toisostring",
                    ],
                )
        }) {
            return false;
        }
        // A call given only literals.
        if let Some((i, _, _)) = called.last()
            && past(v, *i) == v.len()
            && v[i + 1..v.len() - 1]
                .iter()
                .all(|t| is_literal(t.s) || [",", ".", "+"].contains(&t.s))
        {
            return false;
        }
        // A variable every assignment of which is encoded.
        if v.len() == 1 && deep {
            let set: Vec<usize> = (0..body.len())
                .filter(|i| body[*i].s == first.s && at(body, i + 1) == "=")
                .collect();
            if !set.is_empty()
                && set.iter().all(|i| {
                    let end = (i + 2..body.len())
                        .find(|k| body[*k].s == ";")
                        .unwrap_or(body.len());
                    !self.bare(&body[i + 2..end], body, false)
                })
            {
                return false;
            }
        }
        true
    }
}

/// Whether the string literals of `t` hold a tag.
fn markup(t: &[Tok]) -> bool {
    t.iter().filter(|t| is_literal(t.s)).any(|t| {
        t.s.match_indices('<').any(|(i, _)| {
            from(t.s, i + 1)
                .trim_start_matches('/')
                .starts_with(|c: char| c.is_ascii_alphabetic())
        })
    })
}

fn is_query(t: &[Tok]) -> bool {
    t.iter().find(|t| is_literal(t.s)).is_some_and(|t| {
        let s =
            t.s.trim_matches(['"', '\'', '`'])
                .trim_start()
                .to_ascii_uppercase();
        [
            "SELECT ",
            "INSERT INTO",
            "UPDATE ",
            "DELETE FROM",
            "REPLACE INTO",
        ]
        .iter()
        .any(|q| s.starts_with(q))
    })
}

/// What a value is a part of: its variable, the object's field or the
/// function called. One written bare in several places is one site, at the
/// first.
fn root(v: &[Tok]) -> String {
    // A string with a variable in it stands for the variable.
    if let Some(t) = v.first().filter(|t| t.s.starts_with('"'))
        && let Some(i) = t.s.find('$')
    {
        let name = from(t.s, i + 1).trim_start_matches('{');
        let end = name
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(name.len());
        return format!("${}", upto(name, end));
    }
    let skip = v
        .iter()
        .position(|t| is_word(t.s) || is_literal(t.s))
        .unwrap_or(0);
    let v = &v[skip..];
    let n = if ["->", "::", "."].contains(&at(v, 1)) {
        3
    } else {
        1
    };
    text_of(&v[..n.min(v.len())])
}

/// The values a PHP or JavaScript statement `t` writes with no encoder, but
/// for those `seen` before.
fn unencoded(
    t: &[Tok],
    body: &[Tok],
    facts: &Facts,
    lang: Lang,
    seen: &mut HashSet<String>,
) -> Option<String> {
    let glue: &[&str] = if lang == Lang::Php { &["."] } else { &["+"] };
    let first = at(t, 0);
    let (value, place): (&[Tok], &str) = if lang == Lang::Php && ["echo", "print"].contains(&first)
    {
        (&t[1..], "the page")
    } else if let Some((i, name, _)) = calls(t)
        .into_iter()
        .find(|(_, n, _)| ["header", "setHeader"].contains(n))
        && name.len() > 4
    {
        let end = past(t, i).saturating_sub(1).max(i + 1);
        (&t[i + 1..end], "a header")
    } else {
        let eq = t
            .iter()
            .position(|x| ["=", ".=", "+=", "return", "("].contains(&x.s))?;
        let v = &t[eq + 1..];
        if is_query(v) {
            (v, "a query")
        } else if markup(v) {
            (v, "markup")
        } else {
            return None;
        }
    };
    let mut bare: Vec<String> = Vec::new();
    pieces_of(value, glue, place, &mut |v| {
        if let Some(tpl) = v.first().filter(|x| x.s.starts_with('`')) {
            for (i, _) in tpl.s.match_indices("${") {
                let e = from(tpl.s, i + 2);
                let e = upto(e, e.find('}').unwrap_or(e.len()));
                if !contains_any(e, &["escape", "encode", "sanitiz", "length", "count"]) {
                    bare.push(e.to_string());
                }
            }
        } else if facts.bare(v, body, true) && seen.insert(root(v)) {
            bare.push(text_of(v).chars().take(60).collect());
        }
    });
    bare.dedup();
    (!bare.is_empty()).then(|| format!("{} in {place}", bare.join(", ")))
}

/// Each piece of the strings `value` puts together that are for `place`:
/// for markup and a query, those joined to a literal that is one.
fn pieces_of<'t, 'a>(
    value: &'t [Tok<'a>],
    glue: &[&str],
    place: &str,
    each: &mut impl FnMut(&'t [Tok<'a>]),
) {
    for list in split(value, &[",", "=>", ":", "?", "="]) {
        let parts = split(list, glue);
        let literals = |f: &dyn Fn(&[Tok]) -> bool| {
            parts
                .iter()
                .any(|p| p.len() == 1 && is_literal(p[0].s) && f(p))
        };
        let here = match place {
            "markup" => literals(&markup),
            "a query" => literals(&is_query),
            _ => true,
        };
        for p in parts {
            if here {
                each(p);
            }
            if ["markup", "a query"].contains(&place) {
                for (i, t) in p.iter().enumerate() {
                    if ["(", "["].contains(&t.s) {
                        let end = past(p, i).saturating_sub(1).max(i + 1);
                        pieces_of(&p[i + 1..end], glue, place, each);
                        break;
                    }
                }
            }
        }
    }
}

/// The statements of `t`: runs between `;`, `{` and `}`.
fn statements<'t, 'a>(t: &'t [Tok<'a>]) -> Vec<&'t [Tok<'a>]> {
    t.split(|x| [";", "{", "}"].contains(&x.s))
        .filter(|s| !s.is_empty())
        .collect()
}

/// What a file is found to leave out: the line, the kind, what, and the
/// function.
type Found = (usize, SiteKind, String, Option<String>);

/// The tests in `t` that name two or more members of an enumeration and
/// leave the rest.
fn some_members(t: &[Tok], facts: &Facts) -> Option<String> {
    let named: Vec<(&str, (usize, usize))> = (0..t.len())
        .filter(|i| before(t, *i) == "==" || at(t, i + 1) == "==")
        .filter_map(|i| facts.enums.get(t[i].s).map(|e| (t[i].s, *e)))
        .collect();
    let (_, (id, of)) = *named.first()?;
    let n = named.iter().map(|(m, _)| m).collect::<HashSet<_>>().len();
    (n >= 2
        && named.iter().all(|(_, (e, _))| *e == id)
        && of > n + 1
        && t.iter().any(|t| t.s == "||")
        && !t.iter().any(|t| t.s == "&&"))
    .then(|| {
        let m: Vec<&str> = named.iter().map(|(m, _)| *m).collect();
        format!("names {} of an enumeration of {of}", m.join(", "))
    })
}

/// The sites of one source file.
pub fn sites(path: &str, text: &str, facts: &Facts) -> Vec<Site> {
    let t = tokens(path, text);
    let c = is_c(path);
    let raises =
        !c && !path.ends_with(".php") && !path.ends_with(".inc") && !path.ends_with(".phtml");
    let mut out: Vec<Found> = Vec::new();
    let all = funcs(path, text, &t);
    for f in &all {
        let name = Some(f.name.clone());
        odd_ones(f, facts, &mut out);
        // Identifiers a route is given and its handler never reads.
        let ids: Vec<&str> = f
            .params
            .iter()
            .filter(|p| {
                let p = p.trim_start_matches('$');
                f.name.contains(&format!(":{p}")) || f.name.contains(&format!("{{{p}"))
            })
            .copied()
            .collect();
        let unread: Vec<&str> = ids
            .iter()
            .filter(|p| !f.body.iter().any(|t| t.s == **p))
            .copied()
            .collect();
        if ids.len() >= 2 && !unread.is_empty() {
            out.push((
                f.start,
                SiteKind::MissingGuard,
                format!(
                    "is given {} and never reads {}",
                    ids.join(", "),
                    unread.join(", ")
                ),
                name.clone(),
            ));
        }
        if c && f.body.len() < 60
            && let Some(what) = some_members(f.body, facts)
        {
            out.push((f.start, SiteKind::MissingGuard, what, name.clone()));
        }
        empty_results(f, facts, c, raises, &mut out);
        if c {
            pieces(f, &mut out);
        }
    }
    if c {
        // Macros that are such a test.
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while let Some(l) = lines.get(i) {
            let first = i;
            let mut body = l.trim_end_matches('\\').to_string();
            while lines.get(i).is_some_and(|l| l.trim_end().ends_with('\\')) {
                i += 1;
                body.push(' ');
                body.push_str(lines.get(i).map_or("", |l| l.trim_end_matches('\\')));
            }
            i += 1;
            if let Some(def) = l.trim_start().strip_prefix("#define ")
                && let Some(what) = some_members(
                    &tokens(
                        path,
                        body.trim_start().strip_prefix("#define ").unwrap_or(""),
                    ),
                    facts,
                )
            {
                let name = def.split(['(', ' ']).next().unwrap_or_default();
                out.push((
                    first + 1,
                    SiteKind::MissingGuard,
                    format!("{name} {what}"),
                    None,
                ));
            }
        }
    }
    if let Some(lang) = lyrik_siblings::lang(path) {
        let mut seen = HashSet::new();
        let mut values = HashSet::new();
        for s in statements(&t) {
            let line = s[0].line;
            let f = all
                .iter()
                .filter(|f| f.start <= line && f.body.last().is_some_and(|l| line <= l.line))
                .max_by_key(|f| f.start);
            let body = f.map_or(&t[..], |f| f.body);
            if let Some(what) = unencoded(s, body, facts, lang, &mut values)
                && seen.insert(line)
            {
                out.push((
                    line,
                    SiteKind::OutputEncoding,
                    what,
                    f.map(|f| f.name.clone()),
                ));
            }
        }
    }
    let mut out: Vec<Site> = out
        .into_iter()
        .map(|(line, kind, what, function)| Site::at(path, line, kind, what, function))
        .collect();
    out.sort_by_key(|s| (s.line, s.kind));
    out.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
    out
}

/// The operations of `f` made without the check most uses of them make.
fn odd_ones(f: &Func, facts: &Facts, out: &mut Vec<Found>) {
    let made: HashSet<String> = guards(f.body).into_iter().map(|(_, g)| g).collect();
    let mut said = HashSet::new();
    for (i, _, full) in calls(f.body) {
        for (g, k, n) in facts.usual(&full) {
            if g != f.name && !made.contains(g) && said.insert(g.to_string()) {
                out.push((
                    f.body[i].line,
                    SiteKind::MissingGuard,
                    format!(
                        "{full} without {g}, which {k} of {n} functions that use it call first"
                    ),
                    Some(f.name.clone()),
                ));
            }
        }
    }
}

/// Whether a function's name says it decides who may do something.
fn permits(name: &str) -> bool {
    checks(name)
        && words(name).iter().any(|w| {
            [
                "check", "verif", "allow", "auth", "permi", "access", "ensure", "require",
            ]
            .iter()
            .any(|p| w.starts_with(p))
        })
}

/// Whether `t` hands `what` whole to a call that decides a permission or
/// writes, before anything reads a member of it.
fn handed_on(t: &[Tok], what: &[&str]) -> bool {
    let n = what.len();
    let Some(k) = (0..t.len()).find(|k| (0..n).all(|j| at(t, k + j) == what[j])) else {
        return false;
    };
    [",", ")"].contains(&at(t, k + n))
        && ["(", ","].contains(&before(t, k))
        && calls(&t[..k]).iter().any(|(i, name, _)| {
            past(t, *i) > k
                && (permits(name)
                    || words(name).first().is_some_and(|w| {
                        [
                            "insert", "update", "upsert", "save", "store", "write", "set",
                        ]
                        .contains(&w.as_str())
                    }))
        })
}

/// The lookups of `f` whose empty result reaches a use that matters: a
/// dereference, a permission decision or a write. Where reading a member of
/// an empty value raises an error, as in JavaScript, the read itself stops
/// the code, so only the last two count.
fn empty_results(f: &Func, facts: &Facts, c: bool, raises: bool, out: &mut Vec<Found>) {
    let t = f.body;
    for l in lookups(t) {
        // Code that uses it mostly takes it for one that can be empty.
        let Some((tested, of)) = facts.tested.get(l.name) else {
            continue;
        };
        let usual = tested * 2 >= *of && *tested >= 2;
        let args = split(
            &t[l.open + 1..l.end.saturating_sub(1).max(l.open + 1)],
            &[","],
        );
        // An index past the one the loop bounds.
        let past_index = c
            && *tested >= 1
            && args.len() > 1
            && args
                .last()
                .is_some_and(|a| a.len() == 3 && a[1].s == "+" && is_word(a[0].s));
        if !usual && !past_index {
            continue;
        }
        let rest = &t[l.end..];
        let found = tests(rest, &l.to);
        let what = format!("{} = {}", l.to.concat(), l.full);
        if let Some((i, _)) = found.first() {
            // A refusal of one empty value lets the others through.
            let refuses = permits(f.name.rsplit([' ', '.']).next().unwrap_or_default())
                || rest[*i..].iter().take(12).any(|t| t.s == "throw");
            if refuses && found.iter().all(|(_, every)| !every) {
                out.push((
                    rest[*i].line,
                    SiteKind::EmptyResult,
                    format!("{what}, tested against one empty value only"),
                    Some(f.name.clone()),
                ));
            }
            continue;
        }
        // An index the loop bounds.
        if c && let Some([i]) = args.last().copied()
            && args.len() > 1
            && (0..t.len()).any(|k| t[k].s == i.s && ["<", "<=", ">", ">="].contains(&at(t, k + 1)))
        {
            continue;
        }
        let n = l.to.len();
        let read = (0..rest.len()).any(|k| {
            (0..n).all(|j| at(rest, k + j) == l.to[j])
                && ["->", ".", "["].contains(&at(rest, k + n))
        });
        let matters = if raises {
            read && !["||", "??"].contains(&at(t, l.end)) && handed_on(rest, &l.to)
        } else {
            read || (c && n > 1)
        };
        if matters {
            out.push((l.line, SiteKind::EmptyResult, what, Some(f.name.clone())));
        }
    }
}

/// In C, a value written between a label and the end of a line, or inside
/// quotes, by the same call that writes those.
fn pieces(f: &Func, out: &mut Vec<Found>) {
    let t = f.body;
    let mut open: HashMap<&str, bool> = HashMap::new();
    let mut held: HashMap<&str, (usize, String)> = HashMap::new();
    for (i, name, _) in calls(t) {
        if !contains_any(
            name,
            &["write", "put", "send", "append", "add", "print", "cat"],
        ) {
            continue;
        }
        let end = past(t, i).saturating_sub(1).max(i + 1);
        let args = split(&t[i + 1..end], &[","]);
        let literal = args.iter().find(|a| at(a, 0).starts_with('"'));
        if let Some(l) = literal {
            let s = text_of(l);
            let s = s.trim_matches('"');
            let ends = s.starts_with("\\n") || s.starts_with("\\r");
            if let Some((line, v)) = held.remove(name).filter(|_| ends) {
                out.push((
                    line,
                    SiteKind::OutputEncoding,
                    format!("{v} in a line of output"),
                    Some(f.name.clone()),
                ));
            }
            open.insert(name, s.trim_end().ends_with([':', '=']));
        } else if open.remove(name).unwrap_or(false) {
            let v: Vec<String> = args.iter().skip(1).map(|a| text_of(a)).collect();
            let value = args
                .iter()
                .skip(1)
                .find(|a| !a.iter().any(|t| is_constant(t.s)))
                .map(|a| text_of(a))
                .unwrap_or_default();
            if !v
                .iter()
                .any(|v| contains_any(v, &["escape", "encode", "base64"]))
            {
                held.insert(name, (t[i].line, value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(files: &[(&str, &str)], of: &str, kind: SiteKind) -> Vec<(usize, String)> {
        let mut facts = Facts::default();
        for (p, t) in files {
            facts.learn(p, t);
        }
        facts.settle();
        let (_, text) = files.iter().find(|(p, _)| *p == of).unwrap();
        sites(of, text, &facts)
            .into_iter()
            .filter(|s| s.kind == kind)
            .map(|s| (s.line, s.callee))
            .collect()
    }

    #[test]
    fn a_use_without_the_check_the_others_make_is_a_site() {
        let js = "function one(u, d) {\n  if (!canWrite(u)) return;\n  Store.insert(d);\n}\n\
                  function two(u, d) {\n  if (!canWrite(u)) return;\n  Store.insert(d);\n}\n\
                  function three(u, d) {\n  canWrite(u);\n  Store.insert(d);\n}\n\
                  function four(u, d) {\n  Store.insert(d);\n}\n";
        let got = found(&[("a.js", js)], "a.js", SiteKind::MissingGuard);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, 14);
        assert!(got[0].1.contains("canWrite"), "{got:?}");
    }

    #[test]
    fn a_route_that_never_reads_one_of_its_identifiers_is_a_site() {
        let php = "<?php\nreturn array(\n  \"DELETE /a/:aid/b/:bid\" => function ($aid, $bid) {\n    \
                   return (new B())->remove($bid);\n  },\n  \
                   \"GET /a/:aid/b/:bid\" => function ($aid, $bid) {\n    return (new B())->read($aid, $bid);\n  },\n);\n";
        let got = found(&[("r.php", php)], "r.php", SiteKind::MissingGuard);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(
            got[0].0 == 3 && got[0].1.ends_with("never reads $aid"),
            "{got:?}"
        );
    }

    #[test]
    fn a_test_that_names_some_members_of_an_enumeration_is_a_site() {
        let c = "enum kind { K_A, K_B, K_C, K_D, K_E };\n\
                 #define IS_NAME(k) \\\n  ((k) == K_A || (k) == K_B)\n\
                 static int is_open(int k)\n{\n  return k == K_C || k == K_D;\n}\n\
                 enum two { T_A, T_B };\n#define IS_TWO(t) ((t) == T_A || (t) == T_B)\n";
        let got = found(&[("a.c", c)], "a.c", SiteKind::MissingGuard);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![2, 4], "{got:?}");
    }

    #[test]
    fn php_output_with_no_encoder_is_one_site_per_value() {
        let php = "<?php\nfunction enc($s) { return htmlspecialchars($s); }\n\
                   function show($row) {\n  echo '<b>' . $row['name'] . '</b>';\n  echo $row['other'];\n  \
                   echo enc($row['name']);\n  $n = enc($row['x']);\n  echo $n;\n  echo '<i>' . count($row);\n  \
                   $q = \"SELECT a FROM t WHERE b = \" . $GLOBALS['b'];\n}\n?>\n<p><?= $title ?></p>\n<?php echo enc('a') ?>\n";
        let got = found(&[("a.php", php)], "a.php", SiteKind::OutputEncoding);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![4, 10, 13], "{got:?}");
    }

    #[test]
    fn javascript_markup_with_no_encoder_is_a_site() {
        let js = "function show(a) {\n  el.innerHTML = `<b>${a.name}</b>`;\n  \
                  el.innerHTML = '<i>' + escapeHtml(a.title) + '</i>';\n  el.innerHTML = '<u>' + a.text + '</u>';\n}\n";
        let got = found(&[("a.js", js)], "a.js", SiteKind::OutputEncoding);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![2, 4], "{got:?}");
    }

    #[test]
    fn a_line_written_piece_by_piece_is_a_site_at_its_value() {
        let c = "int out(struct s *s, const char *v)\n{\n  put(s, \"Name: \", 6);\n  put(s, v, strlen(v));\n  \
                 put(s, \"\\n\", 1);\n  put(s, \"Key: \", 5);\n  put(s, base64(v), 4);\n  put(s, \"\\n\", 1);\n  return 0;\n}\n";
        let got = found(&[("a.c", c)], "a.c", SiteKind::OutputEncoding);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![4], "{got:?}");
    }

    #[test]
    fn an_empty_result_used_or_half_refused_is_a_site() {
        let js = "function a(id) {\n  const x = Cache.getThing(id);\n  if (!x) return;\n  x.go();\n}\n\
                  function b(id) {\n  const x = Cache.getThing(id);\n  if (!x) throw new Error();\n  x.go();\n}\n\
                  function use(id) {\n  const x = Cache.getThing(id);\n  return x.name;\n}\n\
                  function checkIt(id) {\n  const x = Cache.getThing(id);\n  if (x === undefined) {\n    throw new Error();\n  }\n}\n\
                  function opt(id) {\n  const x = Cache.getThing(id);\n  return x?.name;\n}\n\
                  function gate(u, id) {\n  const x = Cache.getThing(id);\n  const ok = allowMember(u, x);\n  return ok && x.name;\n}\n";
        let got = found(&[("a.js", js)], "a.js", SiteKind::EmptyResult);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![17, 26], "{got:?}");

        let c = "int n(struct s *s)\n{\n  struct x *x = list_value(s->l, 0);\n  if(x == NULL)\n    return 0;\n  return 1;\n}\n\
                 int m(struct s *s)\n{\n  int i;\n  for(i = 0; i < s->n; i++) {\n    s->cur = list_value(s->l, i);\n    \
                 s->next = list_value(s->l, i + 1);\n  }\n  return 0;\n}\n";
        let got = found(&[("a.c", c)], "a.c", SiteKind::EmptyResult);
        let lines: Vec<usize> = got.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![13], "{got:?}");
    }
}
