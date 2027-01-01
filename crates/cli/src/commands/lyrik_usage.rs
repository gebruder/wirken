//! Sites where a value is used in a way the target's own code can show to
//! be wrong, which the lifetime review's walk reviews beside its own:
//!
//! - a field a parser fills in and may leave unset, used in a function that
//!   does not test it;
//! - a comparison function passed to a sort or a search;
//! - a value written into markup, a URL, a header or a query with no
//!   encoder for that place;
//! - a setting that takes part in making a connection, session or cached
//!   object and that no function deciding whether one may be reused reads.
//!
//! What a parser may leave unset, which functions are comparators and which
//! fields are settings are read from the target, not from a list.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::lyrik_lifetime::{Function, Site, SiteKind, functions, mask};
use super::lyrik_shapes::{from, span, upto};

/// A word, a string or an operator of a C source, with its line.
#[derive(Debug, Clone, Copy)]
pub(super) struct Tok<'a> {
    pub(super) s: &'a str,
    pub(super) line: usize,
}

fn is_word(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

/// What a sort's own prototype has where a call has a function.
const TYPE_WORDS: [&str; 8] = [
    "void", "int", "char", "long", "short", "unsigned", "size_t", "const",
];

/// A constant by its spelling: capitals, digits and `_`, three or more.
fn is_constant(s: &str) -> bool {
    s.len() >= 3
        && s.starts_with(|c: char| c.is_ascii_uppercase())
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// The tokens of `text`, comments and preprocessor lines left out.
pub(super) fn tokens(text: &str) -> Vec<Tok<'_>> {
    let mut out: Vec<Tok> = Vec::new();
    let (mut i, mut line) = (0, 1);
    let mut fresh = true;
    let find = |i: usize, what: &str| {
        text.get(i..)
            .and_then(|t| t.find(what))
            .map_or(text.len(), |k| i + k)
    };
    while let Some(rest) = text.get(i..).filter(|r| !r.is_empty()) {
        let c = rest.chars().next().unwrap_or(' ');
        let len = c.len_utf8();
        let starts = fresh;
        fresh = c == '\n' || (fresh && c.is_whitespace());
        let end = if c.is_whitespace() {
            i + len
        } else if rest.starts_with("/*") {
            (find(i + 2, "*/") + 2).min(text.len())
        } else if rest.starts_with("//") {
            find(i, "\n")
        } else if c == '#' && starts {
            // The directive, with the lines it goes on over.
            let mut end = find(i, "\n");
            while end < text.len() && upto(text, end).trim_end_matches('\r').ends_with('\\') {
                end = find(end + 1, "\n");
            }
            end
        } else {
            let end = if c == '"' || c == '\'' {
                let mut escaped = false;
                rest.char_indices()
                    .skip(1)
                    .find(|(_, k)| {
                        let ends = !escaped && (*k == c || *k == '\n');
                        escaped = !escaped && *k == '\\';
                        ends
                    })
                    .map_or(text.len(), |(k, _)| i + k + 1)
            } else if c.is_alphanumeric() || c == '_' {
                i + rest
                    .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len())
            } else {
                let two = ["->", "==", "!=", "&&", "||", "|=", "&=", "<=", ">="];
                i + two
                    .iter()
                    .find(|o| rest.starts_with(**o))
                    .map_or(len, |o| o.len())
            };
            out.push(Tok {
                s: span(text, i, end),
                line,
            });
            end
        };
        line += span(text, i, end).matches('\n').count();
        i = end;
    }
    out
}

fn at<'a>(t: &[Tok<'a>], i: usize) -> &'a str {
    t.get(i).map_or("", |t| t.s)
}

fn before<'a>(t: &[Tok<'a>], i: usize) -> &'a str {
    i.checked_sub(1).map_or("", |i| at(t, i))
}

/// The end of the bracket that opens at `i`, one past its close.
fn past_bracket(t: &[Tok], i: usize) -> usize {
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

/// A field expression: `a->b`, `a[i].b.c`.
struct Path<'a> {
    end: usize,
    text: String,
    field: &'a str,
}

/// The field expression that starts at `i`, when one does.
fn path_at<'a>(t: &[Tok<'a>], i: usize) -> Option<Path<'a>> {
    if !is_word(at(t, i)) || ["->", "."].contains(&before(t, i)) {
        return None;
    }
    let (mut k, mut field) = (i + 1, None);
    loop {
        match at(t, k) {
            "[" => k = past_bracket(t, k),
            "->" | "." if is_word(at(t, k + 1)) => {
                field = Some((at(t, k + 1), k + 2));
                k += 2;
            }
            _ => break,
        }
    }
    let (field, end) = field?;
    Some(Path {
        end,
        text: t[i..end].iter().map(|t| t.s).collect(),
        field,
    })
}

/// The fields read or written in `t`: each word after `->` or `.`.
fn fields<'a>(t: &[Tok<'a>]) -> impl Iterator<Item = (usize, &'a str)> {
    t.windows(2)
        .enumerate()
        .filter(|(_, w)| ["->", "."].contains(&w[0].s) && is_word(w[1].s))
        .map(|(i, w)| (i + 1, w[1].s))
        .collect::<Vec<_>>()
        .into_iter()
}

/// The field expressions `t` tests against NULL or for truth.
fn tested<'a>(t: &[Tok<'a>]) -> Vec<Path<'a>> {
    (0..t.len())
        .filter_map(|i| path_at(t, i).map(|p| (i, p)))
        .filter(|(i, p)| {
            let next = at(t, p.end);
            let null = ["==", "!="].contains(&next) && at(t, p.end + 1) == "NULL";
            let ends = [")", "&&", "||", "?"].contains(&next);
            let prev = before(t, *i);
            let opens = prev == "!"
                || ["&&", "||"].contains(&prev)
                || (prev == "("
                    && ["if", "while", "&&", "||", "!", "("].contains(&before(t, i - 1)));
            null || (ends && opens) || (["==", "!="].contains(&prev) && before(t, i - 1) == "NULL")
        })
        .map(|(_, p)| p)
        .collect()
}

fn contains_any(name: &str, parts: &[&str]) -> bool {
    let l = name.to_ascii_lowercase();
    parts.iter().any(|p| l.contains(p))
}

/// Whether a function's name says it decides if two things are the same.
fn decides(name: &str) -> bool {
    contains_any(
        name,
        &[
            "match",
            "reus",
            "same",
            "equal",
            "differ",
            "compat",
            "identical",
            "compare",
        ],
    )
}

fn sets_up(name: &str) -> bool {
    contains_any(
        name,
        &[
            "setup", "init", "connect", "create", "populate", "new", "open", "load", "start",
            "begin", "build",
        ],
    )
}

/// Whether a function handles options: its name says so, or it switches
/// over eight constants or more.
fn handles_options(name: &str, body: &[Tok]) -> bool {
    contains_any(name, &["setopt", "set_opt", "option", "_set_"])
        || name.starts_with("set_")
        || name.ends_with("_cmd")
        || body
            .windows(3)
            .filter(|w| w[0].s == "case" && is_constant(w[1].s) && w[2].s == ":")
            .count()
            >= 8
}

/// What the target's own code says, gathered file by file and read once
/// [`Facts::settle`] has joined it.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// Fields declared a pointer, those a parser's result is stored in, and
    /// those some code tests against NULL.
    pointers: HashSet<String>,
    /// Names some declaration makes a value: a field of such a name may be
    /// one.
    values: HashSet<String>,
    parsed: HashSet<String>,
    null_tested: HashSet<String>,
    passed_to_sort: HashSet<String>,
    defined: HashSet<String>,
    /// Fields an option handler assigns, the constants it indexes a table
    /// by, and the fields assigned from a table at a constant.
    assigned: HashSet<String>,
    indexes: HashSet<String>,
    from_table: HashSet<(String, String)>,
    /// Members of the structs whose names say they hold settings.
    members: HashSet<String>,
    /// Per field, the files and functions that set something up with it.
    set_up_with: BTreeMap<String, BTreeSet<(String, String)>>,
    decided_on: HashSet<String>,
    /// The settings no deciding function reads.
    unread: BTreeSet<String>,
    /// Per struct, its members.
    structs: HashMap<String, BTreeSet<String>>,
    /// Per deciding function, the structs it is given, what it reads and
    /// which functions it calls.
    deciding: BTreeMap<String, Decision>,
    /// What each other function reads together: fields, and the constants
    /// a table of settings is indexed by.
    together: Vec<BTreeSet<String>>,
    /// Members some code tests.
    conditions: HashSet<String>,
    /// Names some enumeration has.
    enumerated: HashSet<String>,
    /// Members that hold another struct, or point to one.
    holders: HashSet<String>,
    /// Per deciding function, what it and its like leave out.
    left_out: BTreeMap<String, Vec<String>>,
}

/// A function that decides if two things are the same.
#[derive(Debug, Default, Clone)]
struct Decision {
    structs: BTreeSet<String>,
    reads: BTreeSet<String>,
    calls: BTreeSet<String>,
}

/// The fields a function reads, each the last of its expression, and the
/// constants it indexes a field by.
fn inputs(body: &[Tok]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = (0..body.len())
        .filter_map(|i| path_at(body, i))
        .filter(|p| at(body, p.end) != "=" && at(body, p.end) != "(")
        .map(|p| p.field.to_string())
        .collect();
    out.extend(
        body.windows(3)
            .filter(|w| w[0].s == "[" && is_constant(w[1].s) && w[2].s == "]")
            .map(|w| w[1].s.to_string()),
    );
    out
}

/// Whether a function's name says it makes the key an object is kept under.
fn makes_key(name: &str) -> bool {
    contains_any(name, &["key"])
        && contains_any(name, &["make", "build", "creat", "gen", "compos"])
        && contains_any(name, &["peer", "cache", "sess", "conn", "pool"])
}

/// Whether code at `path` is the target's tests, which are not read.
fn is_test(path: &str) -> bool {
    path.split('/')
        .any(|p| ["test", "tests", "fuzz"].contains(&p))
}

fn body_of<'t, 'a>(t: &'t [Tok<'a>], f: &Function) -> &'t [Tok<'a>] {
    let from = t.partition_point(|t| t.line < f.start);
    let to = t.partition_point(|t| t.line <= f.end);
    t.get(from..to).unwrap_or_default()
}

/// The arguments of the call whose `(` is at `open`.
fn arguments<'t, 'a>(t: &'t [Tok<'a>], open: usize) -> Vec<&'t [Tok<'a>]> {
    let end = past_bracket(t, open).saturating_sub(1).max(open + 1);
    let (mut out, mut from, mut depth) = (Vec::new(), open + 1, 0i32);
    for k in open + 1..end.min(t.len()) {
        match t[k].s {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "," if depth == 0 => {
                out.push(&t[from..k]);
                from = k + 1;
            }
            _ => {}
        }
    }
    out.push(t.get(from..end.min(t.len())).unwrap_or_default());
    out
}

/// The members of a struct whose name says it holds settings: the struct's
/// name, and each member with its line.
fn settings_structs<'a>(t: &[Tok<'a>]) -> Vec<(&'a str, Vec<(&'a str, usize)>)> {
    structs(t, |name| {
        contains_any(name, &["conf", "cfg", "option", "opts", "setting", "param"])
    })
}

/// The structs `t` defines whose name passes `of`, with their members.
fn structs<'a>(t: &[Tok<'a>], of: impl Fn(&str) -> bool) -> Vec<(&'a str, Vec<(&'a str, usize)>)> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        let name = at(t, i + 1);
        if at(t, i) != "struct" || at(t, i + 2) != "{" || !of(name) {
            continue;
        }
        let end = past_bracket(t, i + 2).saturating_sub(1);
        let mut members = Vec::new();
        for k in i + 3..end.min(t.len()) {
            if t[k].s != ";" {
                continue;
            }
            // The declared name: before an array's bracket or a bit
            // field's width, or inside a macro that declares it.
            let start = (i + 3..k)
                .rev()
                .find(|j| t[*j].s == ";")
                .map_or(i + 3, |j| j + 1);
            let decl = &t[start..k];
            let cut = decl
                .iter()
                .position(|t| ["[", ":"].contains(&t.s))
                .unwrap_or(decl.len());
            let name = match decl {
                [mac, open, name, close]
                    if is_constant(mac.s) && open.s == "(" && close.s == ")" =>
                {
                    Some(name)
                }
                _ => decl[..cut].last(),
            };
            if let Some(m) = name.filter(|m| is_word(m.s)) {
                members.push((m.s, m.line));
            }
        }
        out.push((name, members));
    }
    out
}

impl Facts {
    /// Take in one file of the target.
    pub fn learn(&mut self, path: &str, text: &str) {
        if is_test(path) {
            return;
        }
        let t = tokens(text);
        self.pointers.extend(
            t.windows(3)
                .filter(|w| w[0].s == "*" && is_word(w[1].s) && w[2].s == ";")
                .map(|w| w[1].s.to_string()),
        );
        self.values.extend(
            t.windows(3)
                .filter(|w| {
                    is_word(w[0].s)
                        && !["return", "goto", "struct", "else"].contains(&w[0].s)
                        && is_word(w[1].s)
                        && w[2].s == ";"
                })
                .map(|w| w[1].s.to_string()),
        );
        for (i, field) in fields(&t) {
            if at(&t, i + 1) != "=" {
                continue;
            }
            // `x->f = [(cast)] parse_something(`
            let mut k = i + 2;
            if at(&t, k) == "(" {
                k = past_bracket(&t, k);
            }
            if at(&t, k + 1) == "("
                && is_word(at(&t, k))
                && contains_any(
                    at(&t, k),
                    &[
                        "d2i",
                        "parse",
                        "decode",
                        "get_ext",
                        "get0_ext",
                        "unpack",
                        "deserial",
                        "from_der",
                        "from_asn1",
                        "from_text",
                        "from_str",
                    ],
                )
            {
                self.parsed.insert(field.to_string());
            }
            // `x->f = table[CONSTANT];`
            let end = (i + 2..t.len()).find(|k| t[*k].s == ";").unwrap_or(t.len());
            // or through a call that copies it.
            let end = if at(&t, end.saturating_sub(1)) == ")" {
                end - 1
            } else {
                end
            };
            if end >= 3
                && at(&t, end - 1) == "]"
                && at(&t, end - 3) == "["
                && is_constant(at(&t, end - 2))
            {
                self.from_table
                    .insert((field.to_string(), t[end - 2].s.to_string()));
            }
        }
        self.null_tested
            .extend(tested(&t).into_iter().map(|p| p.field.to_string()));
        for i in 0..t.len() {
            if at(&t, i + 1) == "("
                && is_word(t[i].s)
                && contains_any(
                    t[i].s,
                    &["sort", "bsearch", "lsearch", "lfind", "tsearch", "tfind"],
                )
            {
                for a in arguments(&t, i + 1) {
                    // A name alone, past a cast and an `&`.
                    let skip = if at(a, 0) == "(" {
                        past_bracket(a, 0)
                    } else {
                        0
                    };
                    let a = a.get(skip..).unwrap_or_default();
                    let a = if at(a, 0) == "&" { &a[1..] } else { a };
                    if let [name] = a
                        && is_word(name.s)
                        && !TYPE_WORDS.contains(&name.s)
                    {
                        self.passed_to_sort.insert(name.s.to_string());
                    }
                }
            }
        }
        for (_, members) in settings_structs(&t) {
            self.members
                .extend(members.into_iter().map(|(m, _)| m.to_string()));
        }
        for i in 0..t.len() {
            let open = i + if at(&t, i + 1) == "{" { 1 } else { 2 };
            if t[i].s == "enum" && at(&t, open) == "{" {
                let end = past_bracket(&t, open);
                self.enumerated.extend(
                    t[open..end]
                        .iter()
                        .filter(|t| is_constant(t.s))
                        .map(|t| t.s.to_string()),
                );
            }
            if t[i].s == "struct" && ["*", ";"].contains(&at(&t, i + 3)) {
                self.holders.insert(at(&t, i + 2).to_string());
            }
            if t[i].s == "struct" && at(&t, i + 2) == "*" {
                self.holders.insert(at(&t, i + 3).to_string());
            }
        }
        for (name, members) in structs(&t, |_| true) {
            self.structs
                .entry(name.to_string())
                .or_default()
                .extend(members.into_iter().map(|(m, _)| m.to_string()));
        }
        self.conditions.extend((0..t.len()).filter_map(|i| {
            let p = path_at(&t, i)?;
            (["==", "!="].contains(&at(&t, p.end)) || before(&t, i) == "!")
                .then(|| p.field.to_string())
        }));
        for f in functions(&mask(text)) {
            let body = body_of(&t, &f);
            if handles_options(&f.name, body) {
                self.assigned.extend(
                    fields(body)
                        .filter(|(i, _)| ["=", "|=", "&="].contains(&at(body, i + 1)))
                        .map(|(_, n)| n.to_string()),
                );
                self.indexes.extend(
                    body.windows(3)
                        .filter(|w| w[0].s == "[" && is_constant(w[1].s) && w[2].s == "]")
                        .map(|w| w[1].s.to_string()),
                );
            }
            if decides(&f.name) {
                let header = t.partition_point(|t| t.line < f.start)
                    ..t.partition_point(|t| t.line <= f.body);
                let d = self.deciding.entry(f.name.clone()).or_default();
                d.structs.extend(
                    t.get(header)
                        .unwrap_or_default()
                        .windows(3)
                        .filter(|w| w[0].s == "struct" && w[2].s == "*")
                        .map(|w| w[1].s.to_string()),
                );
                d.reads.extend(inputs(body));
                d.calls.extend(
                    body.windows(2)
                        .filter(|w| w[1].s == "(" && is_word(w[0].s) && w[0].s != f.name)
                        .map(|w| w[0].s.to_string()),
                );
            } else if !handles_options(&f.name, body) {
                let read = inputs(body);
                if read.len() > 1 {
                    self.together.push(read);
                }
            }
            if decides(&f.name) {
                self.decided_on
                    .extend(fields(body).map(|(_, n)| n.to_string()));
            } else if sets_up(&f.name) {
                for (_, n) in fields(body).filter(|(i, _)| at(body, i + 1) != "=") {
                    self.set_up_with
                        .entry(n.to_string())
                        .or_default()
                        .insert((path.to_string(), f.name.clone()));
                }
            }
            self.defined.insert(f.name);
        }
    }

    /// Join what the files said.
    pub fn settle(&mut self) {
        let via_table: HashSet<&String> = self
            .from_table
            .iter()
            .filter(|(_, c)| self.indexes.contains(c))
            .map(|(f, _)| f)
            .collect();
        let settings: BTreeSet<String> = self
            .members
            .iter()
            .filter(|m| self.assigned.contains(*m) || via_table.contains(m))
            .cloned()
            .collect();
        // Where no function that decides reads any setting, the target
        // reuses nothing by its settings.
        self.unread = if settings.iter().any(|s| self.decided_on.contains(s)) {
            settings
                .iter()
                .filter(|s| self.set_up_with.contains_key(*s) && !self.decided_on.contains(*s))
                .cloned()
                .collect()
        } else {
            BTreeSet::new()
        };
        self.decided_on.retain(|f| settings.contains(f));
        self.leave_out();
    }

    /// For each function that decides on a setting, and each that calls two
    /// of them, the inputs of its objects that none of them reads and that
    /// other code reads beside one it does compare.
    fn leave_out(&mut self) {
        let mut own: BTreeSet<String> = self
            .deciding
            .iter()
            .filter(|(_, d)| d.reads.iter().any(|r| self.decided_on.contains(r)))
            .map(|(n, _)| n.clone())
            .collect();
        let over: Vec<String> = self
            .deciding
            .iter()
            .filter(|(_, d)| d.calls.iter().filter(|c| own.contains(*c)).count() >= 2)
            .map(|(n, _)| n.clone())
            .collect();
        // What an umbrella function calls decides with it.
        let under: Vec<String> = over
            .iter()
            .flat_map(|o| &self.deciding[o].calls)
            .filter(|c| self.deciding.contains_key(*c))
            .cloned()
            .collect();
        own.extend(over.iter().cloned());
        own.extend(under);
        let read: BTreeSet<&String> = self.deciding.values().flat_map(|d| &d.reads).collect();
        // A setting under a constant, compared as the field it is copied to.
        let copied: HashMap<&String, &String> =
            self.from_table.iter().map(|(f, c)| (c, f)).collect();
        let compared =
            |i: &String| read.contains(i) || copied.get(i).is_some_and(|f| read.contains(f));
        let given: BTreeSet<&String> = own
            .iter()
            .flat_map(|o| &self.deciding[o].structs)
            .filter_map(|s| self.structs.get(s))
            .flatten()
            .collect();
        let input = |i: &String| {
            !compared(i)
                && !self.holders.contains(i)
                && ((self.indexes.contains(i) && self.enumerated.contains(i))
                    || (given.contains(i) && self.conditions.contains(i)))
        };
        // How many functions read each, so that one read everywhere relates
        // nothing.
        let mut count: HashMap<&String, usize> = HashMap::new();
        for i in self.together.iter().flatten() {
            *count.entry(i).or_default() += 1;
        }
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for o in &own {
            let d = &self.deciding[o];
            let mut reads: BTreeSet<&String> = d.reads.iter().collect();
            if over.contains(o) {
                reads.extend(
                    d.calls
                        .iter()
                        .filter_map(|c| self.deciding.get(c))
                        .flat_map(|d| &d.reads),
                );
            }
            let mut near: BTreeMap<&String, usize> = BTreeMap::new();
            for t in &self.together {
                let beside = t.iter().any(|i| {
                    (reads.contains(i) || copied.get(i).is_some_and(|f| reads.contains(f)))
                        && count.get(i).is_some_and(|n| *n <= 12)
                });
                if beside {
                    for i in t.iter().filter(|i| input(i)) {
                        *near.entry(i).or_default() += 1;
                    }
                }
            }
            let mut near: Vec<(&String, usize)> = near.into_iter().collect();
            // Those read mostly beside a compared one first.
            let share =
                |(i, n): &(&String, usize)| n * 1000 / count.get(*i).copied().unwrap_or(1).max(3);
            near.sort_by_key(|x| (std::cmp::Reverse(share(x)), x.0));
            out.insert(
                o.clone(),
                near.into_iter()
                    .take(MAX_LEFT_OUT)
                    .map(|(i, _)| i.clone())
                    .collect(),
            );
        }
        self.left_out = out;
        self.together.clear();
        self.deciding.clear();
        self.structs.clear();
        self.conditions.clear();
        self.enumerated.clear();
        self.holders.clear();
    }
}

/// The most inputs one deciding function's site names.
const MAX_LEFT_OUT: usize = 12;

/// One `if` of a chain: its line, its condition and what it runs.
struct Arm<'t, 'a> {
    line: usize,
    when: &'t [Tok<'a>],
    then: &'t [Tok<'a>],
}

/// The end of the statement at `i`, one past it.
fn past_statement(t: &[Tok], i: usize) -> usize {
    match at(t, i) {
        "{" => past_bracket(t, i),
        "if" | "while" | "for" | "switch" => {
            let end = past_statement(t, past_bracket(t, i + 1));
            if at(t, i) == "if" && at(t, end) == "else" {
                past_statement(t, end + 1)
            } else {
                end
            }
        }
        _ => {
            let mut k = i;
            while k < t.len() && t[k].s != ";" {
                k = if ["(", "{", "["].contains(&t[k].s) {
                    past_bracket(t, k)
                } else {
                    k + 1
                };
            }
            k + 1
        }
    }
}

/// Whether `t` compares two values.
fn compares(t: &[Tok]) -> bool {
    t.iter().enumerate().any(|(i, x)| {
        ["==", "!="].contains(&x.s)
            || (at(t, i + 1) == "("
                && contains_any(x.s, &["cmp", "equal", "match", "same", "differ"]))
    })
}

fn refuses(t: &[Tok]) -> bool {
    t.windows(2)
        .any(|w| w[0].s == "return" && ["FALSE", "false", "0", "NULL"].contains(&w[1].s))
}

/// Where a deciding function accepts, or goes on, without a comparison that
/// its other branches make: the line, and how.
fn skips(body: &[Tok]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let text = |t: &[Tok]| -> String {
        let s: Vec<&str> = t.iter().map(|t| t.s).collect();
        s.join(" ").chars().take(100).collect()
    };
    let mut i = 0;
    while i < body.len() {
        if body[i].s == "return"
            && ["TRUE", "true", "1"].contains(&at(body, i + 1))
            && body[i + 2..].iter().any(|t| t.s == "return")
        {
            out.push((
                body[i].line,
                "accepts here, before the comparisons after it".to_string(),
            ));
        }
        if body[i].s != "if" {
            i += 1;
            continue;
        }
        let mut arms: Vec<Arm> = Vec::new();
        let mut other = false;
        let mut k = i;
        while at(body, k) == "if" {
            let c = past_bracket(body, k + 1);
            let end = past_statement_alone(body, c);
            arms.push(Arm {
                line: body[k].line,
                when: body.get(k + 2..c.saturating_sub(1)).unwrap_or_default(),
                then: body.get(c..end.min(body.len())).unwrap_or_default(),
            });
            if at(body, end) != "else" {
                break;
            }
            k = end + 1;
            other = at(body, k) != "if";
        }
        let inner = |a: &Arm| compares(a.then) && refuses(a.then);
        if arms.iter().any(inner) {
            if let [a] = &arms[..] {
                // The condition is the comparison where the body ends by
                // refusing.
                let decides = compares(a.when)
                    && refuses(a.then.rsplitn(3, |t| t.s == ";").nth(1).map_or(&[], |t| t));
                if !other && !decides {
                    out.push((a.line, format!("compares only when {}", text(a.when))));
                }
            } else if let Some(a) = arms.iter().skip(1).find(|a| refuses(a.then)) {
                out.push((
                    a.line,
                    format!("makes other comparisons when {}", text(a.when)),
                ));
            }
        } else if let [a] = &arms[..]
            && refuses(a.then)
        {
            // `if (only_when && differs)`
            let parts = split_and(a.when);
            if let Some(w) = parts.iter().find(|p| !compares(p))
                && parts.iter().any(|p| compares(p))
            {
                out.push((a.line, format!("compares only when {}", text(w))));
            }
        }
        i += 1;
    }
    out
}

/// The end of the statement at `i`, an `else` after it left out.
fn past_statement_alone(t: &[Tok], i: usize) -> usize {
    if at(t, i) == "{" {
        past_bracket(t, i)
    } else {
        past_statement(t, i)
    }
}

/// `t` split at the `&&` outside brackets.
fn split_and<'t, 'a>(t: &'t [Tok<'a>]) -> Vec<&'t [Tok<'a>]> {
    let (mut out, mut start, mut depth) = (Vec::new(), 0, 0i32);
    for (k, x) in t.iter().enumerate() {
        match x.s {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "&&" if depth == 0 => {
                out.push(&t[start..k]);
                start = k + 1;
            }
            _ => {}
        }
    }
    out.push(&t[start..]);
    out
}

/// Where a value goes in the text around it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    Html,
    Attribute,
    UrlAttribute,
    Sql,
    Header,
    Url,
}

impl Place {
    fn words(self) -> &'static str {
        match self {
            Place::Html => "HTML text",
            Place::Attribute => "an HTML attribute",
            Place::UrlAttribute => "a URL in an HTML attribute",
            Place::Sql => "a query",
            Place::Header => "a header",
            Place::Url => "a URL",
        }
    }

    /// Whether `value`, compact, calls an encoder for the place.
    fn encoded_in(self, value: &str) -> bool {
        contains_any(
            value,
            match self {
                Place::Html => &["html", "xml"],
                Place::Attribute | Place::UrlAttribute => &["html", "xml", "attr"],
                Place::Sql => &["sql", "quote"],
                Place::Header => &["header", "token", "quote"],
                Place::Url => &["uri", "url", "escape_path", "percent"],
            },
        )
    }
}

/// The place a value after `before` in the literal `all` goes to.
fn place(before: &str, all: &str) -> Option<Place> {
    let low = before.to_ascii_lowercase();
    // The tag the text before is still inside, and its open attribute.
    if let Some(tag) = low.rfind('<').map(|i| from(&low, i))
        && from(tag, 1).starts_with(|c: char| c.is_ascii_alphabetic())
        && !tag.contains('>')
        && let Some((head, value)) = tag.rsplit_once('=')
        && let Some(quote) = value
            .trim_start()
            .chars()
            .next()
            .filter(|q| "\"'".contains(*q))
        && value.matches(quote).count() == 1
    {
        let url = ["href", "src", "action"]
            .iter()
            .any(|a| head.trim_end().ends_with(a));
        return Some(if url {
            Place::UrlAttribute
        } else {
            Place::Attribute
        });
    }
    let tag = all.match_indices('<').any(|(i, _)| {
        let t = from(all, i + 1);
        t.trim_start_matches('/')
            .starts_with(|c: char| c.is_ascii_alphabetic())
            && t.contains('>')
    });
    if tag {
        return Some(Place::Html);
    }
    let sql = all.trim_start().to_ascii_uppercase();
    if (sql.starts_with("SELECT ") && sql.contains(" FROM"))
        || sql.starts_with("INSERT INTO")
        || (sql.starts_with("UPDATE ") && sql.contains(" SET"))
        || sql.starts_with("DELETE FROM")
    {
        return Some(Place::Sql);
    }
    if all.contains("\r\n")
        && let Some((name, _)) = before.rsplit('\n').next().and_then(|l| l.split_once(':'))
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Some(Place::Header);
    }
    ["http://", "https://", "ftp://"]
        .iter()
        .filter_map(|s| before.rfind(s))
        .any(|i| !from(before, i).contains(char::is_whitespace))
        .then_some(Place::Url)
}

/// The text of the string literals in `arg`, when it starts with one.
fn literal(arg: &[Tok]) -> Option<String> {
    at(arg, 0).starts_with('"').then(|| {
        arg.iter()
            .filter(|t| t.s.starts_with('"'))
            .map(|t| {
                t.s.trim_matches('"')
                    .replace("\\\"", "\"")
                    .replace("\\r", "\r")
                    .replace("\\n", "\n")
            })
            .collect()
    })
}

/// The values a call writes and the text round them: `%s` values of a
/// format, or the arguments of a call that joins strings.
fn written<'t, 'a>(callee: &str, args: &[&'t [Tok<'a>]]) -> Vec<(Place, &'t [Tok<'a>])> {
    let mut out = Vec::new();
    if contains_any(callee, &["printf", "addf", "appendf", "strfmt"]) {
        let Some((k, format)) = args
            .iter()
            .enumerate()
            .find_map(|(k, a)| literal(a).map(|l| (k, l)))
        else {
            return out;
        };
        let mut arg = k;
        let mut next = 0;
        while let Some(i) = format
            .get(next..)
            .and_then(|f| f.find('%'))
            .map(|i| next + i)
        {
            let spec = from(&format, i + 1);
            let len = spec
                .find(|c: char| c == '%' || (c.is_ascii_alphabetic() && !"lhzjt".contains(c)))
                .unwrap_or(spec.len());
            let kind = from(spec, len.min(spec.len())).chars().next();
            next = i + 1 + len + kind.map_or(0, char::len_utf8);
            if kind == Some('%') {
                continue;
            }
            arg += 1 + upto(spec, len).matches('*').count();
            if kind == Some('s')
                && let Some(value) = args.get(arg)
                && let Some(p) = place(upto(&format, i), &format)
            {
                out.push((p, *value));
            }
        }
    } else if contains_any(callee, &["strcat", "concat", "rvputs"]) {
        let all: String = args.iter().filter_map(|a| literal(a)).collect();
        let mut before = String::new();
        for a in args {
            match literal(a) {
                Some(l) => before.push_str(&l),
                None if !before.is_empty() => {
                    if let Some(p) = place(&before, &all) {
                        out.push((p, *a));
                    }
                }
                None => {}
            }
        }
    }
    out
}

/// The usage sites of one C source, `path` being its name in the target.
pub fn sites(path: &str, text: &str, facts: &Facts) -> Vec<Site> {
    let t = tokens(text);
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut add = |line: usize, kind: SiteKind, what: String, function: Option<&str>| {
        out.push(Site::at(
            path,
            line,
            kind,
            what,
            function.map(str::to_string),
        ));
    };
    for f in functions(&mask(text)) {
        let body = body_of(&t, &f);
        // The line of the function's own name.
        let named = body
            .windows(2)
            .find(|w| w[0].s == f.name && w[1].s == "(")
            .map_or(f.start, |w| w[0].line);
        if facts.passed_to_sort.contains(&f.name) {
            add(named, SiteKind::Comparator, f.name.clone(), Some(&f.name));
        }
        // A function that decides on some setting: what it leaves out, and
        // where it compares less than its other branches do.
        if let Some(near) = facts.left_out.get(&f.name) {
            let mut missing: Vec<&str> = near.iter().map(String::as_str).collect();
            missing.extend(
                facts
                    .unread
                    .iter()
                    .filter(|s| {
                        facts
                            .set_up_with
                            .get(*s)
                            .is_some_and(|by| by.iter().any(|(file, _)| file == path))
                    })
                    .map(String::as_str)
                    .filter(|s| !near.iter().any(|n| n == s)),
            );
            if !missing.is_empty() {
                add(
                    named,
                    SiteKind::UncomparedSetting,
                    format!("{}, which does not read {}", f.name, missing.join(", ")),
                    Some(&f.name),
                );
            }
            for (line, how) in skips(body) {
                add(
                    line,
                    SiteKind::UncomparedSetting,
                    format!("{}, which {how}", f.name),
                    Some(&f.name),
                );
            }
        }
        if makes_key(&f.name) && inputs(body).len() >= 3 {
            add(
                named,
                SiteKind::UncomparedSetting,
                format!("{}, which makes the key an object is kept under", f.name),
                Some(&f.name),
            );
        }
        let checked: HashSet<String> = tested(body).into_iter().map(|p| p.text).collect();
        let mut seen = HashSet::new();
        for i in 0..body.len() {
            if let Some(p) = path_at(body, i)
                && facts.parsed.contains(p.field)
                && facts.pointers.contains(p.field)
                && !facts.values.contains(p.field)
                && facts.null_tested.contains(p.field)
                && !checked.contains(&p.text)
            {
                let (prev, next) = (before(body, i), at(body, p.end));
                let argument = ["(", ","].contains(&prev) && [",", ")"].contains(&next);
                let callee = (prev == "(").then(|| i.checked_sub(2).map_or("", |k| at(body, k)));
                // Releasing or measuring an unset field is no use of it.
                let harmless =
                    callee.is_some_and(|c| c == "sizeof" || contains_any(c, &["free", "assert"]));
                if ((argument && !harmless) || next == "->") && seen.insert(p.text.clone()) {
                    add(body[i].line, SiteKind::OptionalField, p.text, Some(&f.name));
                }
            }
            if at(body, i + 1) == "(" && is_word(body[i].s) {
                let bare: Vec<String> = written(body[i].s, &arguments(body, i + 1))
                    .into_iter()
                    .filter_map(|(p, value)| {
                        let v: String = value.iter().map(|t| t.s).collect();
                        // A string, a constant or a constant's macro.
                        let fixed = v.starts_with('"')
                            || v == "NULL"
                            || is_constant(at(value, 0))
                                && (value.len() == 1 || at(value, 1) == "(");
                        (!fixed && !v.is_empty() && !p.encoded_in(&v))
                            .then(|| format!("{v} in {}", p.words()))
                    })
                    .collect();
                if !bare.is_empty() {
                    add(
                        body[i].line,
                        SiteKind::OutputEncoding,
                        bare.join("; "),
                        Some(&f.name),
                    );
                }
            }
        }
    }
    for (name, members) in settings_structs(&t) {
        for (m, line) in members {
            if let Some(by) = facts
                .set_up_with
                .get(m)
                .filter(|_| facts.unread.contains(m))
            {
                let by: Vec<&str> = by.iter().take(3).map(|(_, f)| f.as_str()).collect();
                add(
                    line,
                    SiteKind::UncomparedSetting,
                    format!("{name}.{m}, read by {}", by.join(", ")),
                    None,
                );
            }
        }
    }
    out.retain(|s| lines.len() >= s.line);
    out.sort_by_key(|s| (s.line, s.kind));
    out.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
    out
}

/// The struct definition around `line` of `text`, first and last line.
pub fn struct_around(text: &str, line: usize) -> Option<(usize, usize)> {
    let t = tokens(text);
    (0..t.len())
        .filter(|i| t[*i].s == "struct" && at(&t, i + 2) == "{")
        .map(|i| {
            let end = past_bracket(&t, i + 2).saturating_sub(1);
            (t[i].line, t.get(end).map_or(t[i].line, |t| t.line))
        })
        .find(|(a, b)| (*a..=*b).contains(&line))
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
        let text = files.iter().find(|(p, _)| *p == of).unwrap().1;
        sites(of, text, &facts)
            .into_iter()
            .filter(|s| s.kind == kind)
            .map(|s| (s.line, s.callee))
            .collect()
    }

    #[test]
    fn a_field_a_parser_may_leave_unset_used_with_no_test() {
        let head = "struct rec {\n    NUM *number;\n    char *name;\n    int size;\n};\n";
        let set = "static int fill(REC *r)\n{\n    r->number = (NUM *)get_ext_d2i(r, 88, &i);\n    r->name = strdup(n);\n    if (r->number == NULL && i != -1)\n        return 0;\n    return 1;\n}\n";
        let use_ = "static int newer(REC *a, REC *b)\n{\n    if (b->number == NULL)\n        return 0;\n    num_free(a->number);\n    if (num_cmp(a->number, b->number) > 0)\n        return 1;\n    return a->number->type + str_cmp(a->name, b->name);\n}\n";
        assert_eq!(
            found(
                &[("rec.h", head), ("set.c", set), ("use.c", use_)],
                "use.c",
                SiteKind::OptionalField
            ),
            [(6, "a->number".to_string())]
        );
        // No code of the target tests the field: nothing says it is optional.
        let sure = set.replace("r->number == NULL && ", "");
        assert!(
            found(
                &[
                    ("rec.h", head),
                    ("set.c", &sure),
                    (
                        "use.c",
                        "static int f(REC *a)\n{\n    return g(a->number);\n}\n"
                    )
                ],
                "use.c",
                SiteKind::OptionalField
            )
            .is_empty()
        );
    }

    #[test]
    fn a_function_passed_to_a_sort_is_a_comparator() {
        let c = "static int\nby_seq(const void *a, const void *b)\n{\n    return 1;\n}\nstatic int other(void)\n{\n    qsort(v, n, sizeof(v[0]), by_seq);\n    list_sort(&l, (cmp_fn *)&by_name);\n    return 0;\n}\n";
        let d = "int by_name(const void *a, const void *b)\n{\n    return 0;\n}\n";
        let files = [("c.c", c), ("d.c", d)];
        assert_eq!(
            found(&files, "c.c", SiteKind::Comparator),
            [(2, "by_seq".to_string())]
        );
        assert_eq!(found(&files, "d.c", SiteKind::Comparator).len(), 1);
    }

    #[test]
    fn a_value_written_with_no_encoder_for_its_place() {
        let c = r#"static void list(req *r)
{
    s = psprintf(p, "%-5s <a href=\"%s\">%s</a> %d\n",
                 esc_html(p, a),
                 esc_uri(p, name),
                 esc_html(p, name), 3);
    s = psprintf(p, "<b>%.*s</b>", n, name);
    s = psprintf(p, "<b>%s</b>", VERSION);
    s = pstrcat(p, "<a href=\"", esc_html(p, u), "\">", title, "</a>", NULL);
    s = psprintf(p, "name is %s", name);
    s = psprintf(p, "SELECT a FROM t WHERE b='%s'", name);
    s = psprintf(p, "Location: %s\r\n", name);
}
"#;
        assert_eq!(
            found(&[("l.c", c)], "l.c", SiteKind::OutputEncoding),
            [
                (
                    3,
                    "esc_uri(p,name) in a URL in an HTML attribute".to_string()
                ),
                (7, "name in HTML text".to_string()),
                (9, "title in HTML text".to_string()),
                (11, "name in a query".to_string()),
                (12, "name in a header".to_string()),
            ]
        );
    }

    #[test]
    fn a_setting_no_deciding_function_reads() {
        let h = "struct tls_config {\n  char *ca;   /* roots */\n  char *key;\n  int unused[2];\n  BIT(strict);\n};\n";
        let opt = "int set_option(struct h *d, int o, char *v)\n{\n  d->c.ca = v;\n  d->c.strict = 1;\n  return put(&d->str[STR_KEY], v);\n}\nvoid finish(struct h *d)\n{\n  d->c.key = d->str[STR_KEY];\n}\n";
        let tls = "static int tls_setup(struct tls_config *c)\n{\n  use(c->ca);\n  use(c->key);\n  if(c->strict)\n    flag();\n  return 0;\n}\nstatic int\nsame_store(struct tls_config *a, struct tls_config *b)\n{\n  return !strcmp(a->ca, b->ca);\n}\n";
        let files = [("c.h", h), ("opt.c", opt), ("tls.c", tls)];
        let kind = SiteKind::UncomparedSetting;
        assert_eq!(
            found(&files, "c.h", kind),
            [
                (3, "tls_config.key, read by tls_setup".to_string()),
                (5, "tls_config.strict, read by tls_setup".to_string())
            ]
        );
        assert_eq!(
            found(&files, "tls.c", kind),
            [(
                10,
                "same_store, which does not read key, strict".to_string()
            )]
        );
        // Nothing decides by any setting.
        assert!(found(&files[..2], "c.h", kind).is_empty());
        assert_eq!(struct_around(h, 3), Some((1, 6)));
        assert_eq!(struct_around(opt, 3), None);
    }

    /// A function that decides on reuse names what code reads beside an
    /// input it compares, and each branch that compares less is a site; so
    /// is the function that makes a cache key.
    #[test]
    fn a_reuse_decision_names_what_it_and_its_branches_leave_out() {
        let header = "enum opt { S_DEV, S_ADDR, S_LAST };\n\
                      struct conf { int level; int mode; };\n\
                      struct link {\n  struct conf conf;\n  char *dev;\n  int a_state;\n  int b_state;\n};\n";
        let opts = "int set_option(struct all *s, int opt)\n{\n  s->set.level = 1;\n  s->set.mode = 2;\n  \
                    store(&s->str[S_DEV]);\n  store(&s->str[S_ADDR]);\n  return 0;\n}\n";
        let make = "int link_connect(struct all *s, struct link *l)\n{\n  l->dev = dup(s->str[S_DEV]);\n  \
                    bind(s->str[S_DEV], s->str[S_ADDR], s->set.level, s->set.mode);\n  return 0;\n}\n\
                    int link_login(struct link *l)\n{\n  if(l->a_state == 1 || l->b_state == 1)\n    return 1;\n  return 0;\n}\n";
        let decide = "static bool link_match(struct link *l, struct want *w)\n{\n  \
                      if(l->conf.level != w->conf.level || l->conf.mode != w->conf.mode)\n    return FALSE;\n  \
                      if(w->need_dev) {\n    if(cmp(l->dev, w->dev))\n      return FALSE;\n  }\n  \
                      if(w->tls && !same_tls(l, w))\n    return FALSE;\n  \
                      if(w->a) {\n    if(l->a_state != w->a_state)\n      return FALSE;\n  }\n  \
                      else if(l->a_state != 0)\n    return FALSE;\n  \
                      if(w->any)\n    return TRUE;\n  return l->port == w->port;\n}\n";
        let files = [
            ("a.h", header),
            ("opts.c", opts),
            ("make.c", make),
            ("decide.c", decide),
        ];
        let got = found(&files, "decide.c", SiteKind::UncomparedSetting);
        let at = |line: usize| {
            got.iter()
                .find(|(l, _)| *l == line)
                .map(|(_, w)| w.as_str())
        };
        let whole = at(1).expect("the function");
        assert!(
            whole.contains("b_state") && whole.contains("S_ADDR"),
            "{whole}"
        );
        assert!(
            !whole.contains("a_state") && !whole.contains("S_DEV"),
            "{whole}"
        );
        for (line, word) in [
            (5, "only when"),
            (9, "only when"),
            (15, "other"),
            (18, "accepts"),
        ] {
            assert!(
                at(line).is_some_and(|w| w.contains(word)),
                "{line}: {got:?}"
            );
        }
        // A straight comparison is no branch.
        assert!(at(3).is_none(), "{got:?}");

        let key = "int peer_key_make(struct peer *p, struct buf *b)\n{\n  \
                   add(b, p->host, p->port);\n  return add(b, p->level);\n}\n";
        let got = found(&[("k.c", key)], "k.c", SiteKind::UncomparedSetting);
        assert_eq!(got.len(), 1, "{got:?}");
    }
}
