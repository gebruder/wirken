//! Lifetime review: the sites in a run's scoped C files where an
//! object's lifetime is at stake, and in those and its PHP and JavaScript
//! files where a value's meaning is, each put to the model with the
//! documented expectation for that construct.
//!
//! The runner finds the sites itself, lexically, with no model involved:
//!
//! - a call through a function pointer (a callback or hook), which can
//!   re-enter the caller's module while the caller still holds pointers;
//! - a free or release;
//! - an insert into a cache, hash, table, list or other structure that
//!   outlives the call;
//! - a store of a pointer, or of a shallow copy of a container that
//!   holds pointers, into a field of an object, from storage that object
//!   does not own (another object, a pool passed in, the stack).
//!
//! Sites are grouped by enclosing function and handed to a walk the
//! runner writes, [`LIFETIME_WALK`], which runs like any other walk:
//! its findings are staged and go through the same gates. The
//! expectations are general class knowledge (CWE, CERT C, an
//! allocator's own lifetime rule) and name no project, product or line.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::lyrik_coverage::ScopedFile;

/// The walk the runner writes for a run whose scoped C files have
/// lifetime sites.
pub const LIFETIME_WALK: &str = "lifetime-review";

/// The most functions one batch of the lifetime review carries. Sites
/// are grouped by function and the groups taken in [`SiteKind`] order;
/// the first batch is in the walk's text and each further one is sent
/// in a later turn.
pub const MAX_GROUPS: usize = 24;

/// The most batches one run's lifetime review is sent. Groups past
/// them are recorded as not reviewed.
pub const MAX_BATCHES: usize = 8;

/// Lines of a function's code a group carries: the whole function when
/// it is this short, otherwise this many lines around its sites.
const EXCERPT_LINES: usize = 80;

/// What is at stake at a site, in the order a group is prioritised.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    /// A call through a function pointer.
    HeldAcrossCall,
    /// An insert into a structure that outlives the call.
    LongLivedInsert,
    /// A copy of another object's container stored into a holder, which
    /// may share that container's elements, or of a whole struct, which
    /// shares what its pointer members point to.
    SharedCopy,
    /// A pointer, or a shallow copy of a container of pointers, stored
    /// into a holder from storage the holder does not own.
    StoredReference,
    /// A free or release.
    Release,
    /// A call result tested for truth where the target treats the callee
    /// as returning a negative value on error.
    NegativeTruthTest,
    /// A length or size cast to a smaller or signed type.
    Narrowing,
    /// A C-string function on a field the target keeps a length beside.
    CStringOnLength,
    /// A switch mapping one set of constants to another, with a default or
    /// a shared arm.
    CodeMapping,
    /// A field a parser may leave unset, used with no test of it.
    OptionalField,
    /// A comparison function passed to a sort or a search.
    Comparator,
    /// A value written into markup, a URL, a header or a query with no
    /// encoder for that place.
    OutputEncoding,
    /// A setting used in making a connection, session or cached object that
    /// no function deciding on reuse reads.
    UncomparedSetting,
    /// A use, a handler or a test that leaves out what those beside it have:
    /// a check, an identifier, a member of an enumeration.
    MissingGuard,
    /// The result of a lookup that can return nothing, used or passed on
    /// without being refused.
    EmptyResult,
}

impl SiteKind {
    /// Whether the site is about an object's lifetime, not a value's
    /// meaning.
    fn lifetime(self) -> bool {
        match self {
            SiteKind::HeldAcrossCall
            | SiteKind::LongLivedInsert
            | SiteKind::SharedCopy
            | SiteKind::StoredReference
            | SiteKind::Release => true,
            SiteKind::NegativeTruthTest
            | SiteKind::Narrowing
            | SiteKind::CStringOnLength
            | SiteKind::CodeMapping
            | SiteKind::OptionalField
            | SiteKind::Comparator
            | SiteKind::OutputEncoding
            | SiteKind::UncomparedSetting
            | SiteKind::MissingGuard
            | SiteKind::EmptyResult => false,
        }
    }

    /// Whether the site is a function or a declaration as a whole, its line
    /// only the one that names it.
    fn whole(self) -> bool {
        matches!(
            self,
            SiteKind::Comparator | SiteKind::UncomparedSetting | SiteKind::MissingGuard
        )
    }

    /// Whether a finding of `class` answers the site's own question: a
    /// lifetime class at a lifetime site, any other at a value site.
    /// `memory_safety` names neither and answers both.
    pub fn answered_by(self, class: &str) -> bool {
        class == "memory_safety"
            || self.lifetime()
                == [
                    "free",
                    "dangling",
                    "expired",
                    "lifetime",
                    "leak",
                    "reentran",
                    "ownership",
                ]
                .iter()
                .any(|w| class.contains(w))
    }

    fn words(self) -> &'static str {
        match self {
            SiteKind::HeldAcrossCall => "call through a function pointer",
            SiteKind::LongLivedInsert => "insert into a longer-lived structure",
            SiteKind::SharedCopy => {
                "copy of another object's container or struct stored into a holder"
            }
            SiteKind::StoredReference => {
                "pointer stored into a holder from storage it does not own"
            }
            SiteKind::Release => "free or release",
            SiteKind::NegativeTruthTest => {
                "result tested for truth where the callee returns a negative value on error"
            }
            SiteKind::Narrowing => "length or size narrowed to a smaller or signed type",
            SiteKind::CStringOnLength => "C-string function on data kept with a length",
            SiteKind::CodeMapping => "mapping from one set of codes to another",
            SiteKind::OptionalField => "field a parser may leave unset, used with no test of it",
            SiteKind::Comparator => "comparison function passed to a sort or a search",
            SiteKind::OutputEncoding => "value written with no encoder for the place it goes to",
            SiteKind::UncomparedSetting => {
                "what an object was made with that the decision to reuse one leaves out"
            }
            SiteKind::MissingGuard => "check, identifier or case that the code beside it has",
            SiteKind::EmptyResult => "lookup that can return nothing, its result not refused",
        }
    }
}

/// One site.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Site {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    /// The function called at the site.
    pub callee: String,
    /// The enclosing function, when one was found.
    pub function: Option<String>,
    /// For a store: what is stored into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// For a store: the objects the stored value comes from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// For a copy of a container or of a struct: what is copied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shares: Option<String>,
    /// For a struct assigned whole: its type, which holds pointers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub struct_type: Option<String>,
    /// For a call through a function pointer: the call paths the runner
    /// found from the target's entry points, which the called code can
    /// call, to a release in the site's file.
    #[serde(skip)]
    pub paths: Vec<ReentryPath>,
    /// For a call through a function pointer: the entry point each listed
    /// path starts at.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reentry_paths: Vec<String>,
    /// Paths found past [`MAX_PATHS`], not listed. A site with any cannot
    /// be cleared by a guard.
    #[serde(skip_serializing_if = "is_zero")]
    pub reentry_paths_unlisted: usize,
}

impl Site {
    /// A site about a value: where, its kind, and what is at stake.
    pub(super) fn at(
        path: &str,
        line: usize,
        kind: SiteKind,
        what: String,
        function: Option<String>,
    ) -> Site {
        Site {
            file: path.to_string(),
            line,
            kind,
            callee: what,
            function,
            holder: None,
            sources: Vec::new(),
            shares: None,
            struct_type: None,
            paths: Vec::new(),
            reentry_paths: Vec::new(),
            reentry_paths_unlisted: 0,
        }
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// One call path from an entry point of the target to a release in a
/// callback site's file: the site, then the line in each function where
/// the path goes on, then the release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReentryPath {
    /// `P1`, `P2`, ... within the site.
    pub id: String,
    /// The entry point the called code re-enters by.
    pub entry: String,
    /// The function each hop after the site is in.
    pub functions: Vec<String>,
    /// The site, then one line per function on the path.
    pub hops: Vec<Cite>,
}

/// The sites of one function, with its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub file: String,
    pub function: Option<String>,
    pub sites: Vec<Site>,
    /// First line of `code`.
    pub first_line: usize,
    /// The code, one source line per line.
    pub code: Vec<String>,
}

/// `text` with comments, string and character literals blanked to
/// spaces, newlines kept, so a line's number and columns hold.
pub(super) fn mask(text: &str) -> String {
    #[derive(PartialEq)]
    enum S {
        Code,
        Line,
        Block,
        Str(char),
    }
    let mut out = String::with_capacity(text.len());
    let mut s = S::Code;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match s {
            S::Code => match c {
                '/' if chars.peek() == Some(&'/') => {
                    s = S::Line;
                    out.push(' ');
                }
                '/' if chars.peek() == Some(&'*') => {
                    s = S::Block;
                    out.push(' ');
                }
                '"' | '\'' => {
                    s = S::Str(c);
                    out.push(' ');
                }
                _ => out.push(c),
            },
            S::Line => {
                if c == '\n' {
                    s = S::Code;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            S::Block => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    out.push_str("  ");
                    s = S::Code;
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                }
            }
            S::Str(q) => {
                if c == '\\' {
                    out.push(' ');
                    if let Some(n) = chars.next() {
                        out.push(if n == '\n' { '\n' } else { ' ' });
                    }
                } else if c == q {
                    s = S::Code;
                    out.push(' ');
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                }
            }
        }
    }
    out
}

/// A function definition: its name, the first line of its header, the
/// line of its opening brace and its last line, 1-based.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Function {
    pub(super) name: String,
    pub(super) start: usize,
    pub(super) body: usize,
    pub(super) end: usize,
}

/// Each function definition in masked text. A definition is a `{` at
/// depth zero whose header ends in `)`. Preprocessor lines are not part
/// of any header. Braces count in one branch of each conditional only,
/// the first (or the `#else` of an `#if 0`): two branches that each open
/// a brace, as `#ifdef A` `else {` `#else` `else if(b) {` `#endif` does,
/// would otherwise leave the depth one too high for the rest of the file.
pub(super) fn functions(masked: &str) -> Vec<Function> {
    /// One open conditional: the depth at its `#if`, the depth its live
    /// branch ended at, and whether the branch being read is live.
    struct Cond {
        depth_at_if: usize,
        live_end: Option<usize>,
        live: bool,
        had_live: bool,
    }
    let mut conds: Vec<Cond> = Vec::new();
    let mut continued = false;
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut header = String::new();
    let mut header_start: Option<usize> = None;
    let mut current: Option<(String, usize, usize)> = None;
    for (idx, text) in masked.split('\n').enumerate() {
        let line = idx + 1;
        let trimmed = text.trim_start();
        // A directive, and the lines a trailing backslash continues it on.
        if continued || trimmed.starts_with('#') {
            if !continued {
                let word: String = trimmed
                    .trim_start_matches('#')
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                let rest = trimmed
                    .trim_start_matches('#')
                    .trim_start()
                    .get(word.len()..)
                    .unwrap_or_default()
                    .trim();
                match word.as_str() {
                    "if" | "ifdef" | "ifndef" => {
                        let dead = word == "if"
                            && matches!(
                                rest.trim_start_matches('(').trim_end_matches(')').trim(),
                                "0"
                            );
                        conds.push(Cond {
                            depth_at_if: depth,
                            live_end: None,
                            live: !dead,
                            had_live: !dead,
                        });
                    }
                    "elif" | "else" => {
                        if let Some(c) = conds.last_mut() {
                            if c.live {
                                c.live_end = Some(depth);
                            }
                            depth = c.depth_at_if;
                            // The first branch that is not dead code is the
                            // one whose braces count.
                            c.live = !c.had_live;
                            c.had_live = true;
                        }
                    }
                    "endif" => {
                        if let Some(mut c) = conds.pop() {
                            if c.live {
                                c.live_end = Some(depth);
                            }
                            depth = c.live_end.unwrap_or(c.depth_at_if);
                        }
                    }
                    _ => {}
                }
            }
            continued = text.trim_end().ends_with('\\');
            if depth == 0 {
                header.push(' ');
            }
            continue;
        }
        if conds.iter().any(|c| !c.live) {
            continue;
        }
        for c in text.chars() {
            match c {
                '{' => {
                    if depth == 0 {
                        let h = header.trim_end();
                        if ends_in_parameters(h) {
                            if let Some(name) = header_name(h).filter(|n| !is_control(n)) {
                                current = Some((name, header_start.unwrap_or(line), line));
                            }
                        } else if is_container(h) {
                            // A class, interface, trait or namespace body,
                            // or an extern block: the functions in it are
                            // found as at the top.
                            header.clear();
                            header_start = None;
                            continue;
                        }
                    }
                    depth += 1;
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        if let Some((name, start, body)) = current.take() {
                            out.push(Function {
                                name,
                                start,
                                body,
                                end: line,
                            });
                        }
                        header.clear();
                        header_start = None;
                    }
                }
                ';' if depth == 0 => {
                    header.clear();
                    header_start = None;
                }
                _ if depth == 0 => {
                    if !c.is_whitespace() && header_start.is_none() {
                        header_start = Some(line);
                    }
                    header.push(c);
                }
                _ => {}
            }
        }
        if depth == 0 {
            header.push(' ');
        }
    }
    out
}

/// Whether a header ends in its parameter list: `)`, or `)` and a
/// declared return type (`): int`, `): ?Foo`).
fn ends_in_parameters(h: &str) -> bool {
    let Some(close) = h.rfind(')') else {
        return false;
    };
    let rest = h.get(close + 1..).unwrap_or_default().trim();
    rest.is_empty()
        || rest.strip_prefix(':').is_some_and(|t| {
            !t.trim().is_empty()
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || " _?|\\<>,.".contains(c))
        })
}

/// A header that opens a body of definitions, not code.
fn is_container(h: &str) -> bool {
    h.trim_start().starts_with("extern")
        || h.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| matches!(w, "class" | "interface" | "trait" | "namespace"))
}

/// A block a control statement opens, or an anonymous function, which is
/// not a definition.
fn is_control(name: &str) -> bool {
    matches!(
        name,
        "if" | "elseif" | "for" | "foreach" | "while" | "switch" | "catch" | "function" | "do"
    )
}

/// The function name in a definition header: the identifier before the
/// header's first `(`.
fn header_name(header: &str) -> Option<String> {
    // Attribute groups (`__attribute__((always_inline))`) ahead of the
    // name are not the parameter list.
    let mut h = header.to_string();
    while let Some(at) = h.find("__attribute__") {
        let rest = h.get(at..).unwrap_or_default();
        let Some(open) = rest.find('(') else {
            break;
        };
        let mut depth = 0;
        let mut close = None;
        for (i, c) in rest.char_indices().skip(open) {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            break;
        };
        h = format!(
            "{}{}",
            h.get(..at).unwrap_or_default(),
            " ".repeat(close + 1) + rest.get(close + 1..).unwrap_or_default()
        );
    }
    let header = h.as_str();
    let before = header.get(..header.find('(')?)?;
    let name: String = before
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let keyword = ["if", "for", "while", "switch", "return", "sizeof"];
    (!name.is_empty()
        && !keyword.contains(&name.as_str())
        && !name.starts_with(|c: char| c.is_ascii_digit()))
    .then_some(name)
}

/// Each call on a masked line: the callee, whether it is called through
/// `->` or `.`, and the text before the callee.
pub(super) fn calls(line: &str) -> Vec<(String, bool, String)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut j = i;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' {
                let before = line.get(..start).unwrap_or_default().trim_end();
                let member = before.ends_with("->") || before.ends_with('.');
                out.push((
                    line.get(start..i).unwrap_or_default().to_string(),
                    member,
                    line.get(..start).unwrap_or_default().to_string(),
                ));
            }
        } else {
            i += 1;
        }
    }
    out
}

fn ends_with_any(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| name.ends_with(s))
}

/// What `callee`, called as given on a line, puts at stake, if
/// anything.
fn classify(callee: &str, member: bool) -> Option<SiteKind> {
    let n = callee.to_ascii_lowercase();
    if member
        && (ends_with_any(
            &n,
            &["cb", "callback", "func", "fn", "hook", "handler", "notify"],
        ) || n.contains("callback"))
    {
        return Some(SiteKind::HeldAcrossCall);
    }
    let structure = [
        "cache", "hash", "table", "map", "list", "tree", "store", "registry",
    ];
    let insert = [
        "insert", "add", "set", "put", "push", "append", "store", "register",
    ];
    let parts: Vec<&str> = n.split('_').collect();
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1];
        let has_structure = parts[..parts.len() - 1]
            .iter()
            .any(|p| structure.iter().any(|s| p.contains(s)));
        if has_structure && insert.contains(&last) {
            return Some(SiteKind::LongLivedInsert);
        }
    }
    if !member
        && (n == "free"
            || ends_with_any(
                &n,
                &[
                    "free", "_destroy", "_release", "_done", "_unref", "_dtor", "_delete", "_kill",
                ],
            ))
    {
        return Some(SiteKind::Release);
    }
    None
}

/// Names declared in C text, by what the declaration makes them.
#[derive(Debug, Default, Clone)]
pub struct Decls {
    /// Declared as a pointer, a function pointer or an array.
    pointers: HashSet<String>,
    /// Declared as an array.
    arrays: HashSet<String>,
    /// Declared as neither: a scalar, a struct or a union object.
    others: HashSet<String>,
    /// For a pointer: the types it is declared to point to.
    types: HashMap<String, HashSet<String>>,
    /// The declared types of each name, each with whether the name is a
    /// pointer to it. A type is written `struct <tag>` or as its typedef.
    typed: HashMap<String, HashSet<(bool, String)>>,
    structs: Structs,
    /// The same over every header of the target.
    wide: Option<std::sync::Arc<Wide>>,
}

/// The struct definitions of some code.
#[derive(Debug, Clone, Default)]
struct Structs {
    /// Per type: whether its definition has a member that points to data
    /// (every definition of it, where a build option picks one), and the types of its members that are structs or scalars.
    defs: HashMap<String, (bool, HashSet<String>)>,
    /// A typedef of a tagged struct, and that struct.
    aliases: HashMap<String, String>,
}

impl Structs {
    fn define(&mut self, t: &str, points: bool, inner: impl IntoIterator<Item = String>) {
        let e = self
            .defs
            .entry(t.to_string())
            .or_insert_with(|| (points, HashSet::new()));
        e.0 &= points;
        e.1.extend(inner);
    }

    fn extend(&mut self, other: &Structs) {
        for (k, (points, inner)) in &other.defs {
            self.define(k, *points, inner.iter().cloned());
        }
        for (k, v) in &other.aliases {
            self.aliases.insert(k.clone(), v.clone());
        }
    }
}

/// The struct a type names, through a typedef of one.
fn real_type<'a>(scopes: &[&'a Structs], t: &'a str) -> &'a str {
    scopes
        .iter()
        .find_map(|s| s.aliases.get(t))
        .map_or(t, String::as_str)
}

/// Whether a struct of type `t` has a member that points to data, its own
/// or one of a struct it holds.
fn holds_pointers(scopes: &[&Structs], t: &str, seen: &mut HashSet<String>) -> bool {
    let t = real_type(scopes, t);
    seen.insert(t.to_string())
        && scopes
            .iter()
            .find_map(|s| s.defs.get(t))
            .is_some_and(|(points, inner)| {
                *points || inner.iter().any(|i| holds_pointers(scopes, i, seen))
            })
}

/// What every header of a target declares, for a struct copy whose types
/// the file's own includes do not show.
#[derive(Debug, Default)]
struct Wide {
    typed: HashMap<String, HashSet<(bool, String)>>,
    structs: Structs,
}

impl Decls {
    fn extend(&mut self, other: &Decls) {
        self.pointers.extend(other.pointers.iter().cloned());
        self.arrays.extend(other.arrays.iter().cloned());
        self.others.extend(other.others.iter().cloned());
        for (k, v) in &other.types {
            self.types
                .entry(k.clone())
                .or_default()
                .extend(v.iter().cloned());
        }
        for (k, v) in &other.typed {
            self.typed
                .entry(k.clone())
                .or_default()
                .extend(v.iter().cloned());
        }
        self.structs.extend(&other.structs);
        if self.wide.is_none() {
            self.wide = other.wide.clone();
        }
    }

    /// The struct type copied whole when the object `rhs` names is assigned
    /// to a field `leaf` that is not a pointer: a type both are declared
    /// with, that holds pointers. `own` is what the function declares: a
    /// name of its own has the type it gives, and only then are the headers
    /// the file does not include read for the field's.
    fn struct_copy(&self, own: &Decls, leaf: &str, rhs: &str) -> Option<String> {
        let p = path_of(strip_casts(rhs))?;
        let local = own.typed.get(&p.leaf).filter(|_| p.members == 0);
        let from = match local {
            Some(t) => t,
            None => self.typed.get(&p.leaf)?,
        };
        let wide = self.wide.as_deref().filter(|_| local.is_some());
        let scopes: Vec<&Structs> = std::iter::once(&self.structs)
            .chain(wide.map(|w| &w.structs))
            .collect();
        let from: HashSet<&str> = from
            .iter()
            .filter(|(pointer, _)| *pointer == p.deref)
            .map(|(_, t)| real_type(&scopes, t))
            .collect();
        self.typed
            .get(leaf)
            .into_iter()
            .chain(wide.and_then(|w| w.typed.get(leaf)))
            .flatten()
            .filter(|(pointer, _)| !pointer)
            .map(|(_, t)| real_type(&scopes, t))
            .filter(|t| from.contains(t) && holds_pointers(&scopes, t, &mut HashSet::new()))
            .min()
            .map(str::to_string)
    }

    /// Whether `a` and `b` are declared to point to a common type that
    /// is not a scalar: a struct, a union or a typedef of one, such as a
    /// container.
    fn same_pointee(&self, a: &str, b: &str) -> bool {
        match (self.types.get(a), self.types.get(b)) {
            (Some(x), Some(y)) => x.intersection(y).any(|t| !is_scalar_type(t)),
            _ => false,
        }
    }
}

/// A type a pointer to which is a string or raw memory, not a container.
fn is_scalar_type(t: &str) -> bool {
    const SCALAR: &[&str] = &[
        "char", "wchar_t", "void", "int", "short", "long", "float", "double", "bool", "_Bool",
        "unsigned", "signed",
    ];
    let digits = t
        .strip_suffix("_t")
        .map(|b| b.trim_start_matches('u').trim_start_matches("int"))
        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()));
    SCALAR.contains(&t) || digits || t.ends_with("size_t") || t.ends_with("off_t")
}

/// Words in a declaration that qualify a type and are not its name.
const QUALIFIERS: &[&str] = &[
    "const", "volatile", "restrict", "struct", "union", "enum", "static", "extern", "register",
    "inline", "unsigned", "signed",
];

/// Words that start a statement and never a declaration.
const NOT_A_TYPE: &[&str] = &[
    "return", "goto", "case", "break", "continue", "else", "do", "if", "while", "for", "switch",
    "sizeof", "default",
];

#[derive(Debug, PartialEq)]
enum Tok {
    Ident(String),
    Star,
    Index,
    Other,
}

/// `text` as declaration tokens: identifiers, `*`, a bracketed index
/// (skipped whole) and anything else.
fn decl_tokens(text: &str) -> Vec<Tok> {
    let b: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(b[start..i].iter().collect()));
            continue;
        }
        match c {
            '*' => out.push(Tok::Star),
            '[' => {
                let mut depth = 0;
                while i < b.len() {
                    match b[i] {
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                out.push(Tok::Index);
            }
            c if c.is_whitespace() => {}
            _ => out.push(Tok::Other),
        }
        i += 1;
    }
    out
}

/// `text` split at `sep` where no bracket or parenthesis is open.
fn split_top(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push(text.get(start..i).unwrap_or_default());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(text.get(start..).unwrap_or_default());
    out
}

/// The position of the first assignment `=` in `text` where no bracket
/// or parenthesis is open: not part of `==`, `!=`, `<=`, `>=` or a
/// compound assignment.
fn assignment_at(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut depth = 0i32;
    for i in 0..b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { b' ' };
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                if next != b'=' && !b"=!<>+-*/%&|^".contains(&prev) {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether `text` reads as a declaration: a type and a name, nothing
/// but identifiers, `*` and indexes.
fn is_declaration(text: &str) -> bool {
    let toks = decl_tokens(text);
    let idents = toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count();
    idents >= 2
        && !toks.contains(&Tok::Other)
        && !matches!(toks.first(), Some(Tok::Ident(w)) if NOT_A_TYPE.contains(&w.as_str()))
}

/// Record the names one declaration-shaped piece of text declares.
fn declare(text: &str, d: &mut Decls) {
    let head = match assignment_at(text) {
        Some(i) => text.get(..i).unwrap_or_default(),
        None => text,
    };
    if head.contains('(') {
        // A function pointer, `type (*name)(...)`.
        let compact: String = head.chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(at) = compact.find("(*") {
            let name: String = compact
                .get(at + 2..)
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                d.pointers.insert(name);
            }
        }
        return;
    }
    let parts = split_top(head, ',');
    let Some(first) = parts.first() else {
        return;
    };
    if !is_declaration(first) {
        return;
    }
    // The base type of a declaration: its last word before the name
    // that is not a qualifier.
    let base_of = |toks: &[Tok]| -> Option<String> {
        let at = toks.iter().rposition(|t| matches!(t, Tok::Ident(_)))?;
        toks[..at].iter().rev().find_map(|t| match t {
            Tok::Ident(w) if !QUALIFIERS.contains(&w.as_str()) => Some(w.clone()),
            _ => None,
        })
    };
    let first_toks = decl_tokens(first);
    let tagged = first_toks.contains(&Tok::Ident("struct".to_string()));
    let one = |toks: &[Tok], base: Option<&String>, d: &mut Decls| {
        let Some(at) = toks.iter().rposition(|t| matches!(t, Tok::Ident(_))) else {
            return;
        };
        let Tok::Ident(name) = &toks[at] else {
            return;
        };
        let star = toks[..at].contains(&Tok::Star);
        let array = toks[at + 1..].contains(&Tok::Index);
        if let (Some(b), false) = (base, array) {
            let t = if tagged {
                format!("struct {b}")
            } else {
                b.clone()
            };
            d.typed.entry(name.clone()).or_default().insert((star, t));
        }
        if array {
            d.arrays.insert(name.clone());
        }
        if star || array {
            d.pointers.insert(name.clone());
            if let Some(b) = base {
                d.types.entry(name.clone()).or_default().insert(b.clone());
            }
        } else {
            d.others.insert(name.clone());
        }
    };
    let base = base_of(&first_toks);
    one(&first_toks, base.as_ref(), d);
    for p in parts.iter().skip(1) {
        let toks = decl_tokens(p);
        if toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count() == 1
            && !toks.contains(&Tok::Other)
        {
            one(&toks, base.as_ref(), d);
        }
    }
}

/// The pieces of masked text between `;`, `{` and `}`, each with the
/// 1-based line of every character, `first_line` being the line `text`
/// starts on. A `;` inside parentheses (a `for` header) does not end a
/// piece.
fn pieces(text: &str, first_line: usize) -> Vec<(String, Vec<usize>)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lines = Vec::new();
    let mut line = first_line;
    let mut depth = 0i32;
    for c in text.chars() {
        let ends = match c {
            '(' => {
                depth += 1;
                false
            }
            ')' => {
                depth -= 1;
                false
            }
            ';' => depth <= 0,
            '{' | '}' => {
                depth = 0;
                true
            }
            _ => false,
        };
        if ends {
            out.push((std::mem::take(&mut cur), std::mem::take(&mut lines)));
        } else {
            cur.push(c);
            lines.push(line);
        }
        if c == '\n' {
            line += 1;
        }
    }
    out.push((cur, lines));
    out
}

/// The struct definitions in `code`, masked and with no preprocessor line,
/// under their tag, or the name a `typedef` gives one with no tag.
fn struct_definitions(code: &str) -> Structs {
    let mut out = Structs::default();
    let b = code.as_bytes();
    let word = |i: usize| {
        b.get(i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
    };
    for (at, _) in code.match_indices("struct") {
        if (at > 0 && word(at - 1)) || word(at + 6) {
            continue;
        }
        let rest = code.get(at + 6..).unwrap_or_default();
        let Some(open) = rest.find(['{', ';', '(', ')', '=', ',', '*']) else {
            continue;
        };
        let typedef = code
            .get(..at)
            .unwrap_or_default()
            .trim_end()
            .ends_with("typedef");
        let head: Vec<String> = decl_tokens(rest.get(..open).unwrap_or_default())
            .into_iter()
            .filter_map(|t| match t {
                Tok::Ident(n) => Some(n),
                _ => None,
            })
            .collect();
        if rest.as_bytes()[open] != b'{' {
            // `typedef struct tag name;`
            if let (true, b';', [tag, name]) = (typedef, rest.as_bytes()[open], head.as_slice()) {
                out.aliases.insert(name.clone(), format!("struct {tag}"));
            }
            continue;
        }
        let mut depth = 0i32;
        let Some(close) = rest.bytes().enumerate().skip(open).find_map(|(i, c)| {
            depth += match c {
                b'{' => 1,
                b'}' => -1,
                _ => 0,
            };
            (depth == 0).then_some(i)
        }) else {
            continue;
        };
        let mut members = Decls::default();
        let mut points = false;
        for (piece, _) in pieces(rest.get(open + 1..close).unwrap_or_default(), 1) {
            // A function pointer names code, not data that can be freed.
            if !piece.contains('(') {
                points |= piece.contains('*');
                declare(&piece, &mut members);
            }
        }
        let tag = head.last().map(|t| format!("struct {t}"));
        let mut names = Vec::new();
        if typedef {
            let tail = rest.get(close + 1..).unwrap_or_default();
            let tail = tail.get(..tail.find(';').unwrap_or(0)).unwrap_or_default();
            for part in split_top(tail, ',') {
                if let [Tok::Ident(n)] = decl_tokens(part).as_slice() {
                    names.push(n.clone());
                }
            }
        }
        if let Some(tag) = &tag {
            for n in &names {
                out.aliases.insert(n.clone(), tag.clone());
            }
        }
        for n in tag.map_or(names, |t| vec![t]) {
            out.define(
                &n,
                points,
                members
                    .typed
                    .values()
                    .flatten()
                    .filter(|(ptr, _)| !ptr)
                    .map(|(_, t)| t.clone()),
            );
        }
    }
    out
}

/// Every declaration in masked text, function parameters included.
fn declarations(masked: &str) -> Decls {
    let code = blank_preprocessor(masked);
    let mut d = Decls {
        structs: struct_definitions(&code),
        ..Decls::default()
    };
    for (piece, _) in pieces(&code, 1) {
        if piece.contains('(') && !piece.contains("(*") {
            // A function header or prototype: its parameters.
            if let Some(open) = piece.find('(')
                && let Some(close) = piece.rfind(')')
                && close > open
            {
                for p in split_top(piece.get(open + 1..close).unwrap_or_default(), ',') {
                    declare(p, &mut d);
                }
            }
            continue;
        }
        declare(&piece, &mut d);
    }
    d
}

/// Masked text with every preprocessor line blanked.
fn blank_preprocessor(masked: &str) -> String {
    masked
        .lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                " ".repeat(l.len())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// An lvalue or rvalue path: `root`, `root->a.b[i]`, `*root`.
#[derive(Debug)]
struct PathExpr {
    root: String,
    deref: bool,
    members: usize,
    indexed: bool,
    leaf: String,
}

/// `s` as a path, when the whole of it is one.
fn path_of(s: &str) -> Option<PathExpr> {
    let s: String = {
        let mut out = String::new();
        let mut depth = 0;
        for c in s.chars() {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            if depth > 0 || !c.is_whitespace() {
                out.push(c);
            }
        }
        out
    };
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut deref = false;
    while i < b.len() && b[i] == '*' {
        deref = true;
        i += 1;
    }
    let ident = |i: &mut usize| -> Option<String> {
        let start = *i;
        if *i < b.len() && (b[*i].is_ascii_alphabetic() || b[*i] == '_') {
            while *i < b.len() && (b[*i].is_ascii_alphanumeric() || b[*i] == '_') {
                *i += 1;
            }
            Some(b[start..*i].iter().collect())
        } else {
            None
        }
    };
    let root = ident(&mut i)?;
    let mut leaf = root.clone();
    let mut members = 0;
    let mut indexed = false;
    while i < b.len() {
        if b[i] == '.' || (b[i] == '-' && b.get(i + 1) == Some(&'>')) {
            i += if b[i] == '.' { 1 } else { 2 };
            leaf = ident(&mut i)?;
            members += 1;
        } else if b[i] == '[' {
            let mut depth = 0;
            while i < b.len() {
                match b[i] {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if i >= b.len() {
                return None;
            }
            i += 1;
            indexed = true;
        } else {
            return None;
        }
    }
    Some(PathExpr {
        root,
        deref,
        members,
        indexed,
        leaf,
    })
}

/// The path that ends the left-hand side `lhs` of an assignment, past
/// any `if (...)` or `else` ahead of it.
fn lvalue(lhs: &str) -> Option<(PathExpr, String)> {
    let b: Vec<char> = lhs.chars().collect();
    let mut start = b.len();
    let mut depth = 0;
    while start > 0 {
        let c = b[start - 1];
        match c {
            ']' => depth += 1,
            '[' => depth -= 1,
            _ if depth > 0 => {}
            c if c.is_ascii_alphanumeric() || "_.>-* \t\n".contains(c) => {}
            _ => break,
        }
        start -= 1;
    }
    let tail: String = b[start..].iter().collect();
    // Join `a -> b` and `a . b`, then take the last word.
    let mut joined = tail.clone();
    for op in ["->", "."] {
        while joined.contains(&format!(" {op}")) || joined.contains(&format!("{op} ")) {
            joined = joined
                .replace(&format!(" {op}"), op)
                .replace(&format!("{op} "), op);
        }
    }
    let word = joined.split_whitespace().last()?.to_string();
    path_of(&word).map(|p| (p, word))
}

/// `s` with leading casts, `(type *)`, removed.
fn strip_casts(s: &str) -> &str {
    let mut s = s.trim();
    while s.starts_with('(') {
        let mut depth = 0;
        let mut close = None;
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            break;
        };
        let inner = s.get(1..close).unwrap_or_default();
        let rest = s.get(close + 1..).unwrap_or_default().trim();
        let toks = decl_tokens(inner);
        let idents = toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count();
        let cast = !rest.is_empty()
            && !toks.contains(&Tok::Other)
            && !toks.contains(&Tok::Index)
            && idents >= 1
            && (toks.contains(&Tok::Star) || idents >= 2);
        if !cast {
            break;
        }
        s = rest;
    }
    s
}

/// A constant by convention: `NULL`, `TRUE`, a macro in capitals.
fn is_constant(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A type that is a pool or an arena, by its declared name: `apr_pool_t`,
/// `pool`, `struct arena`.
fn is_pool_type(t: &str) -> bool {
    let t = t.to_ascii_lowercase();
    t.contains("pool") || t.contains("arena")
}

/// An allocator whose result lives as long as a pool or arena passed
/// in, by its name. A call given an argument the target's declarations
/// make a pointer to a pool type is one too, whatever its name (see
/// [`rhs_sources`]). The store rule reads a store from one as a pointer
/// whatever the declarations say.
fn pool_alloc(callee: &str) -> bool {
    let n = callee.to_ascii_lowercase();
    [
        "palloc", "pcalloc", "pstrdup", "pstrndup", "pmemdup", "psprintf", "pstrcat",
    ]
    .iter()
    .any(|w| n.contains(w))
        || ((n.contains("arena") || n.contains("pool")) && n.contains("alloc"))
}

/// What one right-hand side stores.
struct Stored {
    /// The value is a pointer by its own shape.
    pointer: bool,
    /// The roots of the objects it comes from.
    sources: Vec<String>,
    /// The callee, for a call.
    callee: Option<String>,
    /// For a call, each argument that is a field of an object: its root,
    /// the field and its text.
    fields: Vec<(String, String, String)>,
}

/// What one right-hand side stores, when it is an address, a path or a
/// call.
fn rhs_sources(rhs: &str, known: &Decls) -> Option<Stored> {
    let rhs = strip_casts(rhs);
    if let Some(rest) = rhs.strip_prefix('&') {
        let p = path_of(strip_casts(rest))?;
        return Some(Stored {
            pointer: true,
            sources: vec![p.root],
            callee: None,
            fields: Vec::new(),
        });
    }
    if let Some(p) = path_of(rhs) {
        return Some(Stored {
            pointer: known.pointers.contains(&p.leaf),
            sources: vec![p.root],
            callee: None,
            fields: Vec::new(),
        });
    }
    // A call, `callee(args)`, with nothing after it.
    let open = rhs.find('(')?;
    if !rhs.ends_with(')') {
        return None;
    }
    let callee_path = path_of(rhs.get(..open).unwrap_or_default())?;
    let inner = rhs.get(open + 1..rhs.len() - 1).unwrap_or_default();
    // The argument list must close at the end.
    let mut depth = 0i32;
    for c in inner.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    let mut sources = Vec::new();
    let mut fields = Vec::new();
    // A pool passed in: an argument declared, in this file or the headers
    // it includes, as a pointer to a pool type. In the Apache Portable
    // Runtime every function given a pool returns memory from it
    // (apr_array_copy_hdr, apr_table_copy, apr_pstrcat).
    let mut from_pool = false;
    for arg in split_top(inner, ',') {
        let arg = strip_casts(arg);
        let (p, addr) = match arg.strip_prefix('&') {
            Some(rest) => (path_of(strip_casts(rest)), true),
            None => (path_of(arg), false),
        };
        let Some(p) = p else {
            continue;
        };
        if !addr
            && known.pointers.contains(&p.leaf)
            && known
                .types
                .get(&p.leaf)
                .is_some_and(|ts| ts.iter().any(|t| is_pool_type(t)))
        {
            from_pool = true;
        }
        // An argument a declaration says is not a pointer carries
        // nothing into the result.
        if !addr && known.others.contains(&p.leaf) && !known.pointers.contains(&p.leaf) {
            continue;
        }
        if !addr && p.members > 0 {
            let text: String = arg.split_whitespace().collect();
            fields.push((p.root.clone(), p.leaf.clone(), text));
        }
        sources.push(p.root);
    }
    Some(Stored {
        pointer: from_pool || pool_alloc(&callee_path.leaf),
        sources,
        callee: Some(callee_path.leaf),
        fields,
    })
}

/// What a function's parameters (in `header`) and locals (in `body`)
/// declare.
fn function_decls(header: &str, body: &str) -> Decls {
    let mut d = Decls::default();
    if let (Some(open), Some(close)) = (header.find('('), header.rfind(')'))
        && close > open
    {
        for p in split_top(header.get(open + 1..close).unwrap_or_default(), ',') {
            declare(p, &mut d);
        }
    }
    for (piece, _) in pieces(body, 1) {
        if !piece.contains('(') || piece.contains("(*") {
            declare(&piece, &mut d);
        }
    }
    d
}

/// The stores of one function: a pointer, or a container that may hold
/// pointers, stored into a field of an object (or through a pointer, or
/// into an element) from storage rooted in another object.
fn stores_in(path: &str, f: &Function, code: &str, header: &str, known: &Decls) -> Vec<Site> {
    let mut local = Decls::default();
    let mut params = Decls::default();
    if let (Some(open), Some(close)) = (header.find('('), header.rfind(')'))
        && close > open
    {
        for p in split_top(header.get(open + 1..close).unwrap_or_default(), ',') {
            declare(p, &mut params);
        }
    }
    let body = pieces(code, f.body);
    for (piece, _) in &body {
        if !piece.contains('(') || piece.contains("(*") {
            declare(piece, &mut local);
        }
    }
    let mut all = known.clone();
    all.extend(&params);
    all.extend(&local);
    let mut own = params;
    own.extend(&local);
    let mut out = Vec::new();
    for (piece, lines) in &body {
        let Some(eq) = assignment_at(piece) else {
            continue;
        };
        let lhs = piece.get(..eq).unwrap_or_default();
        let rhs = piece.get(eq + 1..).unwrap_or_default().trim();
        if is_declaration(lhs) {
            continue;
        }
        let Some((holder, holder_text)) = lvalue(lhs) else {
            continue;
        };
        // A holder is a field, an element or a pointee: not a variable
        // of this function's own frame.
        let on_stack = local.others.contains(&holder.root) || local.arrays.contains(&holder.root);
        if !(holder.members > 0 || holder.deref || holder.indexed) || on_stack {
            continue;
        }
        let leaf_pointer = holder.members > 0 && all.pointers.contains(&holder.leaf);
        let leaf_scalar = holder.members > 0 && !leaf_pointer && all.others.contains(&holder.leaf);
        // A struct assigned whole takes the source's pointers with it.
        let struct_type = leaf_scalar
            .then(|| all.struct_copy(&own, &holder.leaf, rhs))
            .flatten();
        if leaf_scalar && struct_type.is_none() {
            continue;
        }
        let Some(Stored {
            pointer,
            sources,
            callee,
            fields,
        }) = rhs_sources(rhs, &all)
        else {
            continue;
        };
        // A copy of a container: a call whose result, of the holder's
        // declared type, is made from a field of another object of that
        // same type.
        let shares = (holder.members > 0)
            .then(|| {
                fields
                    .iter()
                    .find(|(root, leaf, _)| {
                        *root != holder.root && all.same_pointee(&holder.leaf, leaf)
                    })
                    .map(|(_, _, text)| text.clone())
            })
            .flatten();
        let stack_source = sources.iter().any(|s| local.arrays.contains(s));
        if !(leaf_pointer
            || pointer
            || stack_source
            || struct_type.is_some()
            || rhs.trim_start().starts_with('&'))
        {
            continue;
        }
        let mut sources: Vec<String> = sources
            .into_iter()
            .filter(|s| *s != holder.root && !is_constant(s))
            .collect();
        sources.dedup();
        if sources.is_empty() {
            continue;
        }
        let line = lines.get(eq).copied().unwrap_or(f.body);
        let shown: String = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
        let shares = shares.or_else(|| struct_type.is_some().then(|| shown.clone()));
        out.push(Site {
            file: path.to_string(),
            line,
            kind: if shares.is_some() {
                SiteKind::SharedCopy
            } else {
                SiteKind::StoredReference
            },
            callee: callee.unwrap_or_else(|| shown.chars().take(48).collect()),
            function: Some(f.name.clone()),
            holder: Some(holder_text),
            sources,
            shares,
            struct_type,
            paths: Vec::new(),
            reentry_paths: Vec::new(),
            reentry_paths_unlisted: 0,
        });
    }
    out
}

/// The lifetime sites of one C source, `path` being its name in the
/// target, with no header's declarations.
#[cfg(test)]
fn sites_in(path: &str, text: &str) -> Vec<Site> {
    sites_with(path, text, &Decls::default())
}

/// The lifetime sites of one C source, `headers` being what the headers
/// it includes declare.
pub fn sites_with(path: &str, text: &str, headers: &Decls) -> Vec<Site> {
    let masked = mask(text);
    let funcs = functions(&masked);
    let mut out = Vec::new();
    let mut known = declarations(&masked);
    known.extend(headers);
    let code = blank_preprocessor(&masked);
    let code_lines: Vec<&str> = code.lines().collect();
    for f in &funcs {
        let header = code_lines
            .get(f.start.saturating_sub(1)..f.body)
            .unwrap_or_default()
            .join("\n");
        let header = header
            .get(..header.rfind('{').unwrap_or(header.len()))
            .unwrap_or_default();
        let body = code_lines
            .get(f.body.saturating_sub(1)..f.end.min(code_lines.len()))
            .unwrap_or_default()
            .join("\n");
        // The body from just past its opening brace.
        let first = body.find('{').map(|i| i + 1).unwrap_or(0);
        let skipped_lines = body.get(..first).unwrap_or_default().matches('\n').count();
        out.extend(stores_in(
            path,
            &Function {
                body: f.body + skipped_lines,
                ..f.clone()
            },
            body.get(first..).unwrap_or_default(),
            header,
            &known,
        ));
    }
    for (idx, line) in masked.lines().enumerate() {
        let n = idx + 1;
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some(f) = funcs.iter().find(|f| f.start <= n && n <= f.end) else {
            continue;
        };
        for (callee, member, _) in calls(line) {
            // The definition's own header names the function: not a call.
            if n <= f.body && callee == f.name {
                continue;
            }
            if let Some(kind) = classify(&callee, member) {
                out.push(Site {
                    file: path.to_string(),
                    line: n,
                    kind,
                    callee,
                    function: Some(f.name.clone()),
                    holder: None,
                    sources: Vec::new(),
                    shares: None,
                    struct_type: None,
                    paths: Vec::new(),
                    reentry_paths: Vec::new(),
                    reentry_paths_unlisted: 0,
                });
            }
        }
    }
    out.sort_by_key(|s| (s.line, s.kind));
    out.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
    out
}

/// The most entries of a target walked to find the headers a scoped
/// file includes.
const HEADER_INDEX_ENTRIES: usize = 200_000;

/// The most bytes of one header read for its declarations.
const HEADER_BYTES: u64 = 4 << 20;

/// Every `.h` file in `target` by file name, dot directories skipped.
fn header_index(target: &Path) -> HashMap<String, Vec<std::path::PathBuf>> {
    let mut out: HashMap<String, Vec<std::path::PathBuf>> = HashMap::new();
    let mut stack = vec![target.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > HEADER_INDEX_ENTRIES {
                return out;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(kind) = e.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !name.starts_with('.') {
                    stack.push(e.path());
                }
            } else if kind.is_file() && (name.ends_with(".h") || name.ends_with(".h.in")) {
                out.entry(name).or_default().push(e.path());
            }
        }
    }
    out
}

/// What the headers of an index, templates included, declare together.
fn wide_decls(index: &HashMap<String, Vec<std::path::PathBuf>>) -> Wide {
    let mut out = Wide::default();
    for h in index.values().flatten() {
        if std::fs::metadata(h).is_ok_and(|m| m.len() <= HEADER_BYTES)
            && let Ok(t) = std::fs::read_to_string(h)
        {
            let d = declarations(&mask(&t));
            for (k, v) in d.typed {
                out.typed.entry(k).or_default().extend(v);
            }
            out.structs.extend(&d.structs);
        }
    }
    out
}

/// What the headers `text` includes with `#include "..."` declare. A
/// header is looked for next to `path`, at the target's root, under its
/// `include/`, and failing those by file name anywhere in the target.
fn header_decls(
    target: &Path,
    path: &str,
    text: &str,
    index: &mut Option<HashMap<String, Vec<std::path::PathBuf>>>,
) -> Decls {
    let mut d = Decls::default();
    let dir = Path::new(path).parent().unwrap_or(Path::new(""));
    for line in text.lines() {
        let l = line.trim_start();
        let Some(rest) = l.strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("include") else {
            continue;
        };
        let Some(name) = rest
            .trim()
            .strip_prefix('"')
            .and_then(|r| r.split('"').next())
        else {
            continue;
        };
        if name.is_empty() || name.contains("..") || name.starts_with('/') {
            continue;
        }
        let mut found: Vec<std::path::PathBuf> = [
            target.join(dir).join(name),
            target.join(name),
            target.join("include").join(name),
        ]
        .into_iter()
        .filter(|p| p.is_file())
        .take(1)
        .collect();
        if found.is_empty() {
            let base = Path::new(name)
                .file_name()
                .map(|b| b.to_string_lossy().to_string())
                .unwrap_or_default();
            found = index
                .get_or_insert_with(|| header_index(target))
                .get(&base)
                .map(|v| v.iter().take(4).cloned().collect())
                .unwrap_or_default();
        }
        for h in found {
            let small = std::fs::metadata(&h).is_ok_and(|m| m.len() <= HEADER_BYTES);
            if let Ok(t) = std::fs::read_to_string(&h)
                && small
            {
                d.extend(&declarations(&mask(&t)));
            }
        }
    }
    d
}

/// Whether `path` is C source the review reads.
pub fn is_c(path: &str) -> bool {
    [".c", ".h", ".c.in", ".h.in"]
        .iter()
        .any(|e| path.ends_with(e))
}

/// Whether the review reads `path`: C, PHP or JavaScript source.
pub fn reads(path: &str) -> bool {
    is_c(path) || super::lyrik_siblings::lang(path).is_some()
}

/// The functions of a source file of any language the review reads. In PHP
/// and JavaScript, those with a name.
fn functions_in(path: &str, text: &str) -> Vec<Function> {
    if is_c(path) {
        functions(&mask(text))
    } else {
        super::lyrik_siblings::functions(path, text)
    }
}

/// The function `line` is in: where one is inside another, the inner.
fn function_around(funcs: &[Function], line: usize) -> Option<&Function> {
    funcs
        .iter()
        .filter(|f| f.start <= line && line <= f.end)
        .min_by_key(|f| f.end - f.start)
}

/// The sites of the scoped files in `target`, grouped by function and
/// taken up to [`MAX_GROUPS`], groups with a call through a function
/// pointer first, then inserts, then stores, then releases.
/// The second value is every site found, kept or not.
pub fn review(target: &Path, files: &[ScopedFile]) -> (Vec<Group>, Vec<Site>) {
    let mut groups: Vec<Group> = Vec::new();
    let mut all = Vec::new();
    let mut index = None;
    let mut wide = None;
    let mut shape_facts: Option<super::lyrik_shapes::Facts> = None;
    let mut usage_facts: Option<super::lyrik_usage::Facts> = None;
    let mut gap_facts: [Option<super::lyrik_gaps::Facts>; 2] = [None, None];
    for f in files.iter().filter(|f| reads(&f.path)) {
        let Ok(text) = std::fs::read_to_string(target.join(&f.path)) else {
            continue;
        };
        let source: Vec<&str> = text.lines().collect();
        let funcs = functions_in(&f.path, &text);
        let gaps = {
            let c = is_c(&f.path);
            let facts = gap_facts[usize::from(c)].get_or_insert_with(|| gaps_of(target, c));
            super::lyrik_gaps::sites(&f.path, &text, facts)
        };
        let mut sites = if is_c(&f.path) {
            let mut headers = header_decls(target, &f.path, &text, &mut index);
            headers.wide = Some(
                wide.get_or_insert_with(|| {
                    std::sync::Arc::new(wide_decls(
                        index.get_or_insert_with(|| header_index(target)),
                    ))
                })
                .clone(),
            );
            let mut sites = sites_with(&f.path, &text, &headers);
            // The value sites, at lines the lifetime sites leave free: a verdict
            // names its site by file and line.
            let facts = shape_facts.get_or_insert_with(|| super::lyrik_shapes::facts(target));
            let taken: std::collections::HashSet<usize> = sites.iter().map(|s| s.line).collect();
            sites.extend(
                super::lyrik_shapes::sites(&f.path, &text, facts)
                    .into_iter()
                    .filter(|s| !taken.contains(&s.line)),
            );
            // The usage sites, at lines both leave free.
            let usage = usage_facts.get_or_insert_with(|| usage_of(target));
            let taken: std::collections::HashSet<usize> = sites.iter().map(|s| s.line).collect();
            let mut of_line = std::collections::HashSet::new();
            sites.extend(
                super::lyrik_usage::sites(&f.path, &text, usage)
                    .into_iter()
                    .filter(|s| !taken.contains(&s.line) && of_line.insert(s.line)),
            );
            sites
        } else {
            Vec::new()
        };
        // What the code beside it has and a line leaves out, at lines the
        // others leave free.
        let taken: std::collections::HashSet<usize> = sites.iter().map(|s| s.line).collect();
        let mut of_line = std::collections::HashSet::new();
        sites.extend(
            gaps.into_iter()
                .filter(|s| !taken.contains(&s.line) && of_line.insert(s.line)),
        );
        if !is_c(&f.path) {
            for s in &mut sites {
                s.function = function_around(&funcs, s.line).map(|f| f.name.clone());
            }
        }
        sites.sort_by_key(|s| (s.line, s.kind));
        all.extend(sites.iter().cloned());
        // Declarations, grouped by the struct they are in.
        let mut structs: std::collections::BTreeMap<(usize, usize), Vec<Site>> = Default::default();
        for s in sites.iter().filter(|s| s.function.is_none()) {
            let span = if is_c(&f.path) {
                super::lyrik_usage::struct_around(&text, s.line)
                    .unwrap_or((s.line, s.line + EXCERPT_LINES / 8))
            } else {
                // Code of the script itself, by stretches of its lines.
                let start = (s.line - 1) / EXCERPT_LINES * EXCERPT_LINES + 1;
                (start, start + EXCERPT_LINES - 1)
            };
            structs.entry(span).or_default().push(s.clone());
        }
        for ((start, end), mine) in structs {
            let last = mine.iter().map(|s| s.line).max().unwrap_or(end);
            let hi = end.min((start + 2 * EXCERPT_LINES).max(last));
            groups.push(Group {
                file: f.path.clone(),
                function: None,
                sites: mine,
                first_line: start,
                code: source
                    .get(start.saturating_sub(1)..hi.min(source.len()))
                    .unwrap_or_default()
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            });
        }
        for Function {
            name, start, end, ..
        } in &funcs
        {
            let mine: Vec<Site> = sites
                .iter()
                .filter(|s| {
                    s.function.as_deref() == Some(name.as_str())
                        && function_around(&funcs, s.line)
                            .is_some_and(|f| f.start == *start && f.end == *end)
                })
                .cloned()
                .collect();
            if mine.is_empty() {
                continue;
            }
            // A short function whole; a long one from a little before its
            // first site to a little after its last, at most twice the
            // short length.
            let (lo, hi) = if end - start < EXCERPT_LINES {
                (*start, *end)
            } else {
                let pad = EXCERPT_LINES / 4;
                let first = mine.iter().map(|s| s.line).min().unwrap_or(*start);
                let last = mine.iter().map(|s| s.line).max().unwrap_or(*end);
                let lo = first.saturating_sub(pad).max(*start);
                let hi = (last + pad).min(*end).min(lo + 2 * EXCERPT_LINES);
                (lo, hi)
            };
            let code = source
                .get(lo.saturating_sub(1)..hi.min(source.len()))
                .unwrap_or_default()
                .iter()
                .map(|s| s.to_string())
                .collect();
            groups.push(Group {
                file: f.path.clone(),
                function: Some(name.clone()),
                sites: mine,
                first_line: lo,
                code,
            });
        }
    }
    groups.sort_by_key(|g| g.sites.iter().map(|s| s.kind).min());
    // A call through a function pointer: the paths the called code can
    // take back into the target to a release, from the call graph.
    let callbacks = groups
        .iter()
        .flat_map(|g| &g.sites)
        .any(|s| s.kind == SiteKind::HeldAcrossCall);
    if callbacks {
        let graph = CallGraph::build(target);
        let mut sources = Sources::new(target);
        for site in groups.iter_mut().flat_map(|g| g.sites.iter_mut()) {
            if site.kind == SiteKind::HeldAcrossCall {
                let (paths, unlisted) = graph.reentry_paths(site, &mut sources);
                site.reentry_paths = paths.iter().map(|p| p.entry.clone()).collect();
                site.paths = paths;
                site.reentry_paths_unlisted = unlisted;
            }
        }
    }
    (groups, all)
}

/// What the target's sources, C or PHP and JavaScript, say about the checks,
/// encoders and lookups its code uses.
fn gaps_of(target: &Path, c: bool) -> super::lyrik_gaps::Facts {
    let mut facts = super::lyrik_gaps::Facts::default();
    let ends: &[&str] = if c {
        &[".c", ".h", ".c.in", ".h.in"]
    } else {
        &SCRIPT_ENDINGS
    };
    for p in ends
        .iter()
        .flat_map(|e| files_named(target, e, GRAPH_FILES))
    {
        if let Ok(rel) = p.strip_prefix(target)
            && std::fs::metadata(&p).is_ok_and(|m| m.len() <= GRAPH_FILE_BYTES)
            && let Ok(text) = std::fs::read_to_string(&p)
        {
            facts.learn(&rel.to_string_lossy(), &text);
        }
    }
    facts.settle();
    facts
}

/// How the names of PHP and JavaScript sources end.
const SCRIPT_ENDINGS: [&str; 9] = [
    ".php", ".inc", ".phtml", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
];

/// What the target's C sources and headers say about how values are used.
fn usage_of(target: &Path) -> super::lyrik_usage::Facts {
    let mut facts = super::lyrik_usage::Facts::default();
    for p in [".c", ".h", ".c.in", ".h.in"]
        .iter()
        .flat_map(|e| files_named(target, e, GRAPH_FILES))
    {
        if let Ok(rel) = p.strip_prefix(target)
            && std::fs::metadata(&p).is_ok_and(|m| m.len() <= GRAPH_FILE_BYTES)
            && let Ok(text) = std::fs::read_to_string(&p)
        {
            facts.learn(&rel.to_string_lossy(), &text);
        }
    }
    facts.settle();
    facts
}

/// The most C files of a target read for the call graph.
const GRAPH_FILES: usize = 20_000;

/// The most bytes of one C file read for the call graph.
const GRAPH_FILE_BYTES: u64 = 4 << 20;

/// The longest call path searched, in functions.
const GRAPH_DEPTH: usize = 24;

/// The most re-entry paths listed for one callback site.
pub const MAX_PATHS: usize = 64;

/// A function definition in the call graph.
struct Def {
    file: String,
    name: String,
    start: usize,
    end: usize,
    is_static: bool,
    /// The types its parameters and locals are declared to point to.
    pointees: HashSet<String>,
    /// Each direct call by name: its line and the callee.
    calls: Vec<(usize, String)>,
    /// The lines with a free or release.
    releases: Vec<usize>,
}

/// The target's functions and the direct calls between them, read
/// lexically from every C file: the calls a line makes by name, not
/// through a function pointer or a macro.
struct CallGraph {
    defs: Vec<Def>,
    by_name: HashMap<String, Vec<usize>>,
    /// The functions code outside the target can call: those declared
    /// in a header under the target's `include/`, or every function not
    /// declared `static` when there are none.
    entries: Vec<usize>,
}

/// The target's files whose name ends in `suffix`, dot directories
/// skipped, sorted.
pub(super) fn files_named(root: &Path, suffix: &str, cap: usize) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(kind) = e.file_type() else {
                continue;
            };
            if kind.is_dir() && !name.starts_with('.') {
                stack.push(e.path());
            } else if kind.is_file() && name.ends_with(suffix) {
                out.push(e.path());
                if out.len() >= cap {
                    out.sort();
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

impl CallGraph {
    fn build(target: &Path) -> CallGraph {
        let mut defs = Vec::new();
        for path in files_named(target, ".c", GRAPH_FILES) {
            if std::fs::metadata(&path).map_or(true, |m| m.len() > GRAPH_FILE_BYTES) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let rel = path
                .strip_prefix(target)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let masked = mask(&text);
            let code = blank_preprocessor(&masked);
            let lines: Vec<&str> = code.lines().collect();
            for f in functions(&masked) {
                let header = lines
                    .get(f.start.saturating_sub(1)..f.body.min(lines.len()))
                    .unwrap_or_default()
                    .join(" ");
                let mut calls_by_line = Vec::new();
                let mut releases = Vec::new();
                for n in f.body..=f.end.min(lines.len()) {
                    for (callee, member, _) in calls(lines.get(n - 1).copied().unwrap_or_default())
                    {
                        if member || (n == f.body && callee == f.name) {
                            continue;
                        }
                        if classify(&callee, false) == Some(SiteKind::Release) {
                            releases.push(n);
                        }
                        calls_by_line.push((n, callee));
                    }
                }
                let body = lines
                    .get(f.body.saturating_sub(1)..f.end.min(lines.len()))
                    .unwrap_or_default()
                    .join("\n");
                let decls = function_decls(&header, &body);
                defs.push(Def {
                    file: rel.clone(),
                    is_static: has_ident(&header, "static"),
                    start: f.start,
                    end: f.end,
                    pointees: decls
                        .types
                        .values()
                        .flatten()
                        .filter(|t| !is_scalar_type(t))
                        .cloned()
                        .collect(),
                    name: f.name,
                    calls: calls_by_line,
                    releases,
                });
            }
        }
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, d) in defs.iter().enumerate() {
            by_name.entry(d.name.clone()).or_default().push(i);
        }
        // A call to a function-like macro is a call to what its body
        // calls, through further macros, on the same line.
        let macros = scan_macros(target);
        let expand = |name: &str| -> Vec<String> {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            let mut todo = vec![(name.to_string(), 0usize)];
            while let Some((n, depth)) = todo.pop() {
                if !seen.insert(n.clone()) || depth > 8 {
                    continue;
                }
                if by_name.contains_key(&n) {
                    if depth > 0 {
                        out.push(n);
                    }
                } else if let Some(d) = macros.defs.get(&n) {
                    todo.extend(d.callees.iter().map(|c| (c.clone(), depth + 1)));
                }
            }
            out
        };
        for d in &mut defs {
            let mut more = Vec::new();
            for (line, callee) in &d.calls {
                if !by_name.contains_key(callee) {
                    more.extend(expand(callee).into_iter().map(|c| (*line, c)));
                }
            }
            d.calls.extend(more);
        }
        let mut declared: HashSet<String> = HashSet::new();
        for h in files_named(&target.join("include"), ".h", GRAPH_FILES) {
            if let Ok(t) = std::fs::read_to_string(&h) {
                for (piece, _) in pieces(&blank_preprocessor(&mask(&t)), 1) {
                    if piece.contains('(')
                        && !has_ident(&piece, "typedef")
                        && let Some(name) = header_name(piece.trim())
                    {
                        declared.insert(name);
                    }
                }
            }
        }
        let mut entries: Vec<usize> = (0..defs.len())
            .filter(|&i| !defs[i].is_static && declared.contains(&defs[i].name))
            .collect();
        if entries.is_empty() {
            entries = (0..defs.len()).filter(|&i| !defs[i].is_static).collect();
        }
        entries.sort_by(|&a, &b| defs[a].name.cmp(&defs[b].name).then(a.cmp(&b)));
        CallGraph {
            defs,
            by_name,
            entries,
        }
    }

    /// The definitions a call to `name` from `from` reaches: one in the
    /// same file, else in the same directory, else any.
    fn resolve(&self, from: usize, name: &str) -> Vec<usize> {
        let Some(all) = self.by_name.get(name) else {
            return Vec::new();
        };
        let file = &self.defs[from].file;
        let dir = |f: &str| Path::new(f).parent().map(|p| p.to_path_buf());
        let same: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&d| self.defs[d].file == *file)
            .collect();
        if !same.is_empty() {
            return same;
        }
        let near: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&d| !self.defs[d].is_static && dir(&self.defs[d].file) == dir(file))
            .collect();
        if !near.is_empty() {
            return near;
        }
        all.iter()
            .copied()
            .filter(|&d| !self.defs[d].is_static)
            .collect()
    }

    /// The types of what the site's function still uses after the
    /// site: its parameters and locals declared as pointers and named on
    /// a later line of it.
    fn held_types(&self, site: &Site, sources: &mut Sources) -> HashSet<String> {
        let Some(def) = self
            .defs
            .iter()
            .find(|d| d.file == site.file && d.start <= site.line && site.line <= d.end)
        else {
            return HashSet::new();
        };
        let (start, end) = (def.start, def.end);
        let Some(src) = sources.get(&site.file) else {
            return HashSet::new();
        };
        let lines = &src.masked;
        let header = lines
            .get(start.saturating_sub(1)..site.line.min(lines.len()))
            .unwrap_or_default()
            .join("\n");
        let after = lines
            .get(site.line..end.min(lines.len()))
            .unwrap_or_default()
            .join("\n");
        let decls = function_decls(&header, "");
        decls
            .types
            .iter()
            .filter(|(name, _)| has_ident(&after, name))
            .flat_map(|(_, t)| t.iter().cloned())
            .filter(|t| !is_scalar_type(t))
            .collect()
    }

    /// For a callback site: from each entry point, the shortest call
    /// path to each release in the site's file that the called code could
    /// use to release what the site's function still holds (a release in
    /// a function handling a pointer of a type the site's function uses
    /// after the call), and how many paths past [`MAX_PATHS`] were found
    /// and not listed.
    fn reentry_paths(&self, site: &Site, sources: &mut Sources) -> (Vec<ReentryPath>, usize) {
        let held = self.held_types(site, sources);
        let ends: HashSet<usize> = (0..self.defs.len())
            .filter(|&d| {
                let def = &self.defs[d];
                def.file == site.file
                    && !def.releases.is_empty()
                    && (held.is_empty() || def.pointees.iter().any(|t| held.contains(t)))
            })
            .collect();
        let mut out = Vec::new();
        let mut unlisted = 0;
        for &entry in &self.entries {
            let mut pred: HashMap<usize, (usize, usize)> = HashMap::new();
            let mut depth: HashMap<usize, usize> = HashMap::from([(entry, 0)]);
            let mut queue = std::collections::VecDeque::from([entry]);
            let mut reached = Vec::new();
            while let Some(d) = queue.pop_front() {
                if ends.contains(&d) {
                    reached.push(d);
                }
                let k = depth[&d];
                if k >= GRAPH_DEPTH {
                    continue;
                }
                for (line, callee) in &self.defs[d].calls {
                    for next in self.resolve(d, callee) {
                        if let std::collections::hash_map::Entry::Vacant(v) = depth.entry(next) {
                            v.insert(k + 1);
                            pred.insert(next, (d, *line));
                            queue.push_back(next);
                        }
                    }
                }
            }
            reached.sort();
            for end in reached {
                if out.len() >= MAX_PATHS {
                    unlisted += 1;
                    continue;
                }
                // Back from the release to the entry point.
                let mut chain = vec![(end, self.defs[end].releases[0])];
                let mut at = end;
                while let Some(&(prev, line)) = pred.get(&at) {
                    chain.push((prev, line));
                    at = prev;
                }
                chain.reverse();
                let mut hops = vec![Cite {
                    file: site.file.clone(),
                    line: site.line,
                    quote: String::new(),
                }];
                let mut functions = Vec::new();
                for (d, line) in chain {
                    let file = self.defs[d].file.clone();
                    let quote = sources
                        .get(&file)
                        .and_then(|s| s.lines.get(line.wrapping_sub(1)))
                        .map(|l| l.trim().to_string())
                        .unwrap_or_default();
                    functions.push(self.defs[d].name.clone());
                    hops.push(Cite { file, line, quote });
                }
                out.push(ReentryPath {
                    id: format!("P{}", out.len() + 1),
                    entry: self.defs[entry].name.clone(),
                    functions,
                    hops,
                });
            }
        }
        (out, unlisted)
    }
}

/// The documented expectation for a kind of site: what has to hold,
/// the CWE entries and CERT C rules that state it, and, for a pool or
/// arena, the allocator's own lifetime rule.
pub fn expectation(kind: SiteKind) -> &'static str {
    match kind {
        SiteKind::HeldAcrossCall => {
            "A pointer to an object, or an entry of a structure, obtained before a call that can \
             run code the caller does not control (a callback, a hook, any call through a function \
             pointer) is not used after that call unless something guarantees the object is still \
             alive: a reference held across the call, a fresh lookup after it, destruction deferred \
             while the call is in progress, or a documented rule that the called code may not free \
             or remove it. The called code may re-enter the caller's module and free or remove the \
             object. CWE-416 (use after free), CWE-825 (expired pointer dereference); CERT C \
             MEM30-C (do not access freed memory)."
        }
        SiteKind::LongLivedInsert => {
            "Data put into a structure that outlives the current call or request (a cache, a hash, \
             a shared table or list) is owned by that structure or is guaranteed to live at least as \
             long: copied into the structure's own storage, deeply where it holds pointers, or \
             reference-counted. A shallow copy that keeps pointers into storage released at the end \
             of the call or request leaves the structure holding expired pointers. CWE-416, \
             CWE-825, CWE-672 (operation on a resource after expiration or release); CERT C DCL30-C \
             (declare objects with appropriate storage durations), MEM30-C."
        }
        SiteKind::SharedCopy => {
            "A copy of a container (an array, list, table or vector) made from another object's \
             and stored into a holder may copy only the container: its header, its length, its \
             array of element pointers. The elements, and whatever they point to, stay where the \
             source put them, so the question at such a site is the elements' lifetime, not the \
             container's. That the copied container is allocated from the holder's own pool says \
             nothing about its elements. For each element the copy shares, what allocated it (the \
             source's pool, a request, a stack frame, a configuration that is replaced), and does \
             that storage live at least as long as the holder? Copying an array of pointers copies \
             the pointers, not what they point to; in the Apache Portable Runtime an array or \
             table copied from another shares the elements the source's pool allocated unless \
             each element is copied. A holder that outlives the elements points at released \
             memory. A struct assigned whole copies its pointer members the same way: both \
             structs then point at the same storage, and code that frees, moves or relinks it \
             through one leaves the other as it was. CWE-416, CWE-825, CWE-672; CERT C DCL30-C (declare objects with appropriate \
             storage durations), MEM30-C."
        }
        SiteKind::StoredReference => {
            "A pointer stored into a field of an object, into an element, or through a pointer, \
             and a shallow copy of a container that holds pointers (one that copies the container's \
             header or array of pointers but not what they point to), keeps pointing into storage \
             the holder does not own. The holder must not outlive that storage: a stack frame that \
             returns, a request or a call that ends, a pool or arena that is cleared or destroyed. \
             Where the holder can outlive it, the data is copied, deeply, into storage that lives \
             as long as the holder, or the holder is cleared before the storage goes. Memory from a \
             pool or arena is released all at once when the pool is cleared or destroyed; in the \
             Apache Portable Runtime the rule is stated for every apr_palloc, apr_pcalloc, \
             apr_pstrdup, apr_pmemdup and apr_psprintf, and for the arrays and tables made from a \
             pool: the result lives exactly as long as the pool passed in, and a copy that shares \
             elements lives no longer than the pool that holds them. CWE-416, CWE-825, CWE-672; \
             CERT C DCL30-C (declare objects with appropriate storage durations), MEM30-C."
        }
        SiteKind::NegativeTruthTest => {
            "A call whose result is tested for truth (`if (r)`, `if (!r)`, `r ? :`) where the \
             target treats the callee as returning a negative value on error (it returns one, or \
             the target compares its result `< 0` elsewhere): a negative result is true, so an \
             error passes the test as success and the code goes on with what the call did not \
             produce. The test compares the result against the callee's error values (`<= 0`, \
             `< 0`), or the code shows the callee returns no negative value on any path this \
             caller reaches. CWE-253 (incorrect check of function return value), CWE-394 \
             (unexpected status code or return value); CERT C ERR33-C."
        }
        SiteKind::Narrowing => {
            "A length or size converted to a smaller or signed type (a cast to `int`, `short`, \
             `char` or an 8- or 16-bit type, or an `int` set from `strlen`) loses its high bits or \
             its sign when the value exceeds the type, and the shortened value then sizes an \
             allocation, a copy, a bound or a loop. The code shows the value cannot exceed the type \
             there (a check before it, a bound on the input that reaches it), or keeps the wider \
             type. CWE-197 (numeric truncation error), CWE-681 (incorrect conversion between \
             numeric types), CWE-190; CERT C INT31-C."
        }
        SiteKind::CStringOnLength => {
            "A C-string function (`strlen`, `strcmp`, `strcpy`, `strchr` and the like) applied to \
             a field the target keeps a length beside treats the first NUL byte as the end. Data \
             carried with an explicit length can hold NUL bytes, so the function sees only a \
             prefix (an identity, a name or a key cut at the NUL, which then matches another), or \
             reads past the end where no NUL follows. The code shows the data cannot hold a NUL \
             before its length (checked, or built as a C string) or uses the stored length. \
             CWE-158 (improper neutralization of null byte), CWE-170 (improper null \
             termination), CWE-626 (null byte interaction error); CERT C STR32-C."
        }
        SiteKind::CodeMapping => {
            "A mapping from one set of codes to another (a `switch` over what a library or a peer \
             returns, setting or returning this code's own constants) decides what the caller does \
             with each case. Where several input codes share an arm or unknown codes fall to a \
             default, each must land on an output that keeps the caller's decision safe: a code \
             that means a mismatch, a changed key or an error does not map to one that means \
             absent, unknown or success, and the default is the refusing one. CWE-697 (incorrect \
             comparison), CWE-1023 (incomplete comparison with missing factors), CWE-394 \
             (unexpected status code or return value)."
        }
        SiteKind::OptionalField => {
            "A field filled in from parsed input is NULL when the input leaves that part out, and \
             stays NULL where the parser accepts the input without it. Code that passes the \
             field on or reads through it either tests it first, or runs only after code that \
             refuses input without it. The presence of one optional field says nothing about \
             another. The code shows such a test on every path to the use, or shows that what \
             the field is passed to accepts NULL. CWE-476 (NULL pointer dereference), CWE-754 \
             (improper check for unusual or exceptional conditions); CERT C EXP34-C."
        }
        SiteKind::Comparator => {
            "A comparison function passed to a sort or a search returns zero for two elements \
             that are equal, a negative value for one order and a positive one for the other, and \
             gives the opposite sign when its arguments are swapped. One that never returns zero, \
             that returns the same sign for (a, b) and (b, a), or whose subtraction can overflow \
             has undefined behavior in the C library's sort: elements out of order, lost or \
             read outside the array. Say what it returns for two equal elements, whether the \
             elements can be equal (from a peer, a file, a duplicate), and what the caller does \
             with the order. CWE-697 (incorrect comparison), CWE-758 (reliance on undefined \
             behavior); C standard, qsort and bsearch."
        }
        SiteKind::OutputEncoding => {
            "A value put into HTML text, an HTML attribute, a URL, a header, a query or a record \
             of a line-based format goes through the encoder for that place, the last one \
             applied. In a line-based format, a CR or LF in the value starts a record of its own. \
             A translated or configured string is a value too. An encoder for one place \
             does not serve another: URL escaping leaves characters that end an attribute or \
             start a tag, and HTML escaping leaves those that end a header line. The code shows \
             the value encoded for the place before it gets there, or shows it cannot hold a \
             character that is special there (a number, a fixed set of words). Where neither \
             holds, say who supplies the value. CWE-79 (cross-site scripting), CWE-89 (SQL \
             injection), CWE-93 and CWE-113 (CRLF injection), CWE-116 (improper encoding or \
             escaping of output)."
        }
        SiteKind::UncomparedSetting => {
            "An object made with a caller's settings (a connection, a session, a cached context) \
             is given to a later caller only when every setting that changed how it was made, or \
             what it was checked against, is the same for both. A setting that takes part in the \
             setup and is read by no function that decides on reuse lets a caller get an object \
             made under another's: other credentials, a weaker check, another trust store. That \
             holds too for a setting kept in a struct beside or around the one the decision is \
             given. The code shows the decision reads it, or that a different value cannot reach \
             it, or that the setting changes nothing about the object. At a setting's own line, \
             the finding is that setting; at a deciding function, it is what the function leaves \
             out. The same holds for the object's own state, such as who it is authenticated as \
             or which step of a handshake it is in: take each input named at the site and look \
             at the code that reads it when it makes or uses the object. Where the site is a \
             branch, compare it with its siblings: an object the branch accepts, or passes \
             without the comparisons the others make, has to match for every request that can \
             take that branch, and a comparison made only under a condition leaves out the \
             requests that do not meet it but still change the object later. Where the site is \
             the function that makes the key an object is kept under, list what the object was \
             made with and was checked against, and find each in the key. \
             Start the evidence in the function that decides, and name the setting. CWE-287 \
             (improper authentication), CWE-295 (improper certificate validation), CWE-488 \
             (exposure of data element to wrong session), CWE-1023 (incomplete comparison with \
             missing factors)."
        }
        SiteKind::MissingGuard => {
            "Code that handles the same operation, object or route as the code beside it makes \
             the same checks, or shows why it need not. An operation that most of its uses make \
             after a check is made after it here too, or after one as strong, on every path. A \
             handler given several identifiers uses each: it checks that the object one names \
             belongs to the one another names, and does not act on the last alone. A test that \
             names some members of an enumeration decides safely for each member it leaves out, \
             now and when its callers act on the answer: go through the members it does not name \
             and say what the caller does with each. The code shows the check made earlier on \
             the path, or that the case cannot occur. CWE-862 (missing authorization), CWE-639 \
             (authorization bypass through user-controlled key), CWE-697 (incorrect comparison), \
             CWE-1023 (incomplete comparison with missing factors)."
        }
        SiteKind::EmptyResult => {
            "A lookup that finds nothing returns an empty value, and the code that asked refuses \
             it before the result is read, stored or passed on. A test against one empty value \
             (`undefined`, say) lets the others (`null`, `false`) through, and a check that only \
             refuses on such a test passes a caller for whom nothing was found. The code shows \
             every empty value the lookup can return refused on each path to the use, or shows \
             that the lookup cannot come back empty there: an index within the bounds just \
             tested, an object whose presence the code has established. CWE-476 (NULL pointer \
             dereference), CWE-252 (unchecked return value), CWE-754 (improper check for unusual \
             or exceptional conditions), CWE-863 (incorrect authorization)."
        }
        SiteKind::Release => {
            "After a free or release, no copy of the pointer is used or released again: the holder \
             is cleared or goes out of scope, and every other path that releases the same object, \
             a cleanup routine or a destructor included, either cannot run afterwards or sees the \
             cleared holder. An object is also released by the function that matches how it was \
             made and how it is owned. A reference-counted object, or one that owns \
             sub-objects, has its own release or free function, which drops one reference and \
             frees the object and what it owns only when the last goes. Freeing such an object \
             with the general-purpose deallocator releases its top-level block while the count \
             still says others hold it, and leaves what it owns behind. A holder that still \
             points at it then reads freed memory, and its proper release frees it a second \
             time. So at a release, check that the function called is the one paired with the \
             object's type and its allocation, not only that the pointer is not used again. \
             CWE-415 (double free), CWE-416, CWE-825, CWE-762 (mismatched memory management \
             routines), CWE-763 (release of invalid pointer or reference); CERT C MEM30-C, \
             MEM31-C (free dynamically allocated memory when no longer needed, exactly once)."
        }
    }
}

/// The text of the [`LIFETIME_WALK`] skill for `groups`. The runner's
/// wrapper goes ahead of it as for every walk.
pub fn skill_text(batches: &[Vec<Group>]) -> String {
    let first_batch: &[Group] = batches.first().map(Vec::as_slice).unwrap_or_default();
    let mut kinds: Vec<SiteKind> = batches
        .iter()
        .flatten()
        .flat_map(|g| g.sites.iter().map(|s| s.kind))
        .collect();
    kinds.sort();
    kinds.dedup();
    let more = if batches.len() > 1 {
        format!(
            " This is batch 1 of {}. The runner sends each further batch of sites in a later \
             turn; review each the same way, numbering verdict files on from the last you wrote.",
            batches.len()
        )
    } else {
        String::new()
    };
    // Only a finding in C has a driver the runner can build.
    let all: Vec<&Group> = batches.iter().flatten().collect();
    let c = all.iter().any(|g| is_c(&g.file));
    let files = if all.iter().all(|g| is_c(&g.file)) {
        "C files"
    } else {
        "files"
    };
    let driver = if c {
        "For each finding, also write its \
         driver, as the staging section says: `drivers/driver-NNN.json` under this walk's \
         staging directory, its `finding` the finding's `stable_id`, with the input bytes and \
         the call that drives the path to the release or the use. The runner builds and runs \
         it; only a sanitizer report from it makes the finding observed. "
    } else {
        ""
    };
    let mut out = format!(
        "---\nname: {LIFETIME_WALK}\ndescription: Review each site in the scoped {files} where an \
         object's lifetime or a value's meaning is at stake against the documented expectation for it\n---\n\n\
         # {LIFETIME_WALK}\n\n\
         The runner found, in the {files} this run is scoped to, the sites below where an object's \
         lifetime, or the meaning of a value, is at stake, and grouped them by function. For each \
         group:\n\n\
         1. Read the code given, and more of the file with `read_file` (passing `offset` and \
         `limit`) when the excerpt does not show where a pointer comes from or what else can \
         release it, including the code a callback or a cleanup routine runs.\n\
         2. For each site, state the expectation below that applies to its kind, and answer two \
         questions from the code: does it show the expectation holding, and what guarantees it?\n\
         3. Write one step record per group: the claim names each site and the answer, and the \
         evidence quotes the lines that show what guarantees it, or that nothing does. Write one \
         verdict per site as well, to `sites/site-NNN.json` under this walk's staging directory \
         (next to `findings/`), as the section on verdicts below says.\n\
         4. A site where nothing in the code guarantees the expectation, and a path exists that \
         breaks it, is a finding. Stage it with the class that fits (`use_after_free`, \
         `double_free`, `dangling_reference`, `memory_safety`; for the value sites \
         `improper_error_handling`, `integer_truncation`, `input_validation`, \
         `null_dereference`, `undefined_behavior`, `injection`, `xss`, `auth` or \
         `logic_error`), the site's file and line, and a \
         threat model whose harm path follows that path. {driver}A site whose \
         guarantee the code shows is not a finding: the step record says what guarantees \
         it.\n\n\
         Apply what is known about each class of defect site by site; do not stop at the first \
         group.{more}\n\n## Verdicts\n\n\
         A verdict is a JSON object: `file` and `line` (the site's), `holds` (`true` when the code \
         shows the expectation holding), `guarantee` (one of `reference`, `relookup`, `deferred`, \
         `ownership`, `same_lifetime`, `no_use_after`, `checked`, `guard`, `none`; `checked` for a \
         value site the code shows safe) and `why`. For a copy of a \
         container, `why` names what allocated the elements the copy shares and whether that \
         storage lives as long as the holder; where the container itself is allocated does not \
         answer it. A citation is \
         `{{\"file\", \"line\", \"quote\"}}`, the quote copied from that line.\n\n\
         Every verdict that a site holds is checked. One cleared by anything but a guard has \
         `evidence`: a chain of citations, or a list of chains, each starting at a line of the \
         site's function and going on, through the functions it calls, to the code that makes \
         the site hold: the matching release, the transfer of ownership, the reference-count \
         step, or the allocation whose lifetime covers the holder; for a value site, the check \
         or the bound that keeps the value safe, or the code that shows the callee returns no \
         negative value. At least one cited line names \
         something the site's own line names. The runner checks each quote against its line and \
         each chain against the code. Two sites may give the same reason only if each cites its \
         own evidence. Each site ends in one of three states: cleared, when its evidence or \
         guard checks; a finding, when your verdict says it does not hold, which you stage as \
         step 4 says; or unreviewed, when it has no verdict or its check cannot be run or does \
         not pass. The runner stages no finding of its own. After your batches it shows you, \
         once, each check that did not pass, for a second answer, and sends again, eight a \
         turn, the sites you left without a verdict, round after round while you answer some \
         of them.\n\n\
         A site cleared by a guard (a flag, state, counter or lock that code tests to refuse the \
         operation that would break the expectation) has `guarantee` `guard` and a `guard` \
         object: `name`, the guard's variable or field (a field expression names the field it ends \
         in), and three lists: `set`, `path` and `checked`. \
         Each is a chain of citations, or a list of chains when there is more than one, and in a \
         chain every line after the first is in a function the line before it calls, or later \
         in the same function. Every path the called code can take to the release or the use \
         belongs in `path`:\n\n\
         - `set`: from a line in the site's function before the site to the line that assigns \
         the guard;\n\
         - `path`: from the site to the release, or the use, the guard is said to prevent, \
         through the code the call at the site can run (after a call through a function pointer, \
         the second line is where that code re-enters);\n\
         - `checked`: from an `if` on that path, before the path goes on, whose branch leaves \
         the path or holds the rest of it, to the line that reads the guard.\n\n\
         At a call through a function pointer whose re-entry paths the runner lists (`P1`, \
         `P2`, ... under the site), `path` is not needed and not read: the runner checks the \
         listed paths, each of which must have a `checked` chain whose `if` sits on it, in a \
         function the path passes through and before the line where it goes on there. One chain \
         can serve every path through the same function. Such a site is cleared only by a guard \
         that stops every listed path.\n\n\
         The runner checks each citation against the file and each chain against the code.\n\n\
         ## Expectations\n\n"
    );
    for k in &kinds {
        out.push_str(&format!("- **{}**: {}\n", k.words(), expectation(*k)));
    }
    out.push_str("\n## Sites\n");
    out.push_str(&sites_section(first_batch, 0));
    out
}

/// The sites of `groups`, numbered from `first + 1`, each with its code.
fn sites_section(groups: &[Group], first: usize) -> String {
    let mut out = String::new();
    for (i, g) in groups.iter().enumerate() {
        let func = match &g.function {
            Some(f) => format!("`{f}()`"),
            None => format!("lines {}-{}", g.first_line, g.first_line + g.code.len() - 1),
        };
        out.push_str(&format!(
            "\n### {}. `{}`, {func}\n\n",
            first + i + 1,
            g.file,
        ));
        for s in &g.sites {
            let what = match (&s.holder, &s.shares) {
                (Some(h), Some(c)) if s.struct_type.is_some() => format!(
                    "`{h}` assigned the whole `{}` `{c}`; answer for what its pointer \
                     members point to",
                    s.struct_type.as_deref().unwrap_or_default()
                ),
                (Some(h), Some(c)) => format!(
                    "`{h}` copied from `{c}`, `{}`; answer for the elements the copy shares",
                    s.callee
                ),
                (Some(h), None) => {
                    format!("`{}` from `{}`, `{}`", h, s.sources.join("`, `"), s.callee)
                }
                (None, _) => format!("`{}`", s.callee),
            };
            out.push_str(&format!("- line {}: {} ({what})\n", s.line, s.kind.words()));
            if !s.paths.is_empty() || s.reentry_paths_unlisted > 0 {
                out.push_str(&format!(
                    "  Re-entry paths the runner found from the target's entry points to a \
                     release of what `{}()` uses after the call; each must be stopped by the \
                     guard:\n",
                    s.function.as_deref().unwrap_or("this function")
                ));
            }
            for p in &s.paths {
                let hops: Vec<String> = p
                    .functions
                    .iter()
                    .zip(p.hops.iter().skip(1))
                    .map(|(f, h)| format!("`{f}` {}:{}", h.file, h.line))
                    .collect();
                out.push_str(&format!("  - {}: {}\n", p.id, hops.join(" -> ")));
            }
            if s.reentry_paths_unlisted > 0 {
                out.push_str(&format!(
                    "  - and {} more not listed: this site cannot be cleared by a guard\n",
                    s.reentry_paths_unlisted
                ));
            }
        }
        out.push_str(match super::lyrik_siblings::lang(&g.file) {
            Some(super::lyrik_siblings::Lang::Php) => "\n```php\n",
            Some(super::lyrik_siblings::Lang::Js) => "\n```js\n",
            None => "\n```c\n",
        });
        for (k, l) in g.code.iter().enumerate() {
            out.push_str(&format!("{:>5}  {}\n", g.first_line + k, l));
        }
        out.push_str("```\n");
    }
    out
}

/// The groups split into batches of at most [`MAX_GROUPS`], at most
/// [`MAX_BATCHES`] of them, and the groups past those.
pub fn batch(groups: Vec<Group>) -> (Vec<Vec<Group>>, Vec<Group>) {
    let mut batches: Vec<Vec<Group>> = Vec::new();
    let mut rest = Vec::new();
    for g in groups {
        if let Some(b) = batches.last_mut().filter(|b| b.len() < MAX_GROUPS) {
            b.push(g);
        } else if batches.len() < MAX_BATCHES {
            batches.push(vec![g]);
        } else {
            rest.push(g);
        }
    }
    (batches, rest)
}

/// The prompt that sends batch `k` (0-based, past the first) of the
/// lifetime review in a later turn.
pub fn batch_prompt(batches: &[Vec<Group>], k: usize) -> String {
    let first: usize = batches.iter().take(k).map(Vec::len).sum();
    format!(
        "Lifetime review, batch {} of {}: the sites below. Review them as the walk's instructions \
         say: one step record per group, one verdict per site under `sites/`, numbered on from the \
         last verdict file you wrote, and a finding for each site where nothing in the code \
         guarantees the expectation and a path breaks it. The expectations are the walk's.\n\n\
         ## Sites\n{}",
        k + 1,
        batches.len(),
        sites_section(batches.get(k).map(Vec::as_slice).unwrap_or_default(), first)
    )
}

/// Where the lifetime walk writes a verdict per site, under its
/// staging directory.
pub const VERDICTS_DIR: &str = "sites";

/// The most verdict files read from one run.
const MAX_VERDICTS: usize = 500;

/// The most bytes of one verdict file read.
const VERDICT_BYTES: u64 = 256 << 10;

/// A line of the target cited by a verdict.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Cite {
    pub file: String,
    pub line: usize,
    #[serde(default)]
    pub quote: String,
}

/// A guard a verdict clears its site by, with where it is set, the
/// path it is said to block and where that path tests it.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct Guard {
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "chains")]
    pub set: Vec<Vec<Cite>>,
    #[serde(default, deserialize_with = "chains")]
    pub path: Vec<Vec<Cite>>,
    #[serde(default, deserialize_with = "chains")]
    pub checked: Vec<Vec<Cite>>,
}

/// A guard's list: one chain of citations, or a list of chains. Empty
/// chains are dropped.
fn chains<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Vec<Cite>>, D::Error> {
    use serde::Deserialize;
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Shape {
        One(Vec<Cite>),
        Many(Vec<Vec<Cite>>),
    }
    let all = match Option::<Shape>::deserialize(d)? {
        None => Vec::new(),
        Some(Shape::One(c)) => vec![c],
        Some(Shape::Many(m)) => m,
    };
    Ok(all.into_iter().filter(|c| !c.is_empty()).collect())
}

/// The walk's answer for one site.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Verdict {
    pub file: String,
    pub line: usize,
    #[serde(default)]
    pub holds: bool,
    #[serde(default)]
    pub guarantee: String,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub guard: Option<Guard>,
    /// What makes the site hold: chains of citations, each from a line
    /// of the site's function to the line that does it.
    #[serde(default, deserialize_with = "chains")]
    pub evidence: Vec<Vec<Cite>>,
}

/// A piece of a name a macro builds by token pasting: written text, or
/// a parameter, which can be any identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Lit(String),
    Any,
}

/// A function-like macro the target defines.
#[derive(Debug, Clone)]
struct MacroDef {
    file: String,
    /// Its `#define` line and its last continued line.
    start: usize,
    end: usize,
    /// The names its body calls, its parameters excepted.
    callees: Vec<String>,
    /// The names its body builds by pasting and then calls or defines.
    pasted: Vec<Vec<Piece>>,
}

/// The function-like macros a target defines, by name.
#[derive(Debug, Default, Clone)]
struct Macros {
    defs: HashMap<String, MacroDef>,
}

/// Whether `name` is one a pasted `template` builds.
fn template_matches(template: &[Piece], name: &str) -> bool {
    match template.split_first() {
        None => name.is_empty(),
        Some((Piece::Lit(l), rest)) => name
            .strip_prefix(l.as_str())
            .is_some_and(|r| template_matches(rest, r)),
        Some((Piece::Any, rest)) => (1..=name.len()).any(|k| {
            name.get(..k)
                .is_some_and(|h| h.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                && name.get(k..).is_some_and(|r| template_matches(rest, r))
        }),
    }
}

/// The function-like macros `text` (the file `path`) defines. A
/// definition continued with backslashes is read whole.
fn macros_in(path: &str, text: &str) -> Vec<(String, MacroDef)> {
    let masked = mask(text);
    let lines: Vec<&str> = masked.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let mut def = lines[i].to_string();
        while def.trim_end().ends_with('\\') && i + 1 < lines.len() {
            def = format!("{} {}", def.trim_end().trim_end_matches('\\'), lines[i + 1]);
            i += 1;
        }
        let end = i;
        i += 1;
        let Some(rest) = def.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("define") else {
            continue;
        };
        let rest = rest.trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        // Function-like: the parameter list opens right after the name.
        let Some(after) = rest.get(name.len()..).filter(|a| a.starts_with('(')) else {
            continue;
        };
        let Some(close) = after.find(')') else {
            continue;
        };
        let params: Vec<String> = after
            .get(1..close)
            .unwrap_or_default()
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        let body = after.get(close + 1..).unwrap_or_default();
        let callees: Vec<String> = calls(body)
            .into_iter()
            .filter(|(c, _, before)| {
                !params.contains(c)
                    && !before.trim_end().ends_with("##")
                    && !NOT_A_TYPE.contains(&c.as_str())
            })
            .map(|(c, _, _)| c)
            .collect();
        // Names built by pasting: `a ## p ## b`, followed by `(`.
        let mut pasted = Vec::new();
        let toks: Vec<&str> = body.split("##").collect();
        if toks.len() > 1 {
            let mut k = 0;
            while k + 1 < toks.len() {
                let left: String = toks[k]
                    .trim_end()
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                let mut pieces = Vec::new();
                let piece = |t: &str| {
                    if params.iter().any(|p| p == t) {
                        Piece::Any
                    } else {
                        Piece::Lit(t.to_string())
                    }
                };
                if !left.is_empty() {
                    pieces.push(piece(&left));
                }
                let mut j = k + 1;
                let called;
                loop {
                    let t = toks[j].trim_start();
                    let word: String = t
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !word.is_empty() {
                        pieces.push(piece(&word));
                    }
                    let tail = t.get(word.len()..).unwrap_or_default().trim_start();
                    if j + 1 < toks.len() && tail.is_empty() {
                        j += 1;
                        continue;
                    }
                    called = tail.starts_with('(');
                    break;
                }
                if called && !pieces.is_empty() {
                    pasted.push(pieces);
                }
                k = j;
            }
        }
        out.push((
            name,
            MacroDef {
                file: path.to_string(),
                start: start + 1,
                end: end + 1,
                callees,
                pasted,
            },
        ));
    }
    out
}

/// The macro whose definition holds `line` (from 1): its name, and the
/// first and last line of the definition.
fn define_around(lines: &[String], line: usize) -> Option<(String, usize, usize)> {
    let goes_on = |k: usize| lines.get(k).is_some_and(|l| l.trim_end().ends_with('\\'));
    let mut start = line.checked_sub(1).filter(|k| *k < lines.len())?;
    while start > 0 && goes_on(start - 1) {
        start -= 1;
    }
    let name: String = lines[start]
        .trim_start()
        .strip_prefix('#')?
        .trim_start()
        .strip_prefix("define")?
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let mut end = line - 1;
    while goes_on(end) && end + 1 < lines.len() {
        end += 1;
    }
    (!name.is_empty()).then_some((name, start + 1, end + 1))
}

/// Every function-like macro the target defines, from its C sources,
/// headers and header templates (`.h.in`).
fn scan_macros(target: &Path) -> Macros {
    let mut m = Macros::default();
    for suffix in [".h", ".c", ".h.in"] {
        for p in files_named(target, suffix, GRAPH_FILES) {
            if std::fs::metadata(&p).map_or(true, |md| md.len() > GRAPH_FILE_BYTES) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(target)
                .map(|r| r.to_string_lossy().to_string())
                .unwrap_or_default();
            for (name, def) in macros_in(&rel, &text) {
                m.defs.entry(name).or_insert(def);
            }
        }
    }
    m
}

/// A function the target's macros generate, read from the compiler's
/// preprocessed output: what it calls, and where the macro that made it
/// is invoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenFn {
    pub callees: Vec<String>,
    pub file: String,
    pub line: usize,
}

/// The functions macros generate in preprocessed output (`cc -E`, with
/// its `# line "file"` markers): each function whose origin line in a
/// target file does not name it, with its callees and that origin.
/// `files` are the target's files, relative; paths in the markers are
/// taken relative to `/workspace` or as written.
pub fn generated_from_preprocessed(
    text: &str,
    read_line: &mut dyn FnMut(&str, usize) -> Option<String>,
) -> HashMap<String, GenFn> {
    // Where each output line came from.
    let mut origin: Vec<Option<(String, usize)>> = Vec::new();
    let mut cur: Option<(String, usize)> = None;
    let mut body = String::new();
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("# ").or_else(|| t.strip_prefix("#line "))
            && let Some((num, after)) = rest.split_once(' ')
            && let Ok(n) = num.parse::<usize>()
            && let Some(file) = after
                .trim()
                .strip_prefix('"')
                .and_then(|a| a.split('"').next())
        {
            let file = file
                .trim_start_matches("/workspace/")
                .trim_start_matches("./");
            cur = Some((file.to_string(), n));
            origin.push(None);
            body.push('\n');
            continue;
        }
        origin.push(cur.clone());
        if let Some((_, n)) = cur.as_mut() {
            *n += 1;
        }
        body.push_str(line);
        body.push('\n');
    }
    let masked = mask(&body);
    let mlines: Vec<&str> = masked.lines().collect();
    let mut out = HashMap::new();
    for f in functions(&masked) {
        let Some(Some((file, line))) = origin.get(f.start.saturating_sub(1)) else {
            continue;
        };
        if file.starts_with('<') || file.starts_with('/') {
            continue;
        }
        let names_it = read_line(file, *line).is_some_and(|l| has_ident(&l, &f.name));
        if names_it {
            continue;
        }
        let callees: Vec<String> = mlines
            .get(f.body.saturating_sub(1)..f.end.min(mlines.len()))
            .unwrap_or_default()
            .iter()
            .flat_map(|l| calls(l))
            .filter(|(c, member, _)| !member && *c != f.name)
            .map(|(c, _, _)| c)
            .collect();
        out.insert(
            f.name.clone(),
            GenFn {
                callees,
                file: file.clone(),
                line: *line,
            },
        );
    }
    out
}

/// What the names a line calls resolve to.
#[derive(Debug, Default)]
struct Resolved {
    /// Functions the target defines that the calls reach, through
    /// macros and generated functions.
    functions: HashSet<String>,
    /// The definitions of the macros, and the invocations of generated
    /// functions, the calls go through: (file, first line, last line).
    spans: Vec<(String, usize, usize)>,
    /// Names a macro of the target builds that could not be resolved.
    unresolved: Vec<String>,
}

/// One source file of the target, read for checking citations.
struct Source {
    lines: Vec<String>,
    masked: Vec<String>,
    funcs: Vec<Function>,
}

/// The target's files a guard check reads, each read once.
struct Sources<'a> {
    target: &'a Path,
    files: HashMap<String, Option<Source>>,
    /// The name of every function defined in the target's C files.
    defined: Option<HashSet<String>>,
    /// The function-like macros the target defines.
    macros: Option<Macros>,
    /// The functions its macros generate, from the preprocessor.
    generated: HashMap<String, GenFn>,
}

impl<'a> Sources<'a> {
    fn new(target: &'a Path) -> Self {
        Sources {
            target,
            files: HashMap::new(),
            defined: None,
            macros: None,
            generated: HashMap::new(),
        }
    }

    /// [`Self::new`], with the functions the target's macros generate.
    fn with_generated(target: &'a Path, generated: &HashMap<String, GenFn>) -> Self {
        let mut s = Self::new(target);
        s.generated = generated.clone();
        s
    }

    fn macros(&mut self) -> &Macros {
        let target = self.target;
        self.macros.get_or_insert_with(|| scan_macros(target))
    }

    /// What the names `line` calls resolve to: a function the target
    /// defines; a function-like macro, whose body's calls are resolved
    /// in turn; a function the preprocessor showed a macro generating;
    /// a name a macro builds by pasting that the preprocessor did not
    /// show, unresolved; anything else, an external call.
    fn resolve(&mut self, line: &str) -> Resolved {
        let mut r = Resolved::default();
        let mut seen: HashSet<String> = HashSet::new();
        let mut todo: Vec<(String, usize)> = calls(line)
            .into_iter()
            .filter(|(_, member, _)| !member)
            .map(|(c, _, _)| (c, 0))
            .collect();
        while let Some((name, depth)) = todo.pop() {
            if !seen.insert(name.clone()) || depth > 8 {
                continue;
            }
            if let Some(g) = self.generated.get(&name).cloned() {
                r.spans.push((g.file.clone(), g.line, g.line));
                todo.extend(g.callees.into_iter().map(|c| (c, depth + 1)));
                continue;
            }
            if self.is_defined(&name) {
                r.functions.insert(name);
                continue;
            }
            if let Some(def) = self.macros().defs.get(&name).cloned() {
                r.spans.push((def.file.clone(), def.start, def.end));
                todo.extend(def.callees.into_iter().map(|c| (c, depth + 1)));
                if !def.pasted.is_empty() && depth == 0 {
                    // The macro builds names by pasting: what it calls
                    // through them is known only to the preprocessor.
                    r.unresolved.push(name);
                }
                continue;
            }
            let built = self
                .macros()
                .defs
                .values()
                .any(|d| d.pasted.iter().any(|t| template_matches(t, &name)));
            if built {
                r.unresolved.push(name);
            }
        }
        r
    }

    /// The macro definition `c` lies in, if it lies in one.
    fn macro_span_of(&mut self, c: &Cite) -> Option<(usize, usize)> {
        self.macros()
            .defs
            .values()
            .find(|d| d.file == c.file && d.start <= c.line && c.line <= d.end)
            .map(|d| (d.start, d.end))
    }

    /// Whether a function named `name` is defined in the target.
    fn is_defined(&mut self, name: &str) -> bool {
        let target = self.target;
        self.defined
            .get_or_insert_with(|| {
                files_named(target, ".c", GRAPH_FILES)
                    .into_iter()
                    .chain(files_named(target, ".h", GRAPH_FILES))
                    .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= GRAPH_FILE_BYTES))
                    .filter_map(|p| std::fs::read_to_string(p).ok())
                    .flat_map(|t| functions(&mask(&t)).into_iter().map(|f| f.name))
                    .collect()
            })
            .contains(name)
    }

    /// `file`, a path relative to the target that stays inside it.
    fn get(&mut self, file: &str) -> Option<&Source> {
        if !self.files.contains_key(file) {
            let inside = !file.is_empty()
                && !Path::new(file).is_absolute()
                && Path::new(file)
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)));
            let source = inside
                .then(|| std::fs::read_to_string(self.target.join(file)).ok())
                .flatten()
                .map(|text| {
                    if !is_c(file) {
                        return Source {
                            funcs: functions_in(file, &text),
                            masked: super::lyrik_impact::masked(file, &text)
                                .lines()
                                .map(str::to_string)
                                .collect(),
                            lines: text.lines().map(str::to_string).collect(),
                        };
                    }
                    let raw = mask(&text);
                    let masked = blank_preprocessor(&raw);
                    Source {
                        lines: text.lines().map(str::to_string).collect(),
                        funcs: functions(&raw),
                        masked: masked.lines().map(str::to_string).collect(),
                    }
                });
            self.files.insert(file.to_string(), source);
        }
        self.files.get(file).and_then(Option::as_ref)
    }

    /// The function `c` lies in, by name and span, or the macro whose
    /// definition it lies in.
    fn function_of(&mut self, c: &Cite) -> Option<Function> {
        if let Some(f) = function_around(&self.get(&c.file)?.funcs, c.line) {
            return Some(f.clone());
        }
        self.macro_of(c)
    }

    /// The macro whose definition `c` lies in, outside any function.
    fn macro_of(&mut self, c: &Cite) -> Option<Function> {
        let src = self.get(&c.file)?;
        if !is_c(&c.file) || function_around(&src.funcs, c.line).is_some() {
            return None;
        }
        let (name, start, end) = define_around(&src.lines, c.line)?;
        Some(Function {
            name,
            start,
            body: start,
            end,
        })
    }

    fn masked_line(&mut self, c: &Cite) -> String {
        let Some(src) = self.get(&c.file) else {
            return String::new();
        };
        let line = src
            .masked
            .get(c.line.wrapping_sub(1))
            .cloned()
            .unwrap_or_default();
        // The first line of a macro, blanked with the other directives.
        if line.trim().is_empty()
            && let Some(text) = src.lines.get(c.line.wrapping_sub(1))
            && is_c(&c.file)
            && define_around(&src.lines, c.line).is_some()
        {
            return mask(text);
        }
        line
    }

    /// Why `c` does not resolve, if it does not: the file, the line and
    /// the quote copied from it.
    fn unresolved(&mut self, c: &Cite) -> Option<String> {
        let at = format!("{}:{}", c.file, c.line);
        let Some(src) = self.get(&c.file) else {
            return Some(format!("{at}: no such file in the target"));
        };
        let Some(text) = src.lines.get(c.line.wrapping_sub(1)) else {
            return Some(format!("{at}: past the end of the file"));
        };
        let squash = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        let quote = squash(&c.quote);
        if quote.is_empty() || !squash(text).contains(&quote) {
            return Some(format!("{at}: the quote is not on that line"));
        }
        None
    }

    /// Whether the chain may go from `a` to `b`: `b` later in the same
    /// function, or in a function the line `a` calls.
    /// Whether the chain may go from `a` to `b`, and what `a`'s line
    /// calls resolved to: `b` later in the same function or the same
    /// macro definition, in a function the line's calls reach through
    /// the target's functions and macros, or in the definition of a
    /// macro they go through.
    fn link(&mut self, a: &Cite, b: &Cite) -> (bool, Resolved) {
        let fb = self.function_of(b);
        if !is_c(&a.file) {
            // Code of the script itself goes on through the file; a call is
            // followed by its name, a method's too.
            let fa = self.function_of(a);
            let on = a.file == b.file && b.line > a.line && fa == fb;
            let line = self.masked_line(a);
            let called = fb
                .as_ref()
                .is_some_and(|f| calls(&line).iter().any(|(n, _, _)| names(&f.name, n)));
            return (on || called, Resolved::default());
        }
        if a.file == b.file && b.line > a.line {
            let same_fn = fb.is_some() && self.function_of(a) == fb;
            let same_macro =
                self.macro_span_of(a).is_some() && self.macro_span_of(a) == self.macro_span_of(b);
            if same_fn || same_macro {
                return (true, Resolved::default());
            }
        }
        let line = self.masked_line(a);
        let r = self.resolve(&line);
        let reached = fb.as_ref().is_some_and(|f| r.functions.contains(&f.name))
            || r.spans
                .iter()
                .any(|(f, s, e)| *f == b.file && *s <= b.line && b.line <= *e);
        (reached, r)
    }

    /// The masked text of `c`'s function from `c`'s line to its end.
    fn rest_of_function(&mut self, c: &Cite) -> Option<(String, usize)> {
        let f = self.function_of(c)?;
        let src = self.get(&c.file)?;
        let text = src
            .masked
            .get(c.line.saturating_sub(1)..f.end.min(src.masked.len()))?
            .join("\n");
        Some((text, c.line))
    }
}

/// Whether the function named `of` is the one a call to `name` reaches: a
/// route's or a table entry's last word is its name.
fn names(of: &str, name: &str) -> bool {
    of.rsplit([' ', '.']).next() == Some(name)
}

/// Whether `line` holds `name` as a whole identifier.
fn has_ident(line: &str, name: &str) -> bool {
    let b = line.as_bytes();
    let n = name.len();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    line.match_indices(name)
        .any(|(i, _)| (i == 0 || !word(b[i - 1])) && b.get(i + n).is_none_or(|c| !word(*c)))
}

/// Whether `line` assigns `name`: `name =` (not `==`), `name++`,
/// `++name`, a compound assignment, or `&name` passed to a call.
fn assigns(line: &str, name: &str) -> bool {
    let b = line.as_bytes();
    let n = name.len();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    line.match_indices(name).any(|(i, _)| {
        if (i > 0 && word(b[i - 1])) || b.get(i + n).is_some_and(|c| word(*c)) {
            return false;
        }
        let before = line.get(..i).unwrap_or_default().trim_end();
        let after = line.get(i + n..).unwrap_or_default().trim_start();
        let a = after.as_bytes();
        (a.first() == Some(&b'=') && a.get(1) != Some(&b'='))
            || (a.len() >= 2 && b"+-*/%&|^".contains(&a[0]) && a[1] == b'=')
            || after.starts_with("++")
            || after.starts_with("--")
            || before.ends_with("++")
            || before.ends_with("--")
            || before.ends_with('&')
    })
}

/// The lines an `if` starting at the head of `text` governs, relative
/// to `text`'s first line, and whether its branch leaves the function
/// or the loop it is in. `None` when `text` does not start with an
/// `if` whose condition closes.
fn if_branch(text: &str) -> Option<(usize, usize, bool)> {
    let at = text.find("if")?;
    let before = text.get(..at)?;
    if !before.trim().is_empty() && !before.trim_end().ends_with("else") {
        return None;
    }
    let after_if = text.get(at + 2..)?;
    let open = after_if.find('(')?;
    if !after_if.get(..open)?.trim().is_empty() {
        return None;
    }
    let mut depth = 0;
    let mut close = None;
    for (i, c) in after_if.char_indices().skip(open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let body_start = at + 2 + close? + 1;
    let body = text.get(body_start..)?;
    let lead = body.len() - body.trim_start().len();
    let trimmed = body.trim_start();
    let end = if trimmed.starts_with('{') {
        let mut depth = 0;
        let mut end = None;
        for (i, c) in trimmed.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        end?
    } else {
        trimmed.find(';')? + 1
    };
    let branch = trimmed.get(..end)?;
    let first = text.get(..body_start + lead)?.matches('\n').count();
    let last = first + branch.matches('\n').count();
    let leaves = [
        "return", "goto", "break", "continue", "exit", "abort", "longjmp",
    ]
    .iter()
    .any(|w| has_ident(branch, w));
    Some((first, last, leaves))
}

/// The links of `cites` that do not hold, the first `skip` not
/// checked.
fn broken_links(sources: &mut Sources, list: &str, cites: &[Cite], skip: usize) -> Vec<String> {
    let mut out = Vec::new();
    for (i, w) in cites.windows(2).enumerate() {
        if i < skip {
            continue;
        }
        let (linked, resolved) = sources.link(&w[0], &w[1]);
        if linked {
            continue;
        }
        // Only a call through a pointer, or a name a macro of the
        // target builds that could not be resolved, is one the lexical
        // graph cannot follow: the check cannot run. A call to a name
        // the target does not define (a library function) is an
        // ordinary external call, and a link through it that does not
        // hold is the walk's error.
        let calls_on = calls(&sources.masked_line(&w[0]));
        let opaque =
            calls_on.iter().any(|(_, member, _)| *member) || !resolved.unresolved.is_empty();
        if opaque {
            out.push(format!(
                "{CANNOT_FOLLOW} from {}:{} to {}:{} (`{list}`)",
                w[0].file, w[0].line, w[1].file, w[1].line
            ));
        } else {
            out.push(format!(
                "`{list}`: {}:{} is not reached from {}:{}",
                w[1].file, w[1].line, w[0].file, w[0].line
            ));
        }
    }
    out
}

/// How a reason begins when the check could not run because a link
/// goes through a call the lexical call graph cannot follow.
const CANNOT_FOLLOW: &str = "the lexical call graph cannot follow the call";

/// Why a `set` chain does not show the guard assigned before the site:
/// it starts in the site's function before the site and ends at an
/// assignment of the guard.
fn set_unplaced(sources: &mut Sources, site: &Site, name: &str, set: &[Cite]) -> Vec<String> {
    let mut why = Vec::new();
    let site_fn = sources.function_of(&site_cite(site));
    let first = &set[0];
    let first_fn = sources.function_of(first);
    if !(first.file == site.file
        && first.line < site.line
        && site_fn.is_some()
        && first_fn == site_fn)
    {
        why.push(format!(
            "`set` does not start in the site's function before line {}",
            site.line
        ));
    }
    why.extend(broken_links(sources, "set", set, 0));
    let last = set.last().expect("not empty");
    if !assigns(&sources.masked_line(last), name) {
        why.push(format!(
            "`set` ends at {}:{}, which does not assign `{name}`",
            last.file, last.line
        ));
    }
    why
}

/// Why a `path` chain is not a path from the site to a release or a
/// use after it.
fn path_unplaced(sources: &mut Sources, site: &Site, path: &[Cite]) -> Vec<String> {
    let mut why = Vec::new();
    let site_fn = sources.function_of(&site_cite(site));
    if path[0].file != site.file || path[0].line != site.line {
        why.push(format!(
            "`path` does not start at the site, line {}",
            site.line
        ));
    }
    if path.len() < 2 {
        why.push("`path` has no line past the site".to_string());
    }
    // Code a call through a function pointer runs is not in the
    // target: where it re-enters is the walk's to name.
    let skip = usize::from(site.kind == SiteKind::HeldAcrossCall);
    why.extend(broken_links(sources, "path", path, skip));
    let end = path.last().expect("not empty");
    let ends_at_release = calls(&sources.masked_line(end))
        .iter()
        .any(|(c, m, _)| classify(c, *m) == Some(SiteKind::Release));
    let ends_at_use = path.len() >= 2
        && end.file == site.file
        && end.line > site.line
        && site_fn.is_some()
        && sources.function_of(end) == site_fn;
    if !(ends_at_release || ends_at_use) {
        why.push(format!(
            "`path` ends at {}:{}, neither a release nor a use after the site",
            end.file, end.line
        ));
    }
    why
}

/// Why a `checked` chain does not test the guard on `path`: an `if` on
/// the path, before the path goes on from that function, whose branch
/// leaves the path or holds the rest of it, through to a line that
/// reads the guard.
fn checked_unplaced(
    sources: &mut Sources,
    name: &str,
    checked: &[Cite],
    path: &[Cite],
) -> Vec<String> {
    let mut why = Vec::new();
    let test = &checked[0];
    let test_fn = sources.function_of(test);
    let mut hop_line = None;
    for hop in path.iter().skip(1) {
        if hop.file == test.file
            && test.line <= hop.line
            && test_fn.is_some()
            && sources.function_of(hop) == test_fn
        {
            hop_line = Some(hop.line);
            break;
        }
    }
    match hop_line {
        None => why.push(format!(
            "`checked` {}:{} is not on the path before it goes on",
            test.file, test.line
        )),
        Some(hop_line) => match sources
            .rest_of_function(test)
            .and_then(|(text, from)| if_branch(&text).map(|b| (b, from)))
        {
            None => why.push(format!(
                "`checked` {}:{} is not an `if`",
                test.file, test.line
            )),
            Some(((first, last, leaves), from)) => {
                let holds_rest = hop_line >= from + first && hop_line <= from + last;
                if !(leaves || holds_rest) {
                    why.push(format!(
                        "the `if` at {}:{} neither leaves the path nor holds the rest of it",
                        test.file, test.line
                    ));
                }
            }
        },
    }
    why.extend(broken_links(sources, "checked", checked, 0));
    let last = checked.last().expect("not empty");
    if !has_ident(&sources.masked_line(last), name) {
        why.push(format!(
            "`checked` ends at {}:{}, which does not read `{name}`",
            last.file, last.line
        ));
    }
    why
}

fn site_cite(site: &Site) -> Cite {
    Cite {
        file: site.file.clone(),
        line: site.line,
        quote: String::new(),
    }
}

/// The variable or field a guard names: `busy`, or the field a field
/// or pointer expression ends in (`m->busy`, `s.busy`, `(*m).busy`,
/// `m->state.busy` all name `busy`). `None` for anything else, such as a
/// call or a phrase.
fn guard_field(name: &str) -> Option<String> {
    let mut n = name.trim();
    while let Some(rest) = n.strip_prefix('&') {
        n = rest.trim_start();
    }
    let mut flat: String = n.chars().filter(|c| *c != '(' && *c != ')').collect();
    if n.contains('(') && !n.starts_with("(*") {
        return None;
    }
    for op in ["->", "."] {
        while flat.contains(&format!(" {op}")) || flat.contains(&format!("{op} ")) {
            flat = flat
                .replace(&format!(" {op}"), op)
                .replace(&format!("{op} "), op);
        }
    }
    // A phrase is not a guard.
    if flat.chars().any(char::is_whitespace) {
        return None;
    }
    path_of(&flat).map(|p| p.leaf)
}

/// Words in C that name nothing a site and its evidence can share.
const NOT_NAMES: &[&str] = &[
    "if", "else", "for", "while", "do", "return", "sizeof", "struct", "union", "enum", "const",
    "static", "int", "char", "void", "unsigned", "signed", "long", "short", "double", "float",
    "bool", "size_t", "goto", "break", "continue", "switch", "case", "default",
];

/// The names a masked line uses: identifiers that are not keywords or
/// constants.
fn names_in(line: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for c in line.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() || c == '_' {
            cur.push(c);
        } else if !cur.is_empty() {
            let w = std::mem::take(&mut cur);
            if !w.starts_with(|c: char| c.is_ascii_digit())
                && !NOT_NAMES.contains(&w.as_str())
                && !is_constant(&w)
            {
                out.insert(w);
            }
        }
    }
    out
}

/// Why `evidence` does not show `site` holding, if it does not. Every
/// citation must resolve; each chain must start in the site's function
/// and go on only to a line later in the same function or in a function
/// the line before calls; and some cited line must name something the
/// site's line names.
fn evidence_unplaced(sources: &mut Sources, site: &Site, evidence: &[Vec<Cite>]) -> Vec<String> {
    let mut why = Vec::new();
    if evidence.is_empty() {
        why.push("the clearance cites no evidence".to_string());
        return why;
    }
    for c in evidence.iter().flatten() {
        if let Some(r) = sources.unresolved(c) {
            why.push(format!("`evidence` {r}"));
        }
    }
    if !why.is_empty() {
        return why;
    }
    let site_fn = sources.function_of(&site_cite(site));
    let many = evidence.len() > 1;
    for (k, chain) in evidence.iter().enumerate() {
        let first = &chain[0];
        // A declaration is in no function: its evidence starts in one that
        // uses it.
        let starts = if !is_c(&site.file) && site_fn.is_none() {
            first.file == site.file && sources.function_of(first).is_none()
        } else if site.kind.whole() && site.function.is_none() {
            sources.function_of(first).is_some()
        } else {
            first.file == site.file && site_fn.is_some() && sources.function_of(first) == site_fn
        };
        let label = |w: String| {
            if many {
                format!("evidence {}: {w}", k + 1)
            } else {
                w
            }
        };
        if !starts {
            why.push(label(format!(
                "{}:{} is not in the site's function",
                first.file, first.line
            )));
        }
        why.extend(
            broken_links(sources, "evidence", chain, 0)
                .into_iter()
                .map(label),
        );
    }
    // A site that is a whole function is answered by any line of it.
    if site.kind.whole() && site.function.is_some() {
        return why;
    }
    // So is a macro, by a line of its definition or one that uses it.
    if let Some(m) = sources.macro_of(&site_cite(site)) {
        let placed = evidence.iter().flatten().any(|c| {
            (c.file == site.file && m.start <= c.line && c.line <= m.end)
                || has_ident(&sources.masked_line(c), &m.name)
        });
        if !placed {
            why.push(format!(
                "no cited line is in the definition of `{}` or uses it",
                m.name
            ));
        }
        return why;
    }
    let site_names = names_in(&sources.masked_line(&site_cite(site)));
    let shared = evidence
        .iter()
        .flatten()
        .any(|c| !names_in(&sources.masked_line(c)).is_disjoint(&site_names));
    if !shared {
        why.push("no cited line names anything the site's line names".to_string());
    }
    why
}

/// Why `guard` does not clear `site`, if it does not. Every citation
/// must resolve. One `set` chain must show the guard assigned before
/// the site. Every `path` chain must be a path from the site to a
/// release or a use, and on each one a `checked` chain must show an
/// `if` that tests the guard and stops the path.
fn guard_unplaced(sources: &mut Sources, site: &Site, guard: &Guard) -> Vec<String> {
    let mut why = Vec::new();
    let Some(field) = guard_field(&guard.name) else {
        why.push(format!(
            "the guard `{}` is not an identifier or a field expression",
            guard.name.trim()
        ));
        return why;
    };
    let name = field.as_str();
    // At a callback site with listed paths the runner's paths are the
    // ones checked; the walk cites none.
    let listed = !site.paths.is_empty();
    for (list, chains) in [
        ("set", &guard.set),
        ("path", &guard.path),
        ("checked", &guard.checked),
    ] {
        if listed && list == "path" {
            continue;
        }
        if chains.is_empty() {
            why.push(format!("no `{list}` citation"));
        }
        for c in chains.iter().flatten() {
            if let Some(r) = sources.unresolved(c) {
                why.push(format!("`{list}` {r}"));
            }
        }
    }
    if !why.is_empty() {
        return why;
    }
    let sets: Vec<Vec<String>> = guard
        .set
        .iter()
        .map(|c| set_unplaced(sources, site, name, c))
        .collect();
    if !sets.iter().any(Vec::is_empty) {
        why.extend(sets.into_iter().flatten());
    }
    if listed {
        for p in &site.paths {
            let cleared = guard
                .checked
                .iter()
                .any(|c| checked_unplaced(sources, name, c, &p.hops).is_empty());
            if !cleared {
                why.push(format!(
                    "{} from `{}`: no `checked` chain tests `{name}` on it and stops it",
                    p.id, p.entry
                ));
            }
        }
        return why;
    }
    let many = guard.path.len() > 1;
    for (k, path) in guard.path.iter().enumerate() {
        let label = |w: String| {
            if many {
                format!("path {}: {w}", k + 1)
            } else {
                w
            }
        };
        let p = path_unplaced(sources, site, path);
        if !p.is_empty() {
            why.extend(p.into_iter().map(label));
            continue;
        }
        let checks: Vec<Vec<String>> = guard
            .checked
            .iter()
            .map(|c| checked_unplaced(sources, name, c, path))
            .collect();
        if !checks.iter().any(Vec::is_empty) {
            why.extend(checks.into_iter().flatten().map(label));
        }
    }
    why
}

/// A line of the target: its file and number.
type Line = (String, usize);

/// The state the runner gives a site the walk was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteState {
    /// The verdict's evidence, or its guard, checked.
    Cleared,
    /// The walk's own verdict says the site does not hold.
    Finding,
    /// No verdict, or a check that could not be run or did not pass;
    /// never a finding.
    Unreviewed,
}

/// Why a site is unreviewed.
pub mod unreviewed {
    /// The walk wrote no verdict for it.
    pub const NO_VERDICT: &str = "no_verdict";
    /// Asked alone, the walk said it can neither cite evidence that
    /// checks nor show a path that breaks it; its reason is the detail.
    pub const UNDECIDED: &str = "undecided";
    /// Its batch was never sent.
    pub const NOT_SENT: &str = "not_sent";
    /// The evidence or guard goes through a call the lexical call graph
    /// cannot follow (a macro, a call through a pointer).
    pub const CANNOT_FOLLOW: &str = "cannot_follow_call";
    /// A callback site with more re-entry paths than the runner lists.
    pub const TOO_MANY_PATHS: &str = "too_many_reentry_paths";
    /// The clearance did not check.
    pub const CHECK_FAILED: &str = "check_failed";
    /// The verdict did not parse.
    pub const UNREADABLE: &str = "unreadable_verdict";
    /// The clearance did not check, and the review staged no driver to
    /// run for it after it was asked twice.
    pub const NO_DRIVER: &str = "no_driver";
}

/// What the runner made of one site the walk was given.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SiteCheck {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub state: SiteState,
    /// For an unreviewed site: one of the [`unreviewed`] reasons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// What the clearance rested on: `guard` or `evidence`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basis: Option<&'static str>,
    /// Why the check did not pass, or could not run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub detail: Vec<String>,
}

/// What the runner read of the lifetime walk's verdicts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Settled {
    pub verdicts: usize,
    pub sites_answered: usize,
    pub verdicts_unreadable: usize,
    pub verdicts_off_site: usize,
    /// Distinct `why` texts among the verdicts read.
    pub distinct_reasons: usize,
    pub cleared: usize,
    pub findings: usize,
    pub unreviewed: usize,
    /// Unreviewed sites by reason.
    pub unreviewed_by_reason: std::collections::BTreeMap<&'static str, usize>,
    pub checks: Vec<SiteCheck>,
}

/// One verdict, and why it could not be read, when it could not. A
/// verdict that does not parse as a whole but names its site is kept
/// with that reason, so the site is left open rather than dropped.
/// `None` for anything else that does not parse.
fn read_verdict(v: serde_json::Value) -> Option<(Verdict, Option<String>)> {
    match serde_json::from_value::<Verdict>(v.clone()) {
        Ok(verdict) => Some((verdict, None)),
        Err(e) => {
            let file = v.get("file")?.as_str()?.to_string();
            let line = usize::try_from(v.get("line")?.as_u64()?).ok()?;
            let holds = v.get("holds").and_then(|h| h.as_bool()).unwrap_or(false);
            let guarantee = v
                .get("guarantee")
                .and_then(|g| g.as_str())
                .unwrap_or_default()
                .to_string();
            Some({
                let why = v
                    .get("why")
                    .and_then(|w| w.as_str())
                    .unwrap_or_default()
                    .to_string();
                let name = v
                    .pointer("/guard/name")
                    .and_then(|n| n.as_str())
                    .unwrap_or_default()
                    .to_string();
                (
                    Verdict {
                        file,
                        line,
                        holds,
                        guarantee,
                        why,
                        guard: Some(Guard {
                            name,
                            ..Guard::default()
                        }),
                        evidence: Vec::new(),
                    },
                    Some(e.to_string()),
                )
            })
        }
    }
}

/// Whether the target defines a function-like macro that builds names
/// by token pasting, whose generated functions only the preprocessor
/// shows.
pub fn has_pasting_macros(target: &Path) -> bool {
    scan_macros(target)
        .defs
        .values()
        .any(|d| !d.pasted.is_empty())
}

/// The system include directories a header resolved from outside the
/// target can sit under, most specific first.
const SYSTEM_INCLUDE_ROOTS: &[&str] = &[
    "/usr/include/x86_64-linux-gnu/",
    "/usr/include/aarch64-linux-gnu/",
    "/usr/local/include/",
    "/usr/include/",
];

/// The headers a preprocessed file took from the system include path
/// that are the target's own: `deps` is `cc -M` output, and a header is
/// the target's when the target holds it, or its template (`.h.in`), at
/// the same include path, or owns its top directory under `include/`
/// (an `include/openssl/` makes every `openssl/...` header the target's).
/// Each comes back as the system path it resolved to.
pub fn shadowed_headers(deps: &str, target: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let paths = deps
        .split_whitespace()
        .filter(|t| *t != "\\" && !t.ends_with(':'))
        .filter(|t| t.starts_with('/') && !t.starts_with("/workspace/"));
    for path in paths {
        let rel = SYSTEM_INCLUDE_ROOTS
            .iter()
            .find_map(|root| path.strip_prefix(root))
            .or_else(|| {
                // A compiler's own include directory.
                path.strip_prefix("/usr/lib/gcc/")
                    .and_then(|r| r.split_once("/include/").map(|(_, rest)| rest))
            });
        let Some(rel) = rel else {
            continue;
        };
        let held = [target.join(rel), target.join("include").join(rel)]
            .iter()
            .any(|p| p.is_file() || p.with_extension("h.in").is_file());
        let top_owned = rel
            .split_once('/')
            .is_some_and(|(top, _)| target.join("include").join(top).is_dir());
        if held || top_owned {
            out.push(path.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What one check of a site's verdict came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eval {
    Cleared(&'static str),
    Finding,
    /// No verdict.
    Unanswered,
    /// A check that ran and did not pass, with why: the walk can answer
    /// it again.
    Failed(Option<&'static str>, Vec<String>),
    /// A check the harness cannot run, with the reason and why.
    Unreviewable(&'static str, Vec<String>),
}

/// The verdicts in a lifetime walk's staging directory: each site's
/// last, and the counts of what was read.
pub struct Read {
    pub by_site: HashMap<Line, (Verdict, Option<String>)>,
    pub verdicts: usize,
    pub unreadable: usize,
    pub off_site: usize,
}

/// Read the verdict files in `staging`, in name order, the later of two
/// for one site standing.
pub fn read_verdicts(staging: &Path, sites: &[Site]) -> Read {
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(staging.join(VERDICTS_DIR))
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths.truncate(MAX_VERDICTS);
    let mut read = Read {
        by_site: HashMap::new(),
        verdicts: 0,
        unreadable: 0,
        off_site: 0,
    };
    for p in paths {
        let small = std::fs::metadata(&p).is_ok_and(|m| m.len() <= VERDICT_BYTES);
        let values: Vec<serde_json::Value> = match std::fs::read_to_string(&p) {
            Ok(t) if small => match serde_json::from_str::<serde_json::Value>(&t) {
                Ok(serde_json::Value::Array(a)) => a,
                Ok(v) => vec![v],
                Err(_) => Vec::new(),
            },
            _ => Vec::new(),
        };
        let parsed: Vec<(Verdict, Option<String>)> =
            values.into_iter().filter_map(read_verdict).collect();
        if parsed.is_empty() {
            read.unreadable += 1;
            continue;
        }
        for (v, unread) in parsed {
            read.verdicts += 1;
            if !sites.iter().any(|s| s.file == v.file && s.line == v.line) {
                read.off_site += 1;
                continue;
            }
            read.by_site.insert((v.file.clone(), v.line), (v, unread));
        }
    }
    read
}

/// Check every site's verdict. A reason two clearances share counts
/// against the second only when it also cites the same evidence.
fn evaluate_all(
    target: &Path,
    sites: &[Site],
    read: &Read,
    generated: &HashMap<String, GenFn>,
) -> Vec<Eval> {
    let mut sources = Sources::with_generated(target, generated);
    let mut shared: HashMap<(String, Vec<Line>), Line> = HashMap::new();
    sites
        .iter()
        .map(|site| {
            let verdict = read.by_site.get(&(site.file.clone(), site.line));
            let eval = evaluate(&mut sources, site, verdict);
            if eval != Eval::Cleared("evidence") {
                return eval;
            }
            let Some((v, _)) = verdict else {
                return eval;
            };
            let mut cited: Vec<Line> = v
                .evidence
                .iter()
                .flatten()
                .map(|c| (c.file.clone(), c.line))
                .collect();
            cited.sort();
            cited.dedup();
            let reason = v.why.split_whitespace().collect::<Vec<_>>().join(" ");
            match shared.get(&(reason.clone(), cited.clone())) {
                Some((f, l)) => Eval::Failed(
                    Some("evidence"),
                    vec![format!(
                        "it gives the reason and cites the evidence the clearance of {f}:{l} does"
                    )],
                ),
                None => {
                    shared.insert((reason, cited), (site.file.clone(), site.line));
                    eval
                }
            }
        })
        .collect()
}

/// Check one site's verdict.
fn evaluate(
    sources: &mut Sources,
    site: &Site,
    verdict: Option<&(Verdict, Option<String>)>,
) -> Eval {
    let listed = !site.paths.is_empty();
    let n = site.paths.len() + site.reentry_paths_unlisted;
    let Some((v, unread)) = verdict else {
        return Eval::Unanswered;
    };
    if let Some(e) = unread {
        return Eval::Failed(None, vec![format!("the verdict does not parse: {e}")]);
    }
    if v.guarantee.trim() == "undecided" {
        return Eval::Unreviewable(unreviewed::UNDECIDED, vec![v.why.clone()]);
    }
    if !v.holds {
        return Eval::Finding;
    }
    if site.reentry_paths_unlisted > 0 {
        return Eval::Unreviewable(
            unreviewed::TOO_MANY_PATHS,
            vec![format!(
                "{n} re-entry paths, more than the {MAX_PATHS} the runner lists"
            )],
        );
    }
    let claims_guard = v.guard.is_some() || v.guarantee.trim() == "guard";
    let (basis, why) = if claims_guard {
        let none = Guard::default();
        (
            "guard",
            guard_unplaced(sources, site, v.guard.as_ref().unwrap_or(&none)),
        )
    } else if listed {
        (
            "guard",
            vec![format!(
                "cleared by `{}`, not by a guard set and tested on each of its {n} listed \
                 re-entry paths",
                v.guarantee.trim()
            )],
        )
    } else {
        ("evidence", evidence_unplaced(sources, site, &v.evidence))
    };
    if why.is_empty() {
        Eval::Cleared(basis)
    } else if why.iter().any(|w| w.starts_with(CANNOT_FOLLOW)) {
        Eval::Unreviewable(unreviewed::CANNOT_FOLLOW, why)
    } else {
        Eval::Failed(Some(basis), why)
    }
}

/// Give every site the walk was sent (`sites`) a state from its verdict
/// in `staging`: cleared when its evidence or guard checks, a finding
/// when the walk's verdict says it does not hold, unreviewed otherwise,
/// with the reason. `not_sent` are the sites of batches never sent,
/// unreviewed. The runner stages no finding of its own.
#[cfg(test)]
pub fn settle(target: &Path, staging: &Path, sites: &[Site], not_sent: &[Site]) -> Settled {
    settle_with(target, staging, sites, not_sent, &HashMap::new())
}

/// [`settle`], with the functions the target's macros generate, read
/// from the preprocessor ([`generated_from_preprocessed`]).
pub fn settle_with(
    target: &Path,
    staging: &Path,
    sites: &[Site],
    not_sent: &[Site],
    generated: &HashMap<String, GenFn>,
) -> Settled {
    let read = read_verdicts(staging, sites);
    let evals = evaluate_all(target, sites, &read, generated);
    let mut settled = Settled {
        verdicts: read.verdicts,
        sites_answered: read.by_site.len(),
        verdicts_unreadable: read.unreadable,
        verdicts_off_site: read.off_site,
        distinct_reasons: read
            .by_site
            .values()
            .map(|(v, _)| v.why.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<HashSet<_>>()
            .len(),
        ..Settled::default()
    };
    let sent = sites.iter().zip(evals);
    let unsent = not_sent
        .iter()
        .map(|s| (s, Eval::Unreviewable(unreviewed::NOT_SENT, Vec::new())));
    for (site, eval) in sent.chain(unsent) {
        let (state, reason, basis, detail) = match eval {
            Eval::Cleared(b) => (SiteState::Cleared, None, Some(b), Vec::new()),
            Eval::Finding => (SiteState::Finding, None, None, Vec::new()),
            Eval::Unanswered => (
                SiteState::Unreviewed,
                Some(unreviewed::NO_VERDICT),
                None,
                Vec::new(),
            ),
            Eval::Failed(None, d) => (SiteState::Unreviewed, Some(unreviewed::UNREADABLE), None, d),
            Eval::Failed(b, d) => (SiteState::Unreviewed, Some(unreviewed::CHECK_FAILED), b, d),
            Eval::Unreviewable(r, d) => (SiteState::Unreviewed, Some(r), None, d),
        };
        match state {
            SiteState::Cleared => settled.cleared += 1,
            SiteState::Finding => settled.findings += 1,
            SiteState::Unreviewed => {
                settled.unreviewed += 1;
                *settled
                    .unreviewed_by_reason
                    .entry(reason.unwrap_or(unreviewed::NO_VERDICT))
                    .or_insert(0) += 1;
            }
        }
        settled.checks.push(SiteCheck {
            file: site.file.clone(),
            line: site.line,
            kind: site.kind,
            function: site.function.clone(),
            state,
            reason,
            basis,
            detail,
        });
    }
    let staged = staged_findings(staging);
    for c in &mut settled.checks {
        if c.state == SiteState::Cleared && found_at(&staged, &c.file, c.line, c.kind) {
            settled.cleared -= 1;
            settled.findings += 1;
            c.state = SiteState::Finding;
            c.basis = None;
            c.detail.push(CLEARED_WITH_A_FINDING.to_string());
        }
    }
    settled
}

/// What a site's record says when the review cleared it and also staged a
/// finding of the site's own kind on its line: the finding is what the run
/// reports, so it decides the state.
pub const CLEARED_WITH_A_FINDING: &str = "the review's verdict cleared the site and the review staged a finding on its line; the \
     finding stands";

/// The most sites in one turn of sites sent again because the walk left
/// them unanswered. A group with more is split.
pub const RESEND_SITES: usize = 8;

/// The most rounds of sending the unanswered sites again. A round ends
/// the walk's follow-ups early when the round before it answered none.
pub const RESEND_ROUNDS: usize = 4;

/// The most sites sent alone, one a turn, after the rounds.
pub const SINGLE_SITES: usize = 40;

/// How many turns of unanswered sites in a row may decide none before no
/// more are sent. An undecided verdict decides nothing.
pub const IDLE_TURNS: usize = 3;

/// The turns the lifetime walk is sent after its first: the further
/// batches; then, once, a turn showing each check that did not pass
/// (and each site found not to hold with no finding staged, or cleared
/// with a finding of its own kind staged on its line), for the walk to
/// answer again; then the sites still unanswered, at most
/// [`RESEND_SITES`] a turn, again in each round (up to
/// [`RESEND_ROUNDS`]) while the round before answered at least one, and
/// last each alone. After [`IDLE_TURNS`] of these in a row that decide no
/// site, no more are sent. A site
/// still without a verdict after that is unreviewed. What the walk
/// answers to these decides each site's state.
pub struct FollowUps {
    target: std::path::PathBuf,
    staging: std::path::PathBuf,
    batches: Vec<Vec<Group>>,
    sent: usize,
    checked: bool,
    /// The turns to send, each with whether it carries unanswered sites.
    queue: std::collections::VecDeque<(bool, String)>,
    /// For the last turn of unanswered sites sent: how many sites had been
    /// decided before it.
    decided_before: Option<usize>,
    /// How many such turns in a row decided none.
    idle: usize,
    generated: HashMap<String, GenFn>,
    /// Rounds of unanswered sites sent so far, and how many were open
    /// when the last one was sent.
    resends: usize,
    last_open: Option<usize>,
    singles_sent: bool,
}

impl FollowUps {
    pub fn new(
        target: &Path,
        staging: &Path,
        batches: Vec<Vec<Group>>,
        generated: HashMap<String, GenFn>,
    ) -> Self {
        FollowUps {
            generated,
            target: target.to_path_buf(),
            staging: staging.to_path_buf(),
            sent: usize::from(!batches.is_empty()),
            batches,
            checked: false,
            queue: Default::default(),
            decided_before: None,
            idle: 0,
            resends: 0,
            last_open: None,
            singles_sent: false,
        }
    }

    /// The next turn's prompt, if there is one.
    pub fn next_turn(&mut self) -> Option<String> {
        if self.sent < self.batches.len() {
            let p = batch_prompt(&self.batches, self.sent);
            self.sent += 1;
            return Some(p);
        }
        if let Some(before) = self.decided_before.take() {
            self.idle = if self.decided() > before {
                0
            } else {
                self.idle + 1
            };
        }
        if self.idle >= IDLE_TURNS {
            return None;
        }
        if !self.checked {
            self.checked = true;
            self.plan();
        }
        if self.queue.is_empty() {
            self.resend_round();
        }
        if self.queue.is_empty() && !self.singles_sent {
            self.singles_sent = true;
            self.single_sites();
        }
        let (open, prompt) = self.queue.pop_front()?;
        if open {
            self.decided_before = Some(self.decided());
        }
        Some(prompt)
    }

    /// How many sites have a verdict that decides them.
    fn decided(&self) -> usize {
        let sites: Vec<Site> = self
            .batches
            .iter()
            .flatten()
            .flat_map(|g| g.sites.iter().cloned())
            .collect();
        read_verdicts(&self.staging, &sites)
            .by_site
            .values()
            .filter(|(v, _)| v.guarantee.trim() != "undecided")
            .count()
    }

    /// Each site still without a verdict after the rounds, alone: one turn
    /// with only its function and the question, up to [`SINGLE_SITES`].
    fn single_sites(&mut self) {
        let singles: Vec<Group> = self
            .unanswered()
            .into_iter()
            .flat_map(|g| {
                g.sites
                    .iter()
                    .map(|s| Group {
                        sites: vec![s.clone()],
                        ..g.clone()
                    })
                    .collect::<Vec<_>>()
            })
            .take(SINGLE_SITES)
            .collect();
        let total = singles.len();
        for (k, g) in singles.iter().enumerate() {
            self.queue.push_back((true, format!(
                "Lifetime review, one site, {} of {}: this site still has no verdict. Answer it \
                 alone, from the function below: write its verdict under `sites/`, numbered on \
                 from the last verdict file you wrote. It holds, with evidence that checks; or \
                 it does not hold, with a finding staged; or, when you can neither cite \
                 evidence that checks nor show a path that breaks it, write the verdict with \
                 `holds` false, `guarantee` `undecided` and in `why` what stops you. The runner \
                 records an undecided site as unreviewed with that reason.\n\n## Site\n{}",
                k + 1,
                total,
                sites_section(std::slice::from_ref(g), 0)
            )));
        }
    }

    /// The sites with no verdict yet, each in its group, the groups split
    /// so no turn carries more than [`RESEND_SITES`].
    fn unanswered(&self) -> Vec<Group> {
        let groups: Vec<&Group> = self.batches.iter().flatten().collect();
        let sites: Vec<Site> = groups
            .iter()
            .flat_map(|g| g.sites.iter().cloned())
            .collect();
        let read = read_verdicts(&self.staging, &sites);
        let evals = evaluate_all(&self.target, &sites, &read, &self.generated);
        let open: HashSet<Line> = sites
            .iter()
            .zip(&evals)
            .filter(|(_, e)| matches!(e, Eval::Unanswered))
            .map(|(s, _)| (s.file.clone(), s.line))
            .collect();
        groups
            .iter()
            .flat_map(|g| {
                let mine: Vec<Site> = g
                    .sites
                    .iter()
                    .filter(|s| open.contains(&(s.file.clone(), s.line)))
                    .cloned()
                    .collect();
                mine.chunks(RESEND_SITES)
                    .map(|c| Group {
                        sites: c.to_vec(),
                        ..(*g).clone()
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Queue one more round of the sites still without a verdict, while
    /// rounds remain and the round before answered at least one.
    fn resend_round(&mut self) {
        if self.resends >= RESEND_ROUNDS {
            return;
        }
        let open = self.unanswered();
        let n: usize = open.iter().map(|g| g.sites.len()).sum();
        if n == 0 || self.last_open.is_some_and(|before| n >= before) {
            return;
        }
        self.resends += 1;
        self.last_open = Some(n);
        let mut turns: Vec<Vec<Group>> = Vec::new();
        let mut count = 0;
        for g in open {
            if turns.is_empty() || count + g.sites.len() > RESEND_SITES {
                turns.push(Vec::new());
                count = 0;
            }
            count += g.sites.len();
            turns.last_mut().expect("pushed").push(g);
        }
        let total = turns.len();
        for (k, chunk) in turns.iter().enumerate() {
            self.queue.push_back((true, format!(
                "Lifetime review, sites you have not answered, {} of {}: the sites below have no \
                 verdict yet. Review them as the walk's instructions say: one verdict per site \
                 under `sites/`, numbered on from the last verdict file you wrote, with evidence \
                 that checks, and a finding for each site that does not hold. A site left without \
                 a verdict is recorded as unreviewed.\n\n## Sites\n{}",
                k + 1,
                total,
                sites_section(chunk, 0)
            )));
        }
    }

    /// Read the verdicts so far and queue the second answers asked for
    /// and the sites to send again.
    fn plan(&mut self) {
        let groups: Vec<&Group> = self.batches.iter().flatten().collect();
        let sites: Vec<Site> = groups
            .iter()
            .flat_map(|g| g.sites.iter().cloned())
            .collect();
        let read = read_verdicts(&self.staging, &sites);
        let evals = evaluate_all(&self.target, &sites, &read, &self.generated);
        let found = staged_findings(&self.staging);
        let mut sources = Sources::new(&self.target);
        let mut again = Vec::new();
        for (site, eval) in sites.iter().zip(&evals) {
            match eval {
                Eval::Failed(_, why) => again.push((site, why.clone())),
                Eval::Finding => {
                    let func = sources.function_of(&site_cite(site));
                    let has = found.iter().any(|((f, l), _)| {
                        *f == site.file
                            && (*l == site.line
                                || func
                                    .as_ref()
                                    .is_some_and(|fu| fu.start <= *l && *l <= fu.end))
                    });
                    if !has {
                        again.push((
                            site,
                            vec![
                                if is_c(&site.file) {
                                    "your verdict says it does not hold, but no finding is \
                                     staged in its function: stage it with its driver, as step 4 \
                                     says"
                                } else {
                                    "your verdict says it does not hold, but no finding is \
                                     staged in its function: stage it, as step 4 says"
                                }
                                .to_string(),
                            ],
                        ));
                    }
                }
                Eval::Cleared(_) if found_at(&found, &site.file, site.line, site.kind) => {
                    again.push((
                        site,
                        vec![
                            "your verdict says it holds, but a finding of yours is staged on \
                             this line, and a site is one or the other: write the verdict that \
                             it does not hold. While the finding is staged, it decides the site"
                                .to_string(),
                        ],
                    ));
                }
                _ => {}
            }
        }
        let undriven = undriven_findings(&self.staging);
        if !again.is_empty() || !undriven.is_empty() {
            self.queue
                .push_back((false, recheck_prompt(&again, &undriven)));
        }
        // The sites left without a verdict are sent again by
        // [`FollowUps::resend_round`].
    }
}

/// The `stable_id` of each memory-safety finding staged in a walk's
/// staging directory that no driver names.
fn undriven_findings(staging: &Path) -> Vec<String> {
    let read = |dir: &str| -> Vec<serde_json::Value> {
        std::fs::read_dir(staging.join(dir))
            .map(|d| {
                d.flatten()
                    .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                    .filter_map(|t| serde_json::from_str(&t).ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let driven: HashSet<String> = read(super::lyrik_cexec::DRIVERS_DIR)
        .iter()
        .filter_map(|d| d.get("finding")?.as_str().map(str::to_string))
        .collect();
    let mut out: Vec<String> = read("findings")
        .into_iter()
        .filter(super::lyrik_cexec::is_c_memory_safety)
        .filter_map(|f| f.get("stable_id")?.as_str().map(str::to_string))
        .filter(|id| !driven.contains(id))
        .collect();
    out.sort();
    out
}

/// Whether a finding of a site's own kind is staged on its line.
fn found_at(staged: &[(Line, String)], file: &str, line: usize, kind: SiteKind) -> bool {
    staged
        .iter()
        .any(|((f, l), class)| f == file && *l == line && kind.answered_by(class))
}

/// The location and class of each finding staged in a walk's staging
/// directory.
fn staged_findings(staging: &Path) -> Vec<(Line, String)> {
    std::fs::read_dir(staging.join("findings"))
        .map(|d| {
            d.flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .filter_map(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .filter_map(|v| {
                    Some((
                        v.pointer("/location/file")?.as_str()?.to_string(),
                        usize::try_from(v.pointer("/location/line_start")?.as_u64()?).ok()?,
                    ))
                    .map(|at| {
                        let id = v.get("stable_id").and_then(serde_json::Value::as_str);
                        let class = id.and_then(|i| i.split("::").next()).unwrap_or_default();
                        (at, class.to_string())
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The sites whose clearance did not check, for the executed
/// reproduction step.
pub fn check_failed_sites(settled: &Settled) -> Vec<(String, usize)> {
    settled
        .checks
        .iter()
        .filter(|c| c.state == SiteState::Unreviewed && c.reason == Some(unreviewed::CHECK_FAILED))
        .filter(|c| is_c(&c.file))
        .map(|c| (c.file.clone(), c.line))
        .collect()
}

/// What the executed reproduction showed of a site whose clearance did
/// not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    /// A report of a kind that fits landed on the site's path.
    Reproduced,
    /// The review's driver ran, or could not be built or run, with no
    /// report that counts.
    NotReproduced,
    /// The review staged no driver for it, after the second ask.
    NoDriver,
}

/// Apply what the executed reproduction showed of a site whose
/// clearance did not check: a report that fits makes it a finding; no
/// driver leaves it unreviewed with reason `no_driver`; anything else
/// leaves it unreviewed as `check_failed`. Either way its detail says
/// what ran.
pub fn apply_execution(
    settled: &mut Settled,
    file: &str,
    line: usize,
    outcome: Execution,
    detail: String,
) {
    let Some(c) = settled
        .checks
        .iter_mut()
        .find(|c| c.file == file && c.line == line && c.reason == Some(unreviewed::CHECK_FAILED))
    else {
        return;
    };
    c.detail.push(detail);
    let to = match outcome {
        Execution::NotReproduced => return,
        Execution::NoDriver => {
            c.reason = Some(unreviewed::NO_DRIVER);
            Some(unreviewed::NO_DRIVER)
        }
        Execution::Reproduced => {
            c.state = SiteState::Finding;
            c.reason = None;
            settled.findings += 1;
            settled.unreviewed = settled.unreviewed.saturating_sub(1);
            None
        }
    };
    if let Some(n) = settled
        .unreviewed_by_reason
        .get_mut(unreviewed::CHECK_FAILED)
    {
        *n = n.saturating_sub(1);
        if *n == 0 {
            settled
                .unreviewed_by_reason
                .remove(unreviewed::CHECK_FAILED);
        }
    }
    if let Some(reason) = to {
        *settled.unreviewed_by_reason.entry(reason).or_default() += 1;
    }
}

/// The turn that shows the walk each check that did not pass, for a
/// second answer.
fn recheck_prompt(again: &[(&Site, Vec<String>)], undriven: &[String]) -> String {
    let mut out = String::from("Lifetime review, second answers.");
    if !again.is_empty() {
        out.push_str(
            " The runner checked your verdicts, and the checks below did not pass. For each \
             site, write a new verdict file under `sites/`, numbered on from the last you \
             wrote: either evidence (or a guard) that checks, citing each line with its quote, \
             or a verdict that the site does not hold, with its finding and its driver staged. \
             Your second answer decides the site: cleared if it checks, a finding if it does \
             not hold. One that still does not check leaves the site unreviewed.",
        );
        if again.iter().any(|(s, _)| is_c(&s.file)) {
            out.push_str(
                " For each site in a C file \
                 whose clearance you give again, also write a driver for it, as step 4 says, its \
                 `finding` the site's id below (`site::<file>:<line>`), with the call that drives \
                 the path to the release or the use your clearance says cannot happen. If the \
                 clearance still does not check, the runner runs it: a sanitizer report of a use \
                 after free or a double free on the site's path makes the site a finding with \
                 that evidence; with none, it stays unreviewed.",
            );
        }
        out.push_str("\n\n");
        for (site, why) in again {
            out.push_str(&format!(
                "- `{}:{}` ({}, `{}()`{}): {}\n",
                site.file,
                site.line,
                site.kind.words(),
                site.function.as_deref().unwrap_or("file scope"),
                if is_c(&site.file) {
                    let id = super::lyrik_cexec::site_id(&site.file, site.line);
                    format!(", driver `{id}`")
                } else {
                    String::new()
                },
                why.join("; ")
            ));
        }
    }
    if !undriven.is_empty() {
        out.push_str(
            "\nThese findings you staged have no driver. Write one for each, as step 4 says, \
             its `finding` the `stable_id` below; the runner runs it, and without one the \
             finding is not reproduced:\n\n",
        );
        for id in undriven {
            out.push_str(&format!("- `{id}`\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = r#"
#include <stdlib.h>
/* a comment naming free(x) and cb(y) */
static void update(struct ctx *m, struct entry *e)
{
  const char *s = "free(z) in a string";
  m->socket_cb(m, e->fd, e->user);
  e->announced = 1;
}

static void forget(struct ctx *m, struct entry *e)
{
  hash_table_delete(&m->entries, e->fd);
  free(e->buf);
  e->buf = NULL;
}

static int remember(apr_pool_t *p, struct cache *c, struct conf *cf)
{
  cf->name = apr_pstrdup(p, "x");
  char *tmp = apr_pstrdup(p, "y");
  util_cache_insert(c, cf);
  if (x == apr_palloc(p, 4)) return 0;
  return 0;
}
"#;

    #[test]
    fn comments_and_strings_do_not_make_sites() {
        let sites = sites_in("a.c", SRC);
        assert!(
            !sites.iter().any(|s| s.line == 3 || s.line == 6),
            "{sites:#?}"
        );
    }

    #[test]
    fn each_kind_of_site_is_found_with_its_function() {
        let sites = sites_in("a.c", SRC);
        let got: Vec<(usize, SiteKind, &str, Option<&str>)> = sites
            .iter()
            .map(|s| (s.line, s.kind, s.callee.as_str(), s.function.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                (7, SiteKind::HeldAcrossCall, "socket_cb", Some("update")),
                (13, SiteKind::Release, "hash_table_delete", Some("forget")),
                (14, SiteKind::Release, "free", Some("forget")),
                (
                    20,
                    SiteKind::StoredReference,
                    "apr_pstrdup",
                    Some("remember")
                ),
                (
                    22,
                    SiteKind::LongLivedInsert,
                    "util_cache_insert",
                    Some("remember")
                ),
            ]
        );
    }

    const HEADER: &str = "\
struct conn { apr_array_header_t *certs; int port; const char *name; void *r; };
struct dir { apr_array_header_t *certs; int port; };
";

    const STORES: &str = r#"#include "conn.h"
static void make(struct dir *dc, struct conn *l, void *r, int port, const char *h)
{
  l->certs = copy_header_only(l->pool,
                              dc->certs);
  l->port = dc->port;
  l->r = r;
  l->name = (const char *)l->pool;
  char buf[8];
  l->name = buf;
  struct conn tmp;
  tmp.certs = dc->certs;
  if (port) l->name = h;
  l->port = port;
  l->certs = NULL;
}
"#;

    fn stores(sites: &[Site]) -> Vec<(usize, String, Vec<String>)> {
        sites
            .iter()
            .filter(|s| matches!(s.kind, SiteKind::StoredReference | SiteKind::SharedCopy))
            .map(|s| (s.line, s.holder.clone().unwrap(), s.sources.clone()))
            .collect()
    }

    /// A store is a site by its effect: a pointer, or a container of
    /// them, stored into a field from storage rooted in another object,
    /// the request or the stack, whatever the function called.
    #[test]
    fn a_store_from_storage_the_holder_does_not_own_is_a_site_by_its_effect() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("include")).unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("include/conn.h"), HEADER).unwrap();
        std::fs::write(tmp.path().join("src/make.c"), STORES).unwrap();
        let (_, all) = review(
            tmp.path(),
            &[ScopedFile {
                path: "src/make.c".into(),
                lines: STORES.lines().count(),
            }],
        );
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            stores(&all),
            vec![
                (4, "l->certs".to_string(), owned(&["l", "dc"]).split_off(1)),
                (7, "l->r".to_string(), owned(&["r"])),
                (10, "l->name".to_string(), owned(&["buf"])),
                (13, "l->name".to_string(), owned(&["h"])),
            ],
            "{all:#?}"
        );
        let copy = all.iter().find(|s| s.line == 4).unwrap();
        assert_eq!(copy.callee, "copy_header_only");
        // A copy of a container of the holder's type: it asks about the
        // elements. A pointer from a parameter is a plain store.
        assert_eq!(copy.kind, SiteKind::SharedCopy);
        assert_eq!(copy.shares.as_deref(), Some("dc->certs"));
        for line in [7, 10, 13] {
            let s = all.iter().find(|s| s.line == line).unwrap();
            assert_eq!(s.kind, SiteKind::StoredReference, "{s:?}");
        }
        assert_eq!(copy.function.as_deref(), Some("make"));
    }

    /// Without the header the field types are unknown: a copy into a
    /// field is still a store when the value's own shape says pointer,
    /// and a pool allocator's name adds the rest.
    #[test]
    fn without_declarations_a_store_needs_a_pointer_by_shape_or_an_allocator() {
        let src = "\
static void f(struct a *x, struct b *y, struct r *r)
{
  x->p = &y->q;
  x->s = apr_pstrdup(r->pool, y->name);
  x->n = y->count;
}
";
        let got = stores(&sites_in("f.c", src));
        assert_eq!(
            got,
            vec![
                (3, "x->p".to_string(), vec!["y".to_string()]),
                (
                    4,
                    "x->s".to_string(),
                    vec!["r".to_string(), "y".to_string()]
                ),
            ],
            "{got:?}"
        );
    }

    #[test]
    fn a_pool_allocation_counts_only_when_stored_into_a_holder() {
        let sites = sites_in("a.c", SRC);
        assert!(
            !sites.iter().any(|s| s.line == 21 || s.line == 23),
            "{sites:#?}"
        );
    }

    /// A call given a pool the target's own headers declare is a pool
    /// allocation whatever its name: httpd's util_ldap.c:901 stores
    /// apr_array_copy_hdr(l->pool, ...) into the connection, and the header
    /// declares `apr_pool_t *pool` in it.
    #[test]
    fn a_call_given_a_pool_the_headers_declare_is_a_pool_allocation() {
        let header = "typedef struct util_ldap_connection_t {\n    apr_pool_t *pool;\n    \
                      const char *host;\n} util_ldap_connection_t;\n";
        let src = "static void find(util_ldap_connection_t *l, dir_conf *dc)\n{\n    \
                   l->client_certs = apr_array_copy_hdr(l->pool, dc->client_certs);\n    \
                   l->other = lookup_thing(l->size, dc->client_certs);\n}\n";
        let headers = declarations(&mask(header));
        let sites = sites_with("modules/ldap/util_ldap.c", src, &headers);
        assert!(
            sites
                .iter()
                .any(|s| s.line == 3 && s.callee == "apr_array_copy_hdr"),
            "{sites:#?}"
        );
        // Without the header nothing says l->pool is a pool, and no name
        // rule covers the call.
        assert!(
            !sites_in("modules/ldap/util_ldap.c", src)
                .iter()
                .any(|s| s.line == 3),
        );
        // A call given no pool is not one.
        assert!(!sites.iter().any(|s| s.line == 4), "{sites:#?}");
        assert!(is_pool_type("apr_pool_t") && is_pool_type("struct arena"));
        assert!(!is_pool_type("apr_array_header_t"));
    }

    /// A template the build fills in is C source too: OpenSSL's
    /// providers keep code in `.c.in` files.
    #[test]
    fn a_c_template_is_reviewed() {
        assert!(is_c("providers/implementations/kem/rsa_kem.c.in"));
        assert!(is_c("include/openssl/x.h.in") && is_c("a.c") && is_c("a.h"));
        assert!(!is_c("Makefile.in") && !is_c("a.py"));
    }

    #[test]
    fn groups_are_by_function_and_ordered_by_what_is_at_stake() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.c"), SRC).unwrap();
        std::fs::write(tmp.path().join("b.py"), "free(x)\n").unwrap();
        let files = vec![
            ScopedFile {
                path: "a.c".into(),
                lines: SRC.lines().count(),
            },
            ScopedFile {
                path: "b.py".into(),
                lines: 1,
            },
        ];
        let (groups, all) = review(tmp.path(), &files);
        assert_eq!(all.len(), 5);
        let order: Vec<&str> = groups
            .iter()
            .map(|g| g.function.as_deref().unwrap())
            .collect();
        assert_eq!(order, vec!["update", "remember", "forget"]);
        assert_eq!(groups[0].first_line, 4);
        assert!(groups[0].code.iter().any(|l| l.contains("m->socket_cb(")));
    }

    #[test]
    fn the_walk_text_carries_each_site_its_code_and_the_expectations() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.c"), SRC).unwrap();
        let files = vec![ScopedFile {
            path: "a.c".into(),
            lines: 25,
        }];
        let (groups, _) = review(tmp.path(), &files);
        let text = skill_text(std::slice::from_ref(&groups));
        assert!(text.starts_with("---\nname: lifetime-review\n"), "{text}");
        assert!(
            text.contains("- line 7: call through a function pointer (`socket_cb`)"),
            "{text}"
        );
        assert!(
            text.contains("    7    m->socket_cb(m, e->fd, e->user);"),
            "{text}"
        );
        for rule in [
            "CWE-416",
            "MEM30-C",
            "DCL30-C",
            "CWE-415",
            "apr_palloc",
            "CWE-762",
            "reference-counted object",
        ] {
            assert!(text.contains(rule), "{rule}");
        }
    }

    /// A comparator and a setting's declaration are sites as a whole: a
    /// clearance cites the function, or one that reads the setting.
    #[test]
    fn a_comparator_and_a_declared_setting_get_the_same_states() {
        let tmp = tempfile::tempdir().unwrap();
        let write = |f: &str, t: &str| std::fs::write(tmp.path().join(f), t).unwrap();
        write(
            "c.h",
            "struct tls_config {\n  char *ca;\n  char *key;\n};\n",
        );
        write(
            "tls.c",
            "int set_option(struct tls_config *c, char *v)\n{\n  c->ca = v;\n  c->key = v;\n}\nint tls_setup(struct tls_config *c)\n{\n  use(c->ca);\n  use(c->key);\n}\nint same_tls(struct tls_config *a, struct tls_config *b)\n{\n  return cmp(a->ca, b->ca);\n}\nint order(const void *a, const void *b)\n{\n  return 1;\n}\nvoid all(void)\n{\n  qsort(v, n, 4, order);\n}\n",
        );
        let scoped: Vec<ScopedFile> = ["c.h", "tls.c"]
            .iter()
            .map(|p| ScopedFile {
                path: p.to_string(),
                lines: 1,
            })
            .collect();
        let (groups, mut all) = review(tmp.path(), &scoped);
        all.retain(|s| s.kind != SiteKind::StoredReference);
        let at: Vec<(&str, usize, SiteKind)> = all
            .iter()
            .map(|s| (s.file.as_str(), s.line, s.kind))
            .collect();
        assert_eq!(
            at,
            [
                ("c.h", 3, SiteKind::UncomparedSetting),
                ("tls.c", 11, SiteKind::UncomparedSetting),
                ("tls.c", 15, SiteKind::Comparator),
            ]
        );
        let text = sites_section(&groups, 0);
        assert!(text.contains("`c.h`, lines 1-4\n"), "{text}");
        assert!(text.contains("    3    char *key;"), "{text}");
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let verdict = |n: usize, v: serde_json::Value| {
            std::fs::write(
                staging.join(VERDICTS_DIR).join(format!("site-{n}.json")),
                v.to_string(),
            )
            .unwrap()
        };
        let cite = |line: usize, quote: &str| serde_json::json!([{"file": "tls.c", "line": line, "quote": quote}]);
        verdict(
            1,
            serde_json::json!({"file": "c.h", "line": 3, "holds": true, "guarantee": "checked", "why": "used once", "evidence": cite(9, "use(c->key);")}),
        );
        verdict(
            2,
            serde_json::json!({"file": "tls.c", "line": 11, "holds": false, "guarantee": "none", "why": "leaves out key"}),
        );
        verdict(
            3,
            serde_json::json!({"file": "tls.c", "line": 15, "holds": true, "guarantee": "checked", "why": "never equal", "evidence": cite(17, "return 1;")}),
        );
        let states: Vec<SiteState> = settle(tmp.path(), &staging, &all, &[])
            .checks
            .iter()
            .map(|c| c.state)
            .collect();
        assert_eq!(
            states,
            [SiteState::Cleared, SiteState::Finding, SiteState::Cleared]
        );
        // A line that does not name the setting shows nothing about it.
        verdict(
            1,
            serde_json::json!({"file": "c.h", "line": 3, "holds": true, "guarantee": "checked", "why": "used once", "evidence": cite(8, "use(c->ca);")}),
        );
        let s = settle(tmp.path(), &staging, &all, &[]);
        assert_eq!(s.checks[0].state, SiteState::Unreviewed);
    }

    /// A site in PHP or JavaScript gets the same three states by the same
    /// check: each quote on its line, each chain from the site's function
    /// through what it calls. A script's own code is the place of a site
    /// that is in no function, and no driver is asked for.
    #[test]
    fn php_and_javascript_sites_get_the_same_states() {
        let tmp = tempfile::tempdir().unwrap();
        let write = |f: &str, t: &str| std::fs::write(tmp.path().join(f), t).unwrap();
        write(
            "page.php",
            "<?php\n$title = clean($_GET['t']);\necho '<h1>' . $title . '</h1>';\nfunction clean($s)\n{\n    return preg_replace('/\\W/', '', $s);\n}\n",
        );
        write(
            "api.js",
            "function load(id) {\n  const x = Cache.getThing(id);\n  if (!x) return;\n  x.go();\n}\nfunction again(id) {\n  const x = Cache.getThing(id);\n  if (!x) return;\n  x.go();\n}\nfunction show(id) {\n  ensure(id);\n  const x = Cache.getThing(id);\n  save(x);\n  return x.name;\n}\nfunction other(id) {\n  const y = Cache.getThing(id);\n  save(y);\n  return y.name;\n}\nfunction ensure(id) {\n  if (!Cache.getThing(id)) throw new Error(id);\n}\n",
        );
        let scoped: Vec<ScopedFile> = ["api.js", "page.php"]
            .iter()
            .map(|p| ScopedFile {
                path: p.to_string(),
                lines: 1,
            })
            .collect();
        let (groups, all) = review(tmp.path(), &scoped);
        let at: Vec<(&str, usize, SiteKind, Option<&str>)> = all
            .iter()
            .map(|s| (s.file.as_str(), s.line, s.kind, s.function.as_deref()))
            .collect();
        assert_eq!(
            at,
            [
                ("api.js", 13, SiteKind::EmptyResult, Some("show")),
                ("api.js", 18, SiteKind::EmptyResult, Some("other")),
                ("page.php", 3, SiteKind::OutputEncoding, None),
            ]
        );
        let text = skill_text(std::slice::from_ref(&groups));
        assert!(text.contains("```js") && text.contains("```php"), "{text}");
        assert!(!text.contains("drivers/driver-NNN.json"), "{text}");
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let verdict = |n: usize, v: serde_json::Value| {
            std::fs::write(
                staging.join(VERDICTS_DIR).join(format!("site-{n}.json")),
                v.to_string(),
            )
            .unwrap()
        };
        let cite = |f: &str, line: usize, quote: &str| serde_json::json!({"file": f, "line": line, "quote": quote});
        verdict(
            1,
            serde_json::json!({"file": "api.js", "line": 13, "holds": true, "guarantee": "checked", "why": "refused before", "evidence": [[cite("api.js", 12, "ensure(id);"), cite("api.js", 23, "throw new Error(id)")]]}),
        );
        verdict(
            2,
            serde_json::json!({"file": "api.js", "line": 18, "holds": true, "guarantee": "checked", "why": "refused before", "evidence": [[cite("api.js", 12, "ensure(id);")]]}),
        );
        verdict(
            3,
            serde_json::json!({"file": "page.php", "line": 3, "holds": true, "guarantee": "checked", "why": "only word characters", "evidence": [[cite("page.php", 2, "$title = clean("), cite("page.php", 6, "preg_replace(")]]}),
        );
        let s = settle(tmp.path(), &staging, &all, &[]);
        let states: Vec<SiteState> = s.checks.iter().map(|c| c.state).collect();
        assert_eq!(
            states,
            [
                SiteState::Cleared,
                SiteState::Unreviewed,
                SiteState::Cleared
            ],
            "{:?}",
            s.checks
        );
        assert!(check_failed_sites(&s).is_empty());
    }

    /// A site in a macro is answered by a line of its definition, or by one
    /// of a function that uses it, and by no other.
    #[test]
    fn a_macro_s_definition_is_the_scope_of_its_site() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("m.c"),
            "#define IS_NAME(k) \\\n  ((k) == K_A || (k) == K_B)\nint f(int k)\n{\n  return IS_NAME(k);\n}\nint g(int k)\n{\n  return k;\n}\n",
        )
        .unwrap();
        let site = Site::at("m.c", 1, SiteKind::MissingGuard, "IS_NAME".into(), None);
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        for (line, quote, state) in [
            (1, "#define IS_NAME(k)", SiteState::Cleared),
            (2, "(k) == K_A", SiteState::Cleared),
            (5, "return IS_NAME(k);", SiteState::Cleared),
            (9, "return k;", SiteState::Unreviewed),
        ] {
            std::fs::write(
                staging.join(VERDICTS_DIR).join("site-1.json"),
                serde_json::json!({"file": "m.c", "line": 1, "holds": true, "guarantee": "checked",
                    "why": "each member is decided", "evidence": [[{"file": "m.c", "line": line, "quote": quote}]]})
                .to_string(),
            )
            .unwrap();
            let s = settle(tmp.path(), &staging, std::slice::from_ref(&site), &[]);
            assert_eq!(s.checks[0].state, state, "{line}: {:?}", s.checks);
        }
    }

    /// The expectations are class knowledge: no CVE identifier and no
    /// line reference.
    #[test]
    fn the_expectations_name_no_cve_and_no_line() {
        for k in [
            SiteKind::HeldAcrossCall,
            SiteKind::LongLivedInsert,
            SiteKind::SharedCopy,
            SiteKind::StoredReference,
            SiteKind::Release,
            SiteKind::OptionalField,
            SiteKind::Comparator,
            SiteKind::OutputEncoding,
            SiteKind::UncomparedSetting,
            SiteKind::MissingGuard,
            SiteKind::EmptyResult,
        ] {
            let e = expectation(k);
            assert!(!e.contains("CVE"), "{e}");
            assert!(!e.contains("line "), "{e}");
            assert!(!e.contains(".c:"), "{e}");
        }
    }

    const GUARDED: &str = "\
#include <stdlib.h>
static void set_busy(struct mod *m, int v)
{
  m->busy = v;
}

static void drop_entry(struct mod *m, struct entry *e)
{
  free(e);
}

int api_pause(struct mod *m, struct entry *e)
{
  if(m->busy)
    m->deferred = 1;
  drop_entry(m, e);
  return 0;
}

int api_remove(struct mod *m, struct entry *e)
{
  if(m->busy)
    return -1;
  drop_entry(m, e);
  return 0;
}

static void update(struct mod *m, struct entry *e)
{
  set_busy(m, 1);
  m->cb(m, e);
  set_busy(m, 0);
  e->state = 2;
}
";

    /// The 1-based line of `GUARDED` holding `text`, after line `after`.
    fn at(text: &str, after: usize) -> Cite {
        let (i, l) = GUARDED
            .lines()
            .enumerate()
            .skip(after)
            .find(|(_, l)| l.contains(text))
            .unwrap_or_else(|| panic!("{text}"));
        Cite {
            file: "m.c".into(),
            line: i + 1,
            quote: l.trim().to_string(),
        }
    }

    fn guarded() -> (tempfile::TempDir, Site) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("m.c"), GUARDED).unwrap();
        let site = sites_in("m.c", GUARDED)
            .into_iter()
            .find(|s| s.kind == SiteKind::HeldAcrossCall)
            .unwrap();
        (tmp, site)
    }

    /// A guard through the entry point named in `api`: set before the
    /// call, the path re-entering there and reaching the free, checked
    /// by that entry point's `if`.
    fn guard_via(api: &str) -> Guard {
        let entry = at(&format!("int {api}("), 0).line;
        Guard {
            name: "busy".into(),
            set: vec![vec![at("set_busy(m, 1);", 0), at("m->busy = v;", 0)]],
            path: vec![vec![
                at("m->cb(m, e);", 0),
                at("drop_entry(m, e);", entry),
                at("free(e);", 0),
            ]],
            checked: vec![vec![at("if(m->busy)", entry)]],
        }
    }

    /// A guard set before the call and tested on the path by an `if`
    /// that leaves it is placed.
    #[test]
    fn a_guard_set_before_the_call_and_tested_on_the_path_is_placed() {
        let (tmp, site) = guarded();
        let why = guard_unplaced(
            &mut Sources::new(tmp.path()),
            &site,
            &guard_via("api_remove"),
        );
        assert!(why.is_empty(), "{why:?}");
    }

    /// A test whose branch does not stop the path does not guard it.
    #[test]
    fn a_guard_tested_by_an_if_that_lets_the_path_go_on_is_not_placed() {
        let (tmp, site) = guarded();
        let why = guard_unplaced(
            &mut Sources::new(tmp.path()),
            &site,
            &guard_via("api_pause"),
        );
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("neither leaves the path"), "{why:?}");
    }

    /// A test elsewhere than on the cited path, a quote not on its line,
    /// or a `set` that is not before the call, each leave the guard
    /// unplaced.
    #[test]
    fn a_guard_off_the_path_misquoted_or_set_after_the_call_is_not_placed() {
        let (tmp, site) = guarded();
        let mut off = guard_via("api_pause");
        off.checked = guard_via("api_remove").checked;
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &off);
        assert!(why.iter().any(|w| w.contains("not on the path")), "{why:?}");

        let mut misquoted = guard_via("api_remove");
        misquoted.checked[0][0].quote = "if(m->idle)".into();
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &misquoted);
        assert!(
            why.iter().any(|w| w.contains("quote is not on that line")),
            "{why:?}"
        );

        let mut late = guard_via("api_remove");
        late.set = vec![vec![at("set_busy(m, 0);", 0), at("m->busy = v;", 0)]];
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &late);
        assert!(why.iter().any(|w| w.contains("before line")), "{why:?}");
    }

    fn cite_json(c: &Cite) -> serde_json::Value {
        serde_json::json!({"file": c.file, "line": c.line, "quote": c.quote})
    }

    /// `g` as a walk writes it: each list one chain.
    fn guard_json(g: &Guard) -> serde_json::Value {
        let one = |c: &[Vec<Cite>]| c[0].iter().map(cite_json).collect::<Vec<_>>();
        serde_json::json!({
            "name": g.name,
            "set": one(&g.set),
            "path": one(&g.path),
            "checked": one(&g.checked),
        })
    }

    /// Every site gets a state and the runner stages nothing: a guard it
    /// can place clears the site, one it cannot leaves it unreviewed with
    /// why, the walk's own "does not hold" is a finding, and a site with no
    /// verdict, or in a batch never sent, is unreviewed.
    #[test]
    fn settle_gives_every_site_a_state_and_stages_nothing() {
        let (tmp, site) = guarded();
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let verdict = |g: Option<&Guard>| {
            serde_json::json!({
                "file": "m.c", "line": site.line, "holds": true, "guarantee": "guard",
                "why": "the flag blocks re-entrant calls",
                "guard": g.map(guard_json),
            })
        };
        let write = |name: &str, v: &serde_json::Value| {
            std::fs::write(staging.join(VERDICTS_DIR).join(name), v.to_string()).unwrap()
        };
        let one = std::slice::from_ref(&site);

        write("site-001.json", &verdict(Some(&guard_via("api_remove"))));
        let s = settle(tmp.path(), &staging, one, &[]);
        assert_eq!((s.verdicts, s.sites_answered), (1, 1));
        assert_eq!(s.checks[0].state, SiteState::Cleared, "{s:?}");
        assert_eq!(s.checks[0].basis, Some("guard"));

        write("site-001.json", &verdict(Some(&guard_via("api_pause"))));
        let s = settle(tmp.path(), &staging, one, &[]);
        let c = &s.checks[0];
        assert_eq!(
            (c.state, c.reason),
            (SiteState::Unreviewed, Some(unreviewed::CHECK_FAILED))
        );
        assert!(
            c.detail
                .iter()
                .any(|d| d.contains("neither leaves the path")),
            "{c:?}"
        );

        // A guard named with nothing cited does not check either.
        write("site-001.json", &verdict(None));
        let s = settle(tmp.path(), &staging, one, &[]);
        assert_eq!(s.checks[0].reason, Some(unreviewed::CHECK_FAILED));

        // The walk's own verdict that it does not hold is a finding.
        write(
            "site-001.json",
            &serde_json::json!({"file": "m.c", "line": site.line, "holds": false,
                                "guarantee": "none", "why": "freed by the callback"}),
        );
        let s = settle(tmp.path(), &staging, one, &[]);
        assert_eq!((s.checks[0].state, s.findings), (SiteState::Finding, 1));

        // No verdict, a verdict for no site given, one that does not
        // parse, and a site never sent.
        write(
            "site-001.json",
            &serde_json::json!({"file": "m.c", "line": 1}),
        );
        write("site-002.json", &serde_json::json!("x"));
        let mut unsent = site.clone();
        unsent.line += 1000;
        let s = settle(tmp.path(), &staging, one, std::slice::from_ref(&unsent));
        assert_eq!((s.verdicts_off_site, s.verdicts_unreadable), (1, 1));
        assert_eq!(s.checks[0].reason, Some(unreviewed::NO_VERDICT));
        assert_eq!(s.checks[1].reason, Some(unreviewed::NOT_SENT));
        assert_eq!(s.unreviewed, 2);
        assert_eq!(s.unreviewed_by_reason.get(unreviewed::NOT_SENT), Some(&1));
        assert!(!staging.join("findings").exists());
    }

    /// Each list may be a list of chains. One `set` chain that holds is
    /// enough; every `path` must be stopped by a `checked` chain on it.
    #[test]
    fn with_several_paths_every_one_must_be_stopped_by_the_guard() {
        let (tmp, site) = guarded();
        let remove = guard_via("api_remove");
        let pause = guard_via("api_pause");
        let both = Guard {
            name: "busy".into(),
            set: vec![pause.set[0].clone(), remove.set[0].clone()],
            path: vec![remove.path[0].clone(), pause.path[0].clone()],
            checked: vec![remove.checked[0].clone(), pause.checked[0].clone()],
        };
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &both);
        assert!(!why.is_empty(), "{why:?}");
        assert!(why.iter().all(|w| w.starts_with("path 2: ")), "{why:?}");
        let only = Guard {
            path: vec![remove.path[0].clone()],
            ..both
        };
        assert!(guard_unplaced(&mut Sources::new(tmp.path()), &site, &only).is_empty());

        // The nested shape reads as the same chains.
        let nested: Guard = serde_json::from_value(serde_json::json!({
            "name": "busy",
            "set": [remove.set[0].iter().map(cite_json).collect::<Vec<_>>()],
            "path": [remove.path[0].iter().map(cite_json).collect::<Vec<_>>(), []],
            "checked": remove.checked[0].iter().map(cite_json).collect::<Vec<_>>(),
        }))
        .unwrap();
        assert_eq!(
            (nested.set.len(), nested.path.len(), nested.checked.len()),
            (1, 1, 1)
        );
        assert!(guard_unplaced(&mut Sources::new(tmp.path()), &site, &nested).is_empty());
    }

    /// A verdict that does not parse leaves its site unreviewed, and
    /// says so.
    #[test]
    fn a_verdict_that_does_not_parse_leaves_the_site_unreviewed() {
        let (tmp, site) = guarded();
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            serde_json::json!({
                "file": "m.c", "line": site.line, "holds": true, "guarantee": "guard",
                "guard": {"name": "busy", "set": "before the call"},
            })
            .to_string(),
        )
        .unwrap();
        let s = settle(tmp.path(), &staging, std::slice::from_ref(&site), &[]);
        assert_eq!((s.verdicts, s.verdicts_unreadable), (1, 0));
        let c = &s.checks[0];
        assert_eq!(
            (c.state, c.reason),
            (SiteState::Unreviewed, Some(unreviewed::UNREADABLE))
        );
        assert!(c.detail[0].contains("does not parse"), "{c:?}");
    }

    /// A guard written as a field or pointer expression names the field
    /// it ends in; anything else does not name a guard.
    #[test]
    fn a_guard_named_by_a_field_expression_resolves_to_its_field() {
        for (written, field) in [
            ("busy", Some("busy")),
            ("m->busy", Some("busy")),
            ("m->state.busy", Some("busy")),
            ("(*m).busy", Some("busy")),
            ("&m->busy", Some("busy")),
            ("is_busy(m)", None),
            ("the busy flag", None),
            ("", None),
        ] {
            assert_eq!(guard_field(written).as_deref(), field, "{written}");
        }
        let (tmp, site) = guarded();
        let mut g = guard_via("api_remove");
        g.name = "m->busy".into();
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &g);
        assert!(why.is_empty(), "{why:?}");
        g.name = "is_busy(m)".into();
        let why = guard_unplaced(&mut Sources::new(tmp.path()), &site, &g);
        assert!(
            why[0].contains("not an identifier or a field expression"),
            "{why:?}"
        );
    }

    /// The walk text for a copy of a container asks about the elements
    /// it shares, not where the container lives.
    #[test]
    fn a_shared_copy_site_asks_about_the_elements() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("include")).unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("include/conn.h"), HEADER).unwrap();
        std::fs::write(tmp.path().join("src/make.c"), STORES).unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "src/make.c".into(),
                lines: STORES.lines().count(),
            }],
        );
        let text = skill_text(std::slice::from_ref(&groups));
        assert!(
            text.contains(
                "- line 4: copy of another object's container or struct stored into a \
                 holder (`l->certs` copied from `dc->certs`, `copy_header_only`; answer for the \
                 elements the copy shares)"
            ),
            "{text}"
        );
        assert!(
            text.contains("the question at such a site is the elements' lifetime"),
            "{text}"
        );
    }

    /// A struct assigned whole into a field is a shared copy when it holds a
    /// pointer, whether its definition is in the file's includes or in another
    /// header; a scalar, an enum of the same name and a struct with no pointer
    /// are not.
    #[test]
    fn a_struct_assigned_whole_is_a_shared_copy_when_it_holds_pointers() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("tree.h"),
            "struct prio { struct node *parent; int weight; };\n\
             struct size { int w, h; };\n\
             struct mode { char *name; };\ntypedef enum { ON, OFF } mode;\n\
             struct node { struct prio prio; struct size size; mode mode; int state; };\n\
             struct box { FAR far; };\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("far.h"),
            "typedef struct far_st { void *data; } FAR;\n",
        )
        .unwrap();
        let src = "#include \"tree.h\"\n\
                   void set(struct node *n, const struct prio *p, struct size s, mode m, int state)\n\
                   {\n  n->prio = *p;\n  n->size = s;\n  n->mode = m;\n  n->state = state;\n}\n\
                   void put(struct box *b, FAR *f)\n{\n  b->far = *f;\n}\n";
        std::fs::write(tmp.path().join("a.c"), src).unwrap();
        let (groups, all) = review(
            tmp.path(),
            &[ScopedFile {
                path: "a.c".into(),
                lines: src.lines().count(),
            }],
        );
        let got: Vec<(usize, SiteKind, Option<&str>)> = all
            .iter()
            .map(|s| (s.line, s.kind, s.struct_type.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                (4, SiteKind::SharedCopy, Some("struct prio")),
                (11, SiteKind::SharedCopy, Some("struct far_st")),
            ]
        );
        let text = skill_text(std::slice::from_ref(&groups));
        assert!(
            text.contains(
                "`n->prio` assigned the whole `struct prio` `*p`; answer for what its pointer \
                 members point to"
            ),
            "{text}"
        );
    }

    /// `GUARDED` in a target with a public header naming its two entry
    /// points, `pause` being how `api_pause` handles the guard.
    fn api_target(pause: &str) -> (tempfile::TempDir, Site) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("include")).unwrap();
        std::fs::write(
            tmp.path().join("include/mod.h"),
            "int api_pause(struct mod *m, struct entry *e);\n\
             int api_remove(struct mod *m, struct entry *e);\n",
        )
        .unwrap();
        let src = GUARDED.replace("    m->deferred = 1;", pause);
        std::fs::write(tmp.path().join("m.c"), &src).unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "m.c".into(),
                lines: src.lines().count(),
            }],
        );
        let site = groups
            .into_iter()
            .flat_map(|g| g.sites)
            .find(|s| s.kind == SiteKind::HeldAcrossCall)
            .unwrap();
        (tmp, site)
    }

    /// The runner lists a path from every entry point to the release the
    /// callback could reach, whether or not the walk would cite it.
    #[test]
    fn a_callback_site_lists_a_path_from_every_entry_point_to_the_release() {
        let (_tmp, site) = api_target("    m->deferred = 1;");
        let got: Vec<(String, Vec<String>, Vec<usize>)> = site
            .paths
            .iter()
            .map(|p| {
                (
                    p.entry.clone(),
                    p.functions.clone(),
                    p.hops.iter().map(|h| h.line).collect(),
                )
            })
            .collect();
        let drop_in = |api: &str| at("drop_entry(m, e);", at(&format!("int {api}("), 0).line).line;
        assert_eq!(
            got,
            vec![
                (
                    "api_pause".to_string(),
                    vec!["api_pause".to_string(), "drop_entry".to_string()],
                    vec![site.line, drop_in("api_pause"), at("free(e);", 0).line],
                ),
                (
                    "api_remove".to_string(),
                    vec!["api_remove".to_string(), "drop_entry".to_string()],
                    vec![site.line, drop_in("api_remove"), at("free(e);", 0).line],
                ),
            ]
        );
        assert_eq!(site.reentry_paths, vec!["api_pause", "api_remove"]);
        let text = skill_text(&[vec![Group {
            file: "m.c".into(),
            function: Some("update".into()),
            sites: vec![site.clone()],
            first_line: 1,
            code: vec![],
        }]]);
        assert!(
            text.contains(&format!(
                "  - P1: `api_pause` m.c:{} -> `drop_entry` m.c:{}",
                drop_in("api_pause"),
                at("free(e);", 0).line
            )),
            "{text}"
        );
    }

    fn settle_one(tmp: &tempfile::TempDir, site: &Site, verdict: serde_json::Value) -> SiteCheck {
        let staging = tmp.path().join("staging");
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            verdict.to_string(),
        )
        .unwrap();
        let s = settle(tmp.path(), &staging, std::slice::from_ref(site), &[]);
        s.checks.into_iter().next().unwrap()
    }

    /// A guard that stops the path the walk chose but not another listed
    /// one leaves the site open, naming the path; one that stops every
    /// listed path clears it.
    #[test]
    fn a_callback_site_is_cleared_only_by_a_guard_on_every_listed_path() {
        let verdict = |checked: Vec<Vec<Cite>>| {
            let g = guard_via("api_remove");
            serde_json::json!({
                "file": "m.c", "line": at("m->cb(m, e);", 0).line, "holds": true,
                "guarantee": "guard", "why": "the flag refuses re-entrant removal",
                "guard": {
                    "name": "m->busy",
                    "set": g.set[0].iter().map(cite_json).collect::<Vec<_>>(),
                    "checked": checked
                        .iter()
                        .map(|c| c.iter().map(cite_json).collect::<Vec<_>>())
                        .collect::<Vec<_>>(),
                },
            })
        };
        let remove = guard_via("api_remove").checked[0].clone();

        let (tmp, site) = api_target("    m->deferred = 1;");
        let pause = guard_via("api_pause").checked[0].clone();
        let mut v = verdict(vec![remove.clone(), pause.clone()]);
        // A path the walk cites there is not read, even one that does not
        // resolve.
        v["guard"]["path"] = serde_json::json!([{"file": "m.c", "line": 1, "quote": "nothing"}]);
        let g = settle_one(&tmp, &site, v);
        assert_eq!(
            (g.state, g.reason),
            (SiteState::Unreviewed, Some(unreviewed::CHECK_FAILED)),
            "{g:?}"
        );
        assert_eq!(g.detail.len(), 1, "{g:?}");
        assert!(g.detail[0].starts_with("P1 from `api_pause`"), "{g:?}");

        // No verdict, or one that clears it some other way, does not
        // clear it.
        let g = settle_one(&tmp, &site, serde_json::json!([]));
        assert_eq!(g.reason, Some(unreviewed::NO_VERDICT), "{g:?}");
        let g = settle_one(
            &tmp,
            &site,
            serde_json::json!({"file": "m.c", "line": site.line, "holds": true,
                               "guarantee": "reference", "why": "a reference is held"}),
        );
        assert_eq!(g.reason, Some(unreviewed::CHECK_FAILED), "{g:?}");
        assert!(g.detail[0].contains("cleared by `reference`"), "{g:?}");
        assert!(!tmp.path().join("staging/findings").exists());

        // Both entry points refuse while the guard is set: cleared.
        let (tmp, site) = api_target("    return -1;");
        let pause = guard_via("api_pause").checked[0].clone();
        let g = settle_one(&tmp, &site, verdict(vec![remove, pause]));
        assert_eq!(g.state, SiteState::Cleared, "{g:?}");
    }

    /// Shaped like a source whose conditional branches each open a
    /// brace (`#ifdef A` `else {` `#elif B` `else if(c) {` `#endif`),
    /// with a multi-line macro and an `#if 0` block, and functions after
    /// them.
    const BRANCHED: &str = "\
#define LOCK(m) do { \\
    lock(m); \\
  } while(0)

static void zone(struct conn *conn, const char *z)
{
  if(!z)
    conn->scope = 0;
#ifdef HAVE_NAMETOINDEX
  else {
#elif defined(OTHER)
  else if(lookup) {
#endif
    conn->scope = 1;
  }
}

#if 0
static void dead(void) {
#else
static void alive(struct conn *conn)
{
#endif
  conn->scope = 2;
}

static void later(struct child *child, struct parent *parent)
{
  child->set.parent = parent;
}
";

    /// Every function is found, the ones after the branches included,
    /// so a store late in such a file is a site.
    #[test]
    fn methods_in_a_class_and_functions_in_an_extern_block_are_found() {
        let php = "<?php\nclass A extends B\n{\n    public function f($x): ?int\n    {\n        if ($x) {\n            return 1;\n        }\n    }\n    private function g()\n    {\n    }\n}\nif ($top) {\n    $y = 1;\n}\n";
        let found: Vec<(String, usize, usize)> = functions(&mask(php))
            .into_iter()
            .map(|f| (f.name, f.start, f.end))
            .collect();
        assert_eq!(found, [("f".to_string(), 4, 9), ("g".to_string(), 10, 12)]);
        let c = "extern \"C\" {\nint h(void)\n{\n    return 0;\n}\n}\nstruct s {\n    int a;\n};\n";
        let found: Vec<String> = functions(&mask(c)).into_iter().map(|f| f.name).collect();
        assert_eq!(found, ["h"]);
    }

    #[test]
    fn functions_after_conditional_branches_that_each_open_a_brace_are_found() {
        let funcs = functions(&mask(BRANCHED));
        let got: Vec<(&str, usize, usize)> = funcs
            .iter()
            .map(|f| (f.name.as_str(), f.start, f.end))
            .collect();
        assert_eq!(
            got,
            vec![("zone", 5, 16), ("alive", 21, 25), ("later", 27, 30)],
            "{got:?}"
        );
        let sites = sites_in("b.c", BRANCHED);
        let store = sites
            .iter()
            .find(|s| s.line == 29)
            .unwrap_or_else(|| panic!("{sites:#?}"));
        assert_eq!(store.holder.as_deref(), Some("child->set.parent"));
        assert_eq!(store.function.as_deref(), Some("later"));
    }

    fn group(n: usize, kind: SiteKind) -> Group {
        Group {
            file: "a.c".into(),
            function: Some(format!("f{n}")),
            sites: vec![Site {
                file: "a.c".into(),
                line: n,
                kind,
                callee: "free".into(),
                function: Some(format!("f{n}")),
                holder: None,
                sources: Vec::new(),
                shares: None,
                struct_type: None,
                paths: Vec::new(),
                reentry_paths: Vec::new(),
                reentry_paths_unlisted: 0,
            }],
            first_line: n,
            code: vec!["free(p);".into()],
        }
    }

    /// Groups past the first batch go into further batches, not away;
    /// only those past the last batch are left out, for the runner to
    /// record.
    #[test]
    fn groups_past_one_batch_go_into_further_batches() {
        let groups: Vec<Group> = (1..=MAX_GROUPS * MAX_BATCHES + 3)
            .map(|n| group(n, SiteKind::Release))
            .collect();
        let (batches, rest) = batch(groups);
        assert_eq!(batches.len(), MAX_BATCHES);
        assert!(batches.iter().all(|b| b.len() == MAX_GROUPS));
        assert_eq!(rest.len(), 3);

        let mut few: Vec<Group> = (1..=MAX_GROUPS + 1)
            .map(|n| group(n, SiteKind::Release))
            .collect();
        few[MAX_GROUPS] = group(MAX_GROUPS + 1, SiteKind::SharedCopy);
        let (batches, rest) = batch(few);
        assert_eq!((batches.len(), batches[1].len(), rest.len()), (2, 1, 0));
        let text = skill_text(&batches);
        assert!(text.contains("This is batch 1 of 2."), "{text}");
        // The expectation for a kind only a later batch has is in the
        // walk's text.
        assert!(text.contains("the question at such a site is the elements' lifetime"));
        assert!(!text.contains(&format!("line {}:", MAX_GROUPS + 1)));
        let next = batch_prompt(&batches, 1);
        assert!(next.starts_with("Lifetime review, batch 2 of 2"), "{next}");
        assert!(
            next.contains(&format!(
                "### {}. `a.c`, `f{}()`",
                MAX_GROUPS + 1,
                MAX_GROUPS + 1
            )),
            "{next}"
        );
    }

    const HELD: &str = "\
static void keep(struct conn *l, struct req *r)
{
  l->r = r;
  l->q = r;
  use(l);
  l->r = NULL;
  l->q = NULL;
}

static void forget(struct conn *l)
{
  l->r = NULL;
}
";

    fn held_cite(line: usize) -> serde_json::Value {
        serde_json::json!({
            "file": "h.c", "line": line,
            "quote": HELD.lines().nth(line - 1).unwrap().trim(),
        })
    }

    /// Settle verdicts for `HELD`'s two stores, keyed by site line.
    fn settle_held(verdicts: Vec<serde_json::Value>) -> (Settled, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("h.c"), HELD).unwrap();
        let sites: Vec<Site> = sites_in("h.c", HELD)
            .into_iter()
            .filter(|s| s.line == 3 || s.line == 4)
            .collect();
        assert_eq!(sites.len(), 2, "{sites:#?}");
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        for (k, v) in verdicts.iter().enumerate() {
            std::fs::write(
                staging
                    .join(VERDICTS_DIR)
                    .join(format!("site-{:03}.json", k + 1)),
                v.to_string(),
            )
            .unwrap();
        }
        (settle(tmp.path(), &staging, &sites, &[]), tmp)
    }

    fn holds(line: usize, why: &str, evidence: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "file": "h.c", "line": line, "holds": true, "guarantee": "ownership",
            "why": why, "evidence": evidence,
        })
    }

    fn check_at(s: &Settled, line: usize) -> &SiteCheck {
        s.checks.iter().find(|c| c.line == line).unwrap()
    }

    /// A clearance that quotes, in the site's function, the line that
    /// makes it hold is accepted; one citing another function, citing
    /// nothing or misquoting leaves the site open with a finding staged.
    #[test]
    fn a_clearance_holds_only_with_evidence_the_runner_can_check() {
        let (s, _t) = settle_held(vec![
            holds(
                3,
                "cleared before the request ends",
                serde_json::json!([held_cite(6)]),
            ),
            holds(
                4,
                "cleared before the request ends",
                serde_json::json!([held_cite(7)]),
            ),
        ]);
        assert_eq!((s.cleared, s.findings, s.unreviewed), (2, 0, 0), "{s:#?}");
        assert_eq!(check_at(&s, 3).basis, Some("evidence"));

        let (s, _t) = settle_held(vec![
            holds(3, "forget clears it", serde_json::json!([held_cite(12)])),
            holds(4, "it is fine", serde_json::json!([])),
        ]);
        assert_eq!((s.cleared, s.findings, s.unreviewed), (0, 0, 2), "{s:#?}");
        assert_eq!(check_at(&s, 3).reason, Some(unreviewed::CHECK_FAILED));
        assert!(check_at(&s, 3).detail[0].contains("not in the site's function"));
        assert_eq!(
            check_at(&s, 4).detail,
            vec!["the clearance cites no evidence"]
        );
        assert!(!_t.path().join("staging/findings").exists());

        let mut wrong = held_cite(6);
        wrong["quote"] = "l->r = r;".into();
        let (s, _t) = settle_held(vec![holds(3, "cleared", serde_json::json!([wrong]))]);
        assert!(check_at(&s, 3).detail[0].contains("quote is not on that line"));
        // No verdict at all for line 4: unreviewed.
        assert_eq!(check_at(&s, 4).reason, Some(unreviewed::NO_VERDICT));
        assert_eq!(check_at(&s, 4).state, SiteState::Unreviewed);
    }

    /// Two sites may give one reason only if each cites its own
    /// evidence; the same reason over the same evidence opens the second.
    #[test]
    fn two_sites_share_a_reason_only_with_their_own_evidence() {
        let (s, _t) = settle_held(vec![
            holds(
                3,
                "cleared before the request ends",
                serde_json::json!([held_cite(6)]),
            ),
            holds(
                4,
                "cleared before the request ends",
                serde_json::json!([held_cite(6)]),
            ),
        ]);
        assert_eq!(
            (s.cleared, s.unreviewed, s.distinct_reasons),
            (1, 1, 1),
            "{s:#?}"
        );
        let second = check_at(&s, 4);
        assert!(
            second.detail[0].contains("the clearance of h.c:3 does"),
            "{second:?}"
        );
    }

    /// A verdict that the site does not hold makes it a finding: the
    /// walk's own, staged by the walk; the runner stages nothing.
    #[test]
    fn a_site_that_does_not_hold_is_a_finding_of_the_walk() {
        let (s, t) = settle_held(vec![serde_json::json!({
            "file": "h.c", "line": 3, "holds": false, "guarantee": "none",
            "why": "the request is freed first",
        })]);
        assert_eq!(check_at(&s, 3).state, SiteState::Finding);
        assert!(!t.path().join("staging/findings").exists());
    }

    const MACROS: &str = "\
#define DROP(p) release(p)
#define MAKE_FREE(t) static void t##_free(struct t *x) { release(x); }
static void release(struct req *r)
{
  r->n = 0;
}
static void keep(struct conn *l, struct req *r)
{
  l->r = r;
  DROP(l->r);
  req_free(l->r);
  free(l->q);
}
";

    /// Settle line 9 of `MACROS` with `evidence`, the preprocessor
    /// having shown `generated`.
    fn settle_macros(evidence: serde_json::Value, generated: &HashMap<String, GenFn>) -> SiteCheck {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("m.c"), MACROS).unwrap();
        let site = sites_in("m.c", MACROS)
            .into_iter()
            .find(|s| s.line == 9)
            .unwrap();
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            serde_json::json!({
                "file": "m.c", "line": 9, "holds": true, "guarantee": "ownership",
                "why": "released before the holder goes", "evidence": [evidence],
            })
            .to_string(),
        )
        .unwrap();
        settle_with(
            tmp.path(),
            &staging,
            std::slice::from_ref(&site),
            &[],
            generated,
        )
        .checks
        .remove(0)
    }

    fn m(line: usize) -> serde_json::Value {
        serde_json::json!({
            "file": "m.c", "line": line,
            "quote": MACROS.lines().nth(line - 1).unwrap().trim(),
        })
    }

    /// A function-like macro the target defines is followed through its
    /// body: to the function it calls, or to its own definition. A wrong
    /// link through a library call fails the check; only a name a macro
    /// builds by pasting, which the preprocessor has not shown, cannot be
    /// followed. Once the preprocessor shows what generates it, it can.
    #[test]
    fn links_go_through_the_target_s_macros() {
        let none = HashMap::new();
        let c = settle_macros(serde_json::json!([m(10), m(5)]), &none);
        assert_eq!(c.state, SiteState::Cleared, "{c:?}");
        let c = settle_macros(serde_json::json!([m(10), m(1)]), &none);
        assert_eq!(c.state, SiteState::Cleared, "{c:?}");

        let c = settle_macros(serde_json::json!([m(12), m(5)]), &none);
        assert_eq!(c.reason, Some(unreviewed::CHECK_FAILED), "{c:?}");

        let c = settle_macros(serde_json::json!([m(11), m(5)]), &none);
        assert_eq!(c.reason, Some(unreviewed::CANNOT_FOLLOW), "{c:?}");

        // `cc -E` output: the macro's invocation on line 2 of a header
        // generates the function.
        std::fs::write(std::env::temp_dir().join("unused"), "").ok();
        let pre = "\
# 1 \"m.c\"
static void release(struct req *r)
{
  r->n = 0;
}
# 2 \"m.c\"
static void req_free(struct req *x) { release(x); }
";
        let generated = generated_from_preprocessed(pre, &mut |f, l| {
            (f == "m.c").then(|| MACROS.lines().nth(l - 1).unwrap_or_default().to_string())
        });
        assert_eq!(
            generated.get("req_free"),
            Some(&GenFn {
                callees: vec!["release".to_string()],
                file: "m.c".into(),
                line: 2,
            }),
            "{generated:?}"
        );
        assert!(!generated.contains_key("release"));
        let c = settle_macros(serde_json::json!([m(11), m(5)]), &generated);
        assert_eq!(c.state, SiteState::Cleared, "{c:?}");
    }

    /// After the walk's batches, it is shown each check that did not
    /// pass, once, then sent the sites it left unanswered; then nothing.
    #[test]
    fn unanswered_sites_are_sent_again_while_a_round_answers_some() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("h.c"), HELD).unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "h.c".into(),
                lines: HELD.lines().count(),
            }],
        );
        let lines: Vec<usize> = groups
            .iter()
            .flat_map(|g| g.sites.iter().map(|s| s.line))
            .collect();
        assert!(lines.contains(&3) && lines.contains(&4), "{lines:?}");
        let (batches, _) = batch(groups);
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let mut f = FollowUps::new(tmp.path(), &staging, batches, HashMap::new());
        // No verdict at all: the first round sends every site.
        let first = f.next_turn().unwrap();
        assert!(
            first.starts_with("Lifetime review, sites you have not answered, 1 of 1"),
            "{first}"
        );
        assert!(
            first.contains("- line 3:") && first.contains("- line 4:"),
            "{first}"
        );
        // One answered: the next round sends the other.
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            serde_json::json!({"file": "h.c", "line": 3, "holds": false,
                               "guarantee": "none", "why": "nothing clears it"})
            .to_string(),
        )
        .unwrap();
        let second = f.next_turn();
        // A verdict without a staged finding is asked about first.
        let second = match second {
            Some(t) if t.starts_with("Lifetime review, second answers.") => f.next_turn(),
            other => other,
        }
        .unwrap();
        assert!(
            second.contains("- line 4:") && !second.contains("- line 3:"),
            "{second}"
        );
        // A round that answers none ends the rounds; the site still open
        // then goes out alone, once. An `undecided` answer settles it as
        // unreviewed with its reason.
        let single = f.next_turn().unwrap();
        assert!(
            single.starts_with("Lifetime review, one site, 1 of 1"),
            "{single}"
        );
        assert!(single.contains("- line 4:") && single.contains("`undecided`"));
        assert_eq!(f.next_turn(), None);
        let site = Site {
            file: "h.c".into(),
            line: 4,
            kind: SiteKind::StoredReference,
            callee: String::new(),
            function: Some("keep".into()),
            holder: None,
            sources: Vec::new(),
            shares: None,
            struct_type: None,
            paths: Vec::new(),
            reentry_paths: Vec::new(),
            reentry_paths_unlisted: 0,
        };
        let v: Verdict = serde_json::from_value(serde_json::json!({
            "file": "h.c", "line": 4, "holds": false, "guarantee": "undecided",
            "why": "the copy semantics are outside the checkout"
        }))
        .unwrap();
        let e = evaluate(&mut Sources::new(tmp.path()), &site, Some(&(v, None)));
        assert!(
            matches!(&e, Eval::Unreviewable(r, why) if *r == unreviewed::UNDECIDED
                && why[0].contains("outside the checkout")),
        );
    }

    /// A turn of sites sent again carries at most [`RESEND_SITES`]: a
    /// group with more is split.
    #[test]
    fn a_resend_turn_carries_at_most_eight_sites() {
        let body: String = (0..20).map(|i| format!("  l->f{i} = r;\n")).collect();
        let src = format!("static void keep(struct conn *l, struct req *r)\n{{\n{body}}}\n");
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("m.c"), &src).unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "m.c".into(),
                lines: src.lines().count(),
            }],
        );
        let total: usize = groups.iter().map(|g| g.sites.len()).sum();
        assert_eq!(total, 20);
        let (batches, _) = batch(groups);
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let mut f = FollowUps::new(tmp.path(), &staging, batches, HashMap::new());
        let mut turns = Vec::new();
        while let Some(t) = f.next_turn() {
            turns.push(t);
        }
        // One round of three turns; nothing answered, so no more.
        let asked: Vec<usize> = turns.iter().map(|t| t.matches("- line ").count()).collect();
        assert_eq!(asked, [RESEND_SITES, RESEND_SITES, 4], "{turns:#?}");
        assert!(turns[0].contains("1 of 3"));
    }

    #[test]
    fn follow_ups_ask_again_once_then_resend_unanswered_sites() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("h.c"), HELD).unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "h.c".into(),
                lines: HELD.lines().count(),
            }],
        );
        let (batches, _) = batch(groups);
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        // Line 3 cleared with evidence from another function; line 4 not
        // answered.
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            holds(3, "forget clears it", serde_json::json!([held_cite(12)])).to_string(),
        )
        .unwrap();
        let mut f = FollowUps::new(tmp.path(), &staging, batches, HashMap::new());
        let again = f.next_turn().unwrap();
        assert!(
            again.starts_with("Lifetime review, second answers."),
            "{again}"
        );
        assert!(again.contains("`h.c:3`"), "{again}");
        assert!(again.contains("is not in the site's function"), "{again}");
        assert!(!again.contains("`h.c:4`"), "{again}");
        let resend = f.next_turn().unwrap();
        assert!(
            resend.starts_with("Lifetime review, sites you have not answered, 1 of 1"),
            "{resend}"
        );
        assert!(resend.contains("- line 4:"), "{resend}");
        assert!(!resend.contains("- line 3:"), "{resend}");
        assert!(
            f.next_turn()
                .unwrap()
                .starts_with("Lifetime review, one site, 1 of 1")
        );
        assert_eq!(f.next_turn(), None);

        // A site found not to hold with no finding staged is asked for it.
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-002.json"),
            serde_json::json!({"file": "h.c", "line": 4, "holds": false,
                               "guarantee": "none", "why": "freed first"})
            .to_string(),
        )
        .unwrap();
        let (groups, _) = review(
            tmp.path(),
            &[ScopedFile {
                path: "h.c".into(),
                lines: HELD.lines().count(),
            }],
        );
        let mut f = FollowUps::new(tmp.path(), &staging, batch(groups).0, HashMap::new());
        let again = f.next_turn().unwrap();
        assert!(again.contains("`h.c:4`"), "{again}");
        assert!(again.contains("no finding is staged"), "{again}");
    }

    /// A site the review clears and also stages a finding of its own kind
    /// on is a finding, whichever it wrote first, and the review is asked
    /// about it. A finding of another kind leaves the clearance.
    #[test]
    fn a_finding_on_a_cleared_site_replaces_the_clearance() {
        let (tmp, site) = guarded();
        let staging = tmp.path().join("staging");
        for d in [VERDICTS_DIR, "findings"] {
            std::fs::create_dir_all(staging.join(d)).unwrap();
        }
        std::fs::write(
            staging.join(VERDICTS_DIR).join("site-001.json"),
            serde_json::json!({
                "file": "m.c", "line": site.line, "holds": true, "guarantee": "guard",
                "why": "the flag blocks re-entrant calls",
                "guard": guard_json(&guard_via("api_remove")),
            })
            .to_string(),
        )
        .unwrap();
        let one = std::slice::from_ref(&site);
        let stage = |class: &str, line: usize| {
            std::fs::write(
                staging.join("findings/finding-001.json"),
                serde_json::json!({
                    "stable_id": format!("{class}::m.c:{line}"),
                    "location": {"file": "m.c", "line_start": line},
                })
                .to_string(),
            )
            .unwrap();
        };
        for (class, line) in [
            ("use_after_free", site.line + 1),
            ("logic_error", site.line),
        ] {
            stage(class, line);
            let s = settle(tmp.path(), &staging, one, &[]);
            assert_eq!((s.checks[0].state, s.cleared), (SiteState::Cleared, 1));
        }
        assert!(SiteKind::Narrowing.answered_by("integer_truncation"));
        assert!(!SiteKind::Narrowing.answered_by("double_free"));

        stage("use_after_free", site.line);
        let s = settle(tmp.path(), &staging, one, &[]);
        assert_eq!(
            (s.checks[0].state, s.checks[0].basis),
            (SiteState::Finding, None)
        );
        assert_eq!((s.cleared, s.findings), (0, 1));
        assert_eq!(s.checks[0].detail, [CLEARED_WITH_A_FINDING]);

        let group = Group {
            file: "m.c".into(),
            function: site.function.clone(),
            sites: vec![site.clone()],
            first_line: site.line,
            code: vec![String::new()],
        };
        let mut f = FollowUps::new(tmp.path(), &staging, vec![vec![group]], HashMap::new());
        let again = f.next_turn().unwrap();
        assert!(again.contains(&format!("`m.c:{}`", site.line)), "{again}");
        assert!(again.contains("your verdict says it holds"), "{again}");
    }

    /// Turns of unanswered sites end after three in a row that decide none,
    /// an undecided answer counted as none; one that decides a site starts
    /// the count again.
    #[test]
    fn follow_ups_end_after_three_turns_that_decide_no_site() {
        let (tmp, site) = guarded();
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(staging.join(VERDICTS_DIR)).unwrap();
        let sites: Vec<Site> = (0..40)
            .map(|k| Site {
                line: site.line + k,
                paths: Vec::new(),
                ..site.clone()
            })
            .collect();
        let group = Group {
            file: "m.c".into(),
            function: site.function.clone(),
            first_line: site.line,
            code: vec![String::new()],
            sites,
        };
        let answer = |k: usize, guarantee: &str| {
            std::fs::write(
                staging.join(VERDICTS_DIR).join(format!("site-{k:03}.json")),
                serde_json::json!({"file": "m.c", "line": site.line + k, "holds": false,
                                   "guarantee": guarantee, "why": "w"})
                .to_string(),
            )
            .unwrap();
        };
        let turns = |answers: &[&str]| {
            let mut f = FollowUps::new(
                tmp.path(),
                &staging,
                vec![vec![group.clone()]],
                HashMap::new(),
            );
            let mut n = 0;
            while f.next_turn().is_some() {
                if let Some(g) = answers.get(n).filter(|g| !g.is_empty()) {
                    answer(n, g);
                }
                n += 1;
            }
            n
        };
        assert_eq!(turns(&[]), IDLE_TURNS);
        assert_eq!(turns(&["undecided"]), IDLE_TURNS);
        std::fs::remove_file(staging.join(VERDICTS_DIR).join("site-000.json")).unwrap();
        assert_eq!(turns(&["", "", "none"]), 3 + IDLE_TURNS);
    }

    /// A header the target owns, taken from the system include path, is
    /// named; a C library header the target does not own is not.
    #[test]
    fn a_target_header_from_the_system_include_path_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("include/openssl")).unwrap();
        std::fs::write(tmp.path().join("include/openssl/x509.h.in"), "").unwrap();
        std::fs::write(tmp.path().join("include/own.h"), "").unwrap();
        let deps = "ssl/statem/statem_lib.o: ssl/statem/statem_lib.c \\
 /usr/include/stdio.h /usr/include/openssl/x509.h \\
 /usr/include/x86_64-linux-gnu/openssl/configuration.h /usr/include/own.h \\
 /usr/lib/gcc/x86_64-linux-gnu/12/include/stddef.h include/internal/x.h";
        assert_eq!(
            shadowed_headers(deps, tmp.path()),
            vec![
                "/usr/include/openssl/x509.h",
                "/usr/include/own.h",
                "/usr/include/x86_64-linux-gnu/openssl/configuration.h",
            ]
        );
        assert!(shadowed_headers("a.o: a.c /usr/include/stdio.h", tmp.path()).is_empty());
    }

    /// An attribute group ahead of a function's name is not its
    /// parameter list.
    #[test]
    fn a_function_with_an_attribute_before_its_name_is_named_by_its_name() {
        let src = "static inline\n#ifdef __GNUC__\n\t__attribute__((always_inline))\n#endif\n\tint\n\tcheck_val(int val, int line)\n{\n\treturn val;\n}\n";
        let f = functions(&mask(src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].name, "check_val");
    }

    /// A memory-safety finding the walk staged without a driver is asked
    /// for one in the second-answer turn; one with a driver is not.
    #[test]
    fn a_staged_finding_without_a_driver_is_asked_for_one() {
        let tmp = tempfile::tempdir().unwrap();
        let st = tmp.path();
        std::fs::create_dir_all(st.join("findings")).unwrap();
        std::fs::create_dir_all(st.join("drivers")).unwrap();
        let f = |id: &str, file: &str| {
            format!(
                "{{\"stable_id\": \"{id}\", \"framing\": [\"use_after_free\"], \
                 \"location\": {{\"file\": \"{file}\", \"line_start\": 9}}}}"
            )
        };
        std::fs::write(
            st.join("findings/finding-001.json"),
            f("use_after_free::lib/a.c:9", "lib/a.c"),
        )
        .unwrap();
        std::fs::write(
            st.join("findings/finding-002.json"),
            f("use_after_free::lib/b.c:9", "lib/b.c"),
        )
        .unwrap();
        std::fs::write(
            st.join("findings/finding-003.json"),
            f("use_after_free::lib/c.rs:9", "lib/c.rs"),
        )
        .unwrap();
        std::fs::write(
            st.join("drivers/driver-001.json"),
            "{\"finding\": \"use_after_free::lib/b.c:9\", \"call\": \"f();\"}",
        )
        .unwrap();
        let undriven = undriven_findings(st);
        assert_eq!(undriven, vec!["use_after_free::lib/a.c:9".to_string()]);
        let p = recheck_prompt(&[], &undriven);
        assert!(p.contains("have no driver"));
        assert!(p.contains("`use_after_free::lib/a.c:9`"));
        assert!(!p.contains("checks below did not pass"));
    }

    /// Only a site unreviewed because its check failed goes to
    /// execution; a report that fits moves it to the findings, none
    /// leaves it unreviewed with what ran.
    #[test]
    fn a_failed_check_alone_goes_to_execution_and_a_report_makes_it_a_finding() {
        let check = |line: usize, reason: &'static str| SiteCheck {
            file: "lib/multi_ev.c".into(),
            line,
            kind: SiteKind::HeldAcrossCall,
            function: Some("mev_sh_entry_update".into()),
            state: SiteState::Unreviewed,
            reason: Some(reason),
            basis: Some("guard"),
            detail: Vec::new(),
        };
        let mut settled = Settled {
            unreviewed: 3,
            unreviewed_by_reason: [(unreviewed::CHECK_FAILED, 2), (unreviewed::NO_VERDICT, 1)]
                .into_iter()
                .collect(),
            checks: vec![
                check(214, unreviewed::CHECK_FAILED),
                check(285, unreviewed::CHECK_FAILED),
                check(300, unreviewed::NO_VERDICT),
            ],
            ..Settled::default()
        };
        assert_eq!(
            check_failed_sites(&settled),
            vec![
                ("lib/multi_ev.c".to_string(), 214),
                ("lib/multi_ev.c".to_string(), 285)
            ]
        );
        apply_execution(
            &mut settled,
            "lib/multi_ev.c",
            285,
            Execution::Reproduced,
            "reproduced".into(),
        );
        apply_execution(
            &mut settled,
            "lib/multi_ev.c",
            214,
            Execution::NotReproduced,
            "not reproduced: why".into(),
        );
        apply_execution(
            &mut settled,
            "lib/multi_ev.c",
            300,
            Execution::Reproduced,
            "never".into(),
        );
        assert_eq!(settled.checks[1].state, SiteState::Finding);
        assert_eq!(settled.checks[1].reason, None);
        assert_eq!(settled.checks[0].state, SiteState::Unreviewed);
        assert_eq!(
            settled.checks[0].detail,
            vec!["not reproduced: why".to_string()]
        );
        assert_eq!(settled.checks[2].state, SiteState::Unreviewed);
        assert_eq!((settled.findings, settled.unreviewed), (1, 2));
        assert_eq!(settled.unreviewed_by_reason[unreviewed::CHECK_FAILED], 1);
        let p = recheck_prompt(
            &[(
                &Site {
                    file: "lib/multi_ev.c".into(),
                    line: 285,
                    ..sites_in("a.c", SRC)[0].clone()
                },
                vec!["P1 not stopped".into()],
            )],
            &[],
        );
        assert!(p.contains("driver `site::lib/multi_ev.c:285`"), "{p}");
    }

    /// A site whose clearance did not check and that still has no driver
    /// after the second ask is unreviewed as `no_driver`, not asked again.
    #[test]
    fn a_failed_site_with_no_driver_is_unreviewed_as_no_driver() {
        let mut settled = Settled {
            unreviewed: 1,
            unreviewed_by_reason: [(unreviewed::CHECK_FAILED, 1)].into_iter().collect(),
            checks: vec![SiteCheck {
                file: "lib/buffers.c".into(),
                line: 182,
                kind: SiteKind::HeldAcrossCall,
                function: Some("f".into()),
                state: SiteState::Unreviewed,
                reason: Some(unreviewed::CHECK_FAILED),
                basis: Some("guard"),
                detail: Vec::new(),
            }],
            ..Settled::default()
        };
        apply_execution(
            &mut settled,
            "lib/buffers.c",
            182,
            Execution::NoDriver,
            "no driver".into(),
        );
        let c = &settled.checks[0];
        assert_eq!(
            (c.state, c.reason),
            (SiteState::Unreviewed, Some(unreviewed::NO_DRIVER))
        );
        assert_eq!(settled.unreviewed, 1);
        assert_eq!(
            settled.unreviewed_by_reason,
            [(unreviewed::NO_DRIVER, 1)].into_iter().collect()
        );
        // It is no longer a failed check, so it is not sent again.
        assert!(check_failed_sites(&settled).is_empty());
    }
}
