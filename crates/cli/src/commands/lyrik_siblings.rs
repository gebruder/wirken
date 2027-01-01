//! The sibling step, off unless the run config turns it on: after the
//! findings are merged, the runner lists the
//! siblings of each finding's place in a PHP or JavaScript file, with no
//! model involved, and one model call per finding, with no tools, says
//! which of them have the same flaw. Each is added as a finding at the
//! sibling's own line, marked as a variant of the one it came from.
//!
//! A sibling is what the file registers or declares beside the place:
//! another route of the same router, another entry of the same table of
//! methods or routes, another method of the same class or object, another
//! branch or handler of the same script.

use std::path::Path;

use serde_json::{Value, json};

use super::lyrik_shapes::{from, span, upto};

/// The system prompt of the step's agents.
pub const INSTRUCTIONS: &str = r#"You check whether a reported security flaw also exists in the siblings of the place it was reported at. You are given the finding, the code it is reported in, and its siblings: the other routes, methods, handlers or branches registered or declared beside it in the same file. Take the reported flaw as given.

For each sibling, decide whether the same flaw applies there: the same check missing or too weak, or the same value used the same unsafe way, with an effect an attacker gets from that sibling itself. Read the sibling's own code for what it does. A sibling that makes the check, encodes or binds the value, returns only what its caller may have, or does nothing the flaw would matter for does not have it. A sibling that only calls the reported place, or is only reached through it, does not have it either.

A yes needs one cited line of that sibling, copied exactly, that shows the flaw there. Answer for every sibling, by its number.

Reply with one JSON object and nothing else:
{"siblings":[{"n":int,"applies":bool,"line":int,"quote":str,"title":str,"root_cause":str,"attacker_control":str,"impact":str}]}
For a sibling the flaw does not apply to, give only n and applies."#;

/// Past this many characters of siblings' code, the rest go in a further
/// message.
const MAX_CODE: usize = 150_000;

/// A route, method, handler or branch beside a finding's place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sibling {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Lang {
    Php,
    Js,
}

pub(super) fn lang(file: &str) -> Option<Lang> {
    match file.rsplit('.').next().unwrap_or_default() {
        "php" | "inc" | "phtml" => Some(Lang::Php),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => Some(Lang::Js),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Tok<'a> {
    pub(super) s: &'a str,
    pub(super) line: usize,
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

impl<'a> Tok<'a> {
    fn is_word(&self) -> bool {
        self.s.chars().next().is_some_and(word_char)
    }

    /// The text of a string literal.
    fn string(&self) -> Option<&'a str> {
        let q = self.s.chars().next()?;
        (matches!(q, '"' | '\'' | '`') && self.s.len() >= 2).then(|| self.s.trim_matches(q))
    }
}

/// The words, strings and operators of `text`, without comments or, in
/// PHP, the text outside its tags. A regular expression is one token.
pub(super) fn tokens(text: &str, lang: Lang) -> Vec<Tok<'_>> {
    let mut out: Vec<Tok> = Vec::new();
    let mut line = 1;
    let mut i = 0;
    let at = |i: usize| text.get(i..).unwrap_or_default();
    let find = |i: usize, what: &str| at(i).find(what).map_or(text.len(), |k| i + k);
    // Past the next opening tag.
    let code_after = |i: usize| {
        let k = (find(i, "<?") + 2).min(text.len());
        let tag = text.get(k..).unwrap_or_default();
        k + if tag.starts_with("php") {
            3
        } else {
            usize::from(tag.starts_with('='))
        }
    };
    if lang == Lang::Php {
        i = code_after(0);
        line += upto(text, i).matches('\n').count();
    }
    while let Some(c) = at(i).chars().next() {
        let rest = at(i);
        let len = c.len_utf8();
        let end = if c.is_whitespace() {
            i + len
        } else if lang == Lang::Php && rest.starts_with("?>") {
            code_after(i)
        } else if rest.starts_with("//")
            || (lang == Lang::Php && c == '#' && !rest.starts_with("#["))
        {
            let end = find(i, "\n");
            // A closing tag ends a PHP line comment too.
            if lang == Lang::Php {
                end.min(find(i, "?>"))
            } else {
                end
            }
        } else if rest.starts_with("/*") {
            (find(i + 2, "*/") + 2).min(text.len())
        } else {
            let end = if matches!(c, '"' | '\'' | '`') {
                closing(text, i, c)
            } else if c == '/' && lang == Lang::Js && regex_may_start(out.last()) {
                closing_regex(text, i)
            } else if word_char(c) {
                i + rest.find(|c| !word_char(c)).unwrap_or(rest.len())
            } else {
                let op = ["=>", "->", "::"].iter().find(|o| rest.starts_with(**o));
                i + op.map_or(len, |o| o.len())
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

/// The end of the string that opens at `i` with `q`.
fn closing(text: &str, i: usize, q: char) -> usize {
    let mut escaped = false;
    for (k, c) in from(text, i + 1).char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            _ if c == q => return i + 1 + k + c.len_utf8(),
            _ => {}
        }
    }
    text.len()
}

/// The end of the regular expression that opens at `i`, or of its line.
fn closing_regex(text: &str, i: usize) -> usize {
    let (mut escaped, mut class) = (false, false);
    for (k, c) in from(text, i + 1).char_indices() {
        match c {
            '\n' => return i + 1 + k,
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => return i + 2 + k,
            _ => {}
        }
    }
    text.len()
}

fn regex_may_start(before: Option<&Tok>) -> bool {
    before.is_none_or(|t| {
        t.s == "return" || !(t.is_word() || t.string().is_some() || matches!(t.s, ")" | "]" | "}"))
    })
}

/// A `{ ... }` and the tokens before it, back to the last statement.
struct Block<'a> {
    head: Vec<Tok<'a>>,
    parent: Option<usize>,
    start: usize,
    end: usize,
}

/// The blocks of a file, in the order they open.
fn blocks<'a>(toks: &[Tok<'a>], last_line: usize) -> Vec<Block<'a>> {
    let mut out: Vec<Block> = Vec::new();
    let mut open: Vec<(usize, i32)> = Vec::new();
    let mut head: Vec<Tok> = Vec::new();
    let mut parens = 0;
    for t in toks {
        match t.s {
            "{" => {
                out.push(Block {
                    start: head.first().map_or(t.line, |h| h.line),
                    head: std::mem::take(&mut head),
                    parent: open.last().map(|(b, _)| *b),
                    end: last_line,
                });
                open.push((out.len() - 1, parens));
                parens = 0;
            }
            "}" => {
                if let Some((b, before)) = open.pop() {
                    out[b].end = t.line;
                    parens = before;
                }
                head.clear();
            }
            ";" => head.clear(),
            "," if parens <= 0 => head.clear(),
            s => {
                parens += i32::from(s == "(") - i32::from(s == ")");
                head.push(*t);
            }
        }
    }
    out
}

/// What a block is, when it is the body of a function.
#[derive(Debug, Clone, PartialEq)]
enum Form {
    /// Registered on `router` with a path or name.
    Route {
        router: String,
        name: String,
    },
    /// An entry of a table, under a quoted name.
    Entry(String),
    /// A method of a class or an object.
    Method(String),
    Function,
}

const CONTROL: [&str; 14] = [
    "if", "else", "elseif", "for", "foreach", "while", "do", "switch", "try", "catch", "finally",
    "with", "match", "declare",
];

fn is_type(b: &Block) -> bool {
    b.head
        .iter()
        .find(|t| !["abstract", "final", "export", "default", "readonly"].contains(&t.s))
        .is_some_and(|t| ["class", "trait", "interface", "enum"].contains(&t.s))
}

/// Whether a block holds declarations: a type, or an object literal.
fn holds_members(b: &Block) -> bool {
    is_type(b)
        || b.head
            .last()
            .is_none_or(|t| ["(", "=", ":", "[", "return", "=>", "default"].contains(&t.s))
            && !is_function(&b.head)
}

fn is_function(h: &[Tok]) -> bool {
    if h.last().is_some_and(|t| t.s == "=>") || h.iter().any(|t| t.s == "function") {
        return true;
    }
    if h.first().is_none_or(|t| CONTROL.contains(&t.s)) {
        return false;
    }
    // `name(...)`, with or without a return type after it.
    let Some(close) = h.iter().rposition(|t| t.s == ")") else {
        return false;
    };
    h.get(close + 1).is_none_or(|t| t.s == ":")
}

/// What block `b` is, and the line its name is on.
fn form(blocks: &[Block], b: usize) -> Option<(Form, usize)> {
    let h = &blocks[b].head;
    if !is_function(h) {
        return None;
    }
    let s = |i: usize| h.get(i).map_or("", |t| t.s);
    let strings_after = |i: usize| h.iter().skip(i).any(|t| t.string().is_some());
    for i in 0..h.len() {
        // `router.method("path", ... function`
        if h[i].is_word()
            && [".", "->", "::"].contains(&s(i + 1))
            && h.get(i + 2).is_some_and(Tok::is_word)
            && s(i + 3) == "("
        {
            let mut names = vec![s(i + 2)];
            let mut j = i + 4;
            while let Some(name) = h.get(j).and_then(Tok::string)
                && s(j + 1) == ","
            {
                names.push(name);
                j += 2;
            }
            if names.len() > 1 && !strings_after(j) {
                return Some((
                    Form::Route {
                        router: h[i].s.to_string(),
                        name: names.join(" "),
                    },
                    h[i].line,
                ));
            }
        }
        // `"name" => function`, `"name": function`, `"name"(...)`
        if let Some(name) = h[i].string() {
            let mut j = i + 2;
            while ["static", "async"].contains(&s(j)) {
                j += 1;
            }
            let entry = match s(i + 1) {
                "=>" => ["function", "fn"].contains(&s(j)),
                ":" => ["function", "("].contains(&s(j)),
                "(" => true,
                _ => false,
            };
            if entry && !strings_after(i + 1) {
                return Some((Form::Entry(name.to_string()), h[i].line));
            }
        }
    }
    if blocks[b].parent.is_some_and(|p| holds_members(&blocks[p])) {
        let mut i = 0;
        while [
            "public",
            "private",
            "protected",
            "static",
            "final",
            "abstract",
            "async",
            "get",
            "set",
            "function",
            "&",
            "*",
            "#",
        ]
        .contains(&s(i))
            && s(i + 1) != "("
            && s(i + 1) != ":"
        {
            i += 1;
        }
        if h.get(i).is_some_and(Tok::is_word) && ["(", ":"].contains(&s(i + 1)) {
            return Some((Form::Method(s(i).to_string()), blocks[b].start));
        }
    }
    Some((Form::Function, blocks[b].start))
}

/// The siblings of line `line` of `text`. Empty where the runner does not
/// read the language or the place has none.
pub fn siblings(file: &str, text: &str, line: usize) -> Vec<Sibling> {
    let Some(lang) = lang(file) else {
        return Vec::new();
    };
    let toks = tokens(text, lang);
    let mut blocks = blocks(&toks, text.split('\n').count());
    let forms: Vec<Option<(Form, usize)>> = (0..blocks.len()).map(|b| form(&blocks, b)).collect();
    // The first entry of a table starts at its name, not at the table's.
    for (b, f) in blocks.iter_mut().zip(&forms) {
        b.start = f.as_ref().map_or(b.start, |(_, line)| *line);
    }
    let forms: Vec<Option<Form>> = forms.into_iter().map(|f| f.map(|(f, _)| f)).collect();
    // The blocks the line is in, outermost first.
    let path: Vec<usize> = (0..blocks.len())
        .filter(|b| (blocks[*b].start..=blocks[*b].end).contains(&line))
        .collect();
    let listed = |of: &dyn Fn(usize) -> bool| -> Vec<Sibling> {
        (0..blocks.len())
            .filter(|b| !path.contains(b) && of(*b))
            .map(|b| Sibling {
                name: match &forms[b] {
                    Some(Form::Route { name, .. } | Form::Entry(name) | Form::Method(name)) => {
                        name.clone()
                    }
                    _ => head_text(&blocks[b].head),
                },
                start: blocks[b].start,
                end: blocks[b].end,
            })
            .collect()
    };
    let beside = |b: usize| {
        let parent = blocks[b].parent;
        listed(&|k| blocks[k].parent == parent && forms[k].is_some())
    };
    let registered = |b: usize| matches!(forms[b], Some(Form::Route { .. } | Form::Entry(_)));
    for &b in &path {
        match &forms[b] {
            Some(Form::Route { router, .. }) => {
                return listed(
                    &|k| matches!(&forms[k], Some(Form::Route { router: r, .. }) if r == router),
                );
            }
            Some(Form::Entry(_) | Form::Method(_)) => return beside(b),
            _ => {}
        }
    }
    if path.iter().any(|b| forms[*b].is_some()) {
        return listed(&registered);
    }
    // Code of the script itself: the other branches at each level the
    // line is in, and the handlers the script registers.
    let levels: Vec<Option<usize>> = std::iter::once(None)
        .chain(path.iter().map(|b| Some(*b)))
        .collect();
    listed(&|b| {
        registered(b)
            || (forms[b].is_none()
                && !is_type(&blocks[b])
                && blocks[b]
                    .head
                    .first()
                    .is_some_and(|t| CONTROL.contains(&t.s))
                && levels.contains(&blocks[b].parent))
    })
}

/// The functions of a PHP or JavaScript file that have a name: a route, an
/// entry of a table, a method, a function declared or assigned under one.
/// A callback without one belongs to the function around it.
pub(super) fn functions(file: &str, text: &str) -> Vec<super::lyrik_lifetime::Function> {
    let Some(lang) = lang(file) else {
        return Vec::new();
    };
    let toks = tokens(text, lang);
    let blocks = blocks(&toks, text.split('\n').count());
    (0..blocks.len())
        .filter_map(|b| {
            let (form, start) = form(&blocks, b)?;
            let name = match form {
                Form::Route { name, .. } | Form::Entry(name) | Form::Method(name) => name,
                Form::Function => {
                    // `function name(`, `a.name = function`, `name = (...) =>`
                    let h = &blocks[b].head;
                    let after = h
                        .iter()
                        .position(|t| t.s == "function")
                        .and_then(|i| h.get(i + 1))
                        .filter(|t| t.is_word());
                    let set = h
                        .iter()
                        .position(|t| t.s == "=")
                        .and_then(|i| h.get(i.checked_sub(1)?))
                        .filter(|t| t.is_word());
                    after.or(set)?.s.to_string()
                }
            };
            Some(super::lyrik_lifetime::Function {
                name,
                start,
                body: start,
                end: blocks[b].end,
            })
        })
        .collect()
}

fn head_text(head: &[Tok]) -> String {
    let words: Vec<&str> = head.iter().map(|t| t.s).collect();
    words.join(" ").chars().take(80).collect()
}

fn place(finding: &Value) -> Option<(&str, usize)> {
    Some((
        finding.pointer("/location/file")?.as_str()?,
        usize::try_from(finding.pointer("/location/line_start")?.as_u64()?).ok()?,
    ))
}

/// The class a finding's stable id starts with.
fn class(finding: &Value) -> &str {
    let id = finding.get("stable_id").and_then(Value::as_str);
    id.and_then(|i| i.split("::").next()).unwrap_or("finding")
}

/// One finding's siblings and the messages that ask about them.
pub struct Ask {
    /// The finding's index.
    pub parent: usize,
    pub file: String,
    pub siblings: Vec<Sibling>,
    pub messages: Vec<String>,
}

/// What to ask about finding `parent` of `findings`: its siblings that no
/// finding of its class is in already. `None` when there are none.
pub fn ask(
    target: &Path,
    findings: &[Value],
    parent: usize,
    readable: &dyn Fn(&Path) -> bool,
) -> Option<Ask> {
    let finding = findings.get(parent)?;
    let (file, line) = place(finding)?;
    lang(file)?;
    // The finding and the code it cites, as the impact step sends them.
    let stated = super::lyrik_impact::message(target, finding, readable)?;
    let root = target.canonicalize().ok()?;
    let path = root.join(file).canonicalize().ok()?;
    if Path::new(file).is_absolute() || !path.starts_with(&root) || !readable(&path) {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let siblings: Vec<Sibling> = siblings(file, &text, line)
        .into_iter()
        .filter(|s| !findings.iter().any(|f| holds(s, file, class(finding), f)))
        .collect();
    if siblings.is_empty() {
        return None;
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let mut parts = vec![String::new()];
    for (n, s) in siblings.iter().enumerate() {
        let mut block = format!(
            "### Sibling {}: {}, lines {}-{}\n",
            n + 1,
            s.name,
            s.start,
            s.end
        );
        for k in s.start..=s.end.min(lines.len()) {
            block.push_str(&format!("{k:6} {}\n", lines[k - 1]));
            if block.len() > MAX_CODE {
                break;
            }
        }
        if parts
            .last()
            .is_some_and(|p| !p.is_empty() && p.len() + block.len() > MAX_CODE)
        {
            parts.push(String::new());
        }
        if let Some(p) = parts.last_mut() {
            p.push('\n');
            p.push_str(&block);
        }
    }
    Some(Ask {
        parent,
        file: file.to_string(),
        siblings,
        messages: parts
            .into_iter()
            .map(|p| format!("{stated}\n\n## Siblings, all in {file}\n{p}"))
            .collect(),
    })
}

/// Whether finding `f` is of class `of` and in sibling `s` of `file`.
fn holds(s: &Sibling, file: &str, of: &str, f: &Value) -> bool {
    class(f) == of && place(f).is_some_and(|(at, l)| at == file && (s.start..=s.end).contains(&l))
}

/// `siblings.run` from `.lyrik/config.json`: whether the step runs. Only a
/// literal `true` turns it on.
pub fn step_on(config: &Value) -> bool {
    config.pointer("/siblings/run").and_then(Value::as_bool) == Some(true)
}

/// Read the model's reply: its entries for the siblings it says have the
/// flaw. The error is why it cannot be used.
pub fn read_reply(text: &str) -> Result<Vec<Value>, String> {
    let (Some(from), Some(to)) = (text.find('{'), text.rfind('}')) else {
        return Err("the reply holds no JSON object".to_string());
    };
    let v: Value = text
        .get(from..=to)
        .and_then(|t| serde_json::from_str(t).ok())
        .ok_or_else(|| "the reply's JSON does not parse".to_string())?;
    let list = v
        .get("siblings")
        .and_then(Value::as_array)
        .ok_or_else(|| "the reply lists no siblings".to_string())?;
    Ok(list
        .iter()
        .filter(|s| s.get("applies").and_then(Value::as_bool) == Some(true))
        .cloned()
        .collect())
}

/// The finding for a sibling the model says has the flaw: at the line of
/// that sibling the quote is on, as a variant of `parent`. `None` when the
/// quote is on no line of the sibling, or a finding of the class is in the
/// sibling already.
pub fn variant(
    target: &Path,
    ask: &Ask,
    answer: &Value,
    parent: &Value,
    findings: &[Value],
) -> Option<Value> {
    let n = usize::try_from(answer.get("n")?.as_u64()?).ok()?;
    let sibling = ask.siblings.get(n.checked_sub(1)?)?;
    if findings
        .iter()
        .any(|f| holds(sibling, &ask.file, class(parent), f))
    {
        return None;
    }
    let bytes = std::fs::read(target.join(&ask.file)).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let squash = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let quote = squash(answer.get("quote")?.as_str()?);
    let said = answer.get("line").and_then(Value::as_u64).unwrap_or(0);
    let (line, quoted) = text
        .split('\n')
        .enumerate()
        .map(|(k, l)| (k + 1, l))
        .filter(|(k, l)| {
            (sibling.start..=sibling.end).contains(k)
                && !quote.is_empty()
                && squash(l).contains(&quote)
        })
        .min_by_key(|(k, _)| (*k as u64).abs_diff(said))?;
    let words = |k: &str| {
        answer
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let id = format!("{}::{}:{line}", class(parent), ask.file);
    let or_parent = |k: &str, p: &str| {
        words(k).map_or_else(
            || parent.pointer(p).cloned().unwrap_or(Value::Null),
            |s| json!(s),
        )
    };
    let mut f = json!({
        "id": id,
        "stable_id": id,
        "variant_of": parent.get("stable_id"),
        "framing": parent.get("framing"),
        "location": {"file": ask.file, "line_start": line, "quote": quoted.trim_end_matches('\r')},
        "title": or_parent("title", "/title"),
        "summary": or_parent("root_cause", "/summary"),
        "tier": parent.get("tier"),
        "detection_source": "model_reasoning",
        "threat_model": {
            "attacker_capability": or_parent("attacker_control", "/threat_model/attacker_capability"),
            "harm_path": or_parent("impact", "/threat_model/harm_path"),
        },
    });
    if let (Some(obj), Some(i)) = (f.as_object_mut(), parent.get("invariant")) {
        obj.insert("invariant".to_string(), i.clone());
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(file: &str, text: &str, line: usize) -> Vec<(String, usize, usize)> {
        siblings(file, text, line)
            .into_iter()
            .map(|s| (s.name, s.start, s.end))
            .collect()
    }

    const TABLE: &str = "<?php\nreturn [\n  /** it's a note { */\n  \"GET /a/:id\" => function ($id) {\n    return get($id);\n  },\n  \"POST /a\" => function () {\n    if (x()) {\n      return 1;\n    }\n  },\n  'plain' => ['k' => 1],\n];\n";

    #[test]
    fn the_other_entries_of_a_route_table_are_siblings() {
        assert_eq!(names("r.php", TABLE, 5), [("POST /a".to_string(), 7, 11)]);
        assert_eq!(names("r.php", TABLE, 9), [("GET /a/:id".to_string(), 4, 6)]);
    }

    #[test]
    fn the_other_routes_of_the_same_router_are_siblings() {
        let js = "Items.allow({\n  insert(u) { return ok(u); },\n});\nRoutes.add('GET', '/a', function(req, res) {\n  try { a(); } catch (e) { b(); }\n});\nRoutes.add('PUT', '/a/:id', (req, res) => {\n  c();\n});\nOther.add('GET', '/b', function() { d(); });\nfunction can(u) {\n  return e(u);\n}\n";
        assert_eq!(names("r.js", js, 5), [("add PUT /a/:id".to_string(), 7, 9)]);
        // A place in a plain function: what the script registers.
        let all: Vec<String> = names("r.js", js, 12).into_iter().map(|n| n.0).collect();
        assert_eq!(all, ["add GET /a", "add PUT /a/:id", "add GET /b"]);
    }

    #[test]
    fn the_other_methods_of_a_table_or_class_are_siblings() {
        let js = "Server.methods({\n  'job.start'(n) {\n    if (!this.userId) {\n      throw new E('no');\n    }\n    return start(n);\n  },\n  'job.stop'(n) {\n    return stop(n);\n  },\n  async list() { return all(); },\n});\n";
        assert_eq!(
            names("m.js", js, 3),
            [
                ("job.stop".to_string(), 8, 10),
                ("list".to_string(), 11, 11)
            ]
        );
        let php = "<?php\nclass A {\n  public function one($a) {\n    foreach ($a as $b) { x($b); }\n  }\n  private static function two(): ?string\n  {\n    return '}';\n  }\n}\nfunction free() { return 1; }\n";
        assert_eq!(names("a.php", php, 4), [("two".to_string(), 6, 9)]);
    }

    #[test]
    fn the_other_branches_of_a_script_are_siblings() {
        let php = "<p>it's a page</p>\n<?php\nif ($what == 'codes') {\n  a();\n} elseif ($what == 'fields') {\n  b();\n} else {\n  while ($r = next()) {\n    if ($r) { c($r); } else { d($r); }\n    e($r);\n  }\n}\nfunction f() { return 1; }\n";
        let got: Vec<(usize, usize)> = names("s.php", php, 10)
            .into_iter()
            .map(|n| (n.1, n.2))
            .collect();
        assert_eq!(got, [(3, 5), (5, 7), (9, 9), (9, 9)]);
        assert!(names("s.py", php, 10).is_empty());
    }

    fn parent() -> Value {
        json!({
            "id": "x", "stable_id": "auth::r.php:5", "framing": ["auth"], "tier": "HIGH",
            "title": "no check", "summary": "get() is open", "invariant": "each route checks",
            "location": {"file": "r.php", "line_start": 5, "quote": "    return get($id);"},
            "threat_model": {"attacker_capability": "any user", "harm_path": "reads a record"},
        })
    }

    /// A yes is a finding at the sibling's own line only when the quote is
    /// there, and once.
    #[test]
    fn a_sibling_with_the_flaw_is_a_variant_of_its_parent() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("r.php"), TABLE).unwrap();
        let mut all = vec![parent()];
        let a = ask(tmp.path(), &all, 0, &|_| true).unwrap();
        assert_eq!(a.messages.len(), 1);
        assert!(a.messages[0].contains("### Sibling 1: POST /a, lines 7-11\n     7   \"POST /a\""));
        assert!(ask(tmp.path(), &all, 0, &|_| false).is_none());
        let reply = r#"{"siblings":[{"n":1,"applies":true,"line":8,"quote":"return  1;","title":"POST /a has no check","root_cause":"none made","impact":" "},{"n":2,"applies":false}]}"#;
        let yes = read_reply(reply).unwrap();
        assert_eq!(yes.len(), 1);
        let v = variant(tmp.path(), &a, &yes[0], &all[0], &all).unwrap();
        assert_eq!(v["stable_id"], "auth::r.php:9");
        assert_eq!(v["variant_of"], "auth::r.php:5");
        assert_eq!(v["location"]["quote"], "      return 1;");
        assert_eq!(v["title"], "POST /a has no check");
        assert_eq!(v["threat_model"]["harm_path"], "reads a record");
        assert_eq!(v["tier"], "HIGH");
        // A quote from the reported place is not in the sibling.
        let mut off = yes[0].clone();
        off["quote"] = json!("return get($id);");
        assert_eq!(variant(tmp.path(), &a, &off, &all[0], &all), None);
        all.push(v);
        assert_eq!(variant(tmp.path(), &a, &yes[0], &all[0], &all), None);
        // Every sibling has a finding of the class: nothing to ask.
        assert!(ask(tmp.path(), &all, 0, &|_| true).is_none());
        assert!(read_reply("no object").is_err());
        assert!(read_reply("{\"other\": 1}").is_err());
    }

    #[test]
    fn only_a_literal_true_turns_the_step_on() {
        assert!(!step_on(&json!({})));
        assert!(!step_on(&json!({"siblings": {"run": "yes"}})));
        assert!(!step_on(&json!({"siblings": {"run": false}})));
        assert!(step_on(&json!({"siblings": {"run": true}})));
    }
}
