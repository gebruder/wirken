//! The impact step: after the findings are merged and before the report,
//! one model call per finding, with no tools, traces from the cited code
//! what happens once the defect fires. Where the trace shows a stronger
//! effect than the finding states, the runner adds it to the finding's
//! impact. Nothing the walk wrote is removed or reworded.

use std::path::Path;

use serde_json::{Value, json};

use super::lyrik_lifetime;

/// The system prompt of the step's agents.
pub const INSTRUCTIONS: &str = r#"You check whether a code defect does more than its finding states, from the code alone. You are given one finding about a defect and the code it cites. Take the defect as given. Do not take the finding's own statement of impact or of who can trigger it as given: work both out from the code.

1. Trace what happens after the defect fires, step by step, each step with the file and line it happens at. Say which memory is read or written and by how much, or which data, records or credentials leave or change, and what is returned, sent or logged.
2. Say who can trigger it: the entry points in the code shown that reach it, what the caller must control, and what check stands in the way. Where the caller is outside the code shown, say what the code's interface admits.
3. Compare the trace with the impact and the attack condition the finding states. The trace is stronger only when its lines show at least one effect the finding does not state: memory read or written, data disclosed, or a trigger that is remote. List which. A restatement, a longer explanation or a weaker effect is not stronger.
4. When it is stronger, state in `added` that effect, and only it, with the lines that show it. Otherwise leave `added` empty.

Reply with one JSON object and nothing else:
{"trace":[{"file":str,"line":int,"what":str}],"stronger":bool,"effects":["memory_read"|"memory_write"|"data_disclosed"|"remote_trigger"],"added":str}"#;

/// The effects that make a trace stronger than what a finding states.
const EFFECTS: [&str; 4] = [
    "memory_read",
    "memory_write",
    "data_disclosed",
    "remote_trigger",
];

/// Heads the text the step adds to a finding's impact.
pub const ADDED_HEAD: &str = "Traced in the code: ";

/// The most cited places whose code is sent.
const MAX_PLACES: usize = 12;
/// Past this many characters of code no further place is added.
const MAX_CODE: usize = 120_000;
/// A function longer than this is cut to [`HALF_WINDOW`] lines each side.
const MAX_FUNCTION: usize = 500;
const HALF_WINDOW: usize = 250;
/// Lines each side of a place in no function.
const AROUND: usize = 30;

/// What a trace found.
#[derive(Debug, Clone, PartialEq)]
pub struct Traced {
    pub effects: Vec<String>,
    /// The stronger effect, in words. `None` when there is none.
    pub added: Option<String>,
    /// The steps, each with its file and line, as the model gave them.
    pub trace: Value,
}

/// The message for one finding: what the finding states and the code of
/// the functions it cites. `None` when no cited line is in
/// a file of the target `readable` allows.
pub fn message(target: &Path, finding: &Value, readable: &dyn Fn(&Path) -> bool) -> Option<String> {
    let code = code(target, &places(finding), readable);
    if code.is_empty() {
        return None;
    }
    let at = |p: &str| finding.pointer(p).cloned().unwrap_or(Value::Null);
    let states = json!({
        "title": at("/title"),
        "location": {
            "file": at("/location/file"),
            "line_start": at("/location/line_start"),
            "line_end": at("/location/line_end"),
            "quote": at("/location/quote"),
        },
        "summary": at("/summary"),
        "invariant": at("/invariant"),
        "origin": at("/origin"),
        "attacker_capability": at("/threat_model/attacker_capability"),
        "harm_path": at("/threat_model/harm_path"),
    });
    Some(format!("## Finding\n{states:#}\n\n## Code\n{code}"))
}

/// The places a finding names: its location, its origin, then each
/// `<file>:<line>` in its text. A bare file name that is the location's is
/// read as that file.
fn places(finding: &Value) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    let mut add = |file: &str, line: usize| {
        let place = (file.to_string(), line);
        if !out.contains(&place) && out.len() < MAX_PLACES {
            out.push(place);
        }
    };
    let structured = |k: &str| {
        let o = finding.get(k)?;
        let line = usize::try_from(o.get("line_start")?.as_u64()?).ok()?;
        Some((o.get("file")?.as_str()?.to_string(), line))
    };
    let location = structured("location");
    for (file, line) in location.iter().cloned().chain(structured("origin")) {
        add(&file, line);
    }
    let own = location.map(|(f, _)| f).unwrap_or_default();
    let own_name = own.rsplit('/').next().unwrap_or_default().to_string();
    for p in [
        "/summary",
        "/invariant",
        "/threat_model/attacker_capability",
        "/threat_model/harm_path",
    ] {
        let text = finding.pointer(p).and_then(Value::as_str).unwrap_or("");
        for word in text.split(|c: char| !(c.is_alphanumeric() || "_./+-:".contains(c))) {
            // `<class>::<file>:<line>` names a place too.
            let parts: Vec<&str> = word.split(':').collect();
            for pair in parts.windows(2) {
                let (file, rest) = (pair[0], pair[1]);
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                if let (true, Ok(line)) = (names_code(file), digits.parse::<usize>()) {
                    add(if file == own_name { &own } else { file }, line);
                }
            }
        }
    }
    out
}

/// Whether `file` has an extension, and not one of documentation.
fn names_code(file: &str) -> bool {
    file.rsplit_once('.').is_some_and(|(_, ext)| {
        !["md", "markdown", "rst", "adoc", "pod", "txt"]
            .contains(&ext.to_ascii_lowercase().as_str())
    })
}

/// The function around each place, its lines numbered.
fn code(target: &Path, places: &[(String, usize)], readable: &dyn Fn(&Path) -> bool) -> String {
    let Ok(root) = target.canonicalize() else {
        return String::new();
    };
    let mut seen: Vec<(String, usize)> = Vec::new();
    let mut out = String::new();
    for (file, line) in places {
        if out.len() > MAX_CODE {
            break;
        }
        let Ok(path) = root.join(file).canonicalize() else {
            continue;
        };
        if Path::new(file).is_absolute() || !path.starts_with(&root) || !readable(&path) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.split('\n').collect();
        if !(1..=lines.len()).contains(line) {
            continue;
        }
        let (mut start, mut end) = functions(file, &text)
            .into_iter()
            .filter(|(s, e)| (*s..=*e).contains(line))
            .min_by_key(|(s, e)| e - s)
            .unwrap_or((line.saturating_sub(AROUND).max(1), line + AROUND));
        if end - start > MAX_FUNCTION {
            start = start.max(line.saturating_sub(HALF_WINDOW));
            end = end.min(line + HALF_WINDOW);
        }
        end = end.min(lines.len());
        if seen.contains(&(file.clone(), start)) {
            continue;
        }
        seen.push((file.clone(), start));
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(&format!("### {file}, lines {start}-{end}"));
        for n in start..=end {
            out.push_str(&format!("\n{n:6} {}", lines[n - 1]));
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Lang {
    Php,
    Js,
}

/// The first and last line of each function in `text`. Empty for a
/// language the runner does not read.
pub(super) fn functions(file: &str, text: &str) -> Vec<(usize, usize)> {
    if lyrik_lifetime::is_c(file) {
        return lyrik_lifetime::functions(&lyrik_lifetime::mask(text))
            .into_iter()
            .map(|f| (f.start, f.end))
            .collect();
    }
    let lang = match file.rsplit('.').next().unwrap_or_default() {
        "php" | "inc" | "phtml" => Lang::Php,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => Lang::Js,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    // Each open brace: the header's first line when it opens a function.
    let mut open: Vec<Option<usize>> = Vec::new();
    let mut header = String::new();
    let mut header_start = None;
    let mut parens = 0i32;
    for (i, line) in mask(text, lang).split('\n').enumerate() {
        for c in line.chars() {
            match c {
                '{' => {
                    let start = header_start.unwrap_or(i + 1);
                    open.push(is_function_header(&header).then_some(start));
                    (header_start, parens) = (None, 0);
                    header.clear();
                }
                '}' => {
                    if let Some(Some(start)) = open.pop() {
                        out.push((start, i + 1));
                    }
                    (header_start, parens) = (None, 0);
                    header.clear();
                }
                ';' if parens <= 0 => {
                    header_start = None;
                    header.clear();
                }
                _ => {
                    parens += i32::from(c == '(') - i32::from(c == ')');
                    if header_start.is_none() && !c.is_whitespace() {
                        header_start = Some(i + 1);
                    }
                    header.push(c);
                }
            }
        }
        header.push(' ');
    }
    out
}

/// Whether the text before a `{` opens a function: it names `function`,
/// ends in an arrow, or is `name(...)` for a name that is no keyword.
fn is_function_header(header: &str) -> bool {
    let h = header.trim();
    if h.ends_with("=>") {
        return true;
    }
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    if h.split(|c| !word(c)).any(|w| w == "function") {
        return true;
    }
    // A return type after the parameter list is not part of the name.
    let Some((list, after)) = h.rsplit_once(')') else {
        return false;
    };
    let after = after.trim_start();
    if !after.is_empty() && !after.starts_with(':') {
        return false;
    }
    let mut depth = 1;
    let mut before = list;
    while depth > 0 {
        let Some(at) = before.rfind(['(', ')']) else {
            return false;
        };
        let (rest, bracket) = before.split_at(at);
        depth += if bracket.starts_with(')') { 1 } else { -1 };
        before = rest;
    }
    let before = before.trim_end();
    let name = before.rsplit(|c| !word(c)).next().unwrap_or_default();
    !name.is_empty()
        && ![
            "if", "for", "while", "switch", "catch", "with", "elseif", "foreach", "return", "do",
            "else",
        ]
        .contains(&name)
}

/// [`mask`] for a PHP or JavaScript file.
pub(super) fn masked(file: &str, text: &str) -> String {
    let lang = match super::lyrik_siblings::lang(file) {
        Some(super::lyrik_siblings::Lang::Js) => Lang::Js,
        _ => Lang::Php,
    };
    mask(text, lang)
}

/// `text` with comments, strings and, in JavaScript, regular expressions
/// blanked to spaces, newlines kept.
fn mask(text: &str, lang: Lang) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(c.len());
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        let end = match (c[i], next) {
            ('/', Some('/')) => until_newline(&c, i),
            ('#', n) if lang == Lang::Php && n != Some('[') => until_newline(&c, i),
            ('/', Some('*')) => (i + 2..c.len())
                .find(|k| c[*k] == '*' && c.get(k + 1) == Some(&'/'))
                .map_or(c.len(), |k| k + 2),
            ('/', _) if lang == Lang::Js && regex_may_start(&out) => {
                let mut class = false;
                let mut k = i + 1;
                while k < c.len() && c[k] != '\n' {
                    match c[k] {
                        '\\' => k += 1,
                        '[' => class = true,
                        ']' => class = false,
                        '/' if !class => break,
                        _ => {}
                    }
                    k += 1;
                }
                // The newline that ends an unclosed one is kept.
                if c.get(k) == Some(&'/') { k + 1 } else { k }
            }
            (q @ ('"' | '\'' | '`'), _) => {
                let mut k = i + 1;
                while k < c.len() && c[k] != q {
                    k += if c[k] == '\\' { 2 } else { 1 };
                }
                k + 1
            }
            _ => {
                out.push(c[i]);
                i += 1;
                continue;
            }
        }
        .min(c.len());
        out.extend(
            c[i..end]
                .iter()
                .map(|x| if *x == '\n' { '\n' } else { ' ' }),
        );
        i = end;
    }
    out.into_iter().collect()
}

fn until_newline(c: &[char], from: usize) -> usize {
    (from..c.len()).find(|k| c[*k] == '\n').unwrap_or(c.len())
}

/// Whether a `/` after `before` starts a regular expression: after an
/// operator, an opening bracket, a separator or `return`.
fn regex_may_start(before: &[char]) -> bool {
    let tail: String = before
        .iter()
        .rev()
        .skip_while(|c| c.is_whitespace())
        .take(7)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    match tail.chars().last() {
        None => true,
        Some(c) if "=(,:[!&|?{};+-*%<>~^".contains(c) => true,
        Some(_) => tail.rsplit(|c| !word(c)).next() == Some("return"),
    }
}

/// `impact.run` from `.lyrik/config.json`: whether the step runs. Only a
/// literal `false` turns it off.
pub fn step_on(config: &Value) -> bool {
    config.pointer("/impact/run").and_then(Value::as_bool) != Some(false)
}

/// Read the model's reply. The error is why it cannot be used.
pub fn read_reply(text: &str) -> Result<Traced, String> {
    let (Some(from), Some(to)) = (text.find('{'), text.rfind('}')) else {
        return Err("the reply holds no JSON object".to_string());
    };
    let v: Value = text
        .get(from..=to)
        .and_then(|t| serde_json::from_str(t).ok())
        .ok_or_else(|| "the reply's JSON does not parse".to_string())?;
    let stronger = v.get("stronger").and_then(Value::as_bool) == Some(true);
    let effects: Vec<String> = v
        .get("effects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|e| EFFECTS.contains(e))
        .map(str::to_string)
        .collect();
    let added = v
        .get("added")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|a| stronger && !effects.is_empty() && !a.is_empty())
        .map(str::to_string);
    Ok(Traced {
        effects,
        added,
        trace: v.get("trace").cloned().unwrap_or(Value::Null),
    })
}

/// Add a stronger effect to `finding`: after its impact, under
/// [`ADDED_HEAD`], and in `impact_trace` with the steps that show it. A
/// trace that is not stronger leaves the finding as it is. Returns whether
/// it added.
pub fn apply(finding: &mut Value, traced: &Traced) -> bool {
    let Some(added) = &traced.added else {
        return false;
    };
    let Some(obj) = finding.as_object_mut() else {
        return false;
    };
    let Some(model) = obj
        .entry("threat_model")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    else {
        return false;
    };
    let stated = match model.get("harm_path") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.trim_end(),
        // Not text to add to.
        Some(_) => return false,
    };
    let sep = if stated.is_empty() { "" } else { "\n" };
    let impact = format!("{stated}{sep}{ADDED_HEAD}{added}");
    model.insert("harm_path".to_string(), json!(impact));
    obj.insert(
        "impact_trace".to_string(),
        json!({"added": added, "effects": traced.effects, "trace": traced.trace}),
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Value {
        json!({
            "title": "length is not checked",
            "summary": "copy() trusts len; see auth::main.c:9 and SECURITY.md:1",
            "location": {"file": "src/a.c", "line_start": 4, "line_end": 4, "quote": "x"},
            "threat_model": {"attacker_capability": "sends a record", "harm_path": "a crash"},
        })
    }

    fn reply(stronger: bool, effects: &[&str], added: &str) -> String {
        json!({"trace": [{"file": "src/a.c", "line": 4, "what": "writes past dst"}],
            "stronger": stronger, "effects": effects, "added": added})
        .to_string()
    }

    /// A stronger effect goes after the stated impact, word for word, and
    /// the attack condition and every other field stay as they were.
    #[test]
    fn a_stronger_effect_is_added_after_the_stated_impact() {
        let mut f = finding();
        let t = read_reply(&format!(
            "```json\n{}\n```",
            reply(true, &["memory_write"], " writes 8 bytes past dst ")
        ))
        .unwrap();
        assert!(apply(&mut f, &t));
        assert_eq!(
            f["threat_model"]["harm_path"],
            "a crash\nTraced in the code: writes 8 bytes past dst"
        );
        assert_eq!(f["impact_trace"]["added"], "writes 8 bytes past dst");
        assert_eq!(f["impact_trace"]["effects"], json!(["memory_write"]));
        assert_eq!(f["impact_trace"]["trace"][0]["line"], 4);
        f.as_object_mut().unwrap().remove("impact_trace");
        f["threat_model"]["harm_path"] = json!("a crash");
        assert_eq!(f, finding());
    }

    #[test]
    fn a_trace_that_is_not_stronger_changes_nothing() {
        for r in [
            reply(false, &["memory_write"], "writes past dst"),
            reply(true, &[], "writes past dst"),
            reply(true, &["looks_bad"], "writes past dst"),
            reply(true, &["memory_write"], "  "),
        ] {
            let mut f = finding();
            assert!(!apply(&mut f, &read_reply(&r).unwrap()));
            assert_eq!(f, finding());
        }
        assert!(read_reply("no object").is_err());
        assert!(read_reply("{\"stronger\": tru}").is_err());
    }

    #[test]
    fn a_finding_with_no_stated_impact_gets_the_traced_one_alone() {
        let t = read_reply(&reply(true, &["data_disclosed"], "returns the key")).unwrap();
        let mut f = json!({"title": "t"});
        assert!(apply(&mut f, &t));
        assert_eq!(
            f["threat_model"]["harm_path"],
            "Traced in the code: returns the key"
        );
        let mut odd = json!({"threat_model": {"harm_path": ["a crash"]}});
        assert!(!apply(&mut odd, &t));
        assert_eq!(odd, json!({"threat_model": {"harm_path": ["a crash"]}}));
    }

    /// The message carries the function round each cited place, and no file
    /// outside the target or one the run does not read.
    #[test]
    fn the_message_carries_the_cited_functions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(tmp.path().join("out.c"), "int secret;\n").unwrap();
        std::fs::write(
            root.join("src/a.c"),
            "int before;\nint copy(int len)\n{\n  return len;\n}\nint after;\n",
        )
        .unwrap();
        std::fs::write(root.join("main.c"), "int m;\n".repeat(100)).unwrap();
        std::fs::write(root.join("SECURITY.md"), "report it\n").unwrap();
        let mut f = finding();
        f["origin"] = json!({"file": "../out.c", "line_start": 1});
        let all = |_: &Path| true;
        let m = message(&root, &f, &all).unwrap();
        assert!(
            m.contains("### src/a.c, lines 2-5\n     2 int copy(int len)"),
            "{m}"
        );
        assert!(m.contains("### main.c, lines 1-39\n"), "{m}");
        assert!(
            !m.contains("int before") && !m.contains("int secret"),
            "{m}"
        );
        assert!(!m.contains("report it"), "{m}");
        assert!(m.contains("a crash") && m.contains("sends a record"));
        let some = |p: &Path| !p.ends_with("main.c");
        assert!(!message(&root, &f, &some).unwrap().contains("### main.c"));
        assert_eq!(message(&root, &f, &|_: &Path| false), None);
    }

    #[test]
    fn php_and_javascript_functions_are_found() {
        let php = "<?php\nclass A {\n  # it's a note\n  public function run(array $a): ?string\n  {\n    if ($a) {\n      return '}';\n    }\n  }\n}\n";
        assert_eq!(functions("a.php", php), [(4, 9)]);
        let js = "const re = /[/{]'/;\nclass A {\n  go(a, b) {\n    while (a) { a--; }\n    return b.map((x) => { return x; });\n  }\n}\n";
        assert_eq!(functions("a.js", js), [(5, 5), (3, 6)]);
        assert_eq!(functions("a.txt", js), []);
    }

    #[test]
    fn only_a_literal_false_turns_the_step_off() {
        assert!(step_on(&json!({})));
        assert!(step_on(&json!({"impact": {"run": "no"}})));
        assert!(!step_on(&json!({"impact": {"run": false}})));
    }
}
