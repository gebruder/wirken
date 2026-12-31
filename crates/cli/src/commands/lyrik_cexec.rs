//! Executed reproductions for C memory-safety findings.
//!
//! A walk that stages a finding in a C file under a memory-safety class
//! also stages a driver: the body of `main`, any file-scope C it needs,
//! and the input bytes. The runner builds the code the finding cites and
//! runs the driver against it under AddressSanitizer and
//! UndefinedBehaviorSanitizer, in the exec sandbox:
//!
//! - a full build first, where the target builds offline (a CMake
//!   project): the driver includes the cited file, compiled with that
//!   file's own flags, and links the built libraries;
//! - otherwise an extraction: the cited file preprocessed with the
//!   target's own headers only, where that works, else the cited
//!   function lifted from the source with what it reaches (functions,
//!   macros, types pruned to the fields used, globals), each function
//!   under a `#line` marker so a sanitizer frame names the target's own
//!   file and line.
//!
//! A finding in a file that is not C, but that the build compiles or
//! generates code from (a perlasm script, assembly, a template), goes to
//! the full build only, one that keeps the assembly a C build leaves
//! out. The build's own rules map the objects it made back to the cited
//! file; the driver, through the public API with each input against a
//! guard page, counts only when the report lands in those objects.
//!
//! A reproduction counts only when a sanitizer report has the cited
//! function in its stack. Anything that cannot be extracted, built or
//! run is recorded as not reproduced, with the reason. The replay runs
//! the same binary again in a fresh container.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::lyrik_lifetime::{files_named, functions, mask};

/// The classes whose C findings get an executed reproduction.
pub const MEMORY_SAFETY_CLASSES: &[&str] = &[
    "use_after_free",
    "double_free",
    "heap_overflow",
    "buffer_overflow",
    "stack_overflow",
    "out_of_bounds",
    "out_of_bounds_read",
    "out_of_bounds_write",
    "memory_safety",
    "memory_corruption",
    "dangling_reference",
    "integer_overflow",
    "integer_underflow",
    "null_dereference",
    "null_pointer_dereference",
    "uninitialized_memory",
    "type_confusion",
];

/// Where a walk stages its drivers, under its staging directory.
pub const DRIVERS_DIR: &str = "drivers";

/// The runner's record of every executed reproduction, under the run's
/// staging directory.
pub const EXECUTED_FILE: &str = "executed.json";

/// The runner's own working directory under the run's staging: the full
/// build and each harness.
const CEXEC_DIR: &str = "cexec";

/// The most functions, and source lines, one extraction takes.
const MAX_FUNCTIONS: usize = 80;
const MAX_LINES: usize = 8000;

/// The marker an abort stub prints: the path reached a function that was
/// neither extracted nor linked.
const UNEXTRACTED: &str = "LYRIK-UNEXTRACTED";

/// How long one harness may run, in seconds.
const RUN_SECONDS: u32 = 120;

/// C keywords and the names the standard headers provide, which an
/// extraction never looks up in the target. A target macro by one of the
/// allocator names is skipped too: lifted without its `#if`, it would
/// take the libc call over.
const NOT_TARGET: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Bool",
    "bool",
    "true",
    "false",
    "NULL",
    "size_t",
    "ssize_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uintptr_t",
    "intptr_t",
    "ptrdiff_t",
    "off_t",
    "FILE",
    "va_list",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "strdup",
    "strndup",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "strlen",
    "strcmp",
    "strncmp",
    "strcpy",
    "strncpy",
    "printf",
    "fprintf",
    "snprintf",
    "sprintf",
    "abort",
    "exit",
    "__attribute__",
    "__typeof__",
    "typeof",
];

/// The standard headers every harness includes.
const STD_HEADERS: &[&str] = &[
    "stdint.h",
    "stddef.h",
    "stdbool.h",
    "stdarg.h",
    "stdio.h",
    "stdlib.h",
    "string.h",
    "limits.h",
    "errno.h",
    "sys/types.h",
    "unistd.h",
    "time.h",
    "assert.h",
    "ctype.h",
];

/// What a walk stages for one finding: the call into the cited function,
/// as the statements of `main` that set up its arguments and make it,
/// and input bytes as hex, which the call reads with
/// `lyrik_input(i, &len)`. The runner owns everything else.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Driver {
    pub finding: String,
    pub call: String,
    #[serde(default)]
    pub inputs: Vec<String>,
    /// Functions at file scope the call hands to the target's API as
    /// callbacks: on the full build only.
    #[serde(default)]
    pub callbacks: String,
    /// The target's public headers the call needs, by their include
    /// path (`openssl/evp.h`): for a finding in code the build
    /// generates, where no cited C file brings them in.
    #[serde(default)]
    pub includes: Vec<String>,
}

/// What a driver's call may call besides the cited function: its input,
/// and the allocator and memory functions that set up arguments.
const DRIVER_MAY_CALL: &[&str] = &[
    "lyrik_input",
    "calloc",
    "malloc",
    "realloc",
    "free",
    "memset",
    "memcpy",
    "memmove",
    "sizeof",
    "offsetof",
    "if",
    "for",
    "while",
    "switch",
    "return",
];

/// The names a piece of C calls: a name followed by `(` that is not a
/// member.
fn calls_in(code: &str) -> Vec<String> {
    let masked = mask(code);
    let b = masked.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut j = i;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            let member = s > 0 && (b[s - 1] == b'.' || (s > 1 && &b[s - 2..s] == b"->"));
            if b.get(j) == Some(&b'(') && !member {
                out.push(masked.get(s..i).unwrap_or_default().to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Whether a driver keeps to its part on the extraction: it calls the
/// cited function, and no other function but those in
/// [`DRIVER_MAY_CALL`], and defines no callback.
pub fn check_call(d: &Driver, function: &str) -> Result<(), String> {
    if !d.callbacks.trim().is_empty() {
        return Err("the driver defines callbacks, which only the full build takes".into());
    }
    let mut called = false;
    for word in calls_in(&d.call) {
        if word == function {
            called = true;
        } else if !DRIVER_MAY_CALL.contains(&word.as_str()) {
            return Err(format!(
                "the driver calls `{word}`; it may call only `{function}`, and \
                 `lyrik_input` and the allocator to set up its arguments"
            ));
        }
    }
    if called {
        Ok(())
    } else {
        Err(format!("the driver does not call `{function}`"))
    }
}

/// Whether a driver keeps to the full build's public API: every call in
/// it and in its callbacks is the cited function, a function the built
/// libraries export or the target's public headers define as a macro or
/// an inline function, one of its own callbacks, or one of
/// [`DRIVER_MAY_CALL`]; and it calls the cited function or the API.
pub fn check_api(d: &Driver, function: &str, api: &HashSet<String>) -> Result<(), String> {
    let own: HashSet<String> = functions(&mask(&d.callbacks))
        .into_iter()
        .map(|f| f.name)
        .collect();
    let mut reaches = false;
    for word in calls_in(&d.call).into_iter().chain(calls_in(&d.callbacks)) {
        if word == function || api.contains(&word) {
            reaches = true;
        } else if !own.contains(&word) && !DRIVER_MAY_CALL.contains(&word.as_str()) {
            return Err(format!(
                "the driver calls `{word}`, which the build does not export and the target's \
                 public headers do not define"
            ));
        }
    }
    if reaches {
        Ok(())
    } else if function.is_empty() {
        Err("the driver calls nothing of the target's API".into())
    } else {
        Err(format!(
            "the driver calls neither `{function}` nor the target's API"
        ))
    }
}

/// The executed reproduction of one finding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Executed {
    pub walk: String,
    pub stable_id: String,
    pub file: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// `reproduced` or `not_reproduced`.
    pub status: String,
    /// `full_build` or `extraction`, when a harness was built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The sanitizer's report kind, such as `heap-buffer-overflow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Where the report puts it: the cited function's frame, `file:line`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Why it is not reproduced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the replay in a fresh container showed: `agreed`,
    /// `disagreed: ...` or why it did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<String>,
    /// Each path tried before the one that ran, and why it fell through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<String>,
    /// The options the full build was configured with to turn the cited
    /// code on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_options: Vec<String>,
    /// For a file that is not C: what the full build made from it, its
    /// generated sources and objects, by their paths in the build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generated: Vec<String>,
    /// The command that rebuilds this harness against the cited file as
    /// a copy of the project has it, and runs it, from the copy's root:
    /// the fix step's reproduction, on the full build only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun: Option<String>,
}

impl Executed {
    fn new(walk: &str, stable_id: &str, file: &str, line: usize) -> Self {
        Executed {
            walk: walk.to_string(),
            stable_id: stable_id.to_string(),
            file: file.to_string(),
            line,
            function: None,
            status: "not_reproduced".into(),
            path: None,
            kind: None,
            location: None,
            reason: None,
            replay: None,
            attempts: Vec::new(),
            build_options: Vec::new(),
            generated: Vec::new(),
            rerun: None,
        }
    }

    fn not_reproduced(mut self, reason: impl Into<String>) -> Self {
        self.status = "not_reproduced".into();
        self.reason = Some(reason.into());
        self
    }

    pub fn reproduced(&self) -> bool {
        self.status == "reproduced"
    }
}

/// The endings of files other than C that a C build compiles, or
/// generates code from: a perlasm or other generator script, assembly,
/// and a template the build fills in (`.c.in`, `.h.in`).
pub const GENERATOR_ENDINGS: &[&str] = &[".pl", ".S", ".s", ".asm", ".in"];

/// Whether `file` is C source or a C header.
pub fn is_c_file(file: &str) -> bool {
    file.ends_with(".c") || file.ends_with(".h")
}

fn cited_file(finding: &serde_json::Value) -> &str {
    finding
        .pointer("/location/file")
        .and_then(|f| f.as_str())
        .unwrap_or_default()
}

fn memory_safety_framing(finding: &serde_json::Value) -> bool {
    let framing: Vec<&str> = match finding.get("framing") {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).collect(),
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    };
    framing.iter().any(|c| MEMORY_SAFETY_CLASSES.contains(c))
}

/// Whether a staged finding is a C finding of a memory-safety class.
pub fn is_c_memory_safety(finding: &serde_json::Value) -> bool {
    is_c_file(cited_file(finding)) && memory_safety_framing(finding)
}

/// Whether a staged finding of a memory-safety class goes to the
/// runner: a C finding, or one in a file of a kind a C build compiles or
/// generates code from ([`GENERATOR_ENDINGS`]). For the second, whether
/// the build does is read off the build itself.
pub fn is_built_memory_safety(finding: &serde_json::Value) -> bool {
    is_c_memory_safety(finding)
        || (memory_safety_framing(finding)
            && GENERATOR_ENDINGS
                .iter()
                .any(|e| cited_file(finding).ends_with(e)))
}

// ---------------------------------------------------------------------------
// Sanitizer reports
// ---------------------------------------------------------------------------

/// One frame of a sanitizer stack: the function and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub function: String,
    pub file: String,
    pub line: usize,
}

/// What a sanitizer reported: its kind, the frames of the first stack,
/// and for a use after free or a double free the stack that freed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub kind: String,
    pub frames: Vec<Frame>,
    /// The `freed by` stack, when the report has one.
    pub freed: Vec<Frame>,
    /// UBSan's own `file:line` of the error, when it gave one.
    pub at: Option<(String, usize)>,
    /// For a SEGV, the address it faulted on and whether the access was
    /// a `READ` or a `WRITE`, as AddressSanitizer reports them.
    pub address: Option<u64>,
    pub access: Option<String>,
}

/// A path a sanitizer prints, as the target's own: the full builds'
/// copies and the runner's case directories are the sandbox's, not the
/// target's. A file a full build generated is named by its path in the
/// build, as the build's own rules name it.
fn target_path(path: &str) -> String {
    if let Some((_, rest)) = path.split_once("/cexec/")
        && let Some((dir, inner)) = rest.split_once('/')
    {
        if dir.starts_with("build") {
            if let Some(src) = inner.strip_prefix("src/") {
                return src.to_string();
            }
            if let Some(out) = inner.strip_prefix("out/") {
                return out.to_string();
            }
        }
        if dir.starts_with("case-") {
            return path.rsplit('/').next().unwrap_or(path).to_string();
        }
    }
    path.strip_prefix("/workspace/").unwrap_or(path).to_string()
}

/// `file:line` from a frame's location, `path/file.c:12:3` or
/// `path/file.c:12`, the path as the target's.
fn file_line(loc: &str) -> Option<(String, usize)> {
    let (f, l) = raw_file_line(loc)?;
    Some((target_path(&f), l))
}

fn raw_file_line(loc: &str) -> Option<(String, usize)> {
    let mut parts: Vec<&str> = loc.rsplitn(3, ':').collect();
    parts.reverse();
    match parts.as_slice() {
        [f, l, c] if c.chars().all(|x| x.is_ascii_digit()) => {
            Some((f.to_string(), l.parse().ok()?))
        }
        [f, l] | [_, f, l] => Some((f.to_string(), l.parse().ok()?)),
        _ => None,
    }
}

/// The first sanitizer report in a run's output, if there is one: an
/// AddressSanitizer `ERROR:` line, or a UBSan `runtime error:`.
pub fn parse_report(output: &str) -> Option<Report> {
    let lines: Vec<&str> = output.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.contains("ERROR: AddressSanitizer:") || l.contains(": runtime error: "))?;
    let head = lines.get(start)?;
    let (kind, at) = if let Some(rest) = head.split("ERROR: AddressSanitizer: ").nth(1) {
        let kind = rest
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string();
        // "attempting double-free" names its kind in the next word.
        let kind = if kind == "attempting" {
            rest.split_whitespace()
                .nth(1)
                .unwrap_or("unknown")
                .to_string()
        } else {
            kind
        };
        (kind, None)
    } else {
        let (loc, msg) = head.split_once(": runtime error: ")?;
        // The message up to its operands or its type: "signed integer
        // overflow", "member access within null pointer".
        let msg = msg.split(" of type").next().unwrap_or(msg);
        let msg = msg.split(" for type").next().unwrap_or(msg);
        let msg = msg.split(':').next().unwrap_or(msg);
        let words: Vec<&str> = msg.split_whitespace().take(6).collect();
        (format!("ubsan: {}", words.join(" ")), file_line(loc.trim()))
    };
    // "#1 0x55 in merge_handshake_packet lib/buffers.c:1035:4"
    let stack = |from: usize| {
        let mut frames = Vec::new();
        let mut in_stack = false;
        for l in lines.iter().skip(from) {
            let t = l.trim_start();
            if t.starts_with('#') {
                in_stack = true;
                if let Some(rest) = t.split(" in ").nth(1) {
                    let mut it = rest.split_whitespace();
                    let function = it.next().unwrap_or_default().to_string();
                    // A frame in code built without line information,
                    // such as assembly, names its function and module
                    // only: kept, with no file.
                    let (file, line) = it.next().and_then(file_line).unwrap_or_default();
                    if !function.is_empty() {
                        frames.push(Frame {
                            function,
                            file,
                            line,
                        });
                    }
                }
            } else if in_stack {
                break;
            }
        }
        frames
    };
    let frames = stack(start + 1);
    let freed = lines
        .iter()
        .skip(start + 1)
        .position(|l| l.contains("freed by thread"))
        .map(|k| stack(start + 2 + k))
        .unwrap_or_default();
    // "SEGV on unknown address 0x7f2a10a3f000 (pc ...", then "The signal
    // is caused by a READ memory access."
    let address = head
        .split("on unknown address ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok());
    let access = lines.iter().skip(start + 1).take(4).find_map(|l| {
        let rest = l.split("The signal is caused by a ").nth(1)?;
        Some(rest.split_whitespace().next()?.to_string())
    });
    Some(Report {
        kind,
        frames,
        freed,
        at,
        address,
        access,
    })
}

/// Whether `report` lands in the cited function: a frame of its stack,
/// or of the stack that freed the memory, is that function, or UBSan's
/// location lies in its span `[start, end]` of `file`. A double free's
/// second call reports from the code that frees again; the cited first
/// free is in the `freed by` stack.
pub fn lands_in(report: &Report, function: &str, file: &str, span: (usize, usize)) -> bool {
    let in_span = |f: &str, l: usize| f.ends_with(file) && span.0 <= l && l <= span.1;
    report
        .frames
        .iter()
        .chain(&report.freed)
        .any(|f| f.function == function)
        || report.at.as_ref().is_some_and(|(f, l)| in_span(f, *l))
}

/// Abort stubs for the functions a link left undefined, from the linker's
/// `undefined reference to `name'` lines. Reaching one prints the marker
/// and aborts: the path ran into code that was not built.
pub fn stubs_for(link_errors: &str) -> String {
    let mut names: Vec<String> = link_errors
        .lines()
        .filter_map(|l| l.split("undefined reference to `").nth(1))
        .filter_map(|r| r.split('\'').next())
        .map(str::to_string)
        .filter(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect();
    names.sort();
    names.dedup();
    let mut out = String::from("#include <stdio.h>\n#include <stdlib.h>\n");
    for n in names {
        out.push_str(&format!(
            "void {n}(void) {{ fprintf(stderr, \"{UNEXTRACTED} {n}\\n\"); abort(); }}\n"
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    Function,
    Macro,
    Type,
    Global,
}

/// A definition in the target: its text as written and where.
#[derive(Debug, Clone)]
struct Item {
    kind: ItemKind,
    file: String,
    line: usize,
    text: String,
    /// For a function: the name, and the text up to its body.
    name: String,
    header: String,
}

/// Each name's definitions, each with the conditions it sits under: a
/// preprocessor condition and whether it must hold.
type Definitions = HashMap<String, Vec<(usize, Vec<(String, bool)>)>>;

/// Every definition in the target's C sources and headers, by name.
#[derive(Debug, Default)]
struct Index {
    items: Vec<Item>,
    funcs: HashMap<String, Vec<usize>>,
    macros: HashMap<String, usize>,
    /// Typedef names, `struct tag`, `union tag`, `enum tag` and enum
    /// constants.
    types: HashMap<String, usize>,
    globals: HashMap<String, usize>,
    /// Every definition of each macro, with the `#ifdef` conditions it
    /// sits under: each a name and whether the branch wants it defined.
    macro_defs: Definitions,
    /// Every definition under each type key, the same way.
    type_defs: Definitions,
}

/// `raw` C with its comments taken out, string and character literals
/// kept. A macro's comment may run past its last line.
fn without_comments(raw: &str) -> String {
    let c: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < c.len() {
        match (c[i], c.get(i + 1).copied()) {
            ('/', Some('*')) => {
                i += 2;
                while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
                out.push(' ');
            }
            ('/', Some('/')) => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            (q @ ('"' | '\''), _) => {
                out.push(q);
                i += 1;
                while i < c.len() && c[i] != q {
                    if c[i] == '\\' && i + 1 < c.len() {
                        out.push(c[i]);
                        i += 1;
                    }
                    out.push(c[i]);
                    i += 1;
                }
                if i < c.len() {
                    out.push(q);
                    i += 1;
                }
            }
            (ch, _) => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The identifiers a masked text uses, each with whether it follows `.`
/// or `->` (a member) or `struct`/`union`/`enum` (a tag).
fn identifiers(masked: &str) -> Vec<(String, bool, Option<&'static str>)> {
    let b: Vec<char> = masked.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut prev_word: Option<String> = None;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == '_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            let word: String = b[s..i].iter().collect();
            let mut k = s;
            while k > 0 && b[k - 1].is_whitespace() {
                k -= 1;
            }
            let member =
                (k >= 1 && b[k - 1] == '.') || (k >= 2 && b[k - 1] == '>' && b[k - 2] == '-');
            let tag = match prev_word.as_deref() {
                Some("struct") => Some("struct"),
                Some("union") => Some("union"),
                Some("enum") => Some("enum"),
                _ => None,
            };
            out.push((word.clone(), member, tag));
            prev_word = Some(word);
            continue;
        }
        if !c.is_whitespace() {
            prev_word = None;
        }
        i += 1;
        // `struct {` has no tag: the brace ends the keyword's reach.
    }
    out
}

/// The masked text with each preprocessor line, and the lines it
/// continues, blanked.
fn without_directives(masked: &str) -> String {
    let mut out = Vec::new();
    let mut cont = false;
    for l in masked.split('\n') {
        let directive = cont || l.trim_start().starts_with('#');
        cont = directive && l.trim_end().ends_with('\\');
        out.push(if directive {
            " ".repeat(l.len())
        } else {
            l.to_string()
        });
    }
    out.join("\n")
}

/// The raw lines `from..=to` (1-based) of `raw`.
fn raw_lines(raw: &[&str], from: usize, to: usize) -> String {
    raw.get(from.saturating_sub(1)..to.min(raw.len()))
        .unwrap_or_default()
        .join("\n")
}

/// The enum constants an `enum { ... }` body declares.
fn enum_constants(body: &str) -> Vec<String> {
    body.split(',')
        .filter_map(|p| {
            let w: String = p
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!w.is_empty()).then_some(w)
        })
        .collect()
}

impl Index {
    fn add(&mut self, item: Item) -> usize {
        self.items.push(item);
        self.items.len() - 1
    }

    /// Index one file of the target, `rel` being its path in it.
    fn file(&mut self, rel: &str, raw_text: &str) {
        let raw: Vec<&str> = raw_text.lines().collect();
        let masked = mask(raw_text);
        // Functions.
        for f in functions(&masked) {
            let text = raw_lines(&raw, f.start, f.end);
            let header = raw_lines(&raw, f.start, f.body);
            let header = header
                .get(..header.rfind('{').unwrap_or(header.len()))
                .unwrap_or_default()
                .trim_end()
                .to_string();
            let id = self.add(Item {
                kind: ItemKind::Function,
                file: rel.into(),
                line: f.start,
                text,
                name: f.name.clone(),
                header,
            });
            self.funcs.entry(f.name).or_default().push(id);
        }
        // Macros, object-like and function-like, each with the
        // conditions it is defined under: per `#if` level, the branch's
        // own condition and each earlier branch's, which must not hold.
        // An include guard's `#ifndef` is not a condition.
        let mlines: Vec<&str> = masked.lines().collect();
        struct Level {
            prior: Vec<String>,
            current: Option<String>,
        }
        let mut levels: Vec<Level> = Vec::new();
        // The conditions each line sits under, for the declarations.
        let mut line_conds: Vec<Vec<(String, bool)>> = vec![Vec::new(); mlines.len() + 1];
        let mut i = 0;
        while i < mlines.len() {
            let start = i;
            while mlines.get(i).is_some_and(|l| l.trim_end().ends_with('\\'))
                && i + 1 < mlines.len()
            {
                i += 1;
            }
            let end = i;
            i += 1;
            let now: Vec<(String, bool)> = levels
                .iter()
                .flat_map(|l| {
                    l.prior
                        .iter()
                        .map(|p| (p.clone(), false))
                        .chain(l.current.iter().map(|c| (c.clone(), true)))
                })
                .collect();
            for slot in line_conds.iter_mut().take(end + 1).skip(start) {
                slot.clone_from(&now);
            }
            let first = mlines.get(start).copied().unwrap_or_default().trim_start();
            let Some(rest) = first.strip_prefix('#') else {
                continue;
            };
            let rest = rest.trim_start();
            let word: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            let arg: String = mlines
                .get(start..=end)
                .unwrap_or_default()
                .join(" ")
                .replace('\\', " ")
                .trim_start()
                .trim_start_matches('#')
                .trim_start()
                .get(word.len()..)
                .unwrap_or_default()
                .trim()
                .to_string();
            let defined = |a: &str| format!("defined({})", a.trim());
            match word.as_str() {
                "if" | "ifdef" | "ifndef" => {
                    let current = match word.as_str() {
                        "if" => Some(arg.clone()),
                        "ifdef" => Some(defined(&arg)),
                        _ => {
                            // A guard: the next line defines the name.
                            let next = mlines
                                .get(i..)
                                .unwrap_or_default()
                                .iter()
                                .map(|l| l.trim())
                                .find(|l| !l.is_empty())
                                .unwrap_or_default();
                            let guard = next
                                .strip_prefix('#')
                                .map(str::trim_start)
                                .and_then(|r| r.strip_prefix("define"))
                                .is_some_and(|r| r.split_whitespace().next() == Some(arg.trim()));
                            (!guard).then(|| format!("!{}", defined(&arg)))
                        }
                    };
                    levels.push(Level {
                        prior: Vec::new(),
                        current,
                    });
                    continue;
                }
                "elif" | "elifdef" | "elifndef" | "else" => {
                    if let Some(l) = levels.last_mut() {
                        if let Some(c) = l.current.take() {
                            l.prior.push(c);
                        }
                        l.current = match word.as_str() {
                            "elif" => Some(arg.clone()),
                            "elifdef" => Some(defined(&arg)),
                            "elifndef" => Some(format!("!{}", defined(&arg))),
                            _ => None,
                        };
                    }
                    continue;
                }
                "endif" => {
                    levels.pop();
                    continue;
                }
                _ => {}
            }
            let Some(rest) = rest.strip_prefix("define") else {
                continue;
            };
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() || NOT_TARGET.contains(&name.as_str()) {
                continue;
            }
            let text = without_comments(&raw_lines(&raw, start + 1, end + 1));
            let id = self.add(Item {
                kind: ItemKind::Macro,
                file: rel.into(),
                line: start + 1,
                text,
                name: name.clone(),
                header: String::new(),
            });
            let under = line_conds.get(start).cloned().unwrap_or_default();
            self.macro_defs.entry(name).or_default().push((id, under));
        }
        // Declarations at file scope: types, enums, globals. The lines of
        // every function are blanked first: a function's braces split
        // across `#if` branches would throw the depth off.
        let spans: Vec<(usize, usize)> = functions(&masked)
            .iter()
            .map(|f| (f.start, f.end))
            .collect();
        let code: String = without_directives(&masked)
            .split('\n')
            .enumerate()
            .map(|(k, l)| {
                if spans.iter().any(|(a, b)| *a <= k + 1 && k < *b) {
                    " ".repeat(l.len())
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let chars: Vec<char> = code.chars().collect();
        let mut line = 1usize;
        let mut piece_start = 0usize;
        let mut piece_line = 1usize;
        let mut depth = 0i32;
        let mut k = 0usize;
        while k < chars.len() {
            let c = chars[k];
            match c {
                // `extern "C" {` (the string masked) opens no scope.
                '{' if depth == 0 && {
                    let piece: String = chars[piece_start..k].iter().collect();
                    piece.trim() == "extern"
                } =>
                {
                    piece_start = k + 1;
                    piece_line = line;
                }
                '{' => depth += 1,
                '}' if depth == 0 => {
                    piece_start = k + 1;
                    piece_line = line;
                }
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        // A function's body ends its piece without a `;`.
                        let piece: String = chars[piece_start..k].iter().collect();
                        let head = piece
                            .get(..piece.find('{').unwrap_or(piece.len()))
                            .unwrap_or_default();
                        if head.trim_end().ends_with(')') {
                            piece_start = k + 1;
                            piece_line = line;
                        }
                    }
                }
                ';' if depth == 0 => {
                    let masked_piece: String = chars[piece_start..k].iter().collect();
                    let lead = masked_piece.len() - masked_piece.trim_start().len();
                    let first_line = piece_line
                        + masked_piece
                            .get(..lead)
                            .unwrap_or_default()
                            .matches('\n')
                            .count();
                    let last_line = line;
                    let under = line_conds.get(first_line - 1).cloned().unwrap_or_default();
                    self.declaration(rel, &raw, masked_piece.trim(), first_line, last_line, under);
                    piece_start = k + 1;
                    piece_line = line;
                }
                '\n' => line += 1,
                _ => {}
            }
            k += 1;
        }
    }

    /// Index one file-scope declaration, masked, spanning the raw lines
    /// `first..=last`.
    fn declaration(
        &mut self,
        rel: &str,
        raw: &[&str],
        masked: &str,
        first: usize,
        last: usize,
        under: Vec<(String, bool)>,
    ) {
        if masked.is_empty() {
            return;
        }
        let text = format!(
            "{};",
            raw_lines(raw, first, last).trim_end().trim_end_matches(';')
        );
        let words: Vec<(String, bool, Option<&str>)> = identifiers(masked);
        let first_word = words.first().map(|w| w.0.as_str()).unwrap_or_default();
        let body = masked
            .find('{')
            .zip(masked.rfind('}'))
            .and_then(|(o, c)| masked.get(o + 1..c));
        let mut keys: Vec<String> = Vec::new();
        // The tag a definition with a body carries.
        if let Some(pos) = masked.find('{') {
            let before = masked.get(..pos).unwrap_or_default();
            let bw = identifiers(before);
            for (j, (w, _, _)) in bw.iter().enumerate() {
                if matches!(w.as_str(), "struct" | "union" | "enum")
                    && let Some((tag, _, _)) = bw.get(j + 1)
                {
                    keys.push(format!("{w} {tag}"));
                }
            }
            if masked.get(..pos).unwrap_or_default().contains("enum") {
                keys.extend(enum_constants(body.unwrap_or_default()));
            }
        }
        if first_word == "typedef" {
            let name = if let Some(p) = masked.find("(*") {
                masked
                    .get(p + 2..)
                    .unwrap_or_default()
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect::<String>()
            } else {
                let tail = masked
                    .get(masked.rfind('}').map_or(0, |c| c + 1)..)
                    .unwrap_or_default();
                let tail = tail
                    .get(..tail.find('[').unwrap_or(tail.len()))
                    .unwrap_or_default();
                identifiers(tail)
                    .last()
                    .map(|w| w.0.clone())
                    .unwrap_or_default()
            };
            if !name.is_empty() {
                keys.push(name);
            }
            let id = self.add(Item {
                kind: ItemKind::Type,
                file: rel.into(),
                line: first,
                text,
                name: keys.first().cloned().unwrap_or_default(),
                header: String::new(),
            });
            for k in keys {
                self.type_defs
                    .entry(k)
                    .or_default()
                    .push((id, under.clone()));
            }
            return;
        }
        if first_word == "extern" {
            return;
        }
        if !keys.is_empty() && body.is_some() && masked.trim_end().ends_with('}') {
            // `struct tag { ... }`, `enum { ... }` with no declarator.
            let id = self.add(Item {
                kind: ItemKind::Type,
                file: rel.into(),
                line: first,
                text,
                name: keys.first().cloned().unwrap_or_default(),
                header: String::new(),
            });
            for k in keys {
                self.type_defs
                    .entry(k)
                    .or_default()
                    .push((id, under.clone()));
            }
            return;
        }
        // A global: the name before `=` or `[`, or the last word.
        let head = masked
            .get(..masked.find('=').unwrap_or(masked.len()))
            .unwrap_or_default();
        if head.contains('(') {
            return;
        }
        let head = head
            .get(..head.find('[').unwrap_or(head.len()))
            .unwrap_or_default();
        let Some((name, _, _)) = identifiers(head).last().cloned() else {
            return;
        };
        if identifiers(head).len() < 2 {
            return;
        }
        let id = self.add(Item {
            kind: ItemKind::Global,
            file: rel.into(),
            line: first,
            text,
            name: name.clone(),
            header: String::new(),
        });
        for k in keys {
            self.type_defs
                .entry(k)
                .or_default()
                .push((id, under.clone()));
        }
        self.globals.entry(name).or_insert(id);
    }

    /// Each macro's and type's definition: the first whose `#ifdef` conditions hold,
    /// a name counting as defined when the target defines it anywhere,
    /// else the first. A configuration header the build generates is not
    /// in the tree, so the names it would define count as undefined and
    /// the branch for their absence is taken.
    fn choose_macros(&mut self) {
        let defined: HashSet<String> = self.macro_defs.keys().cloned().collect();
        let choose = |defs: &Definitions| {
            defs.iter()
                .filter_map(|(name, defs)| {
                    defs.iter()
                        .find(|(_, under)| {
                            under
                                .iter()
                                .all(|(c, want)| condition(c, &defined).is_none_or(|v| v == *want))
                        })
                        .or_else(|| defs.first())
                        .map(|(id, _)| (name.clone(), *id))
                })
                .collect::<HashMap<String, usize>>()
        };
        self.macros = choose(&self.macro_defs);
        self.types = choose(&self.type_defs);
    }

    /// The definitions `name` may refer to, the cited file's own first.
    fn lookup(&self, name: &str, tag: Option<&str>, cited_file: &str) -> Vec<usize> {
        if let Some(t) = tag {
            return self
                .types
                .get(&format!("{t} {name}"))
                .copied()
                .into_iter()
                .collect();
        }
        let mut out = Vec::new();
        if let Some(fs) = self.funcs.get(name) {
            let pick = fs
                .iter()
                .copied()
                .find(|&i| self.items[i].file == cited_file)
                .or_else(|| {
                    fs.iter()
                        .copied()
                        .find(|&i| self.items[i].file.ends_with(".h"))
                })
                .or_else(|| fs.first().copied());
            out.extend(pick);
        }
        out.extend(self.macros.get(name).copied());
        out.extend(self.types.get(name).copied());
        out.extend(self.globals.get(name).copied());
        out
    }
}

/// The names a function declares, its parameters and its locals: a
/// declaration is a piece of the masked text that starts with a type (a
/// C type word, `struct x`, or a name the target defines as a type) and
/// names a variable after it.
fn local_names(func_masked: &str, idx: &Index) -> HashSet<String> {
    const C_TYPES: &[&str] = &[
        "char", "short", "int", "long", "unsigned", "signed", "float", "double", "void", "_Bool",
        "bool", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t",
        "int16_t", "int32_t", "int64_t", "const", "static", "volatile", "register", "struct",
        "union", "enum",
    ];
    let mut out = HashSet::new();
    let code = without_directives(func_masked);
    let pieces = code.split([';', '{', '}', '(', ')']);
    for piece in pieces {
        for decl in piece.split(',') {
            let decl = decl
                .get(..decl.find('=').unwrap_or(decl.len()))
                .unwrap_or_default();
            let decl = decl
                .get(..decl.find('[').unwrap_or(decl.len()))
                .unwrap_or_default();
            let words = identifiers(decl);
            if words.len() < 2 {
                // A later declarator of a list, `*b` or `c`.
                if words.len() == 1 && decl.trim_start().starts_with('*') {
                    out.insert(words[0].0.clone());
                }
                continue;
            }
            let first = words[0].0.as_str();
            let typed = C_TYPES.contains(&first) || idx.types.contains_key(first);
            if typed && let Some((name, false, None)) = words.last().cloned() {
                out.insert(name);
            }
        }
    }
    out
}

/// A preprocessor condition's value when names count as defined by
/// `defined`: `defined(X)`, `defined X`, a name (as defined or not), a
/// number, `!`, `&&`, `||` and parentheses. Anything else, a comparison
/// or arithmetic, has no value, and neither does an expression that
/// depends on it.
fn condition(expr: &str, defined: &HashSet<String>) -> Option<bool> {
    let mut toks: Vec<String> = Vec::new();
    let c: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            let s = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            toks.push(c[s..i].iter().collect());
        } else if (ch == '&' || ch == '|') && c.get(i + 1) == Some(&ch) {
            toks.push(format!("{ch}{ch}"));
            i += 2;
        } else if ch == '!' && c.get(i + 1) == Some(&'=') {
            return None;
        } else {
            toks.push(ch.to_string());
            i += 1;
        }
    }
    struct P<'a> {
        t: &'a [String],
        k: usize,
        defined: &'a HashSet<String>,
        bad: bool,
    }
    impl P<'_> {
        fn peek(&self) -> Option<&str> {
            self.t.get(self.k).map(String::as_str)
        }
        fn or(&mut self) -> Option<bool> {
            let mut v = self.and();
            while self.peek() == Some("||") {
                self.k += 1;
                let r = self.and();
                v = match (v, r) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
            }
            v
        }
        fn and(&mut self) -> Option<bool> {
            let mut v = self.unary();
            while self.peek() == Some("&&") {
                self.k += 1;
                let r = self.unary();
                v = match (v, r) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
            }
            v
        }
        fn unary(&mut self) -> Option<bool> {
            match self.peek() {
                Some("!") => {
                    self.k += 1;
                    self.unary().map(|v| !v)
                }
                Some("(") => {
                    self.k += 1;
                    let v = self.or();
                    if self.peek() == Some(")") {
                        self.k += 1;
                    } else {
                        self.bad = true;
                    }
                    v
                }
                Some("defined") => {
                    self.k += 1;
                    let paren = self.peek() == Some("(");
                    if paren {
                        self.k += 1;
                    }
                    let name = self.peek().map(str::to_string);
                    self.k += 1;
                    if paren {
                        if self.peek() == Some(")") {
                            self.k += 1;
                        } else {
                            self.bad = true;
                        }
                    }
                    name.map(|n| self.defined.contains(&n))
                }
                Some(w) if w.chars().all(|c| c.is_ascii_digit()) => {
                    let v = w != "0" && w.chars().any(|c| c != '0');
                    self.k += 1;
                    Some(v)
                }
                Some(w) if w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                    let v = self.defined.contains(w);
                    self.k += 1;
                    // A name followed by `(` is a macro call: no value.
                    if self.peek() == Some("(") {
                        self.bad = true;
                    }
                    Some(v)
                }
                _ => {
                    self.bad = true;
                    None
                }
            }
        }
    }
    let mut p = P {
        t: &toks,
        k: 0,
        defined,
        bad: false,
    };
    let v = p.or();
    if p.bad || p.k != toks.len() {
        return None;
    }
    v
}

/// Index every C source and header of the target.
fn index_target(target: &Path) -> Index {
    let mut idx = Index::default();
    for suffix in [".h", ".h.in", ".c"] {
        for p in files_named(target, suffix, 20_000) {
            if std::fs::metadata(&p).map_or(true, |m| m.len() > 4 << 20) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(target)
                .map(|r| r.to_string_lossy().to_string())
                .unwrap_or_default();
            if rel.starts_with(".lyrik") {
                continue;
            }
            idx.file(&rel, &text);
        }
    }
    idx.choose_macros();
    idx
}

/// `text` (a struct or union definition) with the fields of its body
/// that no extracted code names left out. Preprocessor lines inside the
/// body are dropped; a body left with no field keeps a placeholder.
fn prune_struct(text: &str, used: &HashSet<String>) -> String {
    let masked = mask(text);
    let (Some(open), Some(close)) = (masked.find('{'), masked.rfind('}')) else {
        return text.to_string();
    };
    let head = masked.get(..open).unwrap_or_default();
    if !(head.contains("struct") || head.contains("union")) || head.contains("enum") {
        return text.to_string();
    }
    let body_m = masked.get(open + 1..close).unwrap_or_default();
    let body_r = text.get(open + 1..close).unwrap_or_default();
    // Split the body at `;` outside nested braces, in step on both texts.
    let mut fields = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in body_m.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ';' if depth == 0 => {
                fields.push((
                    body_m.get(start..i).unwrap_or_default().to_string(),
                    body_r.get(start..i).unwrap_or_default().to_string(),
                ));
                start = i + 1;
            }
            _ => {}
        }
    }
    let mut kept = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (m, r) in fields {
        let m_clean = without_directives(&m);
        if m_clean.trim().is_empty() {
            continue;
        }
        let names: Vec<String> = if let Some(p) = m_clean.find("(*") {
            vec![
                m_clean
                    .get(p + 2..)
                    .unwrap_or_default()
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect(),
            ]
        } else if m_clean.contains('{') {
            // A nested struct or union: its own fields, and its name.
            identifiers(&m_clean).into_iter().map(|w| w.0).collect()
        } else {
            m_clean
                .split(',')
                .filter_map(|d| {
                    let d = d
                        .get(..d.find(['[', ':']).unwrap_or(d.len()))
                        .unwrap_or_default();
                    identifiers(d).last().map(|w| w.0.clone())
                })
                .collect()
        };
        if names.iter().any(|n| used.contains(n)) && names.iter().all(|n| !seen.contains(n)) {
            seen.extend(names);
            // The raw field without its preprocessor lines.
            let r_clean: Vec<&str> = r
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .collect();
            kept.push(r_clean.join("\n").trim().to_string());
        }
    }
    if kept.is_empty() {
        kept.push("char lyrik_unused".to_string());
    }
    format!(
        "{}{{\n\t{};\n}}{}",
        text.get(..open).unwrap_or_default(),
        kept.join(";\n\t"),
        text.get(close + 1..).unwrap_or_default()
    )
}

/// What an extraction lifted: the composed C, ahead of the driver, and
/// the cited function's name and span.
#[derive(Debug, Clone)]
pub struct Extraction {
    pub source: String,
    pub function: String,
    pub span: (usize, usize),
    /// System libraries the cited file's includes name, to link.
    pub libraries: Vec<String>,
}

/// The function in `file` whose span holds `line`.
pub fn cited_function(target: &Path, file: &str, line: usize) -> Option<(String, usize, usize)> {
    let text = std::fs::read_to_string(target.join(file)).ok()?;
    functions(&mask(&text))
        .into_iter()
        .find(|f| f.start <= line && line <= f.end)
        .map(|f| (f.name, f.start, f.end))
}

/// The cited function of `file` at `line`, lifted from the target with
/// what it reaches, in an order a compiler takes. `call` is the driver's
/// call into it: the types, macros and fields it names are lifted too,
/// never a function. The functions the cited function calls are lifted
/// nearest first, within [`MAX_FUNCTIONS`] and [`MAX_LINES`]; each one
/// past that is compiled as a stub that prints the marker and aborts.
pub fn extract(target: &Path, file: &str, line: usize, call: &str) -> Result<Extraction, String> {
    extract_within(target, file, line, call, (MAX_FUNCTIONS, MAX_LINES))
}

fn extract_within(
    target: &Path,
    file: &str,
    line: usize,
    call: &str,
    (max_functions, max_lines): (usize, usize),
) -> Result<Extraction, String> {
    let (name, start, end) = cited_function(target, file, line)
        .ok_or_else(|| format!("no function at {file}:{line}"))?;
    let idx = index_target(target);
    let root = idx
        .funcs
        .get(&name)
        .and_then(|v| v.iter().copied().find(|&i| idx.items[i].file == file))
        .ok_or_else(|| format!("`{name}` is not indexed in {file}"))?;
    let mut selected: Vec<usize> = vec![root];
    let mut stubbed: Vec<usize> = Vec::new();
    let mut chosen: HashSet<usize> = HashSet::from([root]);
    let mut used: HashSet<String> = HashSet::new();
    for (w, member, tag) in identifiers(&mask(call)) {
        if member {
            used.insert(w);
            continue;
        }
        if NOT_TARGET.contains(&w.as_str()) {
            continue;
        }
        for j in idx.lookup(&w, tag, file) {
            if idx.items[j].kind != ItemKind::Function && chosen.insert(j) {
                selected.push(j);
            }
        }
    }
    let mut lifted = (1usize, idx.items[root].text.lines().count());
    let mut scanned: HashMap<usize, String> = HashMap::new();
    // To a fixpoint: scan what is selected (a struct as pruned to the
    // fields named so far, a stub by its header), select what it names.
    for _ in 0..32 {
        let mut grew = false;
        for &i in &selected {
            let it = &idx.items[i];
            if it.kind != ItemKind::Type {
                for (w, member, _) in identifiers(&mask(&it.text)) {
                    if member {
                        grew |= used.insert(w);
                    }
                }
            }
        }
        let stubs: HashSet<usize> = stubbed.iter().copied().collect();
        let pass: Vec<usize> = selected.iter().chain(&stubbed).copied().collect();
        let mut next = Vec::new();
        for i in pass {
            let it = &idx.items[i];
            let stub = stubs.contains(&i);
            let text = if it.kind == ItemKind::Type {
                prune_struct(&it.text, &used)
            } else if stub {
                it.header.clone()
            } else {
                it.text.clone()
            };
            if scanned.get(&i) == Some(&text) {
                continue;
            }
            let locals = if it.kind == ItemKind::Function && !stub {
                local_names(&mask(&text), &idx)
            } else {
                HashSet::new()
            };
            for (w, member, tag) in identifiers(&mask(&text)) {
                if member
                    || NOT_TARGET.contains(&w.as_str())
                    || w == it.name
                    || (tag.is_none() && locals.contains(&w))
                {
                    continue;
                }
                for j in idx.lookup(&w, tag, file) {
                    if !chosen.insert(j) {
                        continue;
                    }
                    grew = true;
                    let lines = idx.items[j].text.lines().count();
                    if idx.items[j].kind != ItemKind::Function {
                        next.push(j);
                    } else if lifted.0 < max_functions && lifted.1 + lines <= max_lines {
                        lifted = (lifted.0 + 1, lifted.1 + lines);
                        next.push(j);
                    } else {
                        stubbed.push(j);
                    }
                }
            }
            scanned.insert(i, text);
        }
        selected.extend(next);
        if !grew {
            break;
        }
    }
    Ok(compose(
        target,
        &idx,
        &selected,
        &stubbed,
        &used,
        file,
        name,
        (start, end),
    ))
}

/// The composed C of an extraction: standard and system headers, macros,
/// forward declarations, types in dependency order, globals, prototypes,
/// then each function under a `#line` marker.
#[allow(clippy::too_many_arguments)]
fn compose(
    target: &Path,
    idx: &Index,
    selected: &[usize],
    stubbed: &[usize],
    used: &HashSet<String>,
    file: &str,
    function: String,
    span: (usize, usize),
) -> Extraction {
    let mut out = String::from("/* Composed by the Lyrik runner from the target's source. */\n");
    for h in STD_HEADERS {
        out.push_str(&format!("#include <{h}>\n"));
    }
    // The system headers the cited file includes that the target does
    // not hold, and the libraries they name.
    let mut libraries = Vec::new();
    if let Ok(text) = std::fs::read_to_string(target.join(file)) {
        for l in text.lines() {
            let t = l.trim_start();
            let Some(inc) = t
                .strip_prefix('#')
                .map(str::trim_start)
                .and_then(|r| r.strip_prefix("include"))
                .map(str::trim)
                .and_then(|r| r.strip_prefix('<'))
                .and_then(|r| r.split('>').next())
            else {
                continue;
            };
            let owned = target.join(inc).is_file()
                || target.join("include").join(inc).is_file()
                || inc
                    .split_once('/')
                    .is_some_and(|(top, _)| target.join("include").join(top).is_dir());
            if owned || STD_HEADERS.contains(&inc) {
                continue;
            }
            out.push_str(&format!("#include <{inc}>\n"));
            let stem = Path::new(inc)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if !stem.is_empty() {
                libraries.push(stem);
            }
        }
    }
    let of = |k: ItemKind| {
        selected
            .iter()
            .copied()
            .filter(move |&i| idx.items[i].kind == k)
    };
    out.push_str("\n/* macros */\n");
    for i in of(ItemKind::Macro) {
        out.push_str(&idx.items[i].text);
        out.push('\n');
    }
    // Every tag declared ahead, so a pointer to one needs no order.
    out.push_str("\n/* types */\n");
    let types: Vec<usize> = of(ItemKind::Type).collect();
    let pruned: HashMap<usize, String> = types
        .iter()
        .map(|&i| (i, prune_struct(&idx.items[i].text, used)))
        .collect();
    let mut tags: Vec<String> = Vec::new();
    for t in pruned.values() {
        for (name, _, tag) in identifiers(&mask(t)) {
            if let Some(kw @ ("struct" | "union")) = tag
                && !NOT_TARGET.contains(&name.as_str())
            {
                tags.push(format!("{kw} {name};"));
            }
        }
    }
    tags.sort();
    tags.dedup();
    for t in &tags {
        out.push_str(t);
        out.push('\n');
    }
    // Types in dependency order: one that names another comes after it.
    let names: HashMap<usize, HashSet<String>> = types
        .iter()
        .map(|&i| {
            let it = &idx.items[i];
            let keys: HashSet<String> = idx
                .types
                .iter()
                .filter(|(_, v)| **v == i)
                .map(|(k, _)| k.clone())
                .chain(std::iter::once(it.name.clone()))
                .collect();
            (i, keys)
        })
        .collect();
    // What each lifted macro names, so a type that uses one depends on
    // the types its body names.
    let macro_words: HashMap<String, HashSet<String>> = of(ItemKind::Macro)
        .map(|i| {
            let it = &idx.items[i];
            let words = identifiers(&mask(&it.text))
                .into_iter()
                .filter(|w| !w.1 && w.0 != it.name && w.0 != "define")
                .map(|w| w.0)
                .collect();
            (it.name.clone(), words)
        })
        .collect();
    let mut emitted: HashSet<usize> = HashSet::new();
    #[allow(clippy::too_many_arguments)]
    fn emit(
        i: usize,
        types: &[usize],
        pruned: &HashMap<usize, String>,
        names: &HashMap<usize, HashSet<String>>,
        emitted: &mut HashSet<usize>,
        visiting: &mut HashSet<usize>,
        out: &mut String,
        macro_words: &HashMap<String, HashSet<String>>,
    ) {
        if emitted.contains(&i) || !visiting.insert(i) {
            return;
        }
        let mut words: HashSet<String> = identifiers(&mask(&pruned[&i]))
            .into_iter()
            .filter(|w| !w.1)
            .map(|w| match w.2 {
                Some(t) => format!("{t} {}", w.0),
                None => w.0,
            })
            .collect();
        for _ in 0..4 {
            let through: Vec<String> = words
                .iter()
                .filter_map(|w| macro_words.get(w))
                .flatten()
                .filter(|w| !words.contains(*w))
                .cloned()
                .collect();
            if through.is_empty() {
                break;
            }
            words.extend(through);
        }
        for &j in types {
            if j != i && names[&j].iter().any(|n| words.contains(n)) {
                emit(j, types, pruned, names, emitted, visiting, out, macro_words);
            }
        }
        if emitted.insert(i) {
            out.push_str(&pruned[&i]);
            out.push('\n');
        }
    }
    for &i in &types {
        emit(
            i,
            &types,
            &pruned,
            &names,
            &mut emitted,
            &mut HashSet::new(),
            &mut out,
            &macro_words,
        );
    }
    out.push_str("\n/* globals */\n");
    for i in of(ItemKind::Global) {
        out.push_str(&idx.items[i].text);
        out.push('\n');
    }
    out.push_str("\n/* prototypes */\n");
    for i in of(ItemKind::Function).chain(stubbed.iter().copied()) {
        out.push_str(&idx.items[i].header);
        out.push_str(";\n");
    }
    out.push_str("\n/* functions */\n");
    for i in of(ItemKind::Function) {
        let it = &idx.items[i];
        out.push_str(&format!("#line {} \"{}\"\n", it.line, it.file));
        out.push_str(&it.text);
        out.push('\n');
    }
    // The target's functions the lift leaves out: reaching one ends the
    // run with the marker, not a report.
    out.push_str("\n/* stubs */\n");
    for &i in stubbed {
        let it = &idx.items[i];
        out.push_str(&format!(
            "{}\n{{\n\tfprintf(stderr, \"{UNEXTRACTED} {}\\n\");\n\tabort();\n}}\n",
            it.header, it.name
        ));
    }
    libraries.sort();
    libraries.dedup();
    Extraction {
        source: out,
        function,
        span,
        libraries,
    }
}

/// The driver's part of a harness: its inputs as arrays, `lyrik_input`,
/// its file-scope C and its `main`.
pub fn driver_source(d: &Driver) -> Result<String, String> {
    driver_source_with(d, false)
}

/// The line a guarded input's placement prints, with its index and the
/// guard page's first and past-the-end addresses.
const GUARD_LINE: &str = "lyrik-guard";

/// The driver for code the build generates: as [`driver_source`], with
/// each input `lyrik_input` returns copied so that its last byte sits
/// against an unmapped guard page. Code built without the sanitizer,
/// such as assembly, then faults where it reads or writes past an
/// input's end, and the placement prints where each guard page is.
pub fn guarded_driver_source(d: &Driver) -> Result<String, String> {
    driver_source_with(d, true)
}

fn driver_source_with(d: &Driver, guarded: bool) -> Result<String, String> {
    let mut out = String::from("\n/* driver */\n#line 1 \"lyrik-driver.c\"\n");
    if guarded {
        out.push_str(
            "#include <stddef.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
             #include <string.h>\n#include <unistd.h>\n#include <sys/mman.h>\n",
        );
    }
    let mut lens = Vec::new();
    for (i, hex) in d.inputs.iter().enumerate() {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        if !clean.len().is_multiple_of(2) || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("input {i} is not hex"));
        }
        let bytes: Vec<String> = clean
            .as_bytes()
            .chunks(2)
            .map(|p| format!("0x{}", String::from_utf8_lossy(p)))
            .collect();
        out.push_str(&format!(
            "static const unsigned char lyrik_in_{i}[] = {{ {} }};\n",
            if bytes.is_empty() {
                "0".to_string()
            } else {
                bytes.join(", ")
            }
        ));
        lens.push(bytes.len());
    }
    let n = d.inputs.len();
    let give = if guarded {
        format!(
            "\tstatic unsigned char *placed[{m}];\n\
             \tif (!placed[i]) {{\n\
             \t\tsize_t page = (size_t)sysconf(_SC_PAGESIZE);\n\
             \t\tsize_t span = (lyrik_lens[i] + page - 1) / page * page;\n\
             \t\tif (span == 0) span = page;\n\
             \t\tunsigned char *m = mmap(0, span + page, PROT_READ | PROT_WRITE,\n\
             \t\t\tMAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n\
             \t\tif (m == MAP_FAILED || mprotect(m + span, page, PROT_NONE) != 0) {{\n\
             \t\t\tfprintf(stderr, \"{GUARD_LINE} failed\\n\");\n\t\t\tabort();\n\t\t}}\n\
             \t\tplaced[i] = m + span - lyrik_lens[i];\n\
             \t\tmemcpy(placed[i], lyrik_ins[i], lyrik_lens[i]);\n\
             \t\tfprintf(stderr, \"{GUARD_LINE} %d %p %p\\n\", i, (void *)(m + span),\n\
             \t\t\t(void *)(m + span + page));\n\
             \t}}\n\treturn placed[i];\n",
            m = n.max(1)
        )
    } else {
        "\treturn lyrik_ins[i];\n".to_string()
    };
    out.push_str(&format!(
        "static const unsigned char *const lyrik_ins[{}] = {{ {} }};\n\
         static const size_t lyrik_lens[{}] = {{ {} }};\n\
         static const unsigned char *lyrik_input(int i, size_t *len) {{\n\
         \tif (i < 0 || i >= {n}) {{ *len = 0; return 0; }}\n\
         \t*len = lyrik_lens[i];\n{give}}}\n",
        n.max(1),
        if n == 0 {
            "0".into()
        } else {
            (0..n)
                .map(|i| format!("lyrik_in_{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        },
        n.max(1),
        if n == 0 {
            "0".into()
        } else {
            lens.iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    out.push_str(&d.callbacks);
    out.push_str("\nint main(void)\n{\n");
    // The reach value, printed by the harness itself as its first act: a
    // harness that runs at all has reached its attack, and one that never
    // started prints nothing.
    out.push_str(
        "\t{\n\t\textern char *getenv(const char *);\n\
         \t\textern long write(int, const void *, unsigned long);\n\
         \t\tconst char *lyrik_reach = getenv(\"LYRIK_REACHED\");\n\
         \t\tif (lyrik_reach) {\n\t\t\tunsigned long n = 0;\n\
         \t\t\twhile (lyrik_reach[n]) n++;\n\
         \t\t\twrite(1, lyrik_reach, n);\n\t\t\twrite(1, \"\\n\", 1);\n\t\t}\n\t}\n",
    );
    out.push_str(&d.call);
    out.push_str("\n\treturn 0;\n}\n");
    Ok(out)
}

// ---------------------------------------------------------------------------
// The runner step
// ---------------------------------------------------------------------------

/// A staged C memory-safety finding and the driver its walk staged.
struct Case {
    walk: String,
    /// The finding's memory-safety classes.
    classes: Vec<String>,
    stable_id: String,
    file: String,
    line: usize,
    driver: Option<Driver>,
    driver_error: Option<String>,
}

/// Every memory-safety finding the walks staged that the runner
/// reproduces ([`is_built_memory_safety`]), with its driver.
/// The drivers a walk staged, by the finding (or site) each names.
fn read_drivers(walk_dir: &Path) -> HashMap<String, Result<Driver, String>> {
    let mut drivers: HashMap<String, Result<Driver, String>> = HashMap::new();
    let mut dfiles: Vec<PathBuf> = std::fs::read_dir(walk_dir.join(DRIVERS_DIR))
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    dfiles.sort();
    for p in dfiles {
        let Ok(v) = super::lyrik_walks::read_staged_json(&p) else {
            continue;
        };
        match serde_json::from_value::<Driver>(v.clone()) {
            Ok(d) => {
                drivers.insert(d.finding.clone(), Ok(d));
            }
            Err(e) => {
                if let Some(f) = v.get("finding").and_then(|f| f.as_str()) {
                    drivers.insert(
                        f.to_string(),
                        Err(format!("the driver does not parse: {e}")),
                    );
                }
            }
        }
    }
    drivers
}

/// Why a finding or site that has no driver is not reproduced.
pub const NO_DRIVER: &str = "the walk staged no driver for it";

/// What a lifetime site's driver names it by: `site::<file>:<line>`.
pub fn site_id(file: &str, line: usize) -> String {
    format!("{SITE_PREFIX}{file}:{line}")
}

/// The prefix of a lifetime site's id.
pub const SITE_PREFIX: &str = "site::";

/// The classes a lifetime site's report must show.
const SITE_CLASSES: &[&str] = &["use_after_free", "double_free"];

/// A case for each lifetime site whose clearance did not check, with
/// the driver the review staged for it.
fn site_cases(staging: &Path, sites: &[(String, usize)]) -> Vec<Case> {
    let walk = super::lyrik_lifetime::LIFETIME_WALK;
    let mut drivers = read_drivers(&staging.join(walk));
    sites
        .iter()
        .map(|(file, line)| {
            let id = site_id(file, *line);
            let (driver, driver_error) = match drivers.remove(&id) {
                Some(Ok(d)) => (Some(d), None),
                Some(Err(e)) => (None, Some(e)),
                None => (None, None),
            };
            Case {
                walk: walk.to_string(),
                classes: SITE_CLASSES.iter().map(|c| c.to_string()).collect(),
                stable_id: id,
                file: file.clone(),
                line: *line,
                driver,
                driver_error,
            }
        })
        .collect()
}

fn cases(staging: &Path, walks: &[String]) -> Vec<Case> {
    let mut out = Vec::new();
    for walk in walks {
        let dir = staging.join(walk);
        let mut drivers = read_drivers(&dir);
        let mut ffiles: Vec<PathBuf> = std::fs::read_dir(dir.join("findings"))
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        ffiles.sort();
        for p in ffiles {
            let Ok(f) = super::lyrik_walks::read_staged_json(&p) else {
                continue;
            };
            if !is_built_memory_safety(&f) {
                continue;
            }
            let id = f
                .get("stable_id")
                .or_else(|| f.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let file = f
                .pointer("/location/file")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let line = f
                .pointer("/location/line_start")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let (driver, driver_error) = match drivers.remove(&id) {
                Some(Ok(d)) => (Some(d), None),
                Some(Err(e)) => (None, Some(e)),
                None => (None, None),
            };
            let classes: Vec<String> = match f.get("framing") {
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                Some(serde_json::Value::String(c)) => vec![c.clone()],
                _ => Vec::new(),
            }
            .into_iter()
            .filter(|c| MEMORY_SAFETY_CLASSES.contains(&c.as_str()))
            .collect();
            out.push(Case {
                walk: walk.clone(),
                classes,
                stable_id: id,
                file: file.to_string(),
                line,
                driver,
                driver_error,
            });
        }
    }
    out
}

/// One command in a fresh container of the exec sandbox, with `writable`
/// (relative to the target) the one directory it may write. Recorded on
/// `chain` under `step` when a run's session log is attached.
async fn exec(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    writable: &Path,
    command: &str,
    step: &str,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Result<String, String> {
    let config = wirken_agent::sandbox::SandboxConfig {
        workspace_scope: Some(wirken_agent::sandbox::WorkspaceScope {
            writable: vec![writable.to_path_buf()],
            masked: Vec::new(),
            rebound: Vec::new(),
        }),
        ..sandbox.clone()
    };
    super::lyrik::sandbox_exec(chain, step, config, target, command)
        .await
        .map(|r| r.output)
}

/// How a target builds offline, when the runner knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Builder {
    /// `CMakeLists.txt`: configured with `compile_commands.json`.
    Cmake,
    /// A top-level Perl `Configure`, which writes a Makefile.
    Configure,
}

fn builder(target: &Path) -> Option<Builder> {
    if target.join("CMakeLists.txt").is_file() {
        return Some(Builder::Cmake);
    }
    let first = std::fs::read_to_string(target.join("Configure")).ok()?;
    first
        .lines()
        .next()
        .is_some_and(|l| l.starts_with("#!") && l.contains("perl"))
        .then_some(Builder::Configure)
}

/// The CMake options that turn on the code the cited `files` hold: an
/// option named after a macro a file's `#if` lines test, or ending in
/// `_` and that name (`CURL_USE_GSASL` for `USE_GSASL`).
fn guard_options(target: &Path, files: &[String]) -> Vec<String> {
    let mut guards: HashSet<String> = HashSet::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(target.join(f)) else {
            continue;
        };
        for l in mask(&text).lines() {
            let t = l.trim_start();
            let Some(rest) = t.strip_prefix('#') else {
                continue;
            };
            let rest = rest.trim_start();
            if !(rest.starts_with("if") || rest.starts_with("elif")) {
                continue;
            }
            for (w, _, _) in identifiers(rest) {
                if w.len() >= 4 && !matches!(w.as_str(), "ifdef" | "ifndef" | "elif" | "defined") {
                    guards.insert(w);
                }
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut cmake = files_named(target, "CMakeLists.txt", 2_000);
    cmake.extend(files_named(target, ".cmake", 2_000));
    for p in cmake {
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for piece in text.split("option(").skip(1) {
            let name: String = piece
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if guards
                .iter()
                .any(|g| name == *g || name.ends_with(&format!("_{g}")))
            {
                out.push(name);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A full build of the target, relative to it.
#[derive(Debug, Clone)]
struct Build {
    dir: PathBuf,
    builder: Builder,
    /// The functions the built libraries export, and the function-like
    /// macros and inline functions of the target's public headers.
    api: HashSet<String>,
    /// The options it was configured with to turn the cited code on.
    options: Vec<String>,
}

/// The API the target's public headers give once preprocessed: the
/// inline functions in `preprocessed` (the headers as one translation
/// unit after `cc -E`, so a function a macro such as
/// `DEFINE_STACK_OF(X)` generates is there), and the function-like
/// macros in `macros` (its `cc -dM -E`).
fn header_api(preprocessed: &str, macros: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for l in macros.lines() {
        let Some(rest) = l.trim_start().strip_prefix("#define ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && rest.get(name.len()..).is_some_and(|r| r.starts_with('(')) {
            out.insert(name);
        }
    }
    let masked = mask(preprocessed);
    let lines: Vec<&str> = masked.lines().collect();
    for f in functions(&masked) {
        let head = lines
            .get(f.start.saturating_sub(1)..f.body)
            .unwrap_or_default()
            .join(" ");
        if head.contains("inline") {
            out.insert(f.name);
        }
    }
    out
}

/// The full build: once per run, the target built with ASan and UBSan
/// into the runner's directory, as static libraries. The build, or why
/// there is none. With `asm`, a second build for code the build
/// generates: a Perl `Configure` keeps its assembly (`no-asm` is not
/// given), in a directory of its own; a CMake build is the one build.
#[allow(clippy::too_many_arguments)]
async fn full_build(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    rel: &Path,
    options: &[String],
    cache: &mut Option<Result<Build, String>>,
    asm: bool,
    floor_gb: u64,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Result<Build, String> {
    if let Some(c) = cache {
        return c.clone();
    }
    // Not started below the free-space floor: recorded, and the run goes on.
    if let Some(why) = super::lyrik_disk::below_floor(target, floor_gb) {
        let r = Err(format!("the full build was {why}"));
        *cache = Some(r.clone());
        return r;
    }
    let b = rel.join(if asm { "build-asm" } else { "build" });
    let w = format!("/workspace/{}", b.display());
    let copy = format!(
        "set -u; mkdir -p {w}/src {w}/out && cd /workspace && \
         tar --exclude=./.lyrik --exclude=./.git -cf - . | (cd {w}/src && tar xf -)"
    );
    // The functions the static libraries export, for the driver check.
    // And the public headers, under `include/` in the source and the
    // build, preprocessed as one unit and as their macros.
    let exports = format!(
        "find {w}/out -name '*.a' -exec nm -g --defined-only {{}} + 2>/dev/null \
         | awk 'NF == 3 && ($2 == \"T\" || $2 == \"W\") {{ print $3 }}' | sort -u > {w}/exports.txt; \
         find {w}/out/include {w}/src/include -name '*.h' 2>/dev/null | sort \
         | sed 's/.*/#include \"&\"/' > {w}/api.c; \
         cc -E -P -w -I{w}/out/include -I{w}/src/include -I{w}/out -I{w}/src {w}/api.c \
         > {w}/api.i 2>/dev/null; \
         cc -E -dM -w -I{w}/out/include -I{w}/src/include -I{w}/out -I{w}/src {w}/api.c \
         > {w}/api.macros 2>/dev/null"
    );
    let result = match builder(target) {
        None => Err(
            "the target has neither a CMake build nor a Perl Configure to build offline"
                .to_string(),
        ),
        Some(kind) => {
            let _ = std::fs::create_dir_all(target.join(&b));
            let command = match kind {
                Builder::Cmake => {
                    // With the options that turn the cited code on, and
                    // without them where the configure fails with them.
                    let configure = "cmake -S src -B out -DCMAKE_BUILD_TYPE=Debug \
                         -DBUILD_SHARED_LIBS=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
                         -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1'";
                    let on: String = options.iter().map(|o| format!(" -D{o}=ON")).collect();
                    format!(
                        "{copy} && cd {w} && {{ {configure}{on} > configure.log 2>&1 || \
                         {{ echo options-dropped; rm -rf out; {configure} > configure.log 2>&1; }}; }} && \
                         cmake --build out -j4 > build.log 2>&1; echo built=$?; \
                         {exports}; tail -c 300 {w}/configure.log; tail -c 300 {w}/build.log"
                    )
                }
                Builder::Configure => format!(
                    "{copy} && cd {w}/out && \
                     perl ../src/Configure no-shared no-tests {no_asm}enable-asan enable-ubsan -d \
                     > ../configure.log 2>&1 && make -j8 build_libs > ../build.log 2>&1; echo built=$?; \
                     {exports}; tail -c 300 {w}/configure.log; tail -c 300 {w}/build.log",
                    no_asm = if asm { "" } else { "no-asm " }
                ),
            };
            // What the build leaves for the harness to compile against.
            let left = match kind {
                Builder::Cmake => "out/compile_commands.json",
                Builder::Configure => "out/Makefile",
            };
            match exec(sandbox, target, rel, &command, "cexec", chain).await {
                Ok(o) if o.contains("built=0") && target.join(&b).join(left).is_file() => {
                    let root = target.join(&b);
                    let mut api: HashSet<String> =
                        std::fs::read_to_string(root.join("exports.txt"))
                            .unwrap_or_default()
                            .lines()
                            .map(str::to_string)
                            .collect();
                    let read = |f: &str| std::fs::read_to_string(root.join(f)).unwrap_or_default();
                    api.extend(header_api(&read("api.i"), &read("api.macros")));
                    let options = if o.contains("options-dropped") || kind != Builder::Cmake {
                        Vec::new()
                    } else {
                        options.to_vec()
                    };
                    Ok(Build {
                        dir: b,
                        builder: kind,
                        api,
                        options,
                    })
                }
                Ok(o) => Err(format!(
                    "the full build did not complete: {}",
                    o.lines()
                        .rev()
                        .find(|l| !l.trim().is_empty() && !l.starts_with("built="))
                        .unwrap_or("no output")
                )),
                Err(e) => Err(format!("the full build could not run: {e}")),
            }
        }
    };
    *cache = Some(result.clone());
    result
}

/// The include, define and standard flags of a compile command
/// (`-I`, `-D`, `-isystem`, `-include`, `-std`), a relative include
/// directory made absolute against `base`, the directory it ran in.
fn flags_of(words: &[String], base: &str) -> String {
    let abs = |d: &str| {
        if d.starts_with('/') {
            d.to_string()
        } else {
            format!("{base}/{d}")
        }
    };
    let mut flags = Vec::new();
    let mut it = words.iter();
    while let Some(w) = it.next() {
        if let Some(d) = w.strip_prefix("-I").filter(|d| !d.is_empty()) {
            flags.push(format!("-I{}", abs(d)));
        } else if w.starts_with("-D") && w.len() > 2 || w.starts_with("-std=") {
            flags.push(w.clone());
        } else if matches!(w.as_str(), "-isystem" | "-I")
            && let Some(v) = it.next()
        {
            flags.push(format!("{w} {}", abs(v)));
        } else if matches!(w.as_str(), "-include" | "-D")
            && let Some(v) = it.next()
        {
            flags.push(format!("{w} {v}"));
        }
    }
    flags.join(" ")
}

/// The cited file's compile flags in the full build, and the libraries
/// the build found to link.
/// Where a case for a file that is not C is built: its directory, the
/// options that turn the cited code on, and whether the build must keep
/// the assembly a C build leaves out.
struct GeneratedCase<'a> {
    dir: &'a Path,
    options: &'a [String],
    asm: bool,
    /// The free-space floor a build needs, in GB.
    floor_gb: u64,
}

/// What a full build made from one file that is not C.
#[derive(Debug, Clone, Default, PartialEq)]
struct Generated {
    /// The objects whose rules lead back to the file, by their paths in
    /// the build.
    objects: Vec<String>,
    /// The files between: a generated `.s` or `.c`.
    sources: Vec<String>,
    /// The symbols the objects define.
    symbols: HashSet<String>,
    /// The build's own commands that make the objects from the file, as
    /// `make -n` gives them, run in the build's `out/`.
    remake: Vec<String>,
}

/// The rules of a makefile: each rule's targets and prerequisites, its
/// continuation lines joined, recipes and assignments left out.
fn make_rules(text: &str) -> Vec<(Vec<String>, Vec<String>)> {
    let mut out = Vec::new();
    let mut logical = String::new();
    for line in text.lines() {
        if let Some(head) = line.strip_suffix('\\') {
            logical.push_str(head);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let l = std::mem::take(&mut logical);
        if l.starts_with('\t') || l.trim_start().starts_with('#') {
            continue;
        }
        let Some((targets, prereqs)) = l.split_once(':') else {
            continue;
        };
        if prereqs.starts_with('=') || targets.contains('=') || targets.trim().is_empty() {
            continue;
        }
        let prereqs = prereqs.trim_start_matches(':');
        let prereqs = prereqs.split(';').next().unwrap_or_default();
        out.push((
            targets.split_whitespace().map(str::to_string).collect(),
            prereqs
                .split_whitespace()
                .filter(|p| *p != "|")
                .map(str::to_string)
                .collect(),
        ));
    }
    out
}

/// Whether a target of a build rule is an object.
fn is_object(t: &str) -> bool {
    t.ends_with(".o") || t.ends_with(".obj")
}

/// The endings of a generated file a build compiles in turn.
const GENERATED_SOURCES: &[&str] = &[".s", ".S", ".asm", ".c", ".h", ".inc", ".i"];

/// The objects and generated sources whose rules lead back to `file`
/// (the source's path in the target), from `rules`: a rule whose
/// prerequisite is the file, or a source generated from it, makes a
/// generated source or an object. A prerequisite names the file as the
/// build does, `../src/<file>` or a path ending in `/src/<file>`.
fn generated_from(rules: &[(Vec<String>, Vec<String>)], file: &str) -> (Vec<String>, Vec<String>) {
    let cited = |p: &str| p == format!("../src/{file}") || p.ends_with(&format!("/src/{file}"));
    let mut sources: Vec<String> = Vec::new();
    let mut objects: Vec<String> = Vec::new();
    loop {
        let mut grew = false;
        for (targets, prereqs) in rules {
            if !prereqs
                .iter()
                .any(|p| cited(p) || sources.iter().any(|s| s == p))
            {
                continue;
            }
            for t in targets {
                if is_object(t) {
                    if !objects.contains(t) {
                        objects.push(t.clone());
                    }
                } else if GENERATED_SOURCES.iter().any(|e| t.ends_with(e)) && !sources.contains(t) {
                    sources.push(t.clone());
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    objects.sort();
    sources.sort();
    (objects, sources)
}

/// What the full build made from `file`, read off the build's own
/// outputs: its makefile rules (a Perl `Configure`'s `Makefile`, or the
/// `build.make` of each CMake target), the objects among them that the
/// build left, and the symbols those objects define. `Err` says why
/// there is nothing to map.
async fn generated_by(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    rel: &Path,
    build: &Build,
    file: &str,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Result<Generated, String> {
    let out = target.join(&build.dir).join("out");
    let makefiles: Vec<PathBuf> = match build.builder {
        Builder::Configure => vec![out.join("Makefile")],
        Builder::Cmake => files_named(&out, "build.make", 5_000),
    };
    let rules: Vec<(Vec<String>, Vec<String>)> = makefiles
        .iter()
        .filter_map(|m| std::fs::read_to_string(m).ok())
        .flat_map(|t| make_rules(&t))
        .collect();
    let (objects, sources) = generated_from(&rules, file);
    let objects: Vec<String> = objects
        .into_iter()
        .filter(|o| out.join(o).is_file())
        .filter(|o| {
            o.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/+-".contains(c))
        })
        .collect();
    if objects.is_empty() {
        return Err(format!(
            "the full build neither compiles nor generates code from {file}"
        ));
    }
    let base = format!("/workspace/{}/out", build.dir.display());
    let remake_cmd = match build.builder {
        Builder::Configure => format!(
            "make -n -W ../src/{file} {} 2>/dev/null | grep -v '^make' > generated.remake; ",
            objects.join(" ")
        ),
        Builder::Cmake => ": > generated.remake; ".to_string(),
    };
    let command = format!(
        "cd {base} && {remake_cmd}nm --defined-only {} 2>/dev/null \
         | awk 'NF == 3 && $2 ~ /^[TtWw]$/ {{ print $3 }}' | sort -u > generated.syms; \
         echo mapped=$?",
        objects.join(" ")
    );
    let o = exec(sandbox, target, rel, &command, "cexec", chain).await?;
    let symbols: HashSet<String> = std::fs::read_to_string(out.join("generated.syms"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    if !o.contains("mapped=0") || symbols.is_empty() {
        return Err(format!(
            "the objects the full build made from {file} define no function: {}",
            objects.join(", ")
        ));
    }
    let remake = std::fs::read_to_string(out.join("generated.remake"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    Ok(Generated {
        objects,
        sources,
        symbols,
        remake,
    })
}

async fn compile_flags(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    rel: &Path,
    build: &Build,
    file: &str,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Option<(String, Vec<String>)> {
    let out = target.join(&build.dir).join("out");
    let base = format!("/workspace/{}/out", build.dir.display());
    match build.builder {
        Builder::Cmake => {
            let cc: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(out.join("compile_commands.json")).ok()?,
            )
            .ok()?;
            let entry = cc.as_array()?.iter().find(|e| {
                e["file"]
                    .as_str()
                    .is_some_and(|f| f.ends_with(&format!("/src/{file}")))
            })?;
            let words: Vec<String> = match entry.get("arguments").and_then(|a| a.as_array()) {
                Some(a) => a
                    .iter()
                    .filter_map(|w| w.as_str().map(str::to_string))
                    .collect(),
                None => entry["command"]
                    .as_str()?
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
            };
            let dir = entry["directory"].as_str().unwrap_or(&base).to_string();
            let libs: Vec<String> = std::fs::read_to_string(out.join("CMakeCache.txt"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_once(":FILEPATH=").map(|(_, v)| v.to_string()))
                .filter(|v| v.ends_with(".so") || v.ends_with(".a"))
                .filter(|v| v.starts_with('/'))
                .collect();
            Some((flags_of(&words, &dir), libs))
        }
        Builder::Configure => {
            // The Makefile's own command for the file's object.
            if !file
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
            {
                return None;
            }
            let command = format!(
                "cd {base} && obj=$(awk -v s='../src/{file}' '$2 == s && $1 ~ /\\.o:$/ \
                 {{ sub(\":$\", \"\", $1); print $1; exit }}' Makefile) && [ -n \"$obj\" ] && \
                 make -n -W '../src/{file}' \"$obj\" | grep -m1 -- ' -c '"
            );
            let o = exec(sandbox, target, rel, &command, "cexec", chain)
                .await
                .ok()?;
            let line = o.lines().find(|l| l.contains(" -c "))?;
            let words: Vec<String> = line.split_whitespace().map(str::to_string).collect();
            Some((flags_of(&words, &base), Vec::new()))
        }
    }
}

/// The link flags for `libraries`, decided in the sandbox: `-lname` for
/// each the image holds, as a shared or a static library.
fn sandbox_libraries(libraries: &[String]) -> String {
    let names: Vec<&str> = libraries
        .iter()
        .map(String::as_str)
        .filter(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_+-".contains(c))
        })
        .collect();
    if names.is_empty() {
        return String::new();
    }
    format!(
        "$(for l in {}; do for d in /usr/lib/*-linux-gnu /usr/lib /usr/local/lib; do \
         if [ -e $d/lib$l.so ] || [ -e $d/lib$l.a ]; then printf ' -l%s' $l; break; fi; \
         done; done)",
        names.join(" ")
    )
}

/// The sanitizer flags a harness is built with.
const SANITIZE: &str = "-fsanitize=address,undefined -fno-omit-frame-pointer -g";

/// The sanitizer settings a harness runs under.
const SANITIZER_ENV: &str = "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:allocator_may_return_null=1:\
     fast_unwind_on_malloc=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1";

/// The file a case's rerun script is written to, in its directory.
pub const RERUN_FILE: &str = "rerun.sh";

/// A case's rerun script: run from the root of a copy of the project, it
/// makes the harness from the copy's own source (`prepare`) in a directory
/// of its own under the case directory, one per copy (the sandbox's `/tmp`
/// does not run programs), and runs it under the sanitizers, exiting with
/// the harness's status. The harness prints the reach value itself as its
/// first act, so a build that fails or a harness that never starts prints
/// none: the run never reached its attack.
fn rerun_script(
    stable_id: &str,
    case: &str,
    prepare: &str,
    link_first: &str,
    flags: &str,
    link: &str,
) -> String {
    format!(
        "#!/bin/sh\n\
         # The runner's harness for {stable_id}, rebuilt from the copy it runs in.\n\
         set -u\n\
         copy=$(pwd)\n\
         t=/workspace/{case}/run-$(printf '%s' \"$copy\" | cksum | cut -d' ' -f1)\n\
         rm -rf \"$t\" && mkdir -p \"$t\" || exit 2\n\
         if ! {{ {prepare} && cc {SANITIZE} -O0 -w {flags} -c \"$t/harness.c\" -o \"$t/harness.o\" \
         && cc {SANITIZE} \"$t/harness.o\" {link_first} $( [ -f /workspace/{case}/stubs.o ] && \
         echo /workspace/{case}/stubs.o ) -Wl,--allow-multiple-definition {link} -o \"$t/harness\"; }} \
         > \"$t/build.log\" 2>&1; then\n\
         \thead -5 \"$t/build.log\" >&2\n\texit 2\nfi\n\
         cd \"$t\" && {SANITIZER_ENV} timeout {RUN_SECONDS} ./harness\n"
    )
}

/// Write a C case's rerun script: the harness includes the cited file by
/// its path in the build's copy of the source, and the script points that
/// include at the copy's own file. The command that runs it, from a
/// copy's root.
fn write_c_rerun(
    target: &Path,
    dir: &Path,
    build: &Build,
    stable_id: &str,
    file: &str,
    flags: &str,
    link: &str,
) -> Option<String> {
    let case = dir.display().to_string();
    let from = format!("/workspace/{}/src/{file}", build.dir.display());
    let prepare = format!(
        "sed 's|^#include \"{from}\"|#include \"'\"$copy\"'/{file}\"|' /workspace/{case}/harness.c \
         > \"$t/harness.c\""
    );
    let script = rerun_script(stable_id, &case, &prepare, "", flags, link);
    std::fs::write(target.join(dir).join(RERUN_FILE), script).ok()?;
    Some(format!("sh {case}/{RERUN_FILE}"))
}

/// The command that runs a built harness in `w`, its working directory
/// in the sandbox. ASan unwinds allocation and free stacks the slow way
/// (`fast_unwind_on_malloc=0`), so a `freed by` stack is whole through a
/// library built without frame pointers.
fn run_command(w: &str) -> String {
    format!(
        "cd {w} && ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:allocator_may_return_null=1:fast_unwind_on_malloc=0 \
         UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 timeout {RUN_SECONDS} ./harness 2>&1; \
         echo lyrik-exit=$?"
    )
}

/// Build `harness.c` in `dir` (relative to the target) and run it twice,
/// the second time in a fresh container. A link that leaves functions
/// undefined is retried with abort stubs for them.
async fn build_and_run(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    dir: &Path,
    compile: &str,
    link: &str,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Result<(String, String), String> {
    let w = format!("/workspace/{}", dir.display());
    let san = SANITIZE;
    let build = |extra: &str| {
        format!(
            "cd {w} && cc {san} -O0 -w {compile} -c harness.c -o harness.o > compile.err 2>&1 && \
             cc {san} harness.o {extra} {link} -o harness >> compile.err 2>&1; echo compiled=$?"
        )
    };
    let out = exec(sandbox, target, dir, &build(""), "cexec", chain).await?;
    if !out.contains("compiled=0") {
        let errors =
            std::fs::read_to_string(target.join(dir).join("compile.err")).unwrap_or_default();
        if errors.contains("undefined reference to `") {
            std::fs::write(target.join(dir).join("stubs.c"), stubs_for(&errors))
                .map_err(|e| e.to_string())?;
            let stubbed = format!(
                "cd {w} && cc -c stubs.c -o stubs.o > /dev/null 2>&1; true; {}",
                build("stubs.o -Wl,--allow-multiple-definition")
            );
            let out = exec(sandbox, target, dir, &stubbed, "cexec", chain).await?;
            if !out.contains("compiled=0") {
                return Err(first_errors(target, dir));
            }
        } else {
            return Err(first_errors(target, dir));
        }
    }
    let run = run_command(&w);
    let first = exec(sandbox, target, dir, &run, "cexec", chain).await?;
    let replay = exec(sandbox, target, dir, &run, "cexec", chain)
        .await
        .unwrap_or_else(|e| format!("replay: {e}"));
    Ok((first, replay))
}

/// The first lines of a failed compile, for the reason.
fn first_errors(target: &Path, dir: &Path) -> String {
    let errors = std::fs::read_to_string(target.join(dir).join("compile.err")).unwrap_or_default();
    let lines: Vec<&str> = errors
        .lines()
        .filter(|l| l.contains("error") || l.contains("undefined reference"))
        .take(3)
        .collect();
    format!(
        "the harness did not compile: {}",
        if lines.is_empty() {
            "no compiler output".to_string()
        } else {
            lines.join(" | ")
        }
    )
}

/// What one run's output shows for the cited function.
fn judge_run(
    output: &str,
    function: &str,
    file: &str,
    span: (usize, usize),
) -> Result<(String, String), String> {
    if let Some(l) = output.lines().find(|l| l.contains(UNEXTRACTED)) {
        let name = l.split_whitespace().nth(1).unwrap_or("a function");
        return Err(format!("the run reached `{name}`, which the harness stubs"));
    }
    match parse_report(output) {
        Some(r) if lands_in(&r, function, file, span) => {
            let frame = r
                .frames
                .iter()
                .find(|f| f.function == function)
                .map(|f| format!("{}:{}", f.file, f.line))
                .or_else(|| {
                    r.freed
                        .iter()
                        .find(|f| f.function == function)
                        .map(|f| format!("{}:{} (freed there)", f.file, f.line))
                })
                .or_else(|| r.at.as_ref().map(|(f, l)| format!("{f}:{l}")))
                .unwrap_or_default();
            Ok((r.kind, frame))
        }
        Some(r) => Err(format!(
            "a {} report, not in `{function}`: {}",
            r.kind,
            r.frames
                .iter()
                .take(3)
                .map(|f| format!("{} {}:{}", f.function, f.file, f.line))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        None if output.contains("lyrik-exit=124") => {
            Err("the harness timed out with no sanitizer report".into())
        }
        None => Err("the harness ran with no sanitizer report".into()),
    }
}

/// Whether a sanitizer report of `kind` shows a defect of one of
/// `classes`. A null-pointer access or a SEGV shows only a null
/// dereference: a driver that leaves an argument zeroed gets one
/// anywhere.
fn fits(kind: &str, classes: &[String]) -> bool {
    let k = kind.to_ascii_lowercase();
    let null = k == "segv" || k.contains("null pointer");
    let bounds = k.contains("buffer-overflow")
        || k.contains("guard page")
        || k.contains("out of bounds")
        || k.contains("out-of-bounds")
        || k == "stack-overflow"
        || k.contains("negative-size-param")
        || k.contains("param-overlap");
    let freed = [
        "use-after-free",
        "use-after-return",
        "use-after-scope",
        "use-after-poison",
    ]
    .iter()
    .any(|f| k.contains(f));
    let double = ["double-free", "bad-free", "alloc-dealloc-mismatch"]
        .iter()
        .any(|f| k.contains(f));
    let arith = k.starts_with("ubsan:")
        && !null
        && ["overflow", "negation", "shift", "not representable"]
            .iter()
            .any(|f| k.contains(f));
    classes.iter().any(|c| match c.as_str() {
        "heap_overflow"
        | "buffer_overflow"
        | "stack_overflow"
        | "out_of_bounds"
        | "out_of_bounds_read"
        | "out_of_bounds_write" => bounds,
        "use_after_free" | "dangling_reference" | "double_free" => freed || double,
        "integer_overflow" | "integer_underflow" => arith || bounds,
        "null_dereference" | "null_pointer_dereference" => null,
        "uninitialized_memory" => k.contains("uninitialized"),
        "type_confusion" => bounds || k.contains("misaligned"),
        "memory_safety" | "memory_corruption" => bounds || freed || double || arith,
        _ => false,
    })
}

/// A built harness's record from its two runs: reproduced only when
/// the first run's report lands in the cited function, is of a kind
/// that shows a defect of the finding's classes, and the replay in a
/// fresh container shows the same kind at the same place.
fn settle(
    mut ex: Executed,
    first: &str,
    replay: &str,
    function: &str,
    span: (usize, usize),
    classes: &[String],
) -> Executed {
    let file = ex.file.clone();
    match judge_run(first, function, &file, span) {
        Ok((kind, location)) => {
            ex.kind = Some(kind.clone());
            ex.location = Some(location.clone());
            if !fits(&kind, classes) {
                let why = format!(
                    "a {kind} report in `{function}`, which does not show a {} defect",
                    classes.join(" or ")
                );
                return ex.not_reproduced(why);
            }
            let why = match judge_run(replay, function, &file, span) {
                Ok((k2, l2)) if k2 == kind && l2 == location => {
                    ex.status = "reproduced".into();
                    ex.replay = Some("agreed".into());
                    return ex;
                }
                Ok((k2, l2)) => format!("the replay disagreed: {k2} at {l2}"),
                Err(why) => format!("the replay disagreed: {why}"),
            };
            ex.replay = Some(why.clone());
            ex.not_reproduced(why)
        }
        Err(why) => ex.not_reproduced(why),
    }
}

/// The guard pages a guarded driver's placement printed: each input's
/// index and the page's first and past-the-end addresses.
fn guard_pages(output: &str) -> Vec<(usize, u64, u64)> {
    let hex = |w: &str| u64::from_str_radix(w.trim_start_matches("0x"), 16).ok();
    output
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            if w.next()? != GUARD_LINE {
                return None;
            }
            Some((w.next()?.parse().ok()?, hex(w.next()?)?, hex(w.next()?)?))
        })
        .collect()
}

/// What one run's output shows for code the build generated from the
/// cited file: the report's kind, where it landed and in which function.
/// A report lands when a frame of its stack, or of the stack that freed
/// the memory, is a function an object made from the file defines, or a
/// line of a source generated from it. A SEGV on the guard page after an
/// input is a read or a write past that input's end, and is named so.
fn judge_generated(output: &str, made: &Generated) -> Result<(String, String, String), String> {
    let Some(r) = parse_report(output) else {
        return Err(if output.contains("lyrik-exit=124") {
            "the harness timed out with no sanitizer report".into()
        } else {
            "the harness ran with no sanitizer report".into()
        });
    };
    let landed = r.frames.iter().chain(&r.freed).find(|f| {
        made.symbols.contains(&f.function) || (!f.file.is_empty() && made.sources.contains(&f.file))
    });
    let Some(frame) = landed else {
        return Err(format!(
            "a {} report, not in code the build generated: {}",
            r.kind,
            r.frames
                .iter()
                .take(3)
                .map(|f| if f.file.is_empty() {
                    f.function.clone()
                } else {
                    format!("{} {}:{}", f.function, f.file, f.line)
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    let mut kind = r.kind.clone();
    if kind == "SEGV"
        && let Some(addr) = r.address
        && let Some((i, _, _)) = guard_pages(output)
            .into_iter()
            .find(|(_, lo, hi)| *lo <= addr && addr < *hi)
    {
        kind = format!(
            "SEGV on the guard page after input {i} ({})",
            r.access.as_deref().unwrap_or("unknown access")
        );
    }
    let location = if frame.file.is_empty() {
        frame.function.clone()
    } else {
        format!("{}:{}", frame.file, frame.line)
    };
    Ok((kind, location, frame.function.clone()))
}

/// A built harness's record for code the build generated, from its two
/// runs, under the rules of [`settle`]: the report lands in that code,
/// is of a kind that shows a defect of the finding's classes, and the
/// replay in a fresh container shows the same kind at the same place.
fn settle_generated(
    mut ex: Executed,
    first: &str,
    replay: &str,
    made: &Generated,
    classes: &[String],
) -> Executed {
    match judge_generated(first, made) {
        Ok((kind, location, function)) => {
            ex.kind = Some(kind.clone());
            ex.location = Some(location.clone());
            ex.function = Some(function.clone());
            if !fits(&kind, classes) {
                let why = format!(
                    "a {kind} report in `{function}`, which does not show a {} defect",
                    classes.join(" or ")
                );
                return ex.not_reproduced(why);
            }
            let why = match judge_generated(replay, made) {
                Ok((k2, l2, _)) if k2 == kind && l2 == location => {
                    ex.status = "reproduced".into();
                    ex.replay = Some("agreed".into());
                    return ex;
                }
                Ok((k2, l2, _)) => format!("the replay disagreed: {k2} at {l2}"),
                Err(why) => format!("the replay disagreed: {why}"),
            };
            ex.replay = Some(why.clone());
            ex.not_reproduced(why)
        }
        Err(why) => ex.not_reproduced(why),
    }
}

/// Whether `inc`, a header a driver names, is a standard C header, or a
/// plain relative path to a header of the build's include directories.
fn header_of_build(target: &Path, build: &Build, inc: &str) -> bool {
    if STD_HEADERS.contains(&inc) {
        return true;
    }
    let plain = !inc.is_empty()
        && inc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/+-".contains(c))
        && Path::new(inc)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    let root = target.join(&build.dir);
    plain
        && [root.join("out/include"), root.join("src/include")]
            .iter()
            .any(|d| d.join(inc).is_file())
}

/// The words C itself gives a driver: keywords and the standard types
/// and functions it may use without the target.
const C_WORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "int",
    "long",
    "register",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "size_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "NULL",
    "lyrik_input",
];

/// Whether `text`, a header, defines or declares `word`: a macro, a
/// typedef, a struct, union or enum tag, or a function prototype.
fn header_defines(text: &str, word: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = text.get(from..).and_then(|t| t.find(word)) {
        let at = from + i;
        let end = at + word.len();
        from = end;
        let before = text.get(..at).unwrap_or_default();
        let after = text.get(end..).unwrap_or_default();
        if before.chars().next_back().is_some_and(is_word)
            || after.chars().next().is_some_and(is_word)
        {
            continue;
        }
        let line_start = before.rfind('\n').map(|n| n + 1).unwrap_or(0);
        let head = text.get(line_start..at).unwrap_or_default().trim();
        let rest = after.trim_start();
        let directive = head.trim_start_matches('#').trim_start();
        if head.starts_with('#') && directive == "define" {
            return true;
        }
        if head.starts_with("typedef") && (rest.starts_with(';') || rest.starts_with(')')) {
            return true;
        }
        if (head.ends_with("struct") || head.ends_with("union") || head.ends_with("enum"))
            && rest.starts_with('{')
        {
            return true;
        }
        if head.starts_with('}') && rest.starts_with(';') {
            return true;
        }
        if rest.starts_with('(') && !head.starts_with('#') && !head.is_empty() {
            return true;
        }
    }
    false
}

/// The headers of the build's include directories that define or
/// declare the names a driver uses that C does not give it, by include
/// path, one per name: a header outside any `internal` directory first,
/// then the shortest path.
fn headers_for_driver(target: &Path, build: &Build, driver: &Driver) -> Vec<String> {
    let code = mask(&format!("{}\n{}", driver.call, driver.callbacks));
    let mut words: Vec<String> = Vec::new();
    for w in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if w.len() >= 3
            && !w.starts_with(|c: char| c.is_ascii_digit())
            && !C_WORDS.contains(&w)
            && !words.iter().any(|x| x == w)
        {
            words.push(w.to_string());
        }
    }
    let root = target.join(&build.dir);
    let dirs = [root.join("out/include"), root.join("src/include")];
    let mut headers: Vec<(String, String)> = Vec::new();
    for d in &dirs {
        for p in files_named(d, ".h", 5_000) {
            let (Ok(rel), Ok(text)) = (p.strip_prefix(d), std::fs::read_to_string(&p)) else {
                continue;
            };
            let rel = rel.to_string_lossy().into_owned();
            if !headers.iter().any(|(r, _)| *r == rel) {
                headers.push((rel, mask(&text)));
            }
        }
    }
    headers.sort_by_key(|(r, _)| (r.split('/').any(|c| c == "internal"), r.len(), r.clone()));
    let mut out: Vec<String> = Vec::new();
    for w in &words {
        if let Some((rel, _)) = headers.iter().find(|(_, t)| header_defines(t, w))
            && !out.contains(rel)
        {
            out.push(rel.clone());
        }
    }
    out
}

/// Write a generated-code case's rerun script: the build's own commands
/// remake the objects from the copy's generator, in the build's `out/`,
/// and the harness links them ahead of the libraries. `None` where the
/// build gave no such commands (a CMake build).
#[allow(clippy::too_many_arguments)]
fn write_generated_rerun(
    target: &Path,
    dir: &Path,
    build: &Build,
    made: &Generated,
    stable_id: &str,
    file: &str,
    flags: &str,
    link: &str,
) -> Option<String> {
    if made.remake.is_empty() {
        return None;
    }
    let case = dir.display().to_string();
    let from = format!("../src/{file}");
    let remake: Vec<String> = made
        .remake
        .iter()
        .map(|c| c.replace(&from, &format!("\"$copy/{file}\"")))
        .collect();
    let out = format!("/workspace/{}/out", build.dir.display());
    let prepare = format!(
        "( cd {out} && {} ) && cp /workspace/{case}/harness.c \"$t/harness.c\"",
        remake.join(" && ")
    );
    let first: Vec<String> = made.objects.iter().map(|o| format!("{out}/{o}")).collect();
    let script = rerun_script(stable_id, &case, &prepare, &first.join(" "), flags, link);
    std::fs::write(target.join(dir).join(RERUN_FILE), script).ok()?;
    Some(format!("sh {case}/{RERUN_FILE}"))
}

/// The executed reproduction of a finding in a file that is not C: the
/// full build that keeps the code the build generates, what it made
/// from the file, and the driver, through the public API, built against
/// it with guarded inputs. There is no extraction for such a file.
#[allow(clippy::too_many_arguments)]
async fn run_generated(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    rel_dir: &Path,
    case: &GeneratedCase<'_>,
    cache: &mut Option<Result<Build, String>>,
    mut ex: Executed,
    driver: &Driver,
    classes: &[String],
    chain: Option<&super::lyrik::SandboxChain>,
) -> Executed {
    let (dir, options, asm, floor_gb) = (case.dir, case.options, case.asm, case.floor_gb);
    let file = ex.file.clone();
    let build = match full_build(
        sandbox, target, rel_dir, options, cache, asm, floor_gb, chain,
    )
    .await
    {
        Ok(b) => b,
        Err(why) => return ex.not_reproduced(format!("full build: {why}")),
    };
    let made = match generated_by(sandbox, target, rel_dir, &build, &file, chain).await {
        Ok(g) => g,
        Err(why) => return ex.not_reproduced(format!("full build: {why}")),
    };
    ex.generated = made.sources.iter().chain(&made.objects).cloned().collect();
    if let Err(why) = check_api(driver, "", &build.api) {
        return ex.not_reproduced(format!("full build: {why}"));
    }
    if let Some(bad) = driver
        .includes
        .iter()
        .find(|i| !header_of_build(target, &build, i))
    {
        return ex.not_reproduced(format!(
            "full build: the driver includes `{bad}`, which is neither a standard C header \
             nor a header of the build's include directories"
        ));
    }
    let tail = match guarded_driver_source(driver) {
        Ok(t) => t,
        Err(why) => return ex.not_reproduced(why),
    };
    // The driver's own headers, then those of the build that define or
    // declare a name it uses and none of its headers brings in.
    let mut includes = driver.includes.clone();
    for h in headers_for_driver(target, &build, driver) {
        if !includes.contains(&h) {
            includes.push(h);
        }
    }
    let src: String = includes
        .iter()
        .map(|i| format!("#include <{i}>\n"))
        .chain(std::iter::once(tail))
        .collect();
    let _ = std::fs::write(target.join(dir).join("harness.c"), &src);
    let w = format!("/workspace/{}", build.dir.display());
    let flags = format!("-I{w}/out/include -I{w}/src/include -I{w}/out -I{w}/src");
    let link = format!(
        "-Wl,--start-group $(find {w}/out -name '*.a') -Wl,--end-group -lz -lpthread -ldl -lm"
    );
    ex.path = Some("full_build".into());
    match build_and_run(sandbox, target, dir, &flags, &link, chain).await {
        Ok((first, replay)) => {
            ex.rerun = write_generated_rerun(
                target,
                dir,
                &build,
                &made,
                &ex.stable_id,
                &ex.file,
                &flags,
                &link,
            );
            settle_generated(ex, &first, &replay, &made, classes)
        }
        Err(why) => {
            ex.path = None;
            ex.not_reproduced(format!("full build: {why}"))
        }
    }
}

/// Run every C memory-safety finding's driver and write the results to
/// `staging/executed.json`. `exec_reason` is why exec cannot run, when it
/// cannot: every case is then not reproduced with it.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    run_dir: &Path,
    walks: &[String],
    sites: &[(String, usize)],
    exec_reason: Option<&str>,
    floor_gb: u64,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Vec<Executed> {
    let staging = run_dir.join("staging");
    let rel_dir = run_dir
        .strip_prefix(target)
        .map(|r| r.join("staging").join(CEXEC_DIR))
        .unwrap_or_else(|_| PathBuf::from(CEXEC_DIR));
    let mut build_cache: Option<Result<Build, String>> = None;
    let mut asm_cache: Option<Result<Build, String>> = None;
    let mut out = Vec::new();
    let mut cases = cases(&staging, walks);
    cases.extend(site_cases(&staging, sites));
    let files: Vec<String> = cases.iter().map(|c| c.file.clone()).collect();
    let options = guard_options(target, &files);
    for (n, case) in cases.into_iter().enumerate() {
        let mut ex = Executed::new(&case.walk, &case.stable_id, &case.file, case.line);
        let c_file = is_c_file(&case.file);
        if c_file && let Some((f, _, _)) = cited_function(target, &case.file, case.line) {
            ex.function = Some(f);
        }
        let driver = match (&case.driver, exec_reason) {
            (_, Some(why)) => {
                out.push(ex.not_reproduced(format!("exec cannot run: {why}")));
                continue;
            }
            (None, _) => {
                let why = case
                    .driver_error
                    .clone()
                    .unwrap_or_else(|| NO_DRIVER.into());
                out.push(ex.not_reproduced(why));
                continue;
            }
            (Some(d), None) => d.clone(),
        };
        if !c_file {
            let dir = rel_dir.join(format!("case-{n:03}"));
            if std::fs::create_dir_all(target.join(&dir)).is_err() {
                out.push(ex.not_reproduced("the runner could not make its directory"));
                continue;
            }
            // A Perl Configure's C build has no assembly: the build that
            // keeps it serves code the build generates. A CMake build is
            // the one build.
            let asm = matches!(builder(target), Some(Builder::Configure));
            let cache = if asm {
                &mut asm_cache
            } else {
                &mut build_cache
            };
            let generated = GeneratedCase {
                dir: &dir,
                options: &options,
                asm,
                floor_gb,
            };
            out.push(
                run_generated(
                    sandbox,
                    target,
                    &rel_dir,
                    &generated,
                    cache,
                    ex,
                    &driver,
                    &case.classes,
                    chain,
                )
                .await,
            );
            continue;
        }
        let Some((mut function, mut s, mut e)) = cited_function(target, &case.file, case.line)
        else {
            out.push(ex.not_reproduced(format!("no function holds {}:{}", case.file, case.line)));
            continue;
        };
        let tail = match driver_source(&driver) {
            Ok(t) => t,
            Err(why) => {
                out.push(ex.not_reproduced(why));
                continue;
            }
        };
        let dir = rel_dir.join(format!("case-{n:03}"));
        if std::fs::create_dir_all(target.join(&dir)).is_err() {
            out.push(ex.not_reproduced("the runner could not make its directory"));
            continue;
        }
        // The full build, then the extraction.
        let mut attempt: Option<(&'static str, String, String, String)> = None;
        let mut full: Option<Build> = None;
        match full_build(
            sandbox,
            target,
            &rel_dir,
            &options,
            &mut build_cache,
            false,
            floor_gb,
            chain,
        )
        .await
        {
            Ok(build) => match check_api(&driver, &function, &build.api) {
                Err(why) => ex.attempts.push(format!("full build: {why}")),
                Ok(()) => {
                    match compile_flags(sandbox, target, &rel_dir, &build, &case.file, chain).await
                    {
                        Some((flags, libs)) => {
                            let b = &build.dir;
                            let src = format!(
                                "#include \"/workspace/{}/src/{}\"\n{tail}",
                                b.display(),
                                case.file
                            );
                            let link = format!(
                                "-Wl,--allow-multiple-definition -Wl,--start-group $(find /workspace/{}/out -name '*.a') \
                         -Wl,--end-group {} -lz -lpthread -ldl -lm",
                                b.display(),
                                libs.join(" ")
                            );
                            ex.build_options.clone_from(&build.options);
                            full = Some(build.clone());
                            attempt = Some(("full_build", src, flags, link));
                        }
                        None => ex.attempts.push(format!(
                            "full build: no compile command for {} in the build",
                            case.file
                        )),
                    }
                }
            },
            Err(why) => ex.attempts.push(format!("full build: {why}")),
        }
        let mut result = None;
        if let Some((path, src, flags, link)) = attempt.take() {
            let _ = std::fs::write(target.join(&dir).join("harness.c"), &src);
            match build_and_run(sandbox, target, &dir, &flags, &link, chain).await {
                Ok(r) => {
                    // The fix step's reproduction: this harness, rebuilt
                    // against the cited file of whichever copy it runs in.
                    if let Some(build) = &full {
                        ex.rerun = write_c_rerun(
                            target,
                            &dir,
                            build,
                            &case.stable_id,
                            &case.file,
                            &flags,
                            &link,
                        );
                    }
                    result = Some((path, r));
                }
                Err(why) => ex.attempts.push(format!("full build: {why}")),
            }
        }
        let call_only = check_call(&driver, &function);
        if let (None, Err(why)) = (&result, &call_only) {
            ex.attempts.push(format!("extraction: {why}"));
        }
        if result.is_none() && call_only.is_ok() {
            match extract(target, &case.file, case.line, &driver.call) {
                Ok(x) => {
                    let src = format!("{}{tail}", x.source);
                    let _ = std::fs::write(target.join(&dir).join("harness.c"), &src);
                    let link = sandbox_libraries(&x.libraries);
                    match build_and_run(sandbox, target, &dir, "", &format!("{link} -lm"), chain)
                        .await
                    {
                        Ok(r) => {
                            // The function the extraction lifted, as it
                            // found it.
                            (function, (s, e)) = (x.function, x.span);
                            result = Some(("extraction", r));
                        }
                        Err(why) => ex.attempts.push(format!("extraction: {why}")),
                    }
                }
                Err(why) => ex.attempts.push(format!("extraction: {why}")),
            }
        }
        let Some((path, (first, replay))) = result else {
            let why = ex
                .attempts
                .last()
                .cloned()
                .unwrap_or_else(|| "no harness was built".into());
            out.push(ex.not_reproduced(why));
            continue;
        };
        ex.path = Some(path.to_string());
        out.push(settle(
            ex,
            &first,
            &replay,
            &function,
            (s, e),
            &case.classes,
        ));
    }
    write_executed(run_dir, &out);
    out
}

/// Write the run's executed reproductions to `staging/executed.json`.
/// Remove the run's full builds and each case's harness build, once its
/// reproductions and fix records are judged: they are scratch, rebuilt
/// from the sources when needed. The case sources, the rerun scripts and
/// what each run printed stay. Run in the exec sandbox, which wrote them.
pub async fn remove_builds(
    sandbox: &wirken_agent::sandbox::SandboxConfig,
    target: &Path,
    run_dir: &Path,
    chain: Option<&super::lyrik::SandboxChain>,
) -> Result<(), String> {
    let Ok(rel) = run_dir.strip_prefix(target) else {
        return Ok(());
    };
    let rel = rel.join("staging").join(CEXEC_DIR);
    if !target.join(&rel).is_dir() {
        return Ok(());
    }
    exec(
        sandbox,
        target,
        &rel,
        &remove_builds_command(&rel),
        "cexec_cleanup",
        chain,
    )
    .await
    .map(|_| ())
}

/// The command [`remove_builds`] runs.
pub fn remove_builds_command(rel: &Path) -> String {
    let w = format!("/workspace/{}", rel.display());
    format!("rm -rf {w}/build {w}/build-asm {w}/case-*/run-*")
}

pub fn write_executed(run_dir: &Path, executed: &[Executed]) {
    let _ = super::lyrik_disk::write_record(
        run_dir.join("staging").join(EXECUTED_FILE),
        serde_json::to_string_pretty(executed).unwrap_or_default(),
    );
}

/// Stage the finding a lifetime site's executed reproduction makes, in
/// the review's staging, and give the record the finding's id. The
/// class is the report's: a double free, else a use after free.
pub fn stage_site_finding(target: &Path, run_dir: &Path, r: &mut Executed) -> std::io::Result<()> {
    let kind = r.kind.clone().unwrap_or_default();
    let class = if kind.contains("double-free") {
        "double_free"
    } else {
        "use_after_free"
    };
    let id = format!("{class}::{}:{}", r.file, r.line);
    let quote = std::fs::read_to_string(target.join(&r.file))
        .ok()
        .and_then(|t| t.lines().nth(r.line.saturating_sub(1)).map(str::to_string))
        .unwrap_or_default();
    let at = r.location.clone().unwrap_or_default();
    let function = r.function.clone().unwrap_or_default();
    let finding = serde_json::json!({
        "id": id,
        "stable_id": id,
        "framing": [class],
        "location": {"file": r.file, "line_start": r.line, "quote": quote.trim()},
        "title": format!("{kind} at the lifetime site in `{function}()` whose clearance did not check"),
        "summary": format!(
            "The lifetime review cleared this site, the runner's check of the clearance did \
             not pass, and the review's driver for it, run under ASan and UBSan, reported a \
             {kind} at {at}."
        ),
        "tier": "HIGH",
        "threat_model": {
            "attacker_capability": "drives the calls the driver makes",
            "harm_path": format!("the call sequence reaches the site, then a {kind} at {at}"),
        },
    });
    let dir = run_dir
        .join("staging")
        .join(super::lyrik_lifetime::LIFETIME_WALK)
        .join("findings");
    std::fs::create_dir_all(&dir)?;
    let n = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
    std::fs::write(
        dir.join(format!("finding-executed-{:03}.json", n + 1)),
        serde_json::to_string_pretty(&finding).unwrap_or_default(),
    )?;
    r.stable_id = id;
    Ok(())
}

/// The executed reproductions in a run's staging, read back.
pub fn read_executed(run_dir: &Path) -> Vec<Executed> {
    std::fs::read_to_string(run_dir.join("staging").join(EXECUTED_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// The walk's instructions for a driver.
pub fn driver_section(walk_name: &str) -> String {
    format!(
        "- A C finding of a memory-safety class (`{classes}`) is reproduced by the runner, \
         not by you. For each one, also write \
         `.lyrik/state/runs/<run-id>/staging/{walk_name}/{DRIVERS_DIR}/driver-NNN.json` with \
         `{{\"finding\": \"<stable_id>\", \"call\": \"<C statements>\", \"inputs\": \
         [\"<hex bytes>\"], \"callbacks\": \"<C functions>\"}}`. `inputs` are the raw input \
         bytes in hex; `const unsigned char *lyrik_input(int i, size_t *len)` returns the \
         i-th. `call` is the body of `main`. The runner builds the target with ASan and \
         UBSan where it builds offline; there `call` may use the target's public API, the \
         functions its built libraries export and its public headers define, in any \
         sequence: its constructors and parsers to make the arguments from the inputs, the \
         call into the cited function or the API call that reaches it, and a second call \
         where the defect needs one, such as a double free. `callbacks` (optional, full \
         build only) holds functions at file scope that the call hands to the API, under \
         the same rule. Where the target does not build, the runner lifts the cited \
         function and what it calls from the source, each function past its limit an \
         aborting stub; there `call` may call only the cited function, setting up its \
         arguments in variables of the target's types with `calloc`, `memset` and \
         `memcpy`. A call to anything else is refused. The runner runs the harness in the \
         exec sandbox, then again in a fresh container. The finding is reproduced only \
         when a sanitizer report of a kind that shows its class lands in the cited \
         function or a function it calls; a model, a copy of the function or your own run \
         does not count.\n\
         - A finding of such a class in a file the build compiles or generates code from \
         that is not C (a perlasm `.pl`, an `.S`, a `.c.in` template) gets a driver too, \
         for the full build only: `call` drives the generated code through the target's \
         public API, and `includes` lists the headers it needs by include path, the \
         target's public headers and standard C ones (`[\"openssl/evp.h\", \"string.h\"]`). Each input `lyrik_input` returns ends against an \
         unmapped guard page, so a read or write past its end faults where it happens. \
         The finding is reproduced when the report lands in code the build generated \
         from the cited file.\n",
        classes = MEMORY_SAFETY_CLASSES.join("`, `")
    )
}

/// One line for the run's output.
pub fn summary_line(e: &Executed) -> String {
    let at = format!("{} {}:{}", e.walk, e.file, e.line);
    if e.reproduced() {
        format!(
            "executed reproduction: {at}: reproduced, {} at {} ({})",
            e.kind.as_deref().unwrap_or("report"),
            e.location.as_deref().unwrap_or("?"),
            e.path
                .as_deref()
                .map(|p| p.replace('_', " "))
                .unwrap_or_default()
        )
    } else {
        format!(
            "executed reproduction: {at}: not reproduced: {}",
            e.reason.as_deref().unwrap_or("no reason recorded")
        )
    }
}

/// Stamp a memory-safety finding the runner reproduces with its executed
/// reproduction.
/// Its evidence is `observed` only when the runner's harness reproduced
/// it and the replay in a fresh container agreed; otherwise `reasoned`,
/// whatever the walks' own reproductions said. A finding merged from
/// several takes the first reproduced record of any member, else the
/// first record. Other findings are left as they are.
pub fn stamp_executed(finding: &mut serde_json::Value, executed: &[Executed]) {
    if !is_built_memory_safety(finding) {
        return;
    }
    let members: Vec<(Option<String>, String)> =
        match finding.get("merged_from").and_then(|m| m.as_array()) {
            Some(m) => m
                .iter()
                .filter_map(|m| {
                    Some((
                        m.get("walk").and_then(|w| w.as_str()).map(String::from),
                        m.get("stable_id")?.as_str()?.to_string(),
                    ))
                })
                .collect(),
            None => finding
                .get("stable_id")
                .and_then(|v| v.as_str())
                .map(|id| vec![(None, id.to_string())])
                .unwrap_or_default(),
        };
    let of_member = |e: &&Executed| {
        members
            .iter()
            .any(|(w, id)| *id == e.stable_id && w.as_ref().is_none_or(|w| *w == e.walk))
    };
    let record = executed
        .iter()
        .filter(of_member)
        .find(|e| e.reproduced())
        .or_else(|| executed.iter().find(of_member))
        .cloned()
        .unwrap_or_else(|| {
            let file = finding
                .pointer("/location/file")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let line = finding
                .pointer("/location/line_start")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            Executed::new(
                "",
                members.first().map(|m| m.1.as_str()).unwrap_or_default(),
                file,
                line as usize,
            )
            .not_reproduced("the executed-reproduction step did not run")
        });
    let Some(obj) = finding.as_object_mut() else {
        return;
    };
    if let Some(merged) = obj.get_mut("merged_from").and_then(|m| m.as_array_mut()) {
        for m in merged {
            let own = executed.iter().any(|e| {
                e.reproduced()
                    && m.get("stable_id").and_then(|v| v.as_str()) == Some(e.stable_id.as_str())
                    && m.get("walk")
                        .and_then(|v| v.as_str())
                        .is_none_or(|w| w == e.walk)
            });
            m["evidence"] = serde_json::json!(if own {
                super::lyrik_trace::OBSERVED
            } else {
                super::lyrik_trace::REASONED
            });
        }
    }
    if record.reproduced() {
        obj.insert(
            "evidence".into(),
            serde_json::json!(super::lyrik_trace::OBSERVED),
        );
        obj.insert(
            "evidence_source".into(),
            serde_json::json!({ "executed": record }),
        );
    } else {
        obj.insert(
            "evidence".into(),
            serde_json::json!(super::lyrik_trace::REASONED),
        );
        obj.remove("evidence_source");
    }
    obj.insert(
        "executed_reproduction".into(),
        serde_json::to_value(&record).unwrap_or_default(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn driver(call: &str) -> Driver {
        Driver {
            finding: "x".into(),
            call: call.into(),
            inputs: Vec::new(),
            callbacks: String::new(),
            includes: Vec::new(),
        }
    }

    const ASAN: &str = "\
fragment A
=================================================================
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60b000000154 at pc 0x7ef5
WRITE of size 20000 at 0x60b000000154 thread T0
    #0 0x7ef5a5648060 in __interceptor_memcpy ../sanitizer_common_interceptors.inc:827
    #1 0x5560218a2806 in merge_handshake_packet lib/buffers.c:1035
    #2 0x5560218a2d6f in main lyrik-driver.c:12

0x60b000000154 is located 0 bytes to the right of 100-byte region
    #0 0x7ef5a56b78d5 in __interceptor_realloc asan_malloc_linux.cpp:85
lyrik-exit=1
";

    /// An AddressSanitizer report names its kind and the frames of its
    /// first stack; it counts when the cited function is among them.
    #[test]
    fn a_report_counts_only_when_the_cited_function_is_in_its_stack() {
        let r = parse_report(ASAN).unwrap();
        assert_eq!(r.kind, "heap-buffer-overflow");
        assert_eq!(r.frames.len(), 3);
        assert_eq!(r.frames[1].function, "merge_handshake_packet");
        assert_eq!(
            (r.frames[1].file.as_str(), r.frames[1].line),
            ("lib/buffers.c", 1035)
        );
        assert!(lands_in(
            &r,
            "merge_handshake_packet",
            "lib/buffers.c",
            (959, 1060)
        ));
        assert!(!lands_in(
            &r,
            "parse_handshake_header",
            "lib/buffers.c",
            (850, 958)
        ));
        assert_eq!(
            judge_run(ASAN, "merge_handshake_packet", "lib/buffers.c", (959, 1060)),
            Ok(("heap-buffer-overflow".into(), "lib/buffers.c:1035".into()))
        );
        assert!(
            judge_run(ASAN, "other", "lib/buffers.c", (1, 2))
                .unwrap_err()
                .contains("not in `other`")
        );
        let double = "==3==ERROR: AddressSanitizer: attempting double-free on 0x1 in thread T0:\n    #0 0x1 in free x.c:1\n    #1 0x2 in done lib/a.c:58\n";
        assert_eq!(parse_report(double).unwrap().kind, "double-free");
        let ub = "lib/a.c:40:9: runtime error: signed integer overflow: 1 + 2147483647\n    #0 0x1 in add lib/a.c:40\n";
        let r = parse_report(ub).unwrap();
        assert_eq!(r.kind, "ubsan: signed integer overflow");
        let null =
            "a.c:9:3: runtime error: member access within null pointer of type 'struct X509'\n";
        assert_eq!(
            parse_report(null).unwrap().kind,
            "ubsan: member access within null pointer"
        );
        assert!(lands_in(&r, "zzz", "lib/a.c", (35, 45)));
        // Reaching an abort stub is not a reproduction.
        assert!(
            judge_run(
                "LYRIK-UNEXTRACTED gnutls_free\nlyrik-exit=134",
                "f",
                "a.c",
                (1, 9)
            )
            .unwrap_err()
            .contains("`gnutls_free`")
        );
        assert!(
            judge_run("lyrik-exit=0", "f", "a.c", (1, 9))
                .unwrap_err()
                .contains("no sanitizer report")
        );
    }

    #[test]
    fn undefined_references_get_abort_stubs() {
        let s = stubs_for(
            "harness.o: in function `merge':\nharness.c:(.text+0x1): undefined reference to `gnutls_free'\n\
             harness.c:(.text+0x2): undefined reference to `gnutls_free'\n",
        );
        assert_eq!(s.matches("void gnutls_free(void)").count(), 1, "{s}");
        assert!(s.contains("LYRIK-UNEXTRACTED gnutls_free"));
    }

    #[test]
    fn a_driver_s_inputs_become_arrays_lyrik_input_reads() {
        let d = Driver {
            finding: "x".into(),
            call: "size_t n; const unsigned char *p = lyrik_input(0, &n); (void)p;".into(),
            inputs: vec!["0b 00 64".into(), "".into()],
            callbacks: String::new(),
            includes: Vec::new(),
        };
        let s = driver_source(&d).unwrap();
        assert!(s.contains("lyrik_in_0[] = { 0x0b, 0x00, 0x64 }"), "{s}");
        assert!(s.contains("lyrik_lens[2] = { 3, 0 }"), "{s}");
        assert!(s.contains("int main(void)"));
        let bad = Driver {
            inputs: vec!["zz".into()],
            ..d
        };
        assert!(driver_source(&bad).is_err());
    }

    const HDR: &str = "\
#define MAX_MSGS 6
#define MIN(a, b) ((a) < (b) ? (a) : (b))
typedef struct {
\tunsigned char *data;
\tsize_t length;
\tsize_t max_length;
} buffer_st;
typedef struct {
\tint htype;
\tunsigned length;
#ifdef DEBUG
\tint debug_only;
#endif
\tbuffer_st data;
\tint unused_field;
} hsk_st;
struct internals_st {
\thsk_st recv[MAX_MSGS];
\tint recv_size;
\tchar *never_used;
};
int resize(buffer_st *b, size_t n);
";

    const SRC: &str = "\
#include \"hdr.h\"
#include <zlib.h>

static int helper(hsk_st *h)
{
\treturn h->htype;
}

int unrelated(void)
{
\treturn 7;
}

int merge(struct internals_st *s, hsk_st *h)
{
\tint i;
\tfor (i = 0; i < s->recv_size; i++)
\t\tif (helper(&s->recv[i]) == h->htype)
\t\t\tbreak;
\tresize(&s->recv[i].data, MIN(h->length, 10));
\tmemcpy(s->recv[i].data.data, h->data.data, h->data.length);
\treturn 0;
}
";

    const OTHER: &str = "\
#include \"hdr.h\"
int resize(buffer_st *b, size_t n)
{
\tb->data = realloc(b->data, n);
\tb->max_length = n;
\treturn 0;
}
";

    /// The cited function is lifted with its static helper, the function
    /// it calls in another file, the macros and types it uses, and each
    /// struct pruned to the fields the code names; nothing it does not
    /// reach comes along.
    #[test]
    fn extraction_lifts_what_the_cited_function_reaches() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(tmp.path().join("lib/hdr.h"), HDR).unwrap();
        std::fs::write(tmp.path().join("lib/a.c"), SRC).unwrap();
        std::fs::write(tmp.path().join("lib/b.c"), OTHER).unwrap();
        let x = extract(tmp.path(), "lib/a.c", 20, "").unwrap();
        let s = &x.source;
        assert_eq!(x.function, "merge");
        assert_eq!(x.span, (14, 23));
        for want in [
            "#line 14 \"lib/a.c\"",
            "#line 4 \"lib/a.c\"",
            "#line 2 \"lib/b.c\"",
            "#define MAX_MSGS 6",
            "#define MIN(a, b)",
            "struct internals_st;",
            "recv_size",
            "max_length",
            "#include <zlib.h>",
            "static int helper(hsk_st *h);",
        ] {
            assert!(s.contains(want), "{want} missing:\n{s}");
        }
        for absent in ["unrelated", "never_used", "unused_field", "debug_only"] {
            assert!(!s.contains(absent), "{absent} present:\n{s}");
        }
        // buffer_st is defined before hsk_st, which holds it by value.
        assert!(
            s.find("} buffer_st;").unwrap() < s.find("} hsk_st;").unwrap(),
            "{s}"
        );
        assert_eq!(x.libraries, vec!["zlib"]);
    }

    #[test]
    fn only_c_findings_of_a_memory_safety_class_are_taken() {
        let f = |file: &str, class: &str| serde_json::json!({"framing": [class], "location": {"file": file, "line_start": 3}});
        assert!(is_c_memory_safety(&f("lib/a.c", "use_after_free")));
        assert!(is_c_memory_safety(&f("lib/a.h", "heap_overflow")));
        assert!(!is_c_memory_safety(&f("lib/a.py", "use_after_free")));
        assert!(!is_c_memory_safety(&f("lib/a.c", "injection")));
    }

    /// With exec unavailable, or no driver staged, a finding is recorded
    /// as not reproduced with why, and nothing is run.
    #[tokio::test]
    async fn without_exec_or_a_driver_a_finding_is_not_reproduced_with_why() {
        let tmp = tempfile::tempdir().unwrap();
        let run_dir = tmp.path().join(".lyrik/state/runs/r1");
        let fdir = run_dir.join("staging/sink-walk/findings");
        std::fs::create_dir_all(&fdir).unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(tmp.path().join("lib/a.c"), SRC).unwrap();
        std::fs::write(
            fdir.join("finding-001.json"),
            serde_json::json!({"stable_id": "heap_overflow::lib/a.c:21", "framing": ["heap_overflow"],
                               "location": {"file": "lib/a.c", "line_start": 21}})
            .to_string(),
        )
        .unwrap();
        let sandbox = wirken_agent::sandbox::SandboxConfig::default();
        let walks = vec!["sink-walk".to_string()];
        let out = run(
            &sandbox,
            tmp.path(),
            &run_dir,
            &walks,
            &[],
            Some("sandbox mode exec-only"),
            0,
            None,
        )
        .await;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, "not_reproduced");
        assert!(
            out[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("exec cannot run")
        );
        let out = run(&sandbox, tmp.path(), &run_dir, &walks, &[], None, 0, None).await;
        assert_eq!(
            out[0].reason.as_deref(),
            Some("the walk staged no driver for it")
        );
        assert_eq!(out[0].function.as_deref(), Some("merge"));
        assert_eq!(read_executed(&run_dir), out);
    }

    /// A harness counts as a reproduction only when its first run and
    /// the replay in a fresh container both put the same report in the
    /// cited function.
    #[test]
    fn a_reproduction_counts_only_when_the_replay_repeats_it() {
        let ex = || {
            Executed::new(
                "sink-walk",
                "heap_overflow::lib/buffers.c:1035",
                "lib/buffers.c",
                1035,
            )
        };
        let span = (959, 1060);
        let heap = vec!["heap_overflow".to_string()];
        let r = settle(ex(), ASAN, ASAN, "merge_handshake_packet", span, &heap);
        assert!(r.reproduced());
        assert_eq!(r.kind.as_deref(), Some("heap-buffer-overflow"));
        assert_eq!(r.location.as_deref(), Some("lib/buffers.c:1035"));
        assert_eq!(r.replay.as_deref(), Some("agreed"));

        let r = settle(
            ex(),
            ASAN,
            "lyrik-exit=0\n",
            "merge_handshake_packet",
            span,
            &heap,
        );
        assert!(!r.reproduced());
        assert!(r.reason.unwrap().starts_with("the replay disagreed"));

        let r = settle(
            ex(),
            "lyrik-exit=0\n",
            ASAN,
            "merge_handshake_packet",
            span,
            &heap,
        );
        assert_eq!(
            r.reason.as_deref(),
            Some("the harness ran with no sanitizer report")
        );

        let r = settle(
            ex(),
            ASAN,
            ASAN,
            "parse_handshake_header",
            (850, 958),
            &heap,
        );
        assert!(
            r.reason
                .unwrap()
                .contains("not in `parse_handshake_header`")
        );

        let unextracted = format!("{UNEXTRACTED} _gnutls_record_buffer_get reached\n{ASAN}");
        let r = settle(
            ex(),
            &unextracted,
            &unextracted,
            "merge_handshake_packet",
            span,
            &heap,
        );
        assert!(r.reason.unwrap().contains("which the harness stubs"));
    }

    /// A C memory-safety finding's evidence is the runner's executed
    /// reproduction, whatever a walk's own reproduction said; other
    /// findings keep theirs.
    #[test]
    fn a_c_memory_safety_finding_is_observed_only_on_an_executed_reproduction() {
        let finding = || {
            serde_json::json!({
                "stable_id": "heap_overflow::lib/buffers.c:1035",
                "framing": ["heap_overflow"],
                "location": {"file": "lib/buffers.c", "line_start": 1035},
                "merged_from": [
                    {"walk": "chain-walk", "stable_id": "memory_safety::lib/buffers.c:1030"},
                    {"walk": "sink-walk", "stable_id": "heap_overflow::lib/buffers.c:1035"}
                ],
                "evidence": "observed",
                "evidence_source": {"walk": "sink-walk", "reproduction": "repro-001.json"}
            })
        };
        let mut done = Executed::new(
            "sink-walk",
            "heap_overflow::lib/buffers.c:1035",
            "lib/buffers.c",
            1035,
        );
        done.status = "reproduced".into();
        done.path = Some("extraction".into());
        done.kind = Some("heap-buffer-overflow".into());
        done.location = Some("lib/buffers.c:1035".into());
        done.replay = Some("agreed".into());
        let not = Executed::new(
            "chain-walk",
            "memory_safety::lib/buffers.c:1030",
            "lib/buffers.c",
            1030,
        )
        .not_reproduced("the walk staged no driver for it");
        let other_walk = Executed::new(
            "doc-walk",
            "heap_overflow::lib/buffers.c:1035",
            "lib/buffers.c",
            1035,
        );

        let mut f = finding();
        stamp_executed(&mut f, &[not.clone(), other_walk.clone(), done.clone()]);
        assert_eq!(f["evidence"], "observed");
        assert_eq!(f["evidence_source"]["executed"]["path"], "extraction");
        assert_eq!(f["executed_reproduction"]["kind"], "heap-buffer-overflow");

        let mut f = finding();
        stamp_executed(&mut f, &[other_walk, not]);
        assert_eq!(f["evidence"], "reasoned");
        assert!(f.get("evidence_source").is_none());
        assert_eq!(
            f["executed_reproduction"]["reason"],
            "the walk staged no driver for it"
        );

        let mut f = finding();
        stamp_executed(&mut f, &[]);
        assert_eq!(f["evidence"], "reasoned");
        assert_eq!(f["executed_reproduction"]["status"], "not_reproduced");
        assert_eq!(
            f["executed_reproduction"]["reason"],
            "the executed-reproduction step did not run"
        );

        let mut rust = finding();
        rust["location"]["file"] = "src/lib.rs".into();
        stamp_executed(&mut rust, &[]);
        assert_eq!(rust["evidence"], "observed");
        assert!(rust.get("executed_reproduction").is_none());
    }

    /// Every walk is told where its drivers go and what counts.
    #[test]
    fn the_walks_are_told_how_to_stage_a_driver() {
        let text = super::super::lyrik_walks::wrap_with_wirken_frontmatter(
            "sink-walk",
            "r1",
            None,
            true,
            "---\nname: sink-walk\n---\nbody\n",
        );
        assert!(text.contains("staging/sink-walk/drivers/driver-NNN.json"));
        assert!(text.contains("lyrik_input(int i"));
        assert!(text.contains("there `call` may call only the cited function"));
        assert!(text.contains("functions its built libraries export"));
        assert!(text.contains("a model, a copy of the function or your own run does not count"));
        assert!(
            summary_line(&Executed::new("w", "x", "a.c", 3).not_reproduced("why"))
                .ends_with("w a.c:3: not reproduced: why")
        );
    }

    /// A driver calls the cited function, and nothing of the target
    /// besides: its input and the allocator set up the arguments.
    #[test]
    fn a_driver_calls_only_the_cited_function() {
        let ok = "gnutls_session_st *s = calloc(1, sizeof *s); size_t n;\n\
                  const unsigned char *p = lyrik_input(0, &n);\n\
                  memcpy(s->buf, p, n); if (n) merge(s, p, n);";
        assert_eq!(check_call(&driver(ok), "merge"), Ok(()));
        let setup = "gnutls_session_t s; gnutls_init(&s, 0); merge(s, 0, 0);";
        assert!(
            check_call(&driver(setup), "merge")
                .unwrap_err()
                .contains("calls `gnutls_init`")
        );
        assert!(
            check_call(&driver("size_t n; lyrik_input(0, &n);"), "merge")
                .unwrap_err()
                .contains("does not call `merge`")
        );
        // A member that is a function pointer is the target's code too,
        // but it is a field the call sets, not a call it makes by name.
        assert_eq!(check_call(&driver("s->cb = 0; merge(s);"), "merge"), Ok(()));
    }

    /// Past the lift's limit, a function the cited one calls is compiled
    /// as an aborting stub with its own signature.
    #[test]
    fn past_the_limit_a_callee_is_an_aborting_stub() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(
            tmp.path().join("lib/a.c"),
            "struct big { int n; };\n\
             static int leaf(struct big *b) { return b->n; }\n\
             static int mid(struct big *b) { return leaf(b) + 1; }\n\
             int top(struct big *b)\n{\n\treturn mid(b);\n}\n",
        )
        .unwrap();
        let x = extract_within(
            tmp.path(),
            "lib/a.c",
            6,
            "struct big b = {0}; top(&b);",
            (2, 100),
        )
        .unwrap();
        assert_eq!(x.function, "top");
        assert!(
            x.source
                .contains("static int mid(struct big *b) { return leaf(b) + 1; }")
        );
        assert!(x.source.contains("static int leaf(struct big *b)\n{\n\tfprintf(stderr, \"LYRIK-UNEXTRACTED leaf\\n\");"), "{}", x.source);
        assert!(
            x.source.contains("struct big {\n\tchar lyrik_unused;\n};"),
            "{}",
            x.source
        );
        let all = extract_within(tmp.path(), "lib/a.c", 6, "", (3, 100)).unwrap();
        assert!(!all.source.contains(UNEXTRACTED));
    }

    /// The runner builds a CMake target or one with a Perl `Configure`,
    /// and nothing else.
    #[test]
    fn a_full_build_is_tried_for_cmake_or_a_perl_configure() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(builder(tmp.path()), None);
        std::fs::write(tmp.path().join("Configure"), "#!/bin/sh\n").unwrap();
        assert_eq!(builder(tmp.path()), None);
        std::fs::write(tmp.path().join("Configure"), "#! /usr/bin/env perl\n").unwrap();
        assert_eq!(builder(tmp.path()), Some(Builder::Configure));
        std::fs::write(tmp.path().join("CMakeLists.txt"), "").unwrap();
        assert_eq!(builder(tmp.path()), Some(Builder::Cmake));
    }

    /// A compile command's include directories are made absolute against
    /// the directory it ran in; its defines are kept as written.
    #[test]
    fn compile_flags_keep_includes_and_defines() {
        let line = "gcc  -I. -Iinclude -I../src/include -isystem /opt/x -fPIC -pthread \
                    -fsanitize=address -DL_ENDIAN -DOPENSSLDIR=\"\\\"/usr/local/ssl\\\"\" -D X=1 \
                    -std=c99 -MMD -MF a.d -c -o a.o ../src/a.c";
        let words: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        assert_eq!(
            flags_of(&words, "/workspace/b/out"),
            "-I/workspace/b/out/. -I/workspace/b/out/include -I/workspace/b/out/../src/include \
             -isystem /opt/x -DL_ENDIAN -DOPENSSLDIR=\"\\\"/usr/local/ssl\\\"\" -D X=1 -std=c99"
        );
    }

    /// A macro defined in both branches of an `#ifdef` on a name the
    /// target never defines is lifted from the `#else`; one whose name
    /// the target does define, from the `#ifdef`.
    #[test]
    fn a_macro_is_lifted_from_the_branch_whose_ifdef_holds() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(
            tmp.path().join("lib/conf.h"),
            "#ifndef CONF_H\n#define CONF_H\n#define HAVE_WIDE 1\n#endif\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("lib/p.c"),
            "#include \"conf.h\"\n\
             #ifdef HAVE_LONG_LONG_TYPE\n#  define mp_intmax_t LONG_LONG_TYPE\n#else\n#  define mp_intmax_t long\n#endif\n\
             #if defined(HAVE_WIDE)\n#define WIDTH 64\n#else\n#define WIDTH 32\n#endif\n\
             int f(void)\n{\n\tmp_intmax_t v = WIDTH;\n\treturn (int)v;\n}\n",
        )
        .unwrap();
        let x = extract(tmp.path(), "lib/p.c", 15, "f();").unwrap();
        assert!(
            x.source.contains("#  define mp_intmax_t long"),
            "{}",
            x.source
        );
        assert!(!x.source.contains("LONG_LONG_TYPE"));
        assert!(x.source.contains("#define WIDTH 64"));
        assert!(!x.source.contains("#define WIDTH 32"));
    }

    /// A preprocessor condition has a value only where every part of it
    /// is `defined`, a name, a number or logic.
    #[test]
    fn a_condition_is_valued_only_where_it_can_be() {
        let d: HashSet<String> = ["A".to_string(), "B".to_string()].into();
        assert_eq!(condition("defined(A)", &d), Some(true));
        assert_eq!(condition("defined C", &d), Some(false));
        assert_eq!(condition("defined(A) && !defined(C)", &d), Some(true));
        assert_eq!(condition("defined(C) || (B && !A)", &d), Some(false));
        assert_eq!(condition("0", &d), Some(false));
        assert_eq!(condition("A > 2", &d), None);
        assert_eq!(condition("defined(C) || A > 2", &d), None);
        assert_eq!(condition("defined(A) || A > 2", &d), None);
        assert_eq!(condition("__has_include(<x.h>)", &d), None);
    }

    /// Types picked through an `#if`/`#elif` chain on compilers the
    /// target never defines come from its last branch.
    #[test]
    fn a_type_is_lifted_from_the_branch_of_an_elif_chain_that_holds() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(
            tmp.path().join("lib/sys.h"),
            "#ifndef SYS_H\n#define SYS_H\n\
             #if defined(__DJGPP__) || defined(__GO32__)\n#  define OFF_T long long\n\
             #elif defined(_MSC_VER)\n#  define OFF_T __int64\n\
             #else\n#  define OFF_T long\n#endif\n\
             #ifdef _MSC_VER\ntypedef bool bit;\n#define BIT(x) bool x\n#else\ntypedef unsigned int bit;\n#define BIT(x) bit x:1\n#endif\n\
             #define SIZE 4 /* a comment that runs\n  past the line */\n#define NEXT 5\n\
             #endif\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("lib/p.c"),
            "#include \"sys.h\"\nstruct s { BIT(flag); OFF_T off; int a[SIZE + NEXT]; };\n\
             int f(struct s *x)\n{\n\treturn x->flag + (int)x->off + x->a[0];\n}\n",
        )
        .unwrap();
        let x = extract(tmp.path(), "lib/p.c", 5, "struct s v = {0}; f(&v);").unwrap();
        assert!(x.source.contains("#  define OFF_T long\n"), "{}", x.source);
        assert!(
            x.source.contains("typedef unsigned int bit;"),
            "{}",
            x.source
        );
        assert!(x.source.contains("#define BIT(x) bit x:1"));
        assert!(x.source.contains("#define SIZE 4\n"), "{}", x.source);
        assert!(x.source.contains("#define NEXT 5"));
        let bit = x.source.find("typedef unsigned int bit;").unwrap();
        let st = x.source.find("struct s {").unwrap();
        assert!(bit < st, "{}", x.source);
    }

    /// A report counts only where its kind shows the finding's class: a
    /// null-pointer access, which a zeroed argument gets anywhere, shows
    /// only a null dereference.
    #[test]
    fn a_report_counts_only_when_its_kind_fits_the_class() {
        let null = "crypto/x509/x509_vfy.c:1276:26: runtime error: member access within null pointer of type 'struct X509'\n    #0 0x1 in check_cert_crl crypto/x509/x509_vfy.c:1276\n    #1 0x2 in main lyrik-driver.c:12\n";
        let ex = || Executed::new("lifetime-review", "x", "crypto/x509/x509_vfy.c", 1317);
        let span = (1250, 1330);
        let uaf = vec![
            "dangling_reference".to_string(),
            "use_after_free".to_string(),
        ];
        let r = settle(ex(), null, null, "check_cert_crl", span, &uaf);
        assert!(!r.reproduced());
        assert_eq!(
            r.kind.as_deref(),
            Some("ubsan: member access within null pointer")
        );
        assert!(
            r.reason
                .unwrap()
                .contains("does not show a dangling_reference or use_after_free defect")
        );
        let nd = vec!["null_dereference".to_string()];
        assert!(settle(ex(), null, null, "check_cert_crl", span, &nd).reproduced());

        let cls = |c: &str| vec![c.to_string()];
        assert!(fits("heap-buffer-overflow", &cls("heap_overflow")));
        assert!(fits("heap-buffer-overflow", &cls("integer_overflow")));
        assert!(!fits("SEGV", &cls("heap_overflow")));
        assert!(!fits("SEGV", &cls("memory_safety")));
        assert!(fits("double-free", &cls("double_free")));
        assert!(fits("heap-use-after-free", &cls("double_free")));
        assert!(fits(
            "ubsan: signed integer overflow",
            &cls("integer_overflow")
        ));
        assert!(!fits(
            "ubsan: signed integer overflow",
            &cls("use_after_free")
        ));
        assert!(!fits(
            "ubsan: load of null pointer",
            &cls("integer_overflow")
        ));
    }

    /// A location in the full build's copy or the case directory is
    /// recorded as the target's path, never the sandbox's.
    #[test]
    fn a_location_is_recorded_as_the_target_s_path() {
        let ub = "/workspace/.lyrik/state/runs/r1/staging/cexec/build/src/crypto/x509/x509_vfy.c:1276:26: runtime error: index 5 out of bounds for type 'int [4]'\n    #0 0x1 in check_cert_crl /workspace/.lyrik/state/runs/r1/staging/cexec/build/src/crypto/x509/x509_vfy.c:1276\n    #1 0x2 in main /workspace/.lyrik/state/runs/r1/staging/cexec/case-005/lyrik-driver.c:12\n";
        let r = parse_report(ub).unwrap();
        assert_eq!(r.kind, "ubsan: index 5 out of bounds");
        assert_eq!(r.at, Some(("crypto/x509/x509_vfy.c".to_string(), 1276)));
        assert_eq!(r.frames[0].file, "crypto/x509/x509_vfy.c");
        assert_eq!(r.frames[1].file, "lyrik-driver.c");
        assert_eq!(
            judge_run(ub, "check_cert_crl", "crypto/x509/x509_vfy.c", (1250, 1330)),
            Ok((
                "ubsan: index 5 out of bounds".into(),
                "crypto/x509/x509_vfy.c:1276".into()
            ))
        );
    }

    /// On the full build a driver may call what the built libraries
    /// export and the public headers define, and hand the API its own
    /// callbacks; nothing else.
    #[test]
    fn on_the_full_build_a_driver_calls_only_the_public_api() {
        let api: HashSet<String> = [
            "d2i_X509",
            "X509_free",
            "sk_X509_new_null",
            "curl_multi_setopt",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let d = driver(
            "size_t n; const unsigned char *p = lyrik_input(0, &n);\n\
             X509 *x = d2i_X509(NULL, &p, n); X509_free(x); X509_free(x);",
        );
        assert_eq!(check_api(&d, "check_cert_crl", &api), Ok(()));
        // The extraction stays call-only.
        assert!(
            check_call(&d, "check_cert_crl")
                .unwrap_err()
                .contains("calls `d2i_X509`")
        );
        let bad = driver("X509 *x = X509_new_internal(); check_cert_crl(x);");
        assert!(
            check_api(&bad, "check_cert_crl", &api)
                .unwrap_err()
                .contains("`X509_new_internal`, which the build does not export")
        );
        let mut cb = driver("CURLM *m = 0; curl_multi_setopt(m, 1, sock_cb);");
        cb.callbacks = "static int sock_cb(void *e, int s)\n{\n\tcurl_multi_setopt(0, 2, 0);\n\treturn 0;\n}\n".into();
        assert_eq!(check_api(&cb, "mev_sh_entry_update", &api), Ok(()));
        assert!(
            check_call(&cb, "mev_sh_entry_update")
                .unwrap_err()
                .contains("callbacks")
        );
        cb.callbacks =
            "static int sock_cb(void *e, int s)\n{\n\tsystem(\"x\");\n\treturn 0;\n}\n".into();
        assert!(
            check_api(&cb, "mev_sh_entry_update", &api)
                .unwrap_err()
                .contains("`system`")
        );
        assert!(
            check_api(&driver("size_t n; lyrik_input(0, &n);"), "f", &api)
                .unwrap_err()
                .contains("calls neither")
        );
        assert!(driver_source(&cb).unwrap().contains("static int sock_cb"));
    }

    /// A double free's second call reports from where it frees again;
    /// the cited function's first free is in the `freed by` stack, and
    /// that lands too.
    #[test]
    fn a_double_free_lands_in_the_function_that_freed_first() {
        let df = "==9==ERROR: AddressSanitizer: attempting double-free on 0x6020 in thread T0:\n\
                  \x20   #0 0x1 in free asan_malloc_linux.cpp:52\n\
                  \x20   #1 0x2 in gsasl_finish xfinish.c:30\n\
                  \x20   #2 0x3 in Curl_auth_gsasl_cleanup lib/vauth/gsasl.c:124\n\
                  \x20   #3 0x4 in main lyrik-driver.c:9\n\n\
                  0x6020 is located 0 bytes inside of 16-byte region\n\
                  freed by thread T0 here:\n\
                  \x20   #0 0x1 in free asan_malloc_linux.cpp:52\n\
                  \x20   #1 0x5 in gsasl_finish xfinish.c:30\n\
                  \x20   #2 0x6 in Curl_auth_gsasl_start lib/vauth/gsasl.c:58\n\
                  \x20   #3 0x7 in main lyrik-driver.c:8\n\n\
                  previously allocated by thread T0 here:\n\
                  \x20   #0 0x1 in malloc asan_malloc_linux.cpp:69\n";
        let r = parse_report(df).unwrap();
        assert_eq!(r.kind, "double-free");
        assert_eq!(r.frames.len(), 4);
        assert_eq!(r.freed.len(), 4);
        assert!(lands_in(
            &r,
            "Curl_auth_gsasl_start",
            "lib/vauth/gsasl.c",
            (40, 70)
        ));
        assert!(!lands_in(&r, "malloc_only", "lib/vauth/gsasl.c", (1, 2)));
        assert_eq!(
            judge_run(df, "Curl_auth_gsasl_start", "lib/vauth/gsasl.c", (40, 70)),
            Ok((
                "double-free".into(),
                "lib/vauth/gsasl.c:58 (freed there)".into()
            ))
        );
    }

    /// The public headers' function-like macros and inline functions,
    /// read after the preprocessor so the functions a macro generates
    /// count, are part of the API a driver may call.
    #[test]
    fn public_headers_give_their_macros_and_inline_functions() {
        // `DEFINE_STACK_OF(OCSP_RESPONSE)`, after `cc -E`.
        let preprocessed = "static __attribute__((unused)) inline OPENSSL_STACK *\n\
             sk_OCSP_RESPONSE_new_null(void)\n{\n\treturn OPENSSL_sk_new_null();\n}\n\
             int not_inline(void);\nint also_not(void)\n{\n\treturn 0;\n}\n";
        let macros = "#define sk_X509_new_null() ((STACK_OF(X509) *)OPENSSL_sk_new_null())\n\
                      #define X509_VERSION 3\n#define __GNUC__ 12\n";
        let api = header_api(preprocessed, macros);
        assert!(api.contains("sk_OCSP_RESPONSE_new_null"), "{api:?}");
        assert!(api.contains("sk_X509_new_null"));
        assert!(!api.contains("X509_VERSION"));
        assert!(!api.contains("also_not"));
        assert!(!api.contains("not_inline"));
    }

    /// A CMake option that turns on the code a cited file is guarded by
    /// is passed to the full build.
    #[test]
    fn the_full_build_turns_on_the_cited_file_s_option() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("lib/vauth")).unwrap();
        std::fs::write(
            tmp.path().join("CMakeLists.txt"),
            "option(CURL_USE_GSASL \"Use libgsasl\" OFF)\noption(CURL_USE_LIBSSH \"x\" OFF)\n\
             option(BUILD_TESTING \"x\" ON)\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("lib/vauth/gsasl.c"),
            "#include \"x.h\"\n#ifdef USE_GSASL\nint f(void) { return 0; }\n#endif\n",
        )
        .unwrap();
        assert_eq!(
            guard_options(tmp.path(), &["lib/vauth/gsasl.c".to_string()]),
            vec!["CURL_USE_GSASL".to_string()]
        );
        assert!(guard_options(tmp.path(), &["lib/none.c".to_string()]).is_empty());
    }

    /// The libraries an extraction links are looked for in the image,
    /// by a command the sandbox runs, never on the host.
    #[test]
    fn extraction_libraries_are_looked_for_in_the_sandbox() {
        let l = sandbox_libraries(&["gsasl".to_string(), "bad;rm".to_string()]);
        assert!(l.starts_with("$(for l in gsasl;"), "{l}");
        assert!(!l.contains("bad"));
        assert_eq!(sandbox_libraries(&[]), "");
    }

    /// A lifetime site whose clearance did not check is a case with the
    /// review's driver for it, held to a use after free or double free;
    /// a reproduced one becomes a finding of the review.
    #[tokio::test]
    async fn a_failed_clearance_goes_to_execution_with_the_review_s_driver() {
        let tmp = tempfile::tempdir().unwrap();
        let run_dir = tmp.path().join(".lyrik/state/runs/r1");
        let ddir = run_dir.join("staging/lifetime-review/drivers");
        std::fs::create_dir_all(&ddir).unwrap();
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(tmp.path().join("lib/a.c"), SRC).unwrap();
        std::fs::write(
            ddir.join("driver-001.json"),
            serde_json::json!({"finding": "site::lib/a.c:21", "call": "merge(0, 0);"}).to_string(),
        )
        .unwrap();
        let cases = site_cases(
            &run_dir.join("staging"),
            &[("lib/a.c".to_string(), 21), ("lib/a.c".to_string(), 22)],
        );
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].stable_id, "site::lib/a.c:21");
        assert_eq!(cases[0].walk, "lifetime-review");
        assert_eq!(cases[0].classes, vec!["use_after_free", "double_free"]);
        assert!(cases[0].driver.is_some());
        assert!(cases[1].driver.is_none());

        let sandbox = wirken_agent::sandbox::SandboxConfig::default();
        let out = run(
            &sandbox,
            tmp.path(),
            &run_dir,
            &[],
            &[("lib/a.c".to_string(), 22)],
            None,
            0,
            None,
        )
        .await;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].stable_id, "site::lib/a.c:22");
        assert_eq!(
            out[0].reason.as_deref(),
            Some("the walk staged no driver for it")
        );

        let mut r = Executed::new("lifetime-review", "site::lib/a.c:21", "lib/a.c", 21);
        r.status = "reproduced".into();
        r.kind = Some("heap-use-after-free".into());
        r.location = Some("lib/a.c:21".into());
        r.function = Some("merge".into());
        stage_site_finding(tmp.path(), &run_dir, &mut r).unwrap();
        assert_eq!(r.stable_id, "use_after_free::lib/a.c:21");
        let staged: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                run_dir.join("staging/lifetime-review/findings/finding-executed-001.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(staged["stable_id"], "use_after_free::lib/a.c:21");
        assert_eq!(staged["framing"][0], "use_after_free");
        assert_eq!(
            staged["location"]["quote"],
            SRC.lines().nth(20).unwrap().trim()
        );
        // The aggregator stamps it with the record, as any finding.
        let mut f = staged.clone();
        stamp_executed(&mut f, &[r]);
        assert_eq!(f["evidence"], "observed");
    }

    /// A harness runs with ASan's full unwinder for its allocation and
    /// free stacks, and halts at the first report.
    #[test]
    fn a_harness_runs_with_whole_free_stacks() {
        let c = run_command("/workspace/x");
        assert!(c.contains("fast_unwind_on_malloc=0"), "{c}");
        assert!(c.contains("halt_on_error=1"));
        assert!(c.starts_with("cd /workspace/x && "));
    }

    /// A finding of a memory-safety class goes to the runner in a C file
    /// and in a file a C build compiles or generates code from; in any
    /// other file, or of another class, it does not.
    #[test]
    fn a_generator_file_finding_goes_to_the_runner() {
        let f = |file: &str, class: &str| serde_json::json!({"location": {"file": file, "line_start": 3}, "framing": [class]});
        assert!(is_built_memory_safety(&f("lib/a.c", "heap_overflow")));
        for file in [
            "crypto/aes/asm/aes-cfb-avx512.pl",
            "crypto/x86_64cpuid.S",
            "lib/a.s",
            "ssl/foo.c.in",
        ] {
            assert!(
                is_built_memory_safety(&f(file, "out_of_bounds_read")),
                "{file}"
            );
            assert!(
                !is_c_memory_safety(&f(file, "out_of_bounds_read")),
                "{file}"
            );
        }
        assert!(!is_built_memory_safety(&f(
            "tools/x.py",
            "out_of_bounds_read"
        )));
        assert!(!is_built_memory_safety(&f("a.pl", "injection")));
    }

    /// The build's own rules map the objects it made back to the file
    /// they came from: a Perl Configure's Makefile (a perlasm script to
    /// a `.s`, the `.s` to an object), and a CMake target's
    /// `build.make` (an assembly file compiled directly). Continuation
    /// lines, recipes and assignments are not rules.
    #[test]
    fn the_build_rules_map_objects_back_to_the_generator() {
        let makefile = "\
PERLASM_SCHEME=elf64\n\
CFLAGS := -g\n\
libcrypto.a: crypto/aes/libcrypto-lib-aes-cfb-avx512.o \\\n\
    crypto/aes/libcrypto-lib-aes_cfb.o\n\
\t$(AR) $(ARFLAGS) libcrypto.a crypto/aes/libcrypto-lib-aes-cfb-avx512.o\n\
crypto/aes/libcrypto-lib-aes-cfb-avx512.o: crypto/aes/aes-cfb-avx512.s\n\
\t$(CC) $(LIB_CFLAGS) -c -o $@ crypto/aes/aes-cfb-avx512.s\n\
crypto/aes/aes-cfb-avx512.s: ../src/crypto/aes/asm/aes-cfb-avx512.pl \n\
\tCC=\"$(CC)\" $(PERL) ../src/crypto/aes/asm/aes-cfb-avx512.pl \"$(PERLASM_SCHEME)\" $@\n\
crypto/aes/libcrypto-lib-aes_cfb.o: ../src/crypto/aes/aes_cfb.c\n\
\t$(CC) -c -o $@ ../src/crypto/aes/aes_cfb.c\n";
        let rules = make_rules(makefile);
        assert_eq!(
            generated_from(&rules, "crypto/aes/asm/aes-cfb-avx512.pl"),
            (
                vec!["crypto/aes/libcrypto-lib-aes-cfb-avx512.o".to_string()],
                vec!["crypto/aes/aes-cfb-avx512.s".to_string()]
            )
        );
        assert_eq!(
            generated_from(&rules, "crypto/aes/aes_cfb.c").0,
            vec!["crypto/aes/libcrypto-lib-aes_cfb.o".to_string()]
        );
        assert_eq!(
            generated_from(&rules, "crypto/aes/asm/other.pl"),
            (Vec::new(), Vec::new())
        );

        let cmake = "\
lib/CMakeFiles/z.dir/foo.S.o: lib/CMakeFiles/z.dir/flags.make\n\
lib/CMakeFiles/z.dir/foo.S.o: /workspace/x/build/src/lib/foo.S\n\
lib/CMakeFiles/z.dir/foo.S.o: lib/CMakeFiles/z.dir/compiler_depend.ts\n\
\tcd /workspace/x/build/out/lib && cc -o CMakeFiles/z.dir/foo.S.o -c /workspace/x/build/src/lib/foo.S\n";
        assert_eq!(
            generated_from(&make_rules(cmake), "lib/foo.S").0,
            vec!["lib/CMakeFiles/z.dir/foo.S.o".to_string()]
        );
    }

    /// A SEGV in assembly: the frame names its function and module and no
    /// line, and is kept; the fault's address and access are read. On the
    /// guard page after an input it is a read past that input's end, and
    /// lands when the function is one the cited file's objects define.
    #[test]
    fn a_fault_on_a_guard_page_in_generated_code_is_an_out_of_bounds_access() {
        const SEGV: &str = "lyrik-guard 0 0x7f2a10a40000 0x7f2a10a41000\n\
==9==ERROR: AddressSanitizer: SEGV on unknown address 0x7f2a10a40002 (pc 0x55d1 bp 0x7ffd sp 0x7ffc T0)\n\
==9==The signal is caused by a READ memory access.\n\
    #0 0x55d1 in ossl_aes_cfb128_vaes_enc (/workspace/r/cexec/case-000/harness+0x2d4a1)\n\
    #1 0x55d2 in aes_cfb128_cipher /workspace/r/cexec/build-asm/src/providers/implementations/ciphers/cipher_aes_hw.c:120:5\n\
    #2 0x55d3 in main lyrik-driver.c:9\n\
lyrik-exit=1\n";
        let r = parse_report(SEGV).unwrap();
        assert_eq!(r.kind, "SEGV");
        assert_eq!(r.address, Some(0x7f2a10a40002));
        assert_eq!(r.access.as_deref(), Some("READ"));
        assert_eq!(r.frames[0].function, "ossl_aes_cfb128_vaes_enc");
        assert_eq!(r.frames[0].file, "");
        assert_eq!(
            r.frames[1].file,
            "providers/implementations/ciphers/cipher_aes_hw.c"
        );
        assert_eq!(guard_pages(SEGV), vec![(0, 0x7f2a10a40000, 0x7f2a10a41000)]);

        let made = Generated {
            objects: vec!["crypto/aes/libcrypto-lib-aes-cfb-avx512.o".into()],
            sources: vec!["crypto/aes/aes-cfb-avx512.s".into()],
            symbols: ["ossl_aes_cfb128_vaes_enc", "ossl_aes_cfb128_vaes_dec"]
                .into_iter()
                .map(String::from)
                .collect(),
            remake: Vec::new(),
        };
        let (kind, location, function) = judge_generated(SEGV, &made).unwrap();
        assert_eq!(kind, "SEGV on the guard page after input 0 (READ)");
        assert_eq!(location, "ossl_aes_cfb128_vaes_enc");
        assert_eq!(function, "ossl_aes_cfb128_vaes_enc");
        let read = vec!["out_of_bounds_read".to_string()];
        assert!(fits(&kind, &read));

        // The same fault off any guard page shows a null dereference only.
        let off = SEGV.replace("0x7f2a10a40002", "0x000000000010");
        let (kind, _, _) = judge_generated(&off, &made).unwrap();
        assert_eq!(kind, "SEGV");
        assert!(!fits(&kind, &read));

        // A report in code the file did not generate does not land.
        let elsewhere = Generated {
            symbols: ["ossl_aes_gcm_enc"].into_iter().map(String::from).collect(),
            ..made.clone()
        };
        assert!(
            judge_generated(SEGV, &elsewhere)
                .unwrap_err()
                .contains("not in code the build generated")
        );
        // A frame on a line of the generated source lands too.
        let lined = SEGV.replace(
            "(/workspace/r/cexec/case-000/harness+0x2d4a1)",
            "/workspace/r/cexec/build-asm/out/crypto/aes/aes-cfb-avx512.s:512",
        );
        let by_line = Generated {
            symbols: HashSet::new(),
            ..made.clone()
        };
        assert_eq!(
            judge_generated(&lined, &by_line).unwrap().1,
            "crypto/aes/aes-cfb-avx512.s:512"
        );

        // Two runs that agree reproduce it; a replay that faults
        // elsewhere does not.
        let ex = Executed::new(
            "fuzz-walk",
            "oob::a.pl:503",
            "crypto/aes/asm/aes-cfb-avx512.pl",
            503,
        );
        let settled = settle_generated(ex.clone(), SEGV, SEGV, &made, &read);
        assert!(settled.reproduced(), "{settled:?}");
        assert_eq!(settled.replay.as_deref(), Some("agreed"));
        let disagreed = settle_generated(ex, SEGV, &off, &made, &read);
        assert!(!disagreed.reproduced());
        assert!(disagreed.reason.unwrap().contains("the replay disagreed"));
    }

    /// A name the build's headers define is given its header, whether
    /// the driver listed it or not: OpenSSL's `ossl_ssize_t` is defined
    /// in `openssl/e_os2.h`, a function in the header that declares it.
    /// A header under `internal` is taken only when no other has it.
    #[test]
    fn the_runner_includes_the_build_header_that_defines_a_name_the_driver_uses() {
        let tmp = tempfile::tempdir().unwrap();
        let build = Build {
            dir: PathBuf::from("b"),
            builder: Builder::Configure,
            api: HashSet::new(),
            options: Vec::new(),
        };
        let inc = tmp.path().join("b/src/include");
        std::fs::create_dir_all(inc.join("openssl")).unwrap();
        std::fs::create_dir_all(inc.join("internal")).unwrap();
        std::fs::write(
            inc.join("openssl/e_os2.h"),
            "# ifndef ossl_ssize_t\n#  define ossl_ssize_t ssize_t\n# endif\n",
        )
        .unwrap();
        std::fs::write(
            inc.join("openssl/evp.h"),
            "/* EVP_EncryptUpdate( in a comment */\n\
             int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out,\n\
             int *outl, const unsigned char *in, int inl);\n\
             typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;\n",
        )
        .unwrap();
        std::fs::write(
            inc.join("internal/numbers.h"),
            "# define ossl_ssize_t long\nstruct ossl_thing { int a; };\n",
        )
        .unwrap();
        let driver = Driver {
            finding: "f".into(),
            call: "EVP_CIPHER_CTX *c = 0; ossl_ssize_t num = 200; struct ossl_thing t; \
                   EVP_EncryptUpdate(c, 0, 0, 0, (int)num); \"ossl_missing(\";"
                .into(),
            inputs: Vec::new(),
            callbacks: String::new(),
            includes: Vec::new(),
        };
        assert_eq!(
            headers_for_driver(tmp.path(), &build, &driver),
            vec![
                "openssl/evp.h".to_string(),
                "openssl/e_os2.h".to_string(),
                "internal/numbers.h".to_string()
            ]
        );
    }

    /// A driver may include a standard C header and a header of the
    /// build's include directories, by a plain relative path; nothing else.
    #[test]
    fn a_driver_includes_standard_headers_and_the_build_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let build = Build {
            dir: PathBuf::from("b"),
            builder: Builder::Configure,
            api: HashSet::new(),
            options: Vec::new(),
        };
        std::fs::create_dir_all(tmp.path().join("b/src/include/openssl")).unwrap();
        std::fs::write(tmp.path().join("b/src/include/openssl/evp.h"), "").unwrap();
        std::fs::write(tmp.path().join("b/src/secret.h"), "").unwrap();
        for ok in ["string.h", "stdint.h", "openssl/evp.h"] {
            assert!(header_of_build(tmp.path(), &build, ok), "{ok}");
        }
        for bad in [
            "openssl/none.h",
            "../secret.h",
            "/etc/passwd",
            "sys/mman.h",
            "",
        ] {
            assert!(!header_of_build(tmp.path(), &build, bad), "{bad}");
        }
    }

    /// A full-build harness leaves a rerun script for the fix step: from a
    /// copy's root it builds the harness against the copy's own cited file
    /// (C) or remakes the generated objects from the copy's generator with
    /// the build's own commands, prints the reach value only once the
    /// harness is built, and runs it under the sanitizers.
    #[test]
    fn a_full_build_harness_leaves_a_rerun_script_for_the_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let build = Build {
            dir: PathBuf::from(".lyrik/state/runs/r/staging/cexec/build"),
            builder: Builder::Configure,
            api: HashSet::new(),
            options: Vec::new(),
        };
        let dir = PathBuf::from(".lyrik/state/runs/r/staging/cexec/case-000");
        std::fs::create_dir_all(tmp.path().join(&dir)).unwrap();
        let cmd = write_c_rerun(
            tmp.path(),
            &dir,
            &build,
            "double_free::lib/vauth/gsasl.c:58",
            "lib/vauth/gsasl.c",
            "-I/x",
            "-lz",
        )
        .unwrap();
        assert_eq!(cmd, format!("sh {}/rerun.sh", dir.display()));
        let script = std::fs::read_to_string(tmp.path().join(&dir).join(RERUN_FILE)).unwrap();
        assert!(script.contains(
            "s|^#include \"/workspace/.lyrik/state/runs/r/staging/cexec/build/src/lib/vauth/gsasl.c\"|\
             #include \"'\"$copy\"'/lib/vauth/gsasl.c\"|"
        ), "{script}");
        let built = script.find("-o \"$t/harness\"").unwrap();
        let run = script.find("./harness").unwrap();
        assert!(built < run, "{script}");
        assert!(
            !script.contains("echo \"$LYRIK_REACHED\""),
            "the harness prints it, not the script"
        );
        assert!(
            script.contains("t=/workspace/.lyrik/state/runs/r/staging/cexec/case-000/run-"),
            "{script}"
        );
        assert!(
            !script.contains("mktemp"),
            "the sandbox's /tmp runs no program"
        );
        assert!(
            script.contains("exit 2"),
            "a failed build prints no reach value"
        );
        assert!(script.contains("halt_on_error=1"));

        let made = Generated {
            objects: vec!["crypto/aes/libcrypto-lib-aes-cfb-avx512.o".into()],
            sources: vec!["crypto/aes/aes-cfb-avx512.s".into()],
            symbols: HashSet::new(),
            remake: vec![
                "CC=\"gcc\" /usr/bin/perl ../src/crypto/aes/asm/aes-cfb-avx512.pl \"elf\" crypto/aes/aes-cfb-avx512.s".into(),
                "gcc -c -o crypto/aes/libcrypto-lib-aes-cfb-avx512.o crypto/aes/aes-cfb-avx512.s".into(),
            ],
        };
        let cmd = write_generated_rerun(
            tmp.path(),
            &dir,
            &build,
            &made,
            "oob::crypto/aes/asm/aes-cfb-avx512.pl:503",
            "crypto/aes/asm/aes-cfb-avx512.pl",
            "-I/x",
            "-lz",
        )
        .unwrap();
        assert!(cmd.ends_with("rerun.sh"));
        let script = std::fs::read_to_string(tmp.path().join(&dir).join(RERUN_FILE)).unwrap();
        assert!(
            script.contains("/usr/bin/perl \"$copy/crypto/aes/asm/aes-cfb-avx512.pl\""),
            "{script}"
        );
        assert!(!script.contains("../src/crypto/aes/asm"), "{script}");
        assert!(script.contains(
            "/workspace/.lyrik/state/runs/r/staging/cexec/build/out/crypto/aes/libcrypto-lib-aes-cfb-avx512.o"
        ), "{script}");
        let none = Generated {
            remake: Vec::new(),
            ..made
        };
        assert!(
            write_generated_rerun(tmp.path(), &dir, &build, &none, "x", "a.pl", "", "").is_none()
        );
    }

    /// The guarded driver places each input so that its last byte sits
    /// against an unmapped page, and says where the page is. Built and
    /// run where a C compiler is: a read one byte past the input faults
    /// on that page, and a read of its last byte does not.
    #[test]
    fn a_guarded_input_ends_against_an_unmapped_page() {
        let driver = |call: &str| Driver {
            finding: "f".into(),
            call: call.into(),
            inputs: vec!["010203".into()],
            callbacks: String::new(),
            includes: Vec::new(),
        };
        let src = guarded_driver_source(&driver("")).unwrap();
        assert!(
            src.contains("mprotect(") && src.contains("lyrik-guard %d %p %p"),
            "{src}"
        );
        assert!(!driver_source(&driver("")).unwrap().contains("mmap("));

        if std::process::Command::new("cc")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: no C compiler on this host");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let run = |call: &str| {
            let c = dir.path().join("h.c");
            std::fs::write(&c, guarded_driver_source(&driver(call)).unwrap()).unwrap();
            let bin = dir.path().join("h");
            let built = std::process::Command::new("cc")
                .arg("-o")
                .arg(&bin)
                .arg(&c)
                .output()
                .unwrap();
            assert!(
                built.status.success(),
                "{}",
                String::from_utf8_lossy(&built.stderr)
            );
            std::process::Command::new(&bin).output().unwrap()
        };
        let read = "size_t n; const unsigned char *p = lyrik_input(0, &n); \
                    volatile unsigned char x = p[n - 1 + OFF]; (void)x;";
        let inside = run(&read.replace("OFF", "0"));
        assert!(inside.status.success(), "{inside:?}");
        assert_eq!(
            guard_pages(&String::from_utf8_lossy(&inside.stderr)).len(),
            1
        );
        let past = run(&read.replace("OFF", "1"));
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(past.status.signal(), Some(11), "{past:?}");
        }
        #[cfg(not(unix))]
        assert!(!past.status.success());
    }
}
