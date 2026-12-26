//! `wirken sessions calls`: what an agent was told, what it proposed and
//! what became of each call, read from the rows of its sessions.

use anyhow::{Context, Result};
use wirken_audit::{GrantKind, SessionEvent, SessionId, SessionLog as _, SqliteSessionLog};

/// The characters of a line printed unless `--full` asks for all.
const SHORT: usize = 160;

/// One tool call and what the rows say became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    id: String,
    tool: String,
    arguments: String,
    refused: bool,
    outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Call(Call),
    Said(String),
}

/// A message and everything that followed it, up to the next one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Turn {
    message: String,
    steps: Vec<Step>,
}

/// The call of `turn` a row is about: the one with its id and no result
/// yet or, for a row from before rows carried the id, with its tool.
fn open_call<'a>(turn: &'a mut Turn, id: Option<&str>, tool: &str) -> Option<&'a mut Call> {
    turn.steps.iter_mut().find_map(|step| match step {
        Step::Call(call)
            if call.outcome.is_none()
                && id.map_or(!call.refused && call.tool == tool, |id| call.id == id) =>
        {
            Some(call)
        }
        _ => None,
    })
}

fn turns<'a>(events: impl IntoIterator<Item = &'a SessionEvent>) -> Vec<Turn> {
    let mut turns: Vec<Turn> = Vec::new();
    for event in events {
        if let SessionEvent::UserMessage { content, .. } = event {
            turns.push(Turn {
                message: content.clone(),
                steps: Vec::new(),
            });
            continue;
        }
        let Some(turn) = turns.last_mut() else {
            continue;
        };
        match event {
            SessionEvent::AssistantToolCalls { calls, text, .. } => {
                if let Some(text) = text.as_ref().filter(|t| !t.trim().is_empty()) {
                    turn.steps.push(Step::Said(text.clone()));
                }
                turn.steps.extend(calls.iter().map(|c| {
                    Step::Call(Call {
                        id: c.id.clone(),
                        tool: c.name.clone(),
                        arguments: c.arguments.clone(),
                        refused: false,
                        outcome: None,
                    })
                }));
            }
            SessionEvent::AssistantMessage { content, .. } => {
                turn.steps.push(Step::Said(content.clone()));
            }
            SessionEvent::PermissionDenied { tool, call_id, .. } => {
                if let Some(call) = open_call(turn, call_id.as_deref(), tool) {
                    call.refused = true;
                }
            }
            SessionEvent::SkillPermissionDenied {
                requested, call_id, ..
            } => {
                if let Some(call) = open_call(turn, call_id.as_deref(), requested) {
                    call.refused = true;
                }
            }
            SessionEvent::ToolResult {
                call_id,
                tool_name,
                output,
                success,
                allowed_by,
                ..
            } => {
                if let Some(call) = open_call(turn, Some(call_id), tool_name) {
                    call.outcome = Some(if call.refused {
                        format!("refused: {output}")
                    } else if !success {
                        format!("failed: {output}")
                    } else {
                        match allowed_by.as_ref().map(|a| a.kind) {
                            None => "ran",
                            Some(GrantKind::Tier1) => "ran, no approval needed",
                            Some(GrantKind::Stored) => "ran, on a stored approval",
                            Some(GrantKind::Session) => "ran, allowed for the session",
                            Some(GrantKind::OneShot) => "ran, approved this once",
                        }
                        .to_string()
                    });
                }
            }
            _ => {}
        }
    }
    turns
}

/// `text` on one line, with nothing a terminal would act on, cut to
/// [`SHORT`] unless `full`.
fn line(text: &str, full: bool) -> String {
    let clean = wirken_agent::ansi::strip_control_sequences(text);
    let one = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if full || one.chars().count() <= SHORT {
        return one;
    }
    let cut: String = one.chars().take(SHORT).collect();
    format!("{}...", cut.trim_end())
}

/// The turns that answer the `nth` arrival of one message, by session.
struct Group<'a> {
    message: &'a str,
    nth: usize,
    answers: Vec<(&'a str, &'a Turn)>,
}

/// The sessions' turns, a message all of them got printed once.
fn render(sessions: &[(String, Vec<Turn>)], full: bool) -> String {
    // The nth time a session got a message goes with the nth time another did.
    let mut groups: Vec<Group> = Vec::new();
    for (name, turns) in sessions {
        for (i, turn) in turns.iter().enumerate() {
            let nth = turns[..i]
                .iter()
                .filter(|t| t.message == turn.message)
                .count();
            let at = groups
                .iter()
                .position(|g| g.message == turn.message && g.nth == nth);
            match at {
                Some(at) => groups[at].answers.push((name, turn)),
                None => groups.push(Group {
                    message: &turn.message,
                    nth,
                    answers: vec![(name, turn)],
                }),
            }
        }
    }
    let mut out = String::new();
    for Group {
        message, answers, ..
    } in groups
    {
        out.push_str(&format!("\n> {}\n", line(message, full)));
        for (name, turn) in answers {
            out.push_str(&format!("\n  {name}\n"));
            for step in &turn.steps {
                match step {
                    Step::Said(text) => out.push_str(&format!("    said  {}\n", line(text, full))),
                    Step::Call(call) => out.push_str(&format!(
                        "    call  {} {}\n          {}\n",
                        line(&call.tool, full),
                        line(&call.arguments, full),
                        line(
                            call.outcome.as_deref().unwrap_or("no result on record"),
                            full
                        )
                    )),
                }
            }
        }
    }
    out
}

pub fn show(ids: &[String], full: bool) -> Result<()> {
    let cfg = super::config();
    let log = SqliteSessionLog::open(&cfg.audit_db_path()).context("Failed to open session log")?;
    let mut sessions = Vec::new();
    for id in ids {
        // `wirken ask` keeps an agent's session under the agent's name.
        let mut rows = log
            .get_since(&log.handle_for(SessionId::new(id.clone())), 0)
            .context("session log query failed")?;
        if rows.is_empty() {
            let composite = super::session::composite_session_id(&cfg, id);
            rows = log
                .get_since(&log.handle_for(SessionId::new(composite)), 0)
                .context("session log query failed")?;
        }
        if rows.is_empty() {
            eprintln!("  No events for session '{id}'.");
            std::process::exit(4);
        }
        sessions.push((id.clone(), turns(rows.iter().map(|r| &r.event))));
    }
    println!("{}", render(&sessions, full).trim_start_matches('\n'));
    Ok(())
}
