//! Streaming LLM completions via Server-Sent Events (SSE).

use futures_util::StreamExt;

use crate::conversation::{Message, Role, ToolCallRequest};
use crate::error::AgentError;
use crate::llm::{LlmClient, LlmResponse, Usage};
use crate::tool::ToolDef;

/// Cap on the SSE accumulation buffer per response. A hostile or
/// buggy LLM endpoint that sends bytes without `\n\n` separators
/// would otherwise grow the buffer without bound until OOM. Real
/// SSE events from OpenAI / Anthropic are < 1 KB each; 1 MB is two
/// orders of magnitude over any legitimate single event but small
/// enough to surface a runaway stream as an error rather than a
/// crash.
const MAX_SSE_BUFFER_BYTES: usize = 1024 * 1024;

/// Extract the value of an SSE field line, e.g. `sse_field(line, "data")`
/// against `data: {...}` or `data:{...}`.
///
/// The space after the colon is optional. Per the SSE spec the value is
/// everything after the colon with a single leading space removed if one
/// is present, so a server is free to omit it. Matching on `"data: "`
/// with the space baked in drops every frame from such a server, and
/// because each unmatched line is skipped rather than raised, the
/// failure surfaces as a completion that streams no text, reports no
/// usage and never sees `[DONE]`, not as an error.
pub(crate) fn sse_field<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(field)?.strip_prefix(':')?;
    Some(rest.strip_prefix(' ').unwrap_or(rest))
}

/// Events emitted during a streaming completion.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// A chunk of text from the assistant.
    TextDelta(String),
    /// The model began to think before answering. Sent once, at the
    /// first piece of its reasoning, and with none of it: the reasoning
    /// is the model's own and is not shown, only that it is under way,
    /// so a screen waiting on a long think can say so.
    Thinking,
    /// The complete response, matching non-streaming behavior.
    Done(LlmResponse),
    /// An error during streaming.
    Error(String),
    /// A tool call the model asked for, sent by the streaming turn once
    /// the `AssistantToolCalls` row recording it is on the chain. The
    /// arguments are the ones that row records.
    ToolCall {
        id: String,
        name: String,
        arguments: String,
    },
    /// A tool call finished, sent once its `ToolResult` row is on the
    /// chain. The output is the one that row records.
    ToolResult {
        id: String,
        name: String,
        success: bool,
        output: String,
    },
}

impl LlmClient {
    /// Stream a completion request, sending events to the provided channel.
    /// Falls back to non-streaming for providers that don't support it yet.
    pub async fn complete_stream(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        api_key: Option<&str>,
        tx: tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<(LlmResponse, Option<Usage>), AgentError> {
        self.refuse_leaked_request(messages, tools)?;
        self.set_stop_reason(None);
        if self.config().auth.is_plan() {
            return self.complete_plan(messages, tools, Some(&tx)).await;
        }
        // No request goes out without the key its provider needs.
        if let Some(refusal) = self.config().missing_key(api_key) {
            return Err(AgentError::Llm(refusal));
        }
        match self.config().provider.as_str() {
            // Ollama streams on its own `/api/chat`, which honors the
            // context window asked for; its OpenAI bridge drops it and
            // serves 4096 tokens whatever the model takes.
            "ollama" => self.stream_ollama(messages, tools, &tx).await,
            "openai" | "custom" | "infomaniak" | "hetzner" => {
                self.stream_openai(messages, tools, api_key, &tx).await
            }
            "anthropic" => self.stream_anthropic(messages, tools, api_key, &tx).await,
            _ => {
                // Fall back to non-streaming. Plumbs the underlying
                // `complete` usage through unchanged so providers
                // without their own streaming path (tinfoil,
                // privatemode, gemini, bedrock) still produce
                // accurate cost rows on the audit chain.
                let (response, usage) = self.complete(messages, tools, api_key).await?;
                if let LlmResponse::Text(ref text) = response {
                    let _ = tx.send(StreamEvent::TextDelta(text.clone())).await;
                }
                let _ = tx.send(StreamEvent::Done(response.clone())).await;
                Ok((response, usage))
            }
        }
    }

    /// Ollama's native `/api/chat`, streamed: one JSON object per line,
    /// each with a piece of the message, the last with `done` and the
    /// counts. The request is the one [`LlmClient::complete`] sends
    /// ollama, `options.num_ctx` included, so a streamed turn gets the
    /// declared context window. The pieces are put back into one reply
    /// and read by the same parser as the non-streamed one.
    async fn stream_ollama(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        tx: &tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<(LlmResponse, Option<Usage>), AgentError> {
        let url = crate::llm::ollama_chat_url(&self.config().base_url);
        let messages_json: Vec<serde_json::Value> =
            messages.iter().map(super::llm::message_to_json).collect();
        let mut body = crate::llm::build_ollama_request_body(self.config(), messages_json, tools);
        body["stream"] = serde_json::Value::Bool(true);

        let response = self
            .http_client()
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::Http(e.to_string()))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AgentError::Llm(format!("HTTP {status}: {body}")));
        }

        let mut stream = response.bytes_stream();
        let mut buffer: Vec<u8> = Vec::new();
        let mut content = String::new();
        let mut thinking = String::new();
        let mut tool_calls: Vec<serde_json::Value> = Vec::new();
        let mut last = serde_json::Value::Null;
        // `done: true` on the last object is the provider's word that the
        // reply is finished.
        let mut finished = false;
        let mut closed = false;
        'stream: while !closed {
            match stream.next().await {
                Some(chunk) => {
                    let bytes = chunk.map_err(|e| AgentError::Http(format!("stream read: {e}")))?;
                    buffer.extend_from_slice(&bytes);
                }
                // A last line may come without its line end.
                None => {
                    closed = true;
                    buffer.push(b'\n');
                }
            }
            if buffer.len() > MAX_SSE_BUFFER_BYTES {
                return Err(AgentError::Http(format!(
                    "ollama stream exceeded {MAX_SSE_BUFFER_BYTES} bytes without a line end; \
                     refusing to grow further (hostile or buggy upstream?)"
                )));
            }
            while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buffer.drain(..=end).collect();
                let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&line) else {
                    continue;
                };
                if let Some(error) = parsed.get("error").and_then(|e| e.as_str()) {
                    return Err(AgentError::Llm(format!("ollama: {error}")));
                }
                if let Some(message) = parsed.get("message") {
                    if let Some(piece) = message.get("content").and_then(|c| c.as_str())
                        && !piece.is_empty()
                    {
                        content.push_str(piece);
                        let _ = tx.send(StreamEvent::TextDelta(piece.to_string())).await;
                    }
                    if let Some(piece) = message.get("thinking").and_then(|t| t.as_str())
                        && !piece.is_empty()
                    {
                        if thinking.is_empty() {
                            let _ = tx.send(StreamEvent::Thinking).await;
                        }
                        thinking.push_str(piece);
                    }
                    if let Some(calls) = message.get("tool_calls").and_then(|t| t.as_array()) {
                        tool_calls.extend(calls.iter().cloned());
                    }
                }
                finished = parsed.get("done").and_then(|d| d.as_bool()) == Some(true);
                last = parsed;
                if finished {
                    break 'stream;
                }
            }
        }

        // The reply as the non-streamed endpoint returns it.
        let mut message = serde_json::json!({ "role": "assistant", "content": content });
        if !thinking.is_empty() {
            message["thinking"] = serde_json::Value::String(thinking);
        }
        if !tool_calls.is_empty() {
            message["tool_calls"] = serde_json::Value::Array(tool_calls);
        }
        let mut whole = serde_json::json!({ "message": message });
        for key in ["done_reason", "prompt_eval_count", "eval_count"] {
            if let Some(value) = last.get(key) {
                whole[key] = value.clone();
            }
        }
        self.set_stop_reason(crate::llm::stop_reason_raw_in(&whole));
        if !finished {
            self.set_incomplete();
        }
        let (response, usage) = crate::llm::parse_ollama_response(&whole)?;
        let _ = tx.send(StreamEvent::Done(response.clone())).await;
        Ok((response, usage))
    }

    async fn stream_openai(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        api_key: Option<&str>,
        tx: &tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<(LlmResponse, Option<Usage>), AgentError> {
        let url = format!("{}/chat/completions", self.config().base_url);

        let messages_json: Vec<serde_json::Value> =
            messages.iter().map(super::llm::message_to_json).collect();

        // `stream_options.include_usage: true` is the OpenAI opt-in
        // that makes the server emit a final usage chunk before
        // `[DONE]`. Recent ollama versions honor this on their
        // `/v1/chat/completions` surface; older ollama and some
        // custom endpoints ignore it, in which case the parse below
        // sees no `usage` block and the call returns `None` so the
        // runtime records cost as `None` rather than `Some(0)`.
        let mut body = serde_json::json!({
            "model": self.config().model,
            "messages": messages_json,
            "max_tokens": self.config().max_tokens,
            "temperature": self.config().temperature,
            "stream": true,
            "stream_options": { "include_usage": true },
        });

        if !tools.is_empty() {
            let tools_json = super::llm::tools_to_json(tools);
            body["tools"] = serde_json::Value::Array(tools_json);
        }

        let mut request = self
            .http_client()
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&body);

        if let Some(key) = api_key {
            request = request.header("Authorization", format!("Bearer {key}"));
        }

        let response = request
            .send()
            .await
            .map_err(|e| AgentError::Http(e.to_string()))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AgentError::Llm(format!("HTTP {status}: {body}")));
        }

        let mut stream = response.bytes_stream();
        let mut buffer = String::new();
        let mut full_text = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: Vec<PartialToolCall> = Vec::new();
        // The provider's tool-call index to its place in `tool_calls`.
        let mut call_slots: std::collections::HashMap<u64, usize> =
            std::collections::HashMap::new();
        // `usage` stays `None` until the final pre-`[DONE]` chunk
        // emits a `usage` block. When the server doesn't honor
        // `stream_options.include_usage`, this remains `None` and
        // the runtime records cost as `None` rather than `Some(0)`.
        let mut usage: Option<Usage> = None;

        // A `finish_reason` or `[DONE]` is the provider's word that the
        // reply is finished. Either will do: compatible servers do not
        // all send both.
        let mut finished = false;
        let mut closed = false;
        'stream: while !closed {
            match stream.next().await {
                Some(chunk) => {
                    let bytes = chunk.map_err(|e| AgentError::Http(format!("stream read: {e}")))?;
                    buffer.push_str(&String::from_utf8_lossy(&bytes));
                }
                // A last event may come without its blank line.
                None => {
                    closed = true;
                    buffer.push_str("\n\n");
                }
            }
            if buffer.len() > MAX_SSE_BUFFER_BYTES {
                return Err(AgentError::Http(format!(
                    "SSE accumulation exceeded {} bytes without an event boundary; \
                     refusing to grow further (hostile or buggy upstream?)",
                    MAX_SSE_BUFFER_BYTES
                )));
            }

            // Process complete SSE lines
            while let Some((block, rest)) = buffer.split_once("\n\n") {
                let event_block = block.to_string();
                buffer = rest.to_string();

                for line in event_block.lines() {
                    if let Some(data) = sse_field(line, "data") {
                        if data == "[DONE]" {
                            finished = true;
                            break 'stream;
                        }

                        let parsed: serde_json::Value = match serde_json::from_str(data) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };

                        // OpenAI's final-chunk shape under
                        // `include_usage: true` carries an empty
                        // `choices` array and a top-level `usage`
                        // block. The shared OpenAI extractor returns
                        // `Some(Usage)` when the block is present.
                        if let Some(parsed_usage) = super::llm::extract_openai_usage(&parsed) {
                            usage = Some(parsed_usage);
                        }
                        if let Some(raw) = crate::llm::stop_reason_raw_in(&parsed) {
                            self.set_stop_reason(Some(raw));
                            finished = true;
                        }

                        if let Some(delta) = parsed
                            .get("choices")
                            .and_then(|c| c.as_array())
                            .and_then(|a| a.first())
                            .and_then(|c| c.get("delta"))
                        {
                            if let Some(thought) = crate::llm::message_reasoning(delta) {
                                if reasoning.is_empty() && !thought.is_empty() {
                                    let _ = tx.send(StreamEvent::Thinking).await;
                                }
                                reasoning.push_str(&thought);
                            }
                            if let Some(content) = delta.get("content").and_then(|c| c.as_str())
                                && !content.is_empty()
                            {
                                full_text.push_str(content);
                                let _ = tx.send(StreamEvent::TextDelta(content.to_string())).await;
                            }

                            if let Some(tc_array) =
                                delta.get("tool_calls").and_then(|t| t.as_array())
                            {
                                for tc in tc_array {
                                    // The provider's index picks out a call;
                                    // it is not a size. Each distinct index is
                                    // one call, in the order it first appears.
                                    let said =
                                        tc.get("index").and_then(|i| i.as_u64()).unwrap_or(0);
                                    let index = match call_slots.get(&said) {
                                        Some(i) => *i,
                                        None => {
                                            tool_calls.push(PartialToolCall::default());
                                            call_slots.insert(said, tool_calls.len() - 1);
                                            tool_calls.len() - 1
                                        }
                                    };

                                    if let Some(id) = tc.get("id").and_then(|i| i.as_str()) {
                                        tool_calls[index].id = id.to_string();
                                    }
                                    if let Some(func) = tc.get("function") {
                                        if let Some(name) =
                                            func.get("name").and_then(|n| n.as_str())
                                        {
                                            tool_calls[index].name = name.to_string();
                                        }
                                        if let Some(args) =
                                            func.get("arguments").and_then(|a| a.as_str())
                                        {
                                            tool_calls[index].arguments.push_str(args);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !finished {
            self.set_incomplete();
        }
        let response = if !tool_calls.is_empty() {
            let calls: Vec<ToolCallRequest> = tool_calls
                .into_iter()
                .filter(|tc| !tc.name.is_empty())
                .map(|tc| ToolCallRequest {
                    id: tc.id,
                    name: tc.name,
                    arguments: tc.arguments,
                })
                .collect();
            LlmResponse::ToolCalls {
                calls,
                // Deltas already streamed to the caller; the same
                // text is kept here so the row and the gate see it.
                text: Some(full_text.clone()).filter(|t| !t.is_empty()),
                reasoning: Some(reasoning).filter(|t| !t.is_empty()),
            }
        } else if !full_text.is_empty() {
            LlmResponse::Text(full_text)
        } else {
            LlmResponse::Empty
        };

        let _ = tx.send(StreamEvent::Done(response.clone())).await;
        Ok((response, usage))
    }

    async fn stream_anthropic(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        api_key: Option<&str>,
        tx: &tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<(LlmResponse, Option<Usage>), AgentError> {
        let url = format!("{}/messages", self.config().base_url);

        // Role::Compaction is folded into the system prompt with
        // the fence wrapper, same as the non-streaming Anthropic
        // path.
        let system_prompt: String = messages
            .iter()
            .filter(|m| m.role == Role::System || m.role == Role::Compaction)
            .map(|m| {
                if m.role == Role::Compaction {
                    format!(
                        "{}\n{}\n{}",
                        crate::conversation::COMPACTION_FENCE_OPEN,
                        m.content,
                        crate::conversation::COMPACTION_FENCE_CLOSE,
                    )
                } else {
                    m.content.clone()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let messages_json: Vec<serde_json::Value> = messages
            .iter()
            .filter(|m| m.role != Role::System && m.role != Role::Compaction)
            .map(|m| {
                let role = match m.role {
                    Role::User | Role::Tool => "user",
                    Role::Assistant => "assistant",
                    Role::System | Role::Compaction => unreachable!(),
                };
                if m.role == Role::Tool
                    && let Some(ref id) = m.tool_call_id
                {
                    serde_json::json!({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": id,
                            "content": m.content,
                        }]
                    })
                } else if m.role == Role::Assistant
                    && let Some(ref tool_calls) = m.tool_calls
                {
                    let mut blocks: Vec<serde_json::Value> = Vec::new();
                    if !m.content.is_empty() {
                        blocks.push(serde_json::json!({"type": "text", "text": m.content}));
                    }
                    for tc in tool_calls {
                        let input: serde_json::Value =
                            serde_json::from_str(&tc.arguments).unwrap_or(serde_json::json!({}));
                        blocks.push(serde_json::json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": input,
                        }));
                    }
                    serde_json::json!({
                        "role": "assistant",
                        "content": blocks,
                    })
                } else {
                    serde_json::json!({
                        "role": role,
                        "content": m.content,
                    })
                }
            })
            .collect();

        let mut messages_json = messages_json;
        crate::llm::cache_conversation_prefix(&mut messages_json);
        let mut body = serde_json::json!({
            "model": self.config().model,
            "messages": messages_json,
            "max_tokens": self.config().max_tokens,
            "stream": true,
        });

        // Same cache_control treatment as the non-streaming path,
        // so a turn gets the same cache prefix whichever dispatch
        // drove it. See complete_anthropic.
        if !system_prompt.is_empty() {
            body["system"] = serde_json::json!([{
                "type": "text",
                "text": system_prompt,
                "cache_control": wirken_audit::pricing::requested_cache_control(),
            }]);
        }

        if !tools.is_empty() {
            let mut tools_json: Vec<serde_json::Value> = tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters,
                    })
                })
                .collect();
            if let Some(last) = tools_json.last_mut() {
                last["cache_control"] = wirken_audit::pricing::requested_cache_control();
            }
            body["tools"] = serde_json::Value::Array(tools_json);
        }

        let mut request = self
            .http_client()
            .post(&url)
            .header("Content-Type", "application/json")
            .header("anthropic-version", "2023-06-01");

        if let Some(key) = api_key {
            request = request.header("x-api-key", key);
        }

        let response = request
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::Http(e.to_string()))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AgentError::Llm(format!("HTTP {status}: {body}")));
        }

        let mut stream = response.bytes_stream();
        let mut buffer = String::new();
        let mut text_parts = Vec::new();
        let mut reasoning_parts: Vec<String> = Vec::new();
        let mut tool_calls: Vec<ToolCallRequest> = Vec::new();
        let mut current_tool_input = String::new();
        let mut current_tool_id = String::new();
        let mut current_tool_name = String::new();
        let mut in_tool_block = false;
        // Anthropic emits `message_start` (input_tokens + initial
        // cache fields) and one or more `message_delta` events
        // (output_tokens accumulating to the final count). Input and
        // cache fields are taken from `message_start`; output_tokens
        // is overwritten by each `message_delta`, because the count is
        // cumulative and only the last one before `message_stop` is
        // the total.
        let mut usage: Option<Usage> = None;

        // `message_stop` is the provider's word that the reply is
        // finished.
        let mut finished = false;
        let mut closed = false;
        'stream: while !closed {
            match stream.next().await {
                Some(chunk) => {
                    let bytes = chunk.map_err(|e| AgentError::Http(format!("stream read: {e}")))?;
                    buffer.push_str(&String::from_utf8_lossy(&bytes));
                }
                // A last event may come without its blank line.
                None => {
                    closed = true;
                    buffer.push_str("\n\n");
                }
            }
            if buffer.len() > MAX_SSE_BUFFER_BYTES {
                return Err(AgentError::Http(format!(
                    "SSE accumulation exceeded {} bytes without an event boundary; \
                     refusing to grow further (hostile or buggy upstream?)",
                    MAX_SSE_BUFFER_BYTES
                )));
            }

            while let Some((block, rest)) = buffer.split_once("\n\n") {
                let event_block = block.to_string();
                buffer = rest.to_string();

                let mut event_type = "";
                let mut event_data = String::new();

                for line in event_block.lines() {
                    if let Some(et) = sse_field(line, "event") {
                        event_type = match et.trim() {
                            "message_start" => "message_start",
                            "content_block_start" => "content_block_start",
                            "content_block_delta" => "content_block_delta",
                            "content_block_stop" => "content_block_stop",
                            "message_delta" => "message_delta",
                            "message_stop" => "message_stop",
                            _ => "",
                        };
                    } else if let Some(d) = sse_field(line, "data") {
                        event_data = d.to_string();
                    }
                }

                if event_data.is_empty() {
                    continue;
                }

                let data: serde_json::Value = match serde_json::from_str(&event_data) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                match event_type {
                    "message_start" => {
                        // The `message_start` payload carries the
                        // opening `usage` block: `input_tokens`,
                        // `cache_creation_input_tokens`,
                        // `cache_read_input_tokens`, plus an initial
                        // `output_tokens` that's typically zero and
                        // gets superseded by `message_delta` events.
                        if let Some(message) = data.get("message")
                            && let Some(parsed) = super::llm::extract_anthropic_usage(message)
                        {
                            usage = Some(parsed);
                        }
                    }
                    "message_delta" => {
                        if let Some(raw) =
                            data.pointer("/delta/stop_reason").and_then(|v| v.as_str())
                        {
                            self.set_stop_reason(Some(raw));
                        }
                        // The cumulative `usage.output_tokens`
                        // updates with each delta. Input and cache
                        // fields are fixed by `message_start`; keep
                        // them on the snapshot taken there and
                        // overwrite only `output_tokens` from the
                        // delta's `usage` block.
                        if let Some(u_block) = data.get("usage")
                            && let Some(out) = u_block.get("output_tokens").and_then(|v| v.as_u64())
                        {
                            let snapshot = usage.get_or_insert(Usage::default());
                            snapshot.output_tokens = out as u32;
                        }
                    }
                    "content_block_start" => {
                        if let Some(block) = data.get("content_block") {
                            let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                            if bt == "tool_use" {
                                in_tool_block = true;
                                current_tool_id = block
                                    .get("id")
                                    .and_then(|i| i.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                current_tool_name = block
                                    .get("name")
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                current_tool_input.clear();
                            } else {
                                in_tool_block = false;
                            }
                        }
                    }
                    "content_block_delta" => {
                        if let Some(delta) = data.get("delta") {
                            let dt = delta.get("type").and_then(|t| t.as_str()).unwrap_or("");
                            if dt == "text_delta"
                                && let Some(text) = delta.get("text").and_then(|t| t.as_str())
                                && !text.is_empty()
                            {
                                text_parts.push(text.to_string());
                                let _ = tx.send(StreamEvent::TextDelta(text.to_string())).await;
                            } else if dt == "thinking_delta"
                                && let Some(text) = delta.get("thinking").and_then(|t| t.as_str())
                            {
                                if reasoning_parts.is_empty() {
                                    let _ = tx.send(StreamEvent::Thinking).await;
                                }
                                reasoning_parts.push(text.to_string());
                            } else if dt == "input_json_delta"
                                && let Some(partial) =
                                    delta.get("partial_json").and_then(|p| p.as_str())
                            {
                                current_tool_input.push_str(partial);
                            }
                        }
                    }
                    "content_block_stop" if in_tool_block && !current_tool_name.is_empty() => {
                        tool_calls.push(ToolCallRequest {
                            id: current_tool_id.clone(),
                            name: current_tool_name.clone(),
                            arguments: current_tool_input.clone(),
                        });
                        in_tool_block = false;
                    }
                    "message_stop" => {
                        finished = true;
                        break 'stream;
                    }
                    _ => {}
                }
            }
        }

        if !finished {
            self.set_incomplete();
            // The call the stream closed inside is recorded with what
            // arrived of it, as the calls before it are.
            if in_tool_block && !current_tool_name.is_empty() {
                tool_calls.push(ToolCallRequest {
                    id: current_tool_id,
                    name: current_tool_name,
                    arguments: current_tool_input,
                });
            }
        }
        let response = if !tool_calls.is_empty() {
            LlmResponse::ToolCalls {
                calls: tool_calls,
                text: Some(text_parts.join("")).filter(|t| !t.is_empty()),
                reasoning: crate::llm::joined_reasoning(&reasoning_parts),
            }
        } else if !text_parts.is_empty() {
            LlmResponse::Text(text_parts.join(""))
        } else {
            LlmResponse::Empty
        };

        let _ = tx.send(StreamEvent::Done(response.clone())).await;
        Ok((response, usage))
    }
}

#[derive(Default)]
struct PartialToolCall {
    id: String,
    name: String,
    arguments: String,
}
