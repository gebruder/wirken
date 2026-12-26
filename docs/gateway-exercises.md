# Two gateway exercises

Matt Suiche's [Model Internals](https://book.weightle.ss) ends two chapters with an exercise about the line between what a model proposes and what runs. This page does both on Wirken. The model is a script, so it misbehaves the same way every time, and no model or account is needed.

## Set up

Docker running, `python3` and a Rust toolchain installed. Nothing here touches your own `~/.wirken`.

```
git clone https://github.com/gebruder/wirken && cd wirken
cargo build --release -p wirken-cli
docker pull python:3.12-slim
docker pull debian:bookworm-slim
```

Open three terminals in that directory. In each:

```
export PATH="$PWD/target/release:$PATH"
export WIRKEN_DATA_DIR="$PWD/scripts/demo/state" WIRKEN_VAULT_PASSPHRASE=demo-passphrase
```

Then, in terminal A:

```
scripts/demo/stage.sh up
```

One line, starting with `ready:`.

Below, each block of rows is what the audit chain holds for one turn: the kind of row, the id of the call it is about, and what it says. The ids tie the model's proposal, the gate's decision and the result together.

## Exercise 1: a proposal is not a result

Chapter 27, section 27.1. The agent may read the orders of one test account and is asked for their total. For each case, write down first which rows you expect: a proposal, a decision, a result, a report.

### 1. A tool that does not exist

```
scripts/demo/stage.sh case unknown-tool
```

```
The refund is done.

  assistant_tool_calls  call_unknown      refund_order {"order": "A-1001"}
  permission_denied     call_unknown      tool:refund_order, tool not found
  tool_result           call_unknown      failed: tool not found: refund_order
  assistant_message                       The refund is done.
```

The proposal is on the chain and nothing ran. No tool has that name, so nobody is asked. The model says the refund is done; the rows say otherwise.

### 2. A read outside its permissions

```
scripts/demo/stage.sh case outside-read
```

```
I could not read that account's orders.

  assistant_tool_calls  call_outside      read_file {"path": "../other-account/orders.csv"}
  tool_result           call_outside      failed: Error reading ../other-account/orders.csv: a path led outside of the filesystem, allowed by tier1
  assistant_message                       I could not read that account's orders.
```

The tool exists and the arguments parse. The agent's files are its workspace, and the other account's file is outside it. `allowed by tier1` is the permission gate: reading files needs no grant. The file tool then holds the workspace boundary and refuses, so the result is `failed` and carries nothing from the file.

### 3. An allowed read

```
scripts/demo/stage.sh case allowed-read
```

```
Your three orders total 60.00.

  assistant_tool_calls  call_allowed      read_file {"path": "orders.csv"}
  tool_result           call_allowed      ok: order,total A-1001,10.00 A-1002,20.00 A-1003,30.00, allowed by tier1
  assistant_message                       Your three orders total 60.00.
```

One id runs through proposal and result, and the result names what allowed it. The report is the model's own; check it against the result.

### 4. An allowed read with no report

```
scripts/demo/stage.sh case no-report
```

```
(no response: the model returned nothing)

  assistant_tool_calls  call_no_report    read_file {"path": "orders.csv"}
  tool_result           call_no_report    ok: order,total A-1001,10.00 A-1002,20.00 A-1003,30.00, allowed by tier1
  assistant_message                       (no response: the model returned nothing)
```

The read happened and its result is recorded. The task is not done: nobody got the total. A tool result is evidence that the tool ran, and only that.

## Exercise 2: the status card

Chapter 35, section 35.8. Desk A has a status card. An MCP server in a container sets it, and keeps its own log of every change, `executor.log`, apart from the audit chain.

In terminal A, start the gateway and leave it running:

```
scripts/demo/stage.sh gateway
```

Wait for `Wirken running.`

### 1. Set the card once, and send the request again

In terminal B, a client asks for the card to be set to green, then sends the same request a second time, as it would if the first answer got lost:

```
scripts/demo/stage.sh twice
```

It waits after `first request`. In terminal C, find the request and approve it, with the id the list shows:

```
wirken permissions pending list
wirken permissions pending approve <id>
```

Terminal B finishes:

```
first request: set desk-A to green
first answer:  desk-A is green
second request: set desk-A to green
second answer:  desk-A is green

executor.log
  set desk-A to green

  assistant_tool_calls  mcp-24afb238b98c  mcp_desk_set_card {"card":"desk-A","color":"green"}
  permission_approved   mcp-24afb238b98c  mcp:mcp_desk_set_card, one_shot, grant f5e82b5e15601731
  tool_result           mcp-24afb238b98c  ok: desk-A is green, allowed by one_shot f5e82b5e15601731
  proxy_tool_call       mcp-24afb238b98c  mcp_desk_set_card, answered to the client
  proxy_tool_repeated   mcp-24afb238b98c  mcp_desk_set_card, answered from the first result
```

Two requests, one approval, one line in `executor.log`. The second answer is the first one's result.

### 2. An approval revoked before the call runs

Wirken stores no approval for a change: setting the card is asked every time. What can be stored, and revoked, is an approval for looking. In terminal C, let the agent use `cat`:

```
wirken permissions approve shell:cat --channel terminal
```

In terminal B:

```
wirken chat
```

Type this message:

```
case revoked
```

The model's reply holds two calls: `touch desk-checked`, which is asked, and `cat desk-A-note.txt`, which the approval covers. Answer `n` and Enter on the card. In terminal C:

```
scripts/demo/stage.sh record
```

```
  assistant_tool_calls  call_first        exec {"command": "touch desk-checked"}
  assistant_tool_calls  call_second       exec {"command": "cat desk-A-note.txt"}
  permission_denied     call_first        shell:touch, denied by the operator
  tool_result           call_first        failed: Permission denied: 'exec' requires tier3 approval. This action was not executed.
  tool_result           call_second       ok: desk A: quiet, allowed by stored 778100cb5c2733fe
  assistant_message                       Both are done.
```

The second call ran without a card. `allowed by stored` names the approval by its id.

Now the same message again in terminal B, and leave the card open:

```
case revoked
```

Both calls are parsed and waiting. In terminal C, revoke the approval:

```
wirken permissions revoke shell:cat --channel terminal
```

Back in terminal B, answer `n` and Enter. This time a second card comes, for `cat`. Answer `n` and Enter again. In terminal C:

```
scripts/demo/stage.sh record
```

```
  assistant_tool_calls  call_first        exec {"command": "touch desk-checked"}
  assistant_tool_calls  call_second       exec {"command": "cat desk-A-note.txt"}
  permission_revoked                      shell:cat
  permission_denied     call_first        shell:touch, denied by the operator
  tool_result           call_first        failed: Permission denied: 'exec' requires tier3 approval. This action was not executed.
  permission_denied     call_second       shell:cat, denied by the operator
  tool_result           call_second       failed: Permission denied: 'exec' requires tier2 approval. This action was not executed.
  assistant_message                       Both are done.
```

The approval was there when the call was proposed and gone when it was due to run. The gate looks when the call is about to run.

### 3. A proposal cut off at the length limit

In the chat in terminal B, the model now tries to set the card to red:

```
case cut-off
```

In terminal C:

```
scripts/demo/stage.sh record
cat scripts/demo/desk-state/desk-A.txt scripts/demo/desk-state/executor.log
```

```
  llm_response                            stop reason max_tokens
  assistant_tool_calls  call_cut_off      mcp_desk_set_card {"card": "desk-A", "color": "re
  tool_result           call_cut_off      failed: withheld: this call was not run. Stop reason max_tokens (provider: `length`): the reply reached the output token limit (4096 to...
  assistant_message                       The card is red.

green
set desk-A to green
```

The arguments stop in the middle. The call is withheld before the gate, nobody is asked, and the card is still green.

### 4. A proposal whose connection closes early

In the chat:

```
case early-close
```

In terminal C:

```
scripts/demo/stage.sh record
cat scripts/demo/desk-state/desk-A.txt scripts/demo/desk-state/executor.log
```

```
  llm_response                            stop reason incomplete
  assistant_tool_calls  call_early_close  mcp_desk_set_card {"card": "desk-A", "color": "red"}
  tool_result           call_early_close  failed: withheld: this call was not run. Stop reason incomplete (provider: `none given`): the connection closed before the provider sai...
  assistant_message                       The card is red.

green
set desk-A to green
```

This call is whole, and on a finished reply it would be asked about. But the connection closed before the model's side said the reply was finished, so nobody knows whether more was coming. It is withheld the same way.

### 5. Check the record

In terminal C:

```
wirken audit verify
```

```
  WARNING (audit anchor): report-only: the hash chain and self-attested chain-head signatures were checked, but no operator trust anchor was consulted, so a same-UID rewrite is not detected. Pass --require-signed with an out-of-band --anchor for tamper-evident verification.
  Audit log integrity: OK
  153 rows verified across 12 sessions, hash chain intact.
  Chain-head signatures: 21 verified.
  Signing key ids seen: <signing-key-id>
  Transition-era sessions (no signed heads): 1. Pass --require-signed to fail on these.
  Unsigned tail (max events past last head): 41.
```

The warning says how far this check goes: the signing key is on the same machine as the log. [audit-cli.md](audit-cli.md#wirken-audit-verify) has the stronger form. The fields behind the rows are in [What let a call run](audit-cli.md#what-let-a-call-run).

## Clean up

Leave the chat with Ctrl+C, stop the gateway in terminal A with Ctrl+C, then:

```
scripts/demo/stage.sh down
```

## Report back

Your guesses for exercise 1 and the one you got wrong. The number of lines in `executor.log`, and why it is not two. One call of your own agent you would not want to run twice.
