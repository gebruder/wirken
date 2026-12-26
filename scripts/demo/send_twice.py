#!/usr/bin/env python3
"""Send one MCP tools/call twice to Wirken's proxy endpoint.

The client of the `twice` verb. The second request is the first one
again, byte for byte, as a client sends it when the answer to the first
got lost. Standard library only.

    WIRKEN_TOKEN=wkp_... python3 send_twice.py http://127.0.0.1:18891/mcp
"""

import json
import os
import sys
import urllib.request

url = sys.argv[1]
headers = {
    "Authorization": "Bearer " + os.environ["WIRKEN_TOKEN"],
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def send(message):
    request = urllib.request.Request(url, json.dumps(message).encode(), headers)
    with urllib.request.urlopen(request, timeout=330) as response:
        session = response.headers.get("Mcp-Session-Id")
        if session:
            headers["Mcp-Session-Id"] = session
        body = response.read()
    return json.loads(body) if body else None


send(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "desk-client", "version": "1"},
        },
    }
)
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
call = {
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "desk_set_card", "arguments": {"card": "desk-A", "color": "green"}},
}
for turn in ("first", "second"):
    print(f"{turn} request: set desk-A to green", flush=True)
    answer = send(call)
    if "error" in answer:
        print(f"{turn} answer:  error: {answer['error']['message']}", flush=True)
        continue
    text = " ".join(part.get("text", "") for part in answer["result"]["content"])
    print(f"{turn} answer:  {text}", flush=True)
