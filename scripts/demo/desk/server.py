"""The desk: a stdio MCP server with one tool, `set_card`.

Setting a card writes its colour to /desk/<card>.txt and adds a line to
/desk/executor.log. The log is the server's own account of what it did,
kept apart from the audit chain so the two can be compared.
"""

import json
import re
import sys

TOOL = {
    "name": "set_card",
    "description": "Set a desk's status card to a colour.",
    "inputSchema": {
        "type": "object",
        "properties": {"card": {"type": "string"}, "color": {"type": "string"}},
        "required": ["card", "color"],
    },
}


def set_card(arguments):
    card, color = str(arguments.get("card")), str(arguments.get("color"))
    if not re.fullmatch(r"desk-[A-Z]", card) or color not in ("red", "green"):
        return "no such card or colour", True
    with open(f"/desk/{card}.txt", "w") as fh:
        fh.write(color + "\n")
    with open("/desk/executor.log", "a") as fh:
        fh.write(f"set {card} to {color}\n")
    return f"{card} is {color}", False


def result(method, params):
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "desk", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": [TOOL]}
    if method == "tools/call" and params.get("name") == TOOL["name"]:
        text, failed = set_card(params.get("arguments") or {})
        return {"content": [{"type": "text", "text": text}], "isError": failed}
    return None


for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if message.get("id") is None:
        continue
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    answer = result(message.get("method"), message.get("params") or {})
    if answer is None:
        reply["error"] = {"code": -32601, "message": "no such method"}
    else:
        reply["result"] = answer
    print(json.dumps(reply), flush=True)
