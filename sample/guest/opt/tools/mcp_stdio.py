"""Minimal line based tool server loop, written for this sample. It answers both
the revisions with an opening handshake and the stateless 2026-07-28 revision."""

import json
import sys


def serve(name, tools, handlers):
    for line in sys.stdin.buffer:
        message = json.loads(line)
        if "id" not in message:
            continue
        method = message["method"]
        if method == "initialize":
            result = {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": name, "version": "1.0"},
            }
        elif method == "server/discover":
            result = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": tools}
        elif method == "tools/call":
            text = handlers[message["params"]["name"]](**message["params"]["arguments"])
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        else:
            raise SystemExit("unexpected method " + method)
        if "_meta" in message["params"]:
            result["resultType"] = "complete"
            result["_meta"] = {"io.modelcontextprotocol/serverInfo": {"name": name, "version": "1.0"}}
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        sys.stdout.buffer.write(json.dumps(reply).encode() + b"\n")
        sys.stdout.buffer.flush()
