#!/usr/bin/env python3
"""Scripted stand-in for a model service that speaks the OpenAI Responses API,
the protocol Codex CLI uses. It holds no model: it replays script.json, one
step for each tool result that Codex has sent back.

Codex starts its tool servers in the background and offers their tools only
once they answer. A step with "wait_for" is held back until a process with that
text in its command line has run for "settle_seconds", so that the next request
offers the tools of that server. A step whose tool is still not offered is
reported on the console, because Codex will refuse it.

When Codex asks for the step after the last one, the server writes
/run/assistant.done and never answers, so that Codex is still waiting for the
model, with the whole conversation in memory, when the image is taken.
"""

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

with open("/opt/codex/script.json") as handle:
    STEPS = json.load(handle)

RESULT_TYPES = ("function_call_output", "custom_tool_call_output")
USAGE = {
    "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
    "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0},
}


def wait_for(text, settle, seconds=300):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as handle:
                    if text.encode() in handle.read():
                        time.sleep(settle)
                        return
            except OSError:
                pass
        time.sleep(1)


def item_for(step, number):
    if "tool" not in step:
        return {
            "type": "message", "id": "msg_%04d" % number, "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": step["content"], "annotations": []}],
        }
    item = {
        "type": "function_call", "id": "fc_%04d" % number, "call_id": "call_%04d" % number,
        "name": step["tool"], "arguments": json.dumps(step["arguments"]), "status": "completed",
    }
    if "namespace" in step:
        item["namespace"] = step["namespace"]
    return item


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_event(self, event):
        self.wfile.write(("event: %s\ndata: %s\n\n" % (event["type"], json.dumps(event))).encode())
        self.wfile.flush()

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        done = sum(1 for item in request.get("input", ()) if item.get("type") in RESULT_TYPES)
        if done >= len(STEPS):
            with open("/run/assistant.done", "w") as handle:
                handle.write("done\n")
            threading.Event().wait()
        number = done + 1
        step = STEPS[done]
        offered = {tool.get("name") for tool in request.get("tools", ())}
        if step.get("namespace", step.get("tool")) not in offered:
            sys.stderr.write("model_server: %s is not offered yet\n" % step["tool"])
        if "wait_for" in step:
            wait_for(step["wait_for"], step.get("settle_seconds", 5))
        item = item_for(step, number)
        response = {
            "id": "resp_%04d" % number, "object": "response", "created_at": int(time.time()),
            "model": request.get("model"), "status": "in_progress", "output": [],
        }
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.send_event({"type": "response.created", "response": response})
        self.send_event({"type": "response.output_item.added", "output_index": 0, "item": item})
        self.send_event({"type": "response.output_item.done", "output_index": 0, "item": item})
        response = dict(response, status="completed", output=[item], usage=USAGE)
        self.send_event({"type": "response.completed", "response": response})
        self.close_connection = True

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[sys.argv.index("--port") + 1])), Handler).serve_forever()
