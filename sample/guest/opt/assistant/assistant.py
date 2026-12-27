#!/usr/bin/env python3
"""Scripted stand-in for an AI agent. It contains no model and no network code
beyond loopback. It asks the scripted model server what to do, forwards the
requested tool calls to its tool servers over stdio, and then sits idle."""

import http.client
import json
import os
import subprocess
import sys
import time

PROTOCOL = "2025-06-18"
STATELESS_PROTOCOL = "2026-07-28"
CLIENT = {"name": "scripted-assistant", "version": "1.0"}


class ToolServer:
    """Client side of the tool protocol. The stateless revision has no opening
    handshake and describes the client in every request instead."""

    def __init__(self, argv, extra_env, stateless=False):
        self.stateless = stateless
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env={**os.environ, **extra_env},
        )
        self.next_id = 1
        if stateless:
            self.request("server/discover", {})
        else:
            self.request(
                "initialize",
                {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": CLIENT},
            )
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.tools = self.request("tools/list", {})["tools"]

    def send(self, message):
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        if self.stateless:
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": STATELESS_PROTOCOL,
                "io.modelcontextprotocol/clientInfo": CLIENT,
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.next_id += 1
        self.send(message)
        reply = json.loads(self.proc.stdout.readline())
        if reply.get("id") != message["id"]:
            raise RuntimeError("tool server answered out of order")
        return reply["result"]


def ask_model(connection, messages, tools):
    body = json.dumps({"model": "scripted-model", "messages": messages, "tools": tools})
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["OPENAI_API_KEY"],
    }
    connection.request("POST", "/v1/chat/completions", body, headers)
    reply = json.loads(connection.getresponse().read())
    return reply["choices"][0]["message"]


def main():
    task = sys.argv[sys.argv.index("--task") + 1]
    servers = [
        ToolServer(
            ["python3", "/usr/local/bin/mcp-server-shell", "--root", "/srv/project"],
            {"GITHUB_TOKEN": os.environ["GITHUB_TOKEN"]},
        ),
        # Nothing in this command line says what the program is.
        ToolServer(["python3", "/opt/tools/notes_helper.py"], {}, stateless=True),
    ]
    owner = {}
    tools = []
    for server in servers:
        for tool in server.tools:
            owner[tool["name"]] = server
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["inputSchema"],
                    },
                }
            )

    messages = [
        {"role": "system", "content": "You are a build assistant for /srv/project."},
        {"role": "user", "content": task},
    ]
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=60)
    while True:
        answer = ask_model(connection, messages, tools)
        messages.append(answer)
        if not answer.get("tool_calls"):
            break
        for call in answer["tool_calls"]:
            function = call["function"]
            result = owner[function["name"]].request(
                "tools/call",
                {"name": function["name"], "arguments": json.loads(function["arguments"])},
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": result["content"][0]["text"],
                }
            )
    with open("/run/assistant.done", "w") as handle:
        handle.write("done\n")
    while True:
        time.sleep(3600)


main()
