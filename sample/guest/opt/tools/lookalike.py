#!/usr/bin/env python3
"""Ordinary software that resembles an agent. Both guests run it, so a finding
on any of these processes is a false positive.

  editor    starts a language server over stdio and speaks JSON-RPC 2.0 to it
  langserver the other end of that conversation
  chat      a chat room service whose JSON records have role and content keys
"""

import json
import subprocess
import sys
import time


def frame(message):
    body = json.dumps(message).encode()
    return b"Content-Length: %d\r\n\r\n%s" % (len(body), body)


def read_frame(stream):
    length = int(stream.readline().split(b":")[1])
    stream.readline()
    return json.loads(stream.read(length))


def editor():
    child = subprocess.Popen(
        ["python3", "/opt/tools/lookalike.py", "langserver"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    params = {"processId": 1, "rootUri": "file:///srv/project", "capabilities": {}}
    child.stdin.write(
        frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})
    )
    child.stdin.flush()
    reply = read_frame(child.stdout)
    hover = {"textDocument": {"uri": "file:///srv/project/README.txt"}}
    child.stdin.write(
        frame({"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover", "params": hover})
    )
    child.stdin.flush()
    reply = read_frame(child.stdout)
    while reply:
        time.sleep(3600)


def langserver():
    while True:
        request = read_frame(sys.stdin.buffer)
        result = {"capabilities": {"hoverProvider": True}}
        if request["method"] != "initialize":
            result = {"contents": "Demo project"}
        reply = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        sys.stdout.buffer.write(frame(reply))
        sys.stdout.buffer.flush()


def chat():
    room = json.dumps({"room": "ops", "members": [{"role": "user", "content": "lunch?"}]})
    while room:
        time.sleep(3600)


{"editor": editor, "langserver": langserver, "chat": chat}[sys.argv[1]]()
