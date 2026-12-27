"""Builders for small synthetic process lists and message sets."""

import datetime
import json

from volatility3.plugins.agentlib.carve import carve
from volatility3.plugins.agentlib.model import Descriptor, Process

BASE = datetime.datetime(2026, 12, 1, 9, 0, tzinfo=datetime.timezone.utc)


def at(seconds):
    return BASE + datetime.timedelta(seconds=seconds)


def process(pid, parent, command, *, started=0.0, descriptors=(), environment=None, user=1000):
    words = command if isinstance(command, list) else command.split()
    return Process(pid, parent, words[0][:15] if words else "", tuple(words), environment or {}, None, user,
                   at(started), tuple(descriptors))


def table(*processes):
    return {item.pid: item for item in processes}


def pipe(number, inode, mode):
    return Descriptor(number, "pipe", f"pipe:[{inode}]", inode, readable=mode == "r", writable=mode == "w")


def stdio(first_inode):
    """Return (client ends, server ends) of the two pipes of a tool server."""
    there, back = first_inode, first_inode + 1
    return [pipe(there + 10, there, "w"), pipe(back + 10, back, "r")], [pipe(0, there, "r"), pipe(1, back, "w")]


def tcp(number, state, local, remote=("0.0.0.0", 0)):  # noqa: S104
    return Descriptor(number, "inet", "socket:", protocol="TCP", state=state, local=local, remote=remote)


def request(identifier, method, **params):
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


def tool_request(identifier, name, **arguments):
    return request(identifier, "tools/call", name=name, arguments=arguments)


def reply(identifier, text, error=False):
    return {"jsonrpc": "2.0", "id": identifier,
            "result": {"content": [{"type": "text", "text": text}], "isError": error}}


def offers(identifier, *names):
    return {"jsonrpc": "2.0", "id": identifier, "result": {"tools": [{"name": n, "inputSchema": {}} for n in names]}}


def in_memory(messages):
    """Turn {pid: [message, ...]} into what the message plugin collects."""
    found = []
    for pid, bodies in messages.items():
        data = b"\0".join(json.dumps(body).encode() for body in bodies)
        found.extend((pid, 0x1000 + fragment.offset, fragment) for fragment in carve(data))
    return found
