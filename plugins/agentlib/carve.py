"""Find JSON-RPC and chat messages in raw bytes.

Text survives in memory as fragments: whole messages, messages cut off by a
reused allocation, and copies in one, two or four byte characters. A fragment
is reported as complete only if it parses as JSON and has the right shape.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterator, List, Optional, Pattern, Set, Tuple

# Real chat requests carry the whole conversation and reach several megabytes.
MAX_OBJECT = 16 * 1024 * 1024
MAX_WIDE_CHARACTERS = 2 * 1024 * 1024
PARTIAL_LIMIT = 4096
MAX_DEPTH = 200

# Keys that can come first in a message. Every JSON object that starts with one
# of them is tested, so the order in which a program writes keys is irrelevant
# as long as the first one is listed.
FIRST_KEYS = (
    "jsonrpc", "id", "method", "params", "result", "error",
    "model", "messages", "input", "tools", "system", "stream", "max_tokens", "temperature",
    "role", "content", "type", "object", "created", "choices", "tool_calls", "tool_call_id",
    "call_id", "name", "output", "arguments",
)
WIDTHS = {1: "utf-8", 2: "utf-16-le", 4: "utf-32-le"}

MCP_METHOD = re.compile(
    r"^(tools|resources|prompts|roots|sampling|elicitation|completion|tasks|subscriptions)/[a-zA-Z/]+$"
    r"|^server/discover$|^logging/setLevel$"
    r"|^notifications/(initialized|cancelled|progress|message|tools/|resources/|prompts/|roots/|tasks/|elicitation/)"
)
MCP_META = "io.modelcontextprotocol/"
CHAT_ROLES = ("system", "developer", "user", "assistant", "tool")

# Whole strings and plain values, or else one character that is a bracket or
# has no place in JSON. Runs without a backslash are matched in one step: one
# step per character would need a hundred times the memory of a long string.
_TOKEN = re.compile(
    rb'("[^"\\\x00-\x1f]*(?:\\[^\x00-\x1f][^"\\\x00-\x1f]*)*"|true|false|null|-?[0-9][0-9.eE+-]{0,400}(?![0-9.eE+-]))'
    rb"|[^ \t\r\n,:]"
)
_PARTIAL_METHOD = re.compile(rb'"method"\s*:\s*"([A-Za-z/_]{3,60})"')
_PARTIAL_ID = re.compile(rb'"id"\s*:\s*("[^"\\\x00-\x1f]{1,80}"|-?[0-9]{1,18})')
_PARTIAL_NAME = re.compile(rb'"name"\s*:\s*"([^"\\\x00-\x1f]{1,128})"')
_PARTIAL_PARAMS = re.compile(rb'"params"\s*:\s*\{')
_STRING_END = re.compile(rb'(?:[^"\\]|\\.)*"', re.DOTALL)


def _start_pattern(width: int) -> Pattern[bytes]:
    pad = b"\\x00" * (width - 1)

    def wide(text: str) -> bytes:
        return b"".join(re.escape(char.encode()) + pad for char in text)

    space = b"(?:[ \\t\\r\\n]" + pad + b")*"
    keys = b"|".join(wide(key) for key in FIRST_KEYS)
    return re.compile(wide("{") + space + wide('"') + b"(?:" + keys + b")" + wide('"') + space + wide(":"))


_STARTS = {width: _start_pattern(width) for width in WIDTHS}


@dataclass(frozen=True)
class Fragment:
    """One message found in memory. 'offset' is relative to the scanned bytes."""

    offset: int
    size: int
    kind: str  # request, notification, response, error, chat_request, chat_reply, chat_message
    body: Dict[str, Any]
    mcp: bool = False  # the content alone proves the Model Context Protocol
    complete: bool = True
    weak: bool = False  # too generic to count without other evidence in the process


@dataclass
class Scan:
    """Result of one pass over text that starts with an opening brace."""

    closed: Dict[int, int] = field(default_factory=dict)  # start -> end of every whole object, in order of end
    opened: Set[int] = field(default_factory=set)  # start of every object, whole or not
    stop: int = 0  # where the pass ended: after the object, or at the damage


def scan_object(data: bytes, start: int, limit: int = MAX_OBJECT) -> Scan:
    """Match braces from start until its object closes or the text breaks.

    One pass also finds every object nested in it, so damaged or hostile input
    is never read again for each of its inner objects.
    """
    result = Scan()
    open_at: List[Tuple[bytes, int]] = []
    result.stop = finish = min(len(data), start + limit)
    for token in _TOKEN.finditer(data, start, finish):
        if token.lastindex:
            continue
        text = token.group()
        if text == b"{" or text == b"[":
            if len(open_at) >= MAX_DEPTH:
                result.stop = token.start()
                break
            open_at.append((b"}" if text == b"{" else b"]", token.start()))
            if text == b"{":
                result.opened.add(token.start())
        elif open_at and text == open_at[-1][0]:
            _, opened = open_at.pop()
            if text == b"}":
                result.closed[opened] = token.end()
            if not open_at:
                result.stop = token.end()
                break
        else:
            # A control byte, a lone quote, a bracket that does not fit, or a
            # bare word: then a cut-off string turned inside and outside around.
            result.stop = token.start()
            break
    return result


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def _finite(number: str) -> Any:
    # 1e999 is valid JSON, but as infinity it could not be written as JSON again.
    value = float(number)
    return value if math.isfinite(value) else number


def parse_object(text: str) -> Optional[Dict[str, Any]]:
    """Parse strict JSON. Python would also accept NaN and Infinity."""
    try:
        value = json.loads(text, parse_constant=_no_constant, parse_float=_finite)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


class _Objects:
    """Parses the objects of one scan, each part of the text at most a few times.

    Every object nested in a message starts with a possible first key too.
    Reading each of them again would take minutes on text made for it, so one
    parse keeps the nested objects, and one error rules out all around it.
    """

    def __init__(self, data: bytes, scan: Scan) -> None:
        self.data = data
        self.scan = scan
        self.ends = list(scan.closed)
        self.rank = {start: number for number, start in enumerate(self.ends)}
        self.known: Dict[int, Tuple[Dict[str, Any], bool]] = {}
        self.errors: List[int] = []

    def get(self, start: int) -> Optional[Dict[str, Any]]:
        end = self.scan.closed[start]
        if start in self.known:
            value, exact = self.known[start]
            if exact or classify(value) is None:
                return value
        if self.errors and start <= self.errors[-1] < end:
            return None
        raw = self.data[start:end]
        # Python and V8 keep text that fits Latin-1 in one byte per character.
        exact = True
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            exact, text = False, raw.decode("latin-1")
        inner: List[Dict[str, Any]] = []

        def keep(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
            inner.append(dict(pairs))
            return inner[-1]

        try:
            parsed = json.loads(text, parse_constant=_no_constant, parse_float=_finite, object_pairs_hook=keep)
        except json.JSONDecodeError as error:
            self.errors.append(start + len(text[: error.pos].encode("utf-8" if exact else "latin-1")))
            return None
        # Objects end in the same order in the text and in the parser.
        last = self.rank[start] + 1
        for place, item in zip(self.ends[last - len(inner) : last], inner):
            self.known[place] = (item, exact)
        return parsed if isinstance(parsed, dict) else None


def _is_message(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("role") in CHAT_ROLES
        and isinstance(value.get("content", ""), (str, list, type(None)))
    )


def _content_types(value: Dict[str, Any]) -> List[Any]:
    content = value.get("content")
    return [part.get("type") for part in content if isinstance(part, dict)] if isinstance(content, list) else []


def _has_mcp_meta(value: Any) -> bool:
    meta = value.get("_meta") if isinstance(value, dict) else None
    return isinstance(meta, dict) and any(str(key).startswith(MCP_META) for key in meta)


def _is_mcp_result(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if _has_mcp_meta(result) or (isinstance(result.get("protocolVersion"), str) and "serverInfo" in result):
        return True
    tools = result.get("tools")
    if isinstance(tools, list) and tools and all(isinstance(t, dict) and "inputSchema" in t for t in tools):
        return True
    return bool(_content_types(result)) and ("isError" in result or result.get("resultType") == "complete")


def classify(value: Dict[str, Any]) -> Optional[Tuple[str, bool, bool]]:
    """Return (kind, mcp, weak) for a parsed object, or None if it is something else."""
    if value.get("jsonrpc") == "2.0":
        identifier = value.get("id")
        if isinstance(identifier, bool) or not isinstance(identifier, (int, str, type(None))):
            return None
        method = value.get("method")
        if isinstance(method, str):
            params = value.get("params")
            mcp = bool(MCP_METHOD.match(method)) or _has_mcp_meta(params)
            # The Language Server Protocol also has a method called initialize.
            if method == "initialize" and isinstance(params, dict):
                # So has the Agent Client Protocol, with a number for a version.
                mcp = isinstance(params.get("protocolVersion"), str)
            return ("request" if identifier is not None else "notification", mcp, False)
        if identifier is not None and "result" in value:
            return ("response", _is_mcp_result(value["result"]), False)
        if identifier is not None and isinstance(value.get("error"), dict):
            return ("error", False, False)
        return None

    turns = value.get("messages")
    if isinstance(turns, list) and turns and all(_is_message(turn) for turn in turns):
        if isinstance(value.get("model"), str):
            return ("chat_request", False, False)
    items = value.get("input")
    if isinstance(items, list) and items and isinstance(value.get("model"), str):
        if all(isinstance(item, dict) and ("role" in item or "type" in item) for item in items):
            return ("chat_request", False, False)
    choices = value.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        if _is_message(choices[0].get("message")):
            return ("chat_reply", False, False)
    if value.get("type") == "message" and value.get("role") == "assistant" and "model" in value:
        if isinstance(value.get("content"), list):
            return ("chat_reply", False, False)
    if value.get("object") == "response" and isinstance(value.get("output"), list):
        return ("chat_reply", False, False)
    if value.get("type") in ("function_call", "function_call_output") and isinstance(value.get("call_id"), str):
        return ("chat_message", False, False)
    if _is_message(value) and ("content" in value or "tool_calls" in value):
        kinds = _content_types(value)
        strong = "tool_calls" in value or "tool_call_id" in value or "tool_use" in kinds or "tool_result" in kinds
        return ("chat_message", False, not strong)
    return None


def _partial(raw: bytes) -> Optional[Fragment]:
    """Recover the head of an MCP request whose tail was overwritten."""
    broken = re.search(rb"[^\x20-\x7e\t\r\n]", raw)
    head = raw[: broken.start()] if broken else raw
    method = _PARTIAL_METHOD.search(head)
    if b'"jsonrpc"' not in head or not method or not MCP_METHOD.match(method.group(1).decode()):
        return None
    body: Dict[str, Any] = {"jsonrpc": "2.0", "method": method.group(1).decode()}
    # Without an ID the cut hides whether this was a request.
    identifier = _PARTIAL_ID.search(head)
    if not identifier:
        return None
    body["id"] = json.loads(identifier.group(1).decode())
    name = _params_name(head) if body["method"] == "tools/call" else None
    if name:
        body["params"] = {"name": name}
    return Fragment(0, len(head), "request", body, mcp=True, complete=False)


def _params_name(head: bytes) -> Optional[str]:
    """The "name" directly inside "params", not one in a nested object.

    Clients put _meta first, and its clientInfo has a name of its own.
    """
    params = _PARTIAL_PARAMS.search(head)
    if not params:
        return None
    depth, position = 1, params.end()
    while position < len(head):
        char = head[position : position + 1]
        if char == b'"':
            if depth == 1:
                name = _PARTIAL_NAME.match(head, position)
                if name:
                    return name.group(1).decode()
            end = _STRING_END.match(head, position + 1)
            if not end:
                return None
            position = end.end()
            continue
        if char in b"{[":
            depth += 1
        elif char in b"}]":
            depth -= 1
            if depth == 0:
                return None
        position += 1
    return None


def _carve_narrow(data: bytes) -> Iterator[Fragment]:
    """Yield messages from text with one byte per character, or from UTF-8."""
    position = 0
    scan = Scan()
    objects = _Objects(data, scan)
    while True:
        match = _STARTS[1].search(data, position)
        if not match:
            return
        start = match.start()
        position = start + 1
        # A start that the last pass took for the end of a string means that
        # the string was cut off, and a new message was written after it.
        if start >= scan.stop or start not in scan.opened:
            scan = scan_object(data, start)
            objects = _Objects(data, scan)
        end = scan.closed.get(start)
        if end is None:
            partial = _partial(data[start : min(max(scan.stop, position), start + PARTIAL_LIMIT)])
            if partial:
                yield replace(partial, offset=start)
            continue
        value = objects.get(start)
        found = classify(value) if value is not None else None
        if value is not None and found:
            kind, mcp, weak = found
            yield Fragment(start, end - start, kind, value, mcp, True, weak)
            # Another protocol can carry a chat inside its own messages.
            position = end if mcp or kind.startswith("chat") else position


def _wide_text(data: bytes, start: int, width: int) -> str:
    """Decode wide characters from start up to the first one that is not text."""
    characters = 4096
    while True:
        chunk = data[start : start + characters * width]
        text = chunk[: len(chunk) // width * width].decode(WIDTHS[width], "replace")
        broken = min((at for at in (text.find("\x00"), text.find("\ufffd")) if at != -1), default=-1)
        if broken != -1:
            return text[:broken]
        if len(chunk) < characters * width or characters >= MAX_WIDE_CHARACTERS:
            return text
        characters *= 8


def carve(data: bytes) -> Iterator[Fragment]:
    """Yield every message in data. Messages inside a reported tool or chat message are part of it."""
    yield from _carve_narrow(data)
    for width in (2, 4):
        position = 0
        while True:
            match = _STARTS[width].search(data, position)
            if not match:
                break
            text = _wide_text(data, match.start(), width)
            narrow = text.encode("utf-8", "surrogatepass")
            done, reached = 0, match.start()

            def wide_size(start: int, end: int, text: bytes = narrow, encoding: str = WIDTHS[width]) -> int:
                return len(text[start:end].decode("utf-8", "surrogatepass").encode(encoding, "surrogatepass"))

            for fragment in _carve_narrow(narrow):
                reached += wide_size(done, fragment.offset)
                done = fragment.offset
                yield replace(fragment, offset=reached, size=wide_size(done, done + fragment.size))
            position = match.start() + max(width, len(text.encode(WIDTHS[width], "surrogatepass")))
