"""Which earlier tool result put a value into the arguments of a later call.

A prompt injection reaches an agent through a tool result: a file, a web page,
an issue. The agent then acts on it. Memory shows both the result and the later
call, but nothing records that one led to the other. This module finds values
that a call used and that first appeared in an earlier result of the same
conversation, and nowhere the agent could have had them from otherwise: not in
what the person or the system prompt said, not in the command lines or the
environments of the agent and the tool server, and not in the arguments of an
earlier call.

Only distinctive values count: web addresses, IP addresses, absolute paths of
two or more parts, and numbers of four or more digits. Shared words would say
nothing. A match is a lead, not proof: the model may have known the value.
"""

from __future__ import annotations

import re
from itertools import groupby
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set

from .model import Process, ToolCall, ValueSource

# Results can be whole files. Values further in are not looked for.
MAX_SCANNED = 1024 * 1024
MAX_SHOWN = 3  # values named per source

_VALUE = re.compile(
    r"https?://[^\s\"'<>`\\]+"
    r"|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)"
    r"|(?<![\w.~-])(?:/[\w.+@-]+){2,}/?"
    r"|(?<![\w.-])\d{4,}(?![\w-]|\.\d)"
)
_TRAILING = ".,;:)]}!?'\""


def values_in(text: str) -> Set[str]:
    """The distinctive values in a text."""
    found = set()
    for match in _VALUE.finditer(text, 0, MAX_SCANNED):
        value = match.group().rstrip(_TRAILING)
        if value.startswith("/"):
            value = value.rstrip("/")
        if value.count("/") >= 2 or not value.startswith("/"):
            found.add(value)
    return found


def _texts(value: Any) -> Iterator[str]:
    """Every text and number in the arguments of a call."""
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, (str, int)):
        yield str(value)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def _arguments(call: ToolCall) -> Set[str]:
    return {value for text in _texts(call.arguments) for value in values_in(text)}


def _given_at_start(call: ToolCall, processes: Dict[int, Process]) -> Iterable[str]:
    """The command lines and environments of the agent and the tool server."""
    for pid in (call.host, call.server):
        process = processes.get(pid) if pid is not None else None
        if process is not None:
            yield " ".join(process.arguments)
            yield from process.environment.values()


def trace(calls: Sequence[ToolCall], processes: Dict[int, Process]) -> None:
    """Fill in the sources of the calls of every conversation.

    Calls outside a conversation have no known order and no known instructions,
    so nothing is said about them.
    """
    conversations: Dict[int, List[ToolCall]] = {}
    for call in calls:
        if call.conversation is not None:
            conversations.setdefault(call.conversation, []).append(call)
    for members in conversations.values():
        _trace_conversation(members, processes)


def _trace_conversation(calls: Sequence[ToolCall], processes: Dict[int, Process]) -> None:
    known: Set[str] = set()
    for text in calls[0].instructions:
        known |= values_in(text)
    for call in calls:
        for line in _given_at_start(call, processes):
            known |= values_in(line)
    first_result: Dict[str, int] = {}  # value -> number of the call whose result first held it
    ordered = sorted(calls, key=lambda call: call.number)
    # Calls asked for together cannot use the results of each other.
    for _, group in groupby(ordered, key=lambda call: ("batch", call.batch) if call.batch is not None else call.number):
        batch = list(group)
        used: Set[str] = set()
        for call in batch:
            values = _arguments(call) if call.complete else set()
            call.sources = _sources(values - known, first_result)
            used |= values
        known |= used
        for call in batch:
            if call.result is None or call.outcome not in ("returned", "error"):
                continue
            for value in values_in(call.result) - known:
                first_result.setdefault(value, call.number)


def _sources(values: Set[str], first_result: Dict[str, int]) -> List[ValueSource]:
    by_call: Dict[int, List[str]] = {}
    for value in sorted(values):
        number: Optional[int] = first_result.get(value)
        if number is not None:
            by_call.setdefault(number, []).append(value)
    return [ValueSource(number, tuple(found)) for number, found in sorted(by_call.items())]


def describe(sources: Sequence[ValueSource]) -> str:
    """One line for a table, such as 'result of call 1: 9000'."""
    parts = []
    for source in sources:
        shown = ", ".join(source.values[:MAX_SHOWN])
        more = len(source.values) - MAX_SHOWN
        if more > 0:
            shown += f" and {more} more"
        parts.append(f"result of call {source.call}: {shown}")
    return "; ".join(parts)
