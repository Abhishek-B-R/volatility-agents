"""Rebuild tool calls from carved messages and tie them to processes."""

from __future__ import annotations

import datetime
import json
import re
import shlex
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import accumulate, islice
from typing import Any, Deque, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from .carve import CHAT_ROLES, Fragment, parse_object, scan_object
from .detect import descendants
from .model import ChildLink, Finding, MessageRecord, Process, Session, ToolCall
from .rules import INTERPRETER

MAX_COMMAND = 16 * 1024
CLOCK_SLACK = datetime.timedelta(seconds=1)
INSTRUCTING_ROLES = ("system", "developer", "user")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def collect(found: Iterable[Tuple[int, int, Fragment]], keep_unproven: bool = False) -> List[MessageRecord]:
    """Merge (pid, address, fragment) into distinct messages.

    Messages that any JSON-RPC or chat program could hold are dropped for
    processes in which nothing else points to an agent.
    """
    records: Dict[str, MessageRecord] = {}
    for pid, address, fragment in found:
        key = f"{fragment.complete}{fragment.kind}{canonical(fragment.body)}"
        record = records.get(key)
        if record is None:
            record = records[key] = MessageRecord(
                fragment.kind, fragment.body, fragment.mcp, fragment.complete, fragment.weak
            )
        record.places.setdefault(pid, []).append(address)

    proven: Set[int] = set()
    requests: Dict[int, Set[str]] = defaultdict(set)
    for record in records.values():
        chat = record.kind.startswith("chat") and not record.weak
        if record.mcp or chat:
            proven.update(record.places)
        if record.mcp and record.kind == "request":
            for pid in record.places:
                requests[pid].add(canonical(record.body.get("id")))

    kept = []
    for record in records.values():
        relevant = record.mcp or (record.kind.startswith("chat") and (not record.weak or keep_unproven))
        if record.weak:
            relevant = relevant or bool(proven & set(record.places))
        elif record.kind in ("response", "error"):
            # An answer of unknown shape counts if it answers a known request.
            answer = canonical(record.body.get("id"))
            relevant = relevant or any(answer in requests[pid] for pid in record.places)
        if relevant:
            kept.append(record)

    # A cut-off copy adds nothing when the whole message was found.
    whole = set()
    for record in kept:
        if record.complete:
            for pid in record.places:
                same = (pid, record.body.get("method"), canonical(record.body.get("id")))
                whole.update({(*same, tool_name(record)), (*same, None)})
    return [
        r for r in kept
        if r.complete
        or not any((pid, r.body.get("method"), canonical(r.body.get("id")), tool_name(r)) in whole for pid in r.places)
    ]


@dataclass
class Turn:
    role: str
    text: str = ""
    # Some model servers write no IDs. Then position is all there is.
    calls: List[Tuple[Optional[str], str, Any]] = field(default_factory=list)  # id, name, arguments
    results: List[Tuple[Optional[str], str, bool]] = field(default_factory=list)  # id, text, failed


def _flatten(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    return "" if content is None else canonical(content)


def _decode_arguments(value: Any) -> Any:
    if isinstance(value, str):
        # The same depth limit as for messages, so that later steps can recurse.
        text = value.strip()
        whole = scan_object(text.encode("utf-8", "replace"), 0).closed if text.startswith("{") else {}
        parsed = parse_object(text) if 0 in whole else None
        return value if parsed is None else parsed
    return value


def _identifier(value: Any) -> Optional[str]:
    return str(value) if isinstance(value, (str, int)) and value != "" else None


def _turn(message: Any) -> Optional[Turn]:
    """Read one message in any of the three common chat formats."""
    if not isinstance(message, dict):
        return None
    if message.get("type") == "function_call":
        name, call = message.get("name"), message.get("call_id")
        if not isinstance(name, str) or not isinstance(call, str):
            return None
        return Turn("assistant", calls=[(call, name, _decode_arguments(message.get("arguments")))])
    if message.get("type") == "function_call_output":
        return Turn("tool", results=[(_identifier(message.get("call_id")), _flatten(message.get("output")), False)])
    role = message.get("role")
    if role not in CHAT_ROLES:
        return None
    content = message.get("content")
    turn = Turn(str(role), _flatten(content))
    raw_calls = message.get("tool_calls")
    for call in raw_calls if isinstance(raw_calls, list) else []:
        function = call.get("function") if isinstance(call, dict) else None
        if isinstance(function, dict) and isinstance(function.get("name"), str):
            turn.calls.append(
                (_identifier(call.get("id")), function["name"], _decode_arguments(function.get("arguments")))
            )
    if role == "tool":
        turn.results.append((_identifier(message.get("tool_call_id")), turn.text, False))
    for part in content if isinstance(content, list) else []:
        if not isinstance(part, dict):
            continue
        if part.get("type") == "tool_use" and isinstance(part.get("name"), str):
            turn.calls.append((_identifier(part.get("id")), part["name"], part.get("input")))
        elif part.get("type") == "tool_result":
            text, failed = _flatten(part.get("content")), part.get("is_error") is True
            turn.results.append((_identifier(part.get("tool_use_id")), text, failed))
    return turn


def turns_of(record: MessageRecord) -> List[Turn]:
    body = record.body
    raw: List[Any]
    if record.kind == "chat_request":
        source = body.get("messages", body.get("input"))
        raw = source if isinstance(source, list) else []
    elif record.kind == "chat_reply" and isinstance(body.get("choices"), list):
        raw = [choice.get("message") for choice in body["choices"] if isinstance(choice, dict)]
    elif record.kind == "chat_reply" and isinstance(body.get("output"), list):
        raw = body["output"]
    elif record.kind in ("chat_reply", "chat_message"):
        raw = [body]
    else:
        raw = []
    return [turn for turn in map(_turn, raw) if turn]


def created_at(record: MessageRecord) -> Optional[datetime.datetime]:
    """The time a model server wrote into its reply, if it wrote one."""
    value = record.body.get("created", record.body.get("created_at"))
    if record.kind != "chat_reply" or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 946684800 <= value <= 4102444800:  # the years 2000 to 2100
        return None
    return datetime.datetime.fromtimestamp(value, datetime.timezone.utc)


def summary(record: MessageRecord) -> str:
    """One line that says what a message is about."""
    body = record.body
    if record.kind in ("request", "notification"):
        params = body.get("params")
        detail = ""
        if isinstance(params, dict):
            shown = {key: value for key, value in params.items() if key != "_meta"}
            detail = " " + canonical(shown) if shown else ""
        return f"{body['method']}{detail}"
    if record.kind == "error":
        error = body["error"]
        return f"error {error.get('code')}: {error.get('message')}"
    if record.kind == "response":
        result = body["result"]
        if isinstance(result, dict):
            server = result.get("serverInfo")
            if isinstance(server, dict):
                return f"server {server.get('name')} {server.get('version')}, protocol {result.get('protocolVersion')}"
            tools = result.get("tools")
            if isinstance(tools, list):
                names = [str(tool.get("name")) for tool in tools if isinstance(tool, dict)]
                return "offers tools: " + ", ".join(names)
            if isinstance(result.get("content"), list):
                return _flatten(result["content"])
        return canonical(result)
    parts = []
    turns = turns_of(record)
    if record.kind == "chat_request":
        parts.append(f"{len(turns)} messages to {body.get('model')}; last:")
        turns = turns[-1:]
    for turn in turns:
        for _, name, arguments in turn.calls:
            parts.append(f"{turn.role} calls {name} {canonical(arguments)}")
        if turn.text or not turn.calls:
            parts.append(f"{turn.role}: {turn.text}")
    return " ".join(parts)


Pair = Tuple[Optional[int], Optional[int]]  # client and server


class SessionIndex:
    """Works out which client and server exchanged a message."""

    def __init__(
        self, sessions: Sequence[Session], records: Sequence[MessageRecord], agents: Iterable[int] = ()
    ) -> None:
        self.sessions: List[Pair] = [(s.host, s.server) for s in sessions]
        self.hosts = {host for host, _ in self.sessions}
        self.agents = {*agents, *(host for host in self.hosts if host is not None)}
        self.tools: Dict[int, Set[str]] = defaultdict(set)
        self.names: Dict[int, str] = {}  # what a server calls itself
        self.servers: Dict[int, List[Pair]] = defaultdict(list)
        for pair in self.sessions:
            if pair[1] is not None:
                self.servers[pair[1]].append(pair)
        for record in records:
            result = record.body.get("result")
            if not isinstance(result, dict):
                continue
            tools, about = result.get("tools"), result.get("serverInfo")
            for pid in set(record.places) & self.servers.keys():
                if isinstance(tools, list):
                    self.tools[pid].update(str(t.get("name")) for t in tools if isinstance(t, dict))
                if isinstance(about, dict):
                    self.names[pid] = str(about.get("name"))
        self.requests: Dict[Pair, Set[str]] = defaultdict(set)
        for record in records:
            if record.kind == "request":
                for (pair,) in self.exchanges(record):
                    self.requests[pair].add(canonical(record.body.get("id")))

    def exchanges(self, record: MessageRecord) -> List[List[Pair]]:
        """Return who exchanged a message, once for each time it was sent.

        Numbers start again in every session, so equal messages can have gone
        to several servers and come from several agents. Each entry lists the
        possible sessions. Only a reply can have more than one.
        """
        pids = set(record.places)
        found: List[List[Pair]] = []
        for server in sorted(pids & self.servers.keys()):
            pairs = self.servers[server]
            found += [[pair] for pair in ([pair for pair in pairs if pair[0] in pids] or pairs)]
        clients = pids & self.agents
        if not found and not clients:
            return [[(None, pid)] for pid in sorted(pids)]
        name = tool_name(record)
        for client in sorted(clients - {pair[0] for (pair,) in found if pair[0] is not None}):
            if name is not None:
                found.append([self._only_server(client, name)])
                continue
            local = [pair for pair in self.sessions if pair[0] == client]
            if record.kind == "request" or record.kind == "notification":
                found.append(local if len(local) == 1 else [(client, None)])
                continue
            answer = canonical(record.body.get("id"))
            asked = [pair for pair in [*local, (client, None)] if answer in self.requests.get(pair, ())]
            found.append(asked or local or [(client, None)])
        return found

    def _only_server(self, client: int, name: str) -> Pair:
        """The one local server that can have received a call, if there is just one."""
        servers = [server for host, server in self.sessions if host == client and server is not None]
        able = [server for server in servers if name in self.tools[server]]
        if not able:
            # A tool that no local server offers belongs to a remote server,
            # but a server whose list is gone could have offered it.
            able = [server for server in servers if not self.tools[server]]
        return (client, able[0] if len(able) == 1 else None)


def tool_name(record: MessageRecord) -> Optional[str]:
    params = record.body.get("params")
    if record.body.get("method") != "tools/call" or not isinstance(params, dict):
        return None
    name = params.get("name")
    return name if isinstance(name, str) else None


def _answers(records: Sequence[MessageRecord], index: SessionIndex) -> Dict[Tuple[Pair, str], List[MessageRecord]]:
    """Give each reply to the request it answers. A reply that fits several
    requests is listed for all of them, so that none of them looks answered."""
    answers: Dict[Tuple[Pair, str], List[MessageRecord]] = defaultdict(list)
    unclear = []
    for record in records:
        if record.kind not in ("response", "error"):
            continue
        number = canonical(record.body.get("id"))
        for pairs in index.exchanges(record):
            if len(pairs) == 1:
                answers[(pairs[0], number)].append(record)
            else:
                unclear.append((pairs, number, record))
    certain = {key for key, found in answers.items() if found}
    for pairs, number, record in unclear:
        left = [pair for pair in pairs if (pair, number) not in certain]
        for pair in left:
            # Twice, because two replies count as ambiguous.
            answers[(pair, number)].extend([record] if len(left) == 1 else [record, record])
    return answers


def _rpc_calls(records: Sequence[MessageRecord], index: SessionIndex) -> List[ToolCall]:
    answers = _answers(records, index)
    calls = []
    used: Dict[Tuple[Pair, str], int] = defaultdict(int)
    for record in records:
        name = tool_name(record)
        if name is None or record.kind != "request":
            continue
        for (pair,) in index.exchanges(record):
            host, server = pair
            used[(pair, canonical(record.body["id"]))] += 1
            known_by = ""
            if server is not None:
                seen = server in record.places or name in index.tools[server]
                known_by = "request" if seen else "only candidate"
            call = ToolCall(name, record.body["params"].get("arguments"), rpc_id=record.body["id"], host=host,
                            server=server, server_known_by=known_by, seen_in=sorted(record.places),
                            complete=record.complete)
            replies = answers.get((pair, canonical(record.body["id"])), [])
            if len(replies) == 1:
                body = replies[0].body
                if "error" in body:
                    call.outcome, call.result = "error", summary(replies[0])
                else:
                    failed = isinstance(body["result"], dict) and body["result"].get("isError") is True
                    call.outcome, call.result = "error" if failed else "returned", summary(replies[0])
            elif replies:
                call.outcome = "ambiguous reply"
            calls.append(call)
    for call in calls:
        # A client can have sessions with several remote servers that all count from one.
        if used[((call.host, call.server), canonical(call.rpc_id))] > 1 and call.result is not None:
            call.outcome, call.result = "ambiguous reply", None
    calls.sort(key=_server_order)
    return calls


def _server_order(call: ToolCall) -> Tuple[int, int, str, Any]:
    return (call.host or 0, call.server or 0, str(type(call.rpc_id)), call.rpc_id)


def _arguments_key(arguments: Any) -> str:
    # A call without arguments is written as nothing, null, "" or {}.
    return canonical({} if arguments is None or arguments == "" else arguments)


CallKey = Tuple[Optional[str], str, str, int]  # id, name, arguments, how many equal ones came before


@dataclass
class _Conversation:
    calls: Dict[CallKey, ToolCall] = field(default_factory=dict)
    agents: Set[int] = field(default_factory=set)
    instructions: List[str] = field(default_factory=list)

    def apart(self, agents: Set[int]) -> bool:
        """Two agents can get the same task and count their call IDs the same way."""
        return bool(agents and self.agents and not agents & self.agents)

    def merge(self, calls: Dict[CallKey, ToolCall], agents: Set[int]) -> None:
        """Add another transcript. Calls new to this one follow the call that
        came before them in the other."""
        merged: Dict[CallKey, ToolCall] = {}
        own = iter(self.calls.items())
        for key, call in calls.items():
            if key in self.calls:
                while key not in merged:
                    known, value = next(own)
                    merged[known] = value
                known_call = self.calls[key]
                known_call.seen_in.extend(call.seen_in)
                if call.result is not None:
                    known_call.result, known_call.outcome = call.result, call.outcome
            else:
                merged[key] = call
        for known, value in own:
            merged[known] = value
        self.calls = merged
        self.agents |= agents


class _Conversations:
    """Finds the conversation that a transcript continues."""

    def __init__(self) -> None:
        self.all: List[_Conversation] = []
        self.owners: Dict[Tuple[str, CallKey], List[_Conversation]] = defaultdict(list)

    def add(self, opening: str, calls: Dict[CallKey, ToolCall], agents: Set[int]) -> _Conversation:
        # An agent that shortens its history can change the first message. A
        # long random call ID is then enough. Short ones are counted from zero.
        names = [("" if key[0] is not None and len(key[0]) >= 20 else opening, key) for key in calls]
        same = next((c for name in names for c in self.owners.get(name, ()) if not c.apart(agents)), None)
        if same is None:
            same = _Conversation()
            self.all.append(same)
        for name, key in zip(names, calls):
            if key not in same.calls:
                self.owners[name].append(same)
        same.merge(calls, agents)
        return same


def _transcript_calls(turns: Sequence[Turn], places: Iterable[int], first_batch: int) -> Dict[CallKey, ToolCall]:
    """Read the calls of one transcript and match the results to them."""
    calls: Dict[CallKey, ToolCall] = {}
    latest: Dict[str, ToolCall] = {}
    repeats: Dict[Tuple[Optional[str], str, str], int] = defaultdict(int)
    unnamed: Deque[ToolCall] = deque()  # without an ID and still without a result
    batch, answered = first_batch, False
    for turn in turns:
        if answered and turn.calls:
            batch, answered = batch + 1, False
        for identifier, name, arguments in turn.calls:
            equal = (identifier, name, _arguments_key(arguments))
            call = ToolCall(name, arguments, chat_id=identifier, batch=batch, seen_in=list(places))
            calls[equal + (repeats[equal],)] = call
            repeats[equal] += 1
            if identifier is None:
                unnamed.append(call)
            else:
                latest[identifier] = call
        for identifier, text, failed in turn.results:
            answered = True
            target = latest.get(identifier) if identifier is not None else unnamed.popleft() if unnamed else None
            if target is not None:
                target.result, target.outcome = text, "error" if failed else "returned"
        answered = answered or turn.role == "user"
    return calls


def _chat_calls(records: Sequence[MessageRecord], agents: Set[int]) -> List[ToolCall]:
    """Tool calls in conversation order, from transcripts and single replies."""
    transcripts = sorted(
        ((record, turns_of(record)) for record in records if record.kind == "chat_request"),
        key=lambda item: len(item[1]), reverse=True,
    )
    conversations = _Conversations()
    results: List[Tuple[MessageRecord, Tuple[Optional[str], str, bool]]] = []  # outside a transcript with the call
    batches = 0
    for record, turns in transcripts:
        opening = next((turn.text for turn in turns if turn.role == "user"), "")
        found = _transcript_calls(turns, record.places, batches)
        named = {call.chat_id for call in found.values()}
        results += [(record, result) for turn in turns for result in turn.results if result[0] not in named]
        if found:
            batches += len(turns)
            conversation = conversations.add(opening, found, agents & set(record.places))
            known = set(conversation.instructions)
            for turn in turns:
                if turn.role in INSTRUCTING_ROLES and turn.text and turn.text not in known:
                    conversation.instructions.append(turn.text)
                    known.add(turn.text)

    by_content: Dict[Tuple[Optional[str], str, str], List[ToolCall]] = defaultdict(list)
    by_identifier: Dict[str, List[ToolCall]] = defaultdict(list)

    def register(call: ToolCall) -> None:
        by_content[(call.chat_id, call.tool, _arguments_key(call.arguments))].append(call)
        if call.chat_id is not None:
            by_identifier[call.chat_id].append(call)

    for conversation in conversations.all:
        for call in conversation.calls.values():
            register(call)

    def first_two(calls: Iterable[ToolCall], places: Iterable[int]) -> List[ToolCall]:
        """Calls of the same agent. More than two would not tell more than two."""
        holders = agents & set(places)
        fitting = (
            call for call in calls
            if not holders or not agents & set(call.seen_in) or holders & set(call.seen_in)
        )
        return list(islice(fitting, 2))

    loose: List[ToolCall] = []
    singles = [r for r in records if r.kind in ("chat_reply", "chat_message")]
    singles.sort(key=lambda r: (created_at(r) is None, created_at(r) or datetime.datetime.min))
    for record in singles:
        batches += 1
        for turn in turns_of(record):
            results += [(record, result) for result in turn.results]
            for identifier, name, arguments in turn.calls:
                matching = first_two(by_content[(identifier, name, _arguments_key(arguments))], record.places)
                if not matching:
                    matching = [ToolCall(name, arguments, chat_id=identifier, batch=batches)]
                    loose.append(matching[0])
                    register(matching[0])
                # With several candidates the reply belongs to none of them for sure.
                if len(matching) == 1:
                    matching[0].seen_in.extend(record.places)
                    matching[0].requested = matching[0].requested or created_at(record)
    for record, (identifier, text, failed) in results:
        answered = first_two(by_identifier.get(identifier or "", ()), record.places)
        if len(answered) == 1 and answered[0].result is None:
            answered[0].result, answered[0].outcome = text, "error" if failed else "returned"

    never = datetime.datetime.max.replace(tzinfo=datetime.timezone.utc)
    conversations.all.sort(key=lambda c: min((call.requested or never for call in c.calls.values()), default=never))
    ordered = []
    for number, conversation in enumerate(conversations.all, start=1):
        for call in conversation.calls.values():
            call.conversation = number
            call.instructions = conversation.instructions
            ordered.append(call)
    ordered.extend(loose)
    for call in ordered:
        call.seen_in = sorted(set(call.seen_in))
    return ordered


@lru_cache(maxsize=65536)
def _same_tool(chat: str, rpc: str) -> bool:
    # Agents prefix tool names with the server name: mcp__files__read_file.
    return chat == rpc or (chat.endswith(rpc) and len(chat) > len(rpc) and chat[-len(rpc) - 1] in "_./:-")


@lru_cache(maxsize=65536)
def _prefix_names(chat: str, rpc: str, server: str) -> bool:
    """Say whether the prefix of a chat tool name fits the name of a server."""
    prefix, own = (re.sub(r"[^a-z0-9]", "", re.sub(r"^mcp_+", "", text.lower()))
                   for text in (chat[: len(chat) - len(rpc)], server))
    return len(prefix) >= 3 and len(own) >= 3 and (prefix in own or own in prefix)


def _offered_as(chat: str, rpc: str, server: str) -> bool:
    """Like _same_tool, for when nothing but the name can tell. The built-in
    tool web_fetch of an agent is not the tool fetch of a server."""
    if chat == rpc or not _same_tool(chat, rpc):
        return chat == rpc
    return bool(re.match(r"mcp_|.*(__|[./:])$", chat[: len(chat) - len(rpc)])) or _prefix_names(chat, rpc, server)


def in_sequence(call: ToolCall) -> bool:
    """Say whether the request number orders a call among others. It does so
    only between one client and one server."""
    return isinstance(call.rpc_id, int) and call.host is not None and call.server is not None


def rebuild(
    records: Sequence[MessageRecord], sessions: Sequence[Session], agents: Iterable[int] = ()
) -> List[ToolCall]:
    """Join what the model asked for with what was sent to a tool server.

    agents are the processes known to be agents, with or without a tool server.
    """
    index = SessionIndex(sessions, records, agents)
    chat = _chat_calls(records, index.agents)
    waiting = _rpc_calls(records, index)
    joined = _join(chat, waiting, index)
    ordered = [call for call in chat if call.conversation is not None or not isinstance(call.rpc_id, int)]
    rest = [call for call in chat if call.conversation is None and isinstance(call.rpc_id, int)]
    rest += [call for place, call in enumerate(waiting) if place not in joined]
    rest.sort(key=_server_order)
    ordered = _insert(ordered, rest)
    for number, call in enumerate(ordered, start=1):
        call.number = number
    return ordered


def _insert(ordered: List[ToolCall], rest: Sequence[ToolCall]) -> List[ToolCall]:
    """Put calls without a place in a conversation next to those with the
    nearest request number of the same server. rest is sorted by number."""
    anchors: Dict[Pair, List[Tuple[int, int]]] = defaultdict(list)  # number, position
    for position, call in enumerate(ordered):
        if in_sequence(call):
            anchors[(call.host, call.server)].append((call.rpc_id, position))
    highest: Dict[Pair, List[int]] = {}  # the last position among all lower numbers
    lowest: Dict[Pair, List[int]] = {}  # the first position among all higher numbers
    for pair, found in anchors.items():
        found.sort()
        highest[pair] = list(accumulate((position for _, position in found), max))
        lowest[pair] = list(accumulate((position for _, position in reversed(found)), min))[::-1]
    slots: Dict[int, List[ToolCall]] = defaultdict(list)  # position -> calls that go before it
    for call in rest:
        slot = len(ordered)
        pair = (call.host, call.server)
        if in_sequence(call) and pair in anchors:
            lower = bisect_left(anchors[pair], (call.rpc_id, -1))
            higher = bisect_left(anchors[pair], (call.rpc_id + 1, -1))
            if lower:
                slot = highest[pair][lower - 1] + 1
            elif higher < len(anchors[pair]):
                slot = lowest[pair][higher]
        slots[slot].append(call)
    result = []
    for position in range(len(ordered) + 1):
        result += slots.get(position, [])
        result += ordered[position : position + 1]
    return result


# So many equal requests are compared with one call at most.
MAX_EQUAL = 64
AGREE, UNKNOWN, DIFFER = 0, 1, 2


# How far into the model's copy of a result a wrapped tool reply may start.
MAX_WRAPPER = 200


def _unwrapped(text: str) -> Optional[str]:
    """The tool text inside a result that an agent passed on as JSON.

    Codex CLI, for one, hands the model "Wall time: ... Output:" followed by
    the reply of the tool server as JSON, with its line breaks escaped: the
    content parts, or the structured content, which is often {"content": text}.
    """
    start = text.find("{", 0, MAX_WRAPPER)
    reply = parse_object(text[start:]) if start >= 0 else None
    if reply is not None and isinstance(reply.get("structuredContent"), dict):
        reply = reply["structuredContent"]
    content = None if reply is None else reply.get("content")
    return _flatten(content) if isinstance(content, (str, list)) and content else None


class _Replies:
    """Compares the model's copy of a result with a server's reply.

    Agents shorten and wrap the text of a tool before the model sees it. Each
    text is brought into comparable form once, however often it is compared.
    """

    def __init__(self) -> None:
        self._chat: Dict[str, Tuple[str, ...]] = {}
        self._rpc: Dict[str, str] = {}

    def _chat_forms(self, chat: str) -> Tuple[str, ...]:
        forms = self._chat.get(chat)
        if forms is None:
            texts = (chat, _unwrapped(chat))
            forms = self._chat[chat] = tuple(" ".join(text.split()) for text in texts if text)
        return forms

    def _rpc_form(self, rpc: str) -> str:
        form = self._rpc.get(rpc)
        if form is None:
            form = self._rpc[rpc] = " ".join(re.sub(r"^error -?[0-9]+: ", "", rpc).split())
        return form

    def compare(self, chat: Optional[str], rpc: Optional[str]) -> int:
        if not chat or not rpc:
            return AGREE if chat == rpc and chat is not None else UNKNOWN
        second = self._rpc_form(rpc)
        for first in self._chat_forms(chat):
            if first and (first in second or second in first or (len(first) >= 40 and first[:40] == second[:40])):
                return AGREE
        return DIFFER


def _join(chat: Sequence[ToolCall], waiting: Sequence[ToolCall], index: SessionIndex) -> Set[int]:
    """Give each chat call its request. Returns the places of the used requests."""
    by_arguments: Dict[str, Dict[int, ToolCall]] = defaultdict(dict)
    cut_off = []
    for place, other in enumerate(waiting):
        if other.complete:
            by_arguments[_arguments_key(other.arguments)][place] = other
        else:
            cut_off.append((place, other))
    joined: Set[int] = set()
    replies = _Replies()

    def possible(call: ToolCall, other: ToolCall) -> bool:
        if not _same_tool(call.tool, other.tool):
            return False
        clients = index.agents & set(call.seen_in)
        return not clients or other.host is None or other.host in clients  # else the call of another agent

    def take(call: ToolCall, key: str, wanted: Tuple[int, ...]) -> bool:
        options = []
        for place, other in islice(by_arguments[key].items(), MAX_EQUAL):
            if possible(call, other):
                # Replies that contradict each other belong to two calls.
                reply = replies.compare(call.result, other.result)
                stranger = not _prefix_names(call.tool, other.tool, index.names.get(other.server or 0, ""))
                if reply in wanted:
                    options.append(((other.host not in call.seen_in, reply, stranger), place))
        if not options:
            return False
        options.sort()
        rank, place = options[0]
        servers = {waiting[other].server for score, other in options if score == rank}
        # Equal calls to several servers, and nothing says which is this one.
        _merge(call, by_arguments[key].pop(place), len(servers) == 1)
        joined.add(place)
        return True

    # Equal replies first, so that no call takes the request of an equal one.
    keys = [_arguments_key(call.arguments) if call.arguments is not None else "{}" for call in chat]
    unsure = [(call, key) for call, key in zip(chat, keys) if not take(call, key, (AGREE,))]
    alone = [call for call, key in unsure if not take(call, key, (UNKNOWN,))]

    # A request that was cut off can only be compared by its tool.
    by_name: Dict[str, List[ToolCall]] = defaultdict(list)
    for call in alone:
        for part in {call.tool, *(call.tool[at + 1 :] for at, char in enumerate(call.tool) if char in "_./:-")}:
            by_name[part].append(call)
    wanted = Counter(other.tool for _, other in cut_off)
    merged = set()
    for place, other in cut_off:
        fitting = by_name.get(other.tool, [])
        if wanted[other.tool] == 1 and len(fitting) == 1 and id(fitting[0]) not in merged:
            call = fitting[0]
            if possible(call, other) and replies.compare(call.result, other.result) != DIFFER:
                _merge(call, other, True)
                merged.add(id(call))
                joined.add(place)
    for call in alone:
        if id(call) not in merged:
            _attribute(call, index)
    return joined


def _merge(call: ToolCall, request: ToolCall, server_is_sure: bool) -> None:
    call.host = request.host
    call.seen_in = sorted({*call.seen_in, *request.seen_in})
    if not server_is_sure:
        return
    call.server, call.rpc_id, call.server_known_by = request.server, request.rpc_id, request.server_known_by
    if call.result is None:
        call.result, call.outcome = request.result, request.outcome
    elif request.outcome == "error":
        call.outcome = "error"


def _attribute(call: ToolCall, index: SessionIndex) -> None:
    """Name the client and server of a call whose request is gone from memory."""
    clients = index.agents & set(call.seen_in)
    if len(clients) != 1:
        return
    (call.host,) = clients
    able = [
        server for host, server in index.sessions
        if host == call.host and server is not None and any(
            _offered_as(call.tool, name, index.names.get(server, "")) for name in index.tools[server]
        )
    ]
    if len(able) == 1:
        call.server, call.server_known_by = able[0], "tool list"


def _strings(value: Any) -> List[str]:
    """Every text in the arguments of a call that could be a command line."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        texts = [text for item in value.values() for text in _strings(item)]
        program = value.get("command", value.get("cmd"))
        options = value.get("args")
        if isinstance(program, str) and isinstance(options, list) and all(isinstance(o, str) for o in options):
            texts.append(" ".join([program, *map(shlex.quote, options)]))
        return texts
    if isinstance(value, list):
        if value and all(isinstance(item, str) for item in value):
            # One word of a command says nothing alone.
            return [" ".join(map(shlex.quote, value)), *(item for item in value if re.search(r"\s", item))]
        return [text for item in value for text in _strings(item)]
    return []


_ENDS_COMMAND = re.compile(r"[();|&\n]+")
_REDIRECT = re.compile(r"[<>][<>&|]*|&>>?")
_STREAM = re.compile(r"(?<![^\s;|&()])[0-9](?=[<>])")  # the 2 of 2>file
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_RUNS_NEXT_WORD = {"exec", "nohup", "setsid", "command", "env", "sudo", "time", "eval"}


@dataclass(frozen=True)
class _Text:
    """A command given to a tool, taken apart once."""

    commands: Tuple[Tuple[str, ...], ...] = ()  # words between ; | & and line ends
    known: FrozenSet[Tuple[str, ...]] = frozenset()  # the same, as the kernel would show them
    bare: FrozenSet[Tuple[str, ...]] = frozenset()  # commands of one word, as written
    words: FrozenSet[str] = frozenset()
    names: FrozenSet[str] = frozenset()


def _base(word: str) -> str:
    return word.rsplit("/", 1)[-1]


def _plain(words: Sequence[str]) -> Tuple[str, ...]:
    """Words with the folder of the program removed."""
    return (_base(words[0]), *words[1:]) if words else ()


@lru_cache(maxsize=4096)
def _take_apart(text: str) -> _Text:
    # A text this long is a file or a letter, not a command line.
    if len(text) > MAX_COMMAND:
        return _Text()
    lexer = shlex.shlex(_STREAM.sub("", text), posix=True, punctuation_chars="();<>|&\n")
    lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t\r", True, ""
    try:
        tokens = list(lexer)
    except ValueError:
        tokens = text.split()
    commands: List[List[str]] = [[]]
    skip = False
    for token in tokens:
        if skip:
            skip = False
        elif _REDIRECT.fullmatch(token):
            skip = True
        elif _ENDS_COMMAND.fullmatch(token):
            commands.append([])
        else:
            commands[-1].append(token)
    known: Set[Tuple[str, ...]] = set()
    bare: Set[Tuple[str, ...]] = set()
    for command in commands:
        known.add(_plain(command))
        if len(command) == 1:
            bare.add(tuple(command))
        start = 0
        while start < len(command) and (command[start] in _RUNS_NEXT_WORD or _VARIABLE.match(command[start])):
            start += 1
            known.add(_plain(command[start:]))
            if len(command) == start + 1:
                bare.add(tuple(command[start:]))
    words = frozenset(word for command in commands for word in command)
    return _Text(
        tuple(tuple(command) for command in commands if command), frozenset(known - {()}),
        frozenset(bare), words,
        frozenset(map(_base, words)),
    )


def _contains(commands: Iterable[Sequence[str]], part: Sequence[str]) -> bool:
    size = len(part)
    return any(
        _base(words[i]) == _base(part[0]) and tuple(words[i + 1 : i + size]) == tuple(part[1:])
        for words in commands for i in range(len(words) - size + 1)
    )


def _script(arguments: Sequence[str]) -> Optional[str]:
    """The program text given with -c, also in combined form such as -lc."""
    if INTERPRETER.match(_base(arguments[0])):
        for option, value in zip(arguments[1:], arguments[2:]):
            if re.fullmatch(r"-[A-Za-z]*c", option):
                return value.strip()
            if not option.startswith("-"):
                break
    return None


def _compare_script(script: str, text: str) -> Optional[str]:
    if script == text:
        return "exact"
    inside, wanted = _take_apart(script), _take_apart(text)
    # Agents wrap a command: source settings && eval 'the command'
    if any(command[0] == "eval" and " ".join(command[1:]) == text for command in inside.commands):
        return "exact"
    size = len(wanted.commands)
    if size and any(
        inside.commands[i : i + size] == wanted.commands for i in range(len(inside.commands) - size + 1)
    ):
        return "exact"
    return "partial" if len(text) >= 6 and len(wanted.words) > 1 and text in script else None


def compare_command(arguments: Sequence[str], text: str) -> Optional[str]:
    """Compare a process command line with a command given to a tool.

    "exact" means that the command line is the whole text or one whole command
    in it. A file name that also occurs in a command line is no match.
    """
    text = text.strip()
    if not arguments or not text:
        return None
    script = _script(arguments)
    if script is not None:
        likeness = _compare_script(script, text)
        if likeness:
            return likeness
    given = _take_apart(text)
    if len(arguments) == 1:
        # One path alone can also be a file that the tool only read.
        if "/" in arguments[0] and (arguments[0],) in given.bare:
            return "partial" if text == arguments[0] else "exact"
        return "exact" if (_base(arguments[0]),) in given.bare else None
    if _plain(arguments) in given.known:
        return "exact"
    # ./run.sh becomes: /bin/sh ./run.sh
    started = arguments[1:] if INTERPRETER.match(_base(arguments[0])) else ()
    if started and _plain(started) in given.known:
        if len(started) > 1:
            return "exact"
        return "partial" if "/" in started[0] else None
    if _base(arguments[0]) not in given.names:
        return None
    if given.words.issuperset(arguments[1:]) and _contains(given.commands, arguments):
        return "partial"
    options = {word for word in arguments[1:] if len(word) >= 4 and not word.startswith("-")}
    return "partial" if options & given.words else None


# Programs that take over the children of a process that ended.
_REAPER = re.compile(r"^(systemd|init|tini|dumb-init|docker-init|containerd-shim.*|conmon|catatonit)$")


def _reapers(processes: Dict[int, Process], pid: int) -> Set[int]:
    """Where the kernel can move the children of a process: to PID 1, or to
    another ancestor that asked for them."""
    found, seen = {1}, {pid}
    while pid in processes and processes[pid].parent not in seen:
        pid = processes[pid].parent
        seen.add(pid)
        if pid in processes and _REAPER.match(processes[pid].comm):
            found.add(pid)
    return found


def link_children(calls: Sequence[ToolCall], processes: Dict[int, Process], findings: Dict[int, Finding]) -> None:
    """Attach to each call the living processes it started.

    A link needs two independent facts: the process sits below the program that
    carried out the call, and its command line matches the call. A process that
    lost its parent only counts with an exact match and the same user.
    """
    skip = {pid for pid, f in findings.items() if f.role in ("agent", "tool_server", "model_server")}
    best: Dict[int, Tuple[int, List[Tuple[ToolCall, ChildLink]]]] = {}
    near: Dict[int, List[Tuple[Process, bool]]] = {}  # below an executor, or perhaps once below it
    for call in calls:
        executor = call.server if call.server is not None else call.host
        if executor is None:
            local = [pid for pid in call.seen_in if pid in findings and findings[pid].role == "agent"]
            executor = local[0] if len(local) == 1 else None
        if executor is None or executor not in processes:
            continue
        if executor not in near:
            near[executor] = _near(processes, executor, skip)
        commands = _strings(call.arguments)
        for process, inside in near[executor]:
            likeness = {compare_command(process.arguments, text) for text in commands}
            if "exact" in likeness:
                score = 3 if inside else 1
            elif "partial" in likeness and inside:
                score = 2
            else:
                continue
            where = f"started below PID {executor}" if inside else f"orphan of the same user as PID {executor}"
            what = "same command line" if "exact" in likeness else "similar command line"
            link = ChildLink(process.pid, "strong" if score == 3 else "medium", f"{where}, {what}")
            if call.requested and process.started and process.started + CLOCK_SLACK < call.requested:
                # Another process, or the clock of a model server elsewhere.
                score = 0
                link.strength = "medium"
                link.reason += ", but started before the time of the request"
            previous = best.get(process.pid)
            if previous is None or score > previous[0]:
                best[process.pid] = (score, [(call, link)])
            elif score == previous[0]:
                previous[1].append((call, link))

    for _, options in best.values():
        # The same command can be requested more than once. The last request
        # made before the process started is the one that started it. Requests
        # made later were dropped above, if any fits better.
        if len(options) > 1 and all(c.requested for c, _ in options):
            latest = max(c.requested for c, _ in options if c.requested)
            options = [(c, link) for c, link in options if c.requested == latest]
        for call, link in options:
            if len(options) > 1:
                link.strength = "medium"
                link.reason += f", {len(options)} calls fit"
            call.children.append(link)
    for call in calls:
        call.children.sort(key=lambda link: link.pid)


def _near(processes: Dict[int, Process], executor: int, skip: Set[int]) -> List[Tuple[Process, bool]]:
    parent = processes[executor]
    below = descendants(processes, [executor])
    reapers = _reapers(processes, executor)
    found = []
    for process in processes.values():
        if process.pid in skip or process.kernel_thread or process.pid == executor:
            continue
        orphan = (
            process.parent in reapers and process.user == parent.user
            and process.started is not None and parent.started is not None
            and process.started >= parent.started
        )
        if process.pid in below or orphan:
            found.append((process, process.pid in below))
    return found
