import json
import random
import time

import pytest
from volatility3.plugins.agentlib.carve import MAX_DEPTH, carve, scan_object

CALL = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/x"}}}


def found(data):
    return [(f.kind, f.mcp, f.complete, f.weak) for f in carve(data)]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le", "utf-32-le"])
def test_message_between_garbage_in_every_text_width(encoding):
    text = json.dumps(CALL).encode(encoding)
    data = b"\x00\xff{\x01" + text + b"\x90\x90}"
    fragments = list(carve(data))
    assert [f.body for f in fragments] == [CALL]
    assert fragments[0].offset == 4
    assert fragments[0].size == len(text)


def test_non_ascii_text():
    message = {**CALL, "params": {"name": "read", "arguments": {"path": "caf\u00e9"}}}
    text = json.dumps(message, ensure_ascii=False)
    for encoding in ("utf-8", "latin-1", "utf-16-le"):
        assert [f.body for f in carve(b"\0" + text.encode(encoding) + b"\0")] == [message]
    emoji = {**CALL, "params": {"name": "say", "arguments": {"text": "\U0001f600"}}}
    for encoding in ("utf-8", "utf-16-le", "utf-32-le"):
        assert [f.body for f in carve(json.dumps(emoji, ensure_ascii=False).encode(encoding))] == [emoji]


def test_key_order_of_other_implementations():
    reply = b'{"result":{"content":[{"type":"text","text":"a}b\\"{"}],"isError":false},"jsonrpc":"2.0","id":2}'
    assert found(reply) == [("response", True, True, False)]
    request = b'{"method":"tools/call","params":{"name":"x","arguments":{}},"jsonrpc":"2.0","id":2}'
    assert found(request) == [("request", True, True, False)]


def test_stateless_protocol_messages():
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    request = {"jsonrpc": "2.0", "id": "a", "method": "server/discover", "params": {"_meta": meta}}
    reply = {"jsonrpc": "2.0", "id": "a", "result": {"resultType": "complete", "content": [{"type": "text"}]}}
    assert found(json.dumps(request).encode()) == [("request", True, True, False)]
    assert found(json.dumps(reply).encode()) == [("response", True, True, False)]


def test_language_server_is_not_mcp():
    message = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"processId": 1, "capabilities": {}}}
    assert found(json.dumps(message).encode()) == [("request", False, True, False)]


def test_cut_off_request_keeps_what_is_certain():
    text = json.dumps(CALL).encode()
    fragments = list(carve(text[:85] + b"\x00garbage"))
    assert len(fragments) == 1
    assert not fragments[0].complete
    assert fragments[0].body == {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read"}}
    # Too little left to say anything.
    assert found(text[:30]) == []


@pytest.mark.parametrize("cut", range(1, 95))
def test_no_cut_position_breaks_the_carver(cut):
    for fragment in carve(json.dumps(CALL).encode()[:-cut] + b"\0"):
        assert not fragment.complete
        assert fragment.body["method"] == "tools/call"


def test_chat_formats():
    openai = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    reply = {"id": "x", "object": "chat.completion", "choices": [{"message": {"role": "assistant", "content": "a"}}]}
    anthropic = {"model": "m", "id": "msg", "type": "message", "role": "assistant", "content": [{"type": "text"}]}
    responses = {"model": "m", "input": [{"role": "user", "content": "hi"}]}
    assert [found(json.dumps(m).encode())[0][0] for m in (openai, reply, anthropic, responses)] == [
        "chat_request", "chat_reply", "chat_reply", "chat_request",
    ]
    assert found(b'{"role": "user", "content": "lunch?"}') == [("chat_message", False, True, True)]


@pytest.mark.parametrize(
    "text",
    [
        b'{"id": 1, "name": "someone"}',
        b'{"role": "admin", "content": "x"}',
        b'{"messages": [], "model": "m"}',
        b'{"jsonrpc": "2.0"}',
        b'{"jsonrpc": "2.0", "id": true, "method": "tools/call"}',
        b'{"jsonrpc": "2.0", "id": {}, "result": 1}',
        b'{"jsonrpc": "1.0", "id": 1, "method": "tools/call"}',
        b'{"type": "message", "role": 5}',
        b'{"choices": [1]}',
        b'{"error": NaN',
    ],
)
def test_other_json_is_ignored(text):
    assert found(text) == []


def test_bare_words_count_as_damage():
    text = b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {"x": NaN}}}'
    (fragment,) = carve(text)
    assert not fragment.complete


def test_infinite_number_stays_text():
    (fragment,) = carve(json.dumps(CALL).encode().replace(b'"/x"', b"1e999"))
    assert fragment.body["params"]["arguments"] == {"path": "1e999"}


def test_message_written_over_a_cut_off_string():
    old = b'{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "write", "arguments": {"text": "abc'
    text = json.dumps(CALL).encode()
    old_copy, new = carve(old + text + b"\0")
    assert (old_copy.complete, old_copy.body["id"]) == (False, 6)
    assert (new.complete, new.body, new.offset) == (True, CALL, len(old))


def test_agent_client_protocol_is_not_mcp():
    message = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": 1}}
    assert found(json.dumps(message).encode()) == [("request", False, True, False)]


def test_nested_messages_in_odd_containers():
    inner = json.dumps(CALL)
    whole = '{"id": 1, "id": {"x": 1}, "params": {"list": [' + inner + ', {"y": {}}, ' + inner + "]}}"
    assert [f.body for f in carve(whole.encode())] == [CALL, CALL]
    # The container is not JSON, and the text is Latin-1.
    named = inner.replace("read", "caf\u00e9")
    broken = '{"id": [' + named + ', {"id": 01}, ' + inner + "]}"
    fragments = list(carve(broken.encode("latin-1")))
    assert [f.body["params"]["name"] for f in fragments] == ["caf\u00e9", "read"]
    container = '{"id": ["\u00e9", ' + json.dumps({**CALL, "id": "\u00e9"}, ensure_ascii=False) + "]}"
    (fragment,) = carve(container.encode("latin-1"))
    assert fragment.body["id"] == "\u00e9"


def test_scan_limits():
    assert scan_object(b'{"a": "}"}x', 0).closed == {0: 10}
    assert scan_object(b'{"a": [}', 0).closed == {}
    assert scan_object(b'{"a": "unfinished', 0).stop == 6
    assert scan_object(b'{"a": 1}', 0, limit=5).closed == {}
    assert scan_object(b"{" * (MAX_DEPTH + 5), 0).stop == MAX_DEPTH
    # Whole objects inside a damaged one are still known.
    assert scan_object(b'[{"a": {}}, {\x00', 0).closed == {7: 9, 1: 10}


def test_messages_inside_a_damaged_request_are_found():
    turns = '{"role": "user", "content": "a"}, {"role": "tool", "tool_call_id": "c", "content": "b"}'
    data = ('{"model": "m", "messages": [' + turns + ', {"role": "assis').encode() + b"\x07"
    assert [f.body["role"] for f in carve(data)] == ["user", "tool"]


def test_offsets_after_wide_characters():
    text = json.dumps({"id": 1, "x": "\U0001f600"}, ensure_ascii=False) + json.dumps(CALL)
    data = b"\0\0\0\0" + text.encode("utf-16-le")
    (fragment,) = carve(data)
    assert data[fragment.offset : fragment.offset + fragment.size] == json.dumps(CALL).encode("utf-16-le")


def test_deep_nesting_and_huge_numbers_do_not_raise():
    deep = b'{"id": ' + b"[" * 5000 + b"]" * 5000 + b"}"
    assert found(deep) == []
    assert found(b'{"jsonrpc": "2.0", "method": "tools/call", "id": ' + b"9" * 6000 + b"}") == []


def test_random_bytes_and_random_damage():
    source = random.Random(1)  # noqa: S311
    text = json.dumps({"model": "m", "messages": [{"role": "user", "content": "x" * 50}] * 5}).encode()
    for _ in range(300):
        damaged = bytearray(text)
        for _ in range(source.randrange(1, 6)):
            damaged[source.randrange(len(damaged))] = source.randrange(256)
        for fragment in carve(bytes(damaged)):
            assert isinstance(fragment.body, dict)
    assert found(bytes(source.randrange(256) for _ in range(200_000))) == []


HOSTILE = [
    b'{"id":' * 199 + b"[" + b"1," * 500_000 + b"1]" + b"}" * 199,
    b'{"id":' * 199 + b"[" + b"1," * 500_000 + b"01]" + b"}" * 199,
    b'{"id":' * 199 + b"[" + b"1," * 500_000 + b"1]" + b"}" * 198,
    b'{"id":' * 200_000,
    b'{"id":"' + b"a" * 3_000_000,
    '{"id":"'.encode("utf-16-le") * 100_000,
    b'{"id": "\\' * 100_000,
    b'{"id": {"jsonrpc": "' * 60_000,
    b'{"id": [{"id": 1}, ' * 60_000,
]


@pytest.mark.parametrize("data", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_repetition_stays_fast(data):
    started = time.monotonic()
    list(carve(data))
    assert time.monotonic() - started < 5


def test_chat_inside_another_protocol():
    turn = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    message = {"jsonrpc": "2.0", "id": 1, "method": "llm/ask", "params": {"body": turn}}
    assert [kind for kind, *_ in found(json.dumps(message).encode())] == ["request", "chat_request"]


def test_cut_off_request_names_the_tool_not_the_client():
    """Codex CLI writes _meta, with the client's own name, before the tool's name."""
    meta = {"io.modelcontextprotocol/clientInfo": {"name": "codex-mcp-client", "title": "a \"}{\" b"}}
    for params, tool in (
        ({"_meta": meta, "name": "read_text_file", "arguments": {"path": "/x" * 40}}, "read_text_file"),
        ({"_meta": meta, "arguments": {"name": "inner"}}, None),
        ({"arguments": [{"name": "inner"}], "name": "write_file", "more": "x" * 30}, "write_file"),
    ):
        text = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": params}).encode()
        (fragment,) = carve(text[:-12] + b"\0")
        assert not fragment.complete
        assert fragment.body.get("params", {}).get("name") == tool
