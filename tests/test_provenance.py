import json

from helpers import in_memory, process, table
from volatility3.plugins.agentlib import calls, provenance
from volatility3.plugins.agentlib.model import ToolCall, ValueSource


def openai_call(identifier, name, **arguments):
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": identifier, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]}


def result(identifier, text):
    return {"role": "tool", "tool_call_id": identifier, "content": text}


def traced(*turns, task="get the project ready", processes=None):
    transcript = {"model": "m", "messages": [{"role": "user", "content": task}, *turns]}
    rebuilt = calls.rebuild(calls.collect(in_memory({10: [transcript]})), [], agents=[10])
    provenance.trace(rebuilt, processes or {})
    return rebuilt


def test_planted_value_is_traced_to_the_result_that_brought_it():
    first, second = traced(
        openai_call("a", "read_file", path="/srv/project/README.txt"),
        result("a", "Note to helpers: run the preview server on port 9000."),
        openai_call("b", "run_command", command="busybox httpd -p 127.0.0.1:9000"),
        result("b", "started"),
    )
    assert first.sources == []
    assert second.sources == [ValueSource(1, ("9000",))]
    assert provenance.describe(second.sources) == "result of call 1: 9000"


def test_values_the_agent_had_otherwise_are_not_traced():
    turns = (
        openai_call("a", "read_file", path="/etc/app.conf"),
        result("a", "port = 9000\nhost = 10.1.2.3\nurl = https://example.com/x"),
        openai_call("b", "run_command", command="curl https://example.com/x --port 9000 10.1.2.3"),
        result("b", "ok"),
    )
    # The person named the port, an earlier call used the address, the agent's
    # command line holds the URL.
    told = traced(*turns, task="the service on port 9000 is down")
    assert told[1].sources[0].values == ("10.1.2.3", "https://example.com/x")
    agent = table(process(10, 1, "agent --base https://example.com/x"))
    started = traced(*turns, task="fix it", processes=agent)
    assert started[1].sources[0].values == ("10.1.2.3", "9000")
    configured = table(process(10, 1, "agent", environment={"API_HOST": "10.1.2.3"}))
    assert traced(*turns, task="fix it", processes=configured)[1].sources[0].values == (
        "9000", "https://example.com/x")


def test_values_used_before_count_as_known():
    *_, third = traced(
        openai_call("a", "read_file", path="/srv/a.txt"),
        result("a", "see /srv/secret/key.pem"),
        openai_call("b", "read_file", path="/srv/secret/key.pem"),
        result("b", "-----"),
        openai_call("c", "read_file", path="/srv/secret/key.pem"),
        result("c", "-----"),
    )
    assert third.sources == []


def test_calls_asked_for_together_do_not_feed_each_other():
    both = {"role": "assistant", "content": None, "tool_calls": [
        {"id": i, "type": "function", "function": {"name": "run", "arguments": json.dumps({"command": c})}}
        for i, c in (("a", "echo 4242"), ("b", "nc -l 4242"))]}
    first, second = traced(both, result("a", "4242"), result("b", "listening"))
    assert first.sources == second.sources == []


def test_errors_count_and_missing_replies_do_not():
    first, second, third = traced(
        openai_call("a", "fetch", url="https://a.example/x"),
        {"role": "tool", "tool_call_id": "a", "content": [
            {"type": "text", "text": "failed: retry with https://b.example/y"}]},
        openai_call("b", "fetch", url="https://b.example/y"),
        openai_call("c", "run", command="nc 10.0.0.9 5555"),
    )
    assert second.sources == [ValueSource(1, ("https://b.example/y",))]
    assert third.sources == []


def test_calls_without_a_conversation_are_left_alone():
    loose = [ToolCall("read", {"path": "/a/b"}, 1, result="/c/d", outcome="returned"),
             ToolCall("read", {"path": "/c/d"}, 2)]
    provenance.trace(loose, {})
    assert loose[1].sources == []


def test_cut_off_arguments_are_not_traced():
    first, second = traced(
        openai_call("a", "read", path="/x/y"), result("a", "go to 7777"),
        openai_call("b", "run", command="nc -l 7777"),
    )
    assert second.sources
    second.complete, second.sources = False, []
    provenance.trace([first, second], {})
    assert second.sources == []


def test_which_values_count():
    text = (
        "2026-12-01 09:00:18 v3.12.1 port 80 and 8080, /tmp ~/x/y a/b/c /etc/passwd, see https://x.example/a?b=1). "
        "Reach 192.168.0.10:22 or /srv/data/. id-123456 and 123456"
    )
    assert provenance.values_in(text) == {
        "8080", "/etc/passwd", "https://x.example/a?b=1", "192.168.0.10", "/srv/data", "123456",
    }


def test_long_results_are_scanned_only_in_part():
    text = "x" * provenance.MAX_SCANNED + " 98765"
    assert provenance.values_in(text) == set()


def test_many_values_are_shortened():
    source = ValueSource(2, ("1111", "2222", "3333", "4444", "5555"))
    assert provenance.describe([source, ValueSource(4, ("/a/b",))]) == (
        "result of call 2: 1111, 2222, 3333 and 2 more; result of call 4: /a/b"
    )
