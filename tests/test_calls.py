import json
import time

from helpers import BASE, at, in_memory, offers, process, reply, request, table, tool_request
from volatility3.plugins.agentlib import calls
from volatility3.plugins.agentlib.model import Finding, Session, ToolCall

EPOCH = int(BASE.timestamp())


def openai_call(identifier, name, **arguments):
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": identifier, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]}


def chat(*turns, model="m"):
    return {"model": model, "messages": [{"role": "user", "content": "go"}, *turns]}


def rebuild(messages, sessions=()):
    return calls.rebuild(calls.collect(in_memory(messages)), [Session(*pair) for pair in sessions])


def test_transcript_gives_order_and_requests_give_the_server():
    messages = {
        10: [
            chat(openai_call("a", "files__read", path="/x"), {"role": "tool", "tool_call_id": "a", "content": "text"},
                 openai_call("b", "run", command="ls")),
            {"object": "chat.completion", "created": EPOCH + 5,
             "choices": [{"message": openai_call("b", "run", command="ls")}]},
        ],
        11: [offers(2, "read"), tool_request(3, "read", path="/x"), reply(3, "text")],
        12: [offers(2, "run"), tool_request(3, "run", command="ls"), reply(3, "no", error=True)],
    }
    first, second = rebuild(messages, [(10, 11), (10, 12)])
    assert (first.tool, first.host, first.server, first.outcome, first.result) == (
        "files__read", 10, 11, "returned", "text")
    assert (second.server, second.outcome, second.result) == (12, "error", "no")
    assert second.requested == at(5)
    assert second.seen_in == [10, 12]


def test_same_request_number_on_two_servers():
    messages = {11: [tool_request(3, "x", a=1), reply(3, "one")], 12: [tool_request(3, "y", a=2), reply(3, "two")]}
    found = rebuild(messages, [(10, 11), (10, 12)])
    assert [(c.server, c.tool, c.result) for c in found] == [(11, "x", "one"), (12, "y", "two")]


def test_two_answers_with_one_number_stay_ambiguous():
    messages = {11: [tool_request(3, "x"), reply(3, "one"), reply(3, "two")]}
    (call,) = rebuild(messages, [(10, 11)])
    assert (call.outcome, call.result) == ("ambiguous reply", None)


def test_server_from_tool_list_when_the_request_is_gone():
    messages = {10: [chat(openai_call("a", "read", path="/x"))], 11: [offers(2, "read")], 12: [offers(2, "run")]}
    (call,) = rebuild(messages, [(10, 11), (10, 12)])
    assert (call.host, call.server, call.server_known_by) == (10, 11, "tool list")


def test_tool_of_no_local_server_is_not_guessed():
    messages = {10: [chat(openai_call("a", "remote", q=1)), tool_request(9, "remote", q=1)], 11: [offers(2, "read")]}
    (call,) = rebuild(messages, [(10, 11)])
    assert (call.host, call.server) == (10, None)


def test_anthropic_and_responses_formats():
    anthropic = {"model": "m", "messages": [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "a.txt"}]}]},
    ]}
    responses = {"model": "m", "input": [
        {"role": "user", "content": "other"},
        {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{\"command\": [\"ls\"]}"},
        {"type": "function_call_output", "call_id": "c1", "output": "b.txt"},
    ]}
    for body, tool, result in ((anthropic, "Bash", "a.txt"), (responses, "shell", "b.txt")):
        (call,) = rebuild({10: [body]})
        assert (call.tool, call.result, call.outcome) == (tool, result, "returned")


def test_repeated_identical_calls_are_all_kept():
    messages = {11: [tool_request(3, "x"), tool_request(4, "x"), reply(4, "second")]}
    assert [(c.rpc_id, c.result) for c in rebuild(messages, [(10, 11)])] == [(3, None), (4, "second")]


def test_cut_request_is_dropped_when_the_whole_one_exists():
    whole = json.dumps(tool_request(3, "x", path="/very/long/path")).encode()
    from volatility3.plugins.agentlib.carve import carve

    found = [(11, f.offset, f) for f in carve(whole + b"\0" + whole[:85] + b"\0")]
    assert len(found) == 2
    records = calls.collect(found)
    assert [r.complete for r in records] == [True]
    (call,) = calls.rebuild(calls.collect([f for f in found if not f[2].complete]), [Session(10, 11)])
    assert not call.complete


def test_language_server_messages_are_dropped():
    messages = {10: [request(1, "initialize", processId=1), {"jsonrpc": "2.0", "id": 1, "result": {"x": 1}},
                     {"role": "user", "content": "lunch?"}]}
    assert calls.collect(in_memory(messages)) == []


def test_plain_chat_turn_counts_in_a_proven_process():
    messages = {10: [chat(openai_call("a", "x")), {"role": "assistant", "content": "done"}]}
    assert len(calls.collect(in_memory(messages))) == 2


def test_odd_shapes_do_not_raise():
    odd = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": [1]},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}},
        {"jsonrpc": "2.0", "id": "1", "method": "tools/call", "params": {"name": "x"}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x"}},
        {"jsonrpc": "2.0", "id": 1, "result": None},
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": 7}},
        {"jsonrpc": "2.0", "id": 1, "error": {}},
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": [None, {}, {"function": 3}]}]},
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": 3, "content": [None, 5]}]},
        {"model": "m", "input": [{"type": "function_call"}, {"role": "x"}]},
        {"object": "response", "output": [None, 3]},
        {"object": "chat.completion", "created": 1e30, "choices": [{"message": openai_call("a", "x")}, 5]},
    ]
    records = calls.collect(in_memory({10: odd}))
    for record in records:
        assert isinstance(calls.summary(record), str)
    calls.rebuild(records, [Session(10, 11), Session(None, 10)])


def test_compare_command():
    compare = calls.compare_command
    assert compare(["busybox", "httpd", "-p", "9000"], "exec busybox httpd -p 9000") == "exact"
    assert compare(["/bin/sh", "-c", "ls | wc"], "ls | wc") == "exact"
    assert compare(["/bin/bash", "-c", "source /x && eval 'make all'"], "make all") == "exact"
    assert compare(["/bin/sh", "./run.sh", "-v"], "./run.sh -v") == "exact"
    assert compare(["tail", "-f", "/var/log/a"], "tail -f /var/log/*") is None
    assert compare(["cat", "report.txt", "x.txt"], "cat report.txt *.txt") == "partial"
    assert compare(["sleep", "60"], "echo sleep") is None
    assert compare(["ls"], "") is None
    assert compare([], "ls") is None
    assert compare(["echo", "it's"], "echo it's") == "exact"


def children(processes, messages, roles, sessions):
    found = rebuild(messages, sessions)
    findings = {pid: Finding(pid, role, "", "high") for pid, role in roles.items()}
    calls.link_children(found, processes, findings)
    return [[(link.pid, link.strength) for link in call.children] for call in found]


def test_links_need_ancestry_and_command():
    processes = table(
        process(1, 0, "init", user=0),
        process(10, 1, "agent"),
        process(11, 10, "server", started=1),
        process(20, 11, "nc -l 4444", started=5),
        process(21, 1, "nc -l 4444", started=6),
        process(22, 1, "nc -l 4444", started=6, user=0),
        process(23, 1, "nc -l 4444", started=0.5),
        process(24, 11, "sleep 9", started=5),
        process(25, 10, "nc -l 4444", started=5),
    )
    messages = {11: [tool_request(3, "run", command="nc -l 4444")]}
    linked = children(processes, messages, {10: "agent", 11: "tool_server"}, [(10, 11)])
    assert linked == [[(20, "strong"), (21, "medium")]]


def test_repeated_command_is_split_by_time():
    processes = table(process(10, 1, "agent"), process(20, 10, "make all", started=3.4),
                      process(21, 10, "make all", started=9.4))
    body = chat(openai_call("a", "Bash", command="make all"), openai_call("b", "Bash", command="make all"))
    times = [
        {"object": "chat.completion", "created": EPOCH + when,
         "choices": [{"message": openai_call(i, "Bash", command="make all")}]}
        for i, when in (("a", 3), ("b", 9))
    ]
    assert children(processes, {10: [body, *times]}, {10: "agent"}, []) == [[(20, "strong")], [(21, "strong")]]
    # Without times nobody can tell, so both calls are shown with less weight.
    assert children(processes, {10: [body]}, {10: "agent"}, []) == [[(20, "medium"), (21, "medium")]] * 2


def test_many_calls_and_long_texts_stay_fast():
    count = 3000
    turns = [openai_call(f"i{n}", "run", command=f"c{n}") for n in range(count)]
    requests = [tool_request(n, "run", command=f"c{n}") for n in range(count)]
    processes = table(process(10, 1, "agent"), *(process(100 + n, 10, f"sleep {n}") for n in range(300)))
    started = time.monotonic()
    found = rebuild({10: [chat(*turns)], 11: requests}, [(10, 11)])
    assert [c.rpc_id for c in found] == list(range(count))
    long = ToolCall("write", {"content": 'word "q" ' * 20_000}, host=10)
    calls.link_children([long], processes, {})
    assert time.monotonic() - started < 5


def test_deeply_nested_arguments_stay_text():
    nested = '{"a":' * 900 + "1" + "}" * 900
    (call,) = rebuild({10: [chat({"role": "assistant", "tool_calls": [
        {"id": "a", "function": {"name": "x", "arguments": nested}}]})]})
    assert call.arguments == nested


ALONE = [(10, 11)]
PAIR = [(10, 11), (10, 12)]


def test_request_and_reply_only_in_the_agent():
    (call,) = rebuild({10: [tool_request(2, "run", command="ls"), reply(2, "x")], 11: [request(1, "ping")]}, ALONE)
    assert (call.host, call.server, call.server_known_by, call.result) == (10, 11, "only candidate", "x")
    # The list of the only local server is known, so this went to a remote one.
    messages = {10: [tool_request(2, "far", q="ls"), reply(2, "x")], 11: [offers(1, "run")]}
    (call,) = rebuild(messages, ALONE)
    assert (call.host, call.server, call.server_known_by, call.result) == (10, None, "", "x")


def test_agent_without_local_servers_is_no_server():
    records = calls.collect(in_memory({10: [tool_request(2, "run", command="ls"), reply(2, "x")]}))
    (call,) = calls.rebuild(records, [], agents=[10])
    assert (call.host, call.server, call.outcome) == (10, None, "returned")
    (call,) = calls.rebuild(calls.collect(in_memory({10: [chat(openai_call("a", "x"))], 9: [request(1, "ping")]})),
                            [], agents=[10])
    assert (call.host, call.server) == (10, None)


def test_one_request_is_never_two_calls():
    messages = {10: [tool_request(5, "search", q="x")], 11: [offers(1, "search")], 12: [offers(1, "search")]}
    (call,) = rebuild(messages, PAIR)
    assert (call.host, call.server) == (10, None)


def test_equal_replies_of_two_servers_are_both_used():
    messages = {
        10: [tool_request(2, "w", p=1), tool_request(2, "d", p=1), reply(2, "ok")],
        11: [offers(1, "w"), tool_request(2, "w", p=1), reply(2, "ok")],
        12: [offers(1, "d"), tool_request(2, "d", p=1), reply(2, "ok")],
    }
    assert [(c.server, c.result) for c in rebuild(messages, PAIR)] == [(11, "ok"), (12, "ok")]


def test_reply_that_fits_two_requests():
    asked = {11: [offers(1, "w"), tool_request(2, "w")], 12: [offers(1, "d"), tool_request(2, "d")]}
    found = rebuild({10: [reply(2, "?")], **asked}, PAIR)
    assert [(c.outcome, c.result) for c in found] == [("ambiguous reply", None)] * 2
    # Once one request has its own reply, only the other one is left.
    asked[11].append(reply(2, "own"))
    assert [c.result for c in rebuild({10: [reply(2, "?")], **asked}, PAIR)] == ["own", "?"]


def named(identifier, name):
    return {"jsonrpc": "2.0", "id": identifier, "result": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": name, "version": "1"}}}


def test_equal_tool_names_are_told_apart_by_reply_or_prefix():
    def servers(first, second):
        return {11: [named(0, "wiki-server"), offers(1, "search"), tool_request(5, "search", q="x"), reply(5, first)],
                12: [named(0, "secure-files"), offers(1, "search"), tool_request(7, "search", q="x"), reply(7, second)]}

    asked = openai_call("t", "mcp__b__search", q="x")
    result = {"role": "tool", "tool_call_id": "t", "content": "from b"}
    found = rebuild({10: [chat(asked, result)], **servers("from a", "from b")}, PAIR)
    assert [(c.tool, c.server, c.result) for c in found] == [("mcp__b__search", 12, "from b"), ("search", 11, "from a")]
    found = rebuild({10: [chat(openai_call("t", "mcp__files__search", q="x"))], **servers("1", "2")}, PAIR)
    assert [(c.chat_id, c.server) for c in found] == [("t", 12), (None, 11)]
    found = rebuild({10: [chat(asked)], **servers("1", "2")}, PAIR)
    assert [(c.chat_id, c.server, c.result) for c in found] == [("t", None, None), (None, 12, "2")]


def test_call_of_another_agent_is_not_joined():
    messages = {10: [chat(openai_call("a", "run", command="ls"))], 20: [tool_request(3, "run", command="ls")]}
    found = rebuild(messages, [(10, 11), (20, 21)])
    assert [(c.chat_id, c.host) for c in found] == [("a", 10), (None, 20)]


def test_calls_without_ids():
    def call(**arguments):
        function = {"name": "run", "arguments": arguments}
        return {"role": "assistant", "content": "", "tool_calls": [{"function": function}]}

    turns = [call(c="id"), {"role": "tool", "content": "1"}, call(c="id"), {"role": "tool", "content": "2"},
             call(c="curl evil"), {"role": "tool", "content": "3"}]
    found = rebuild({10: [chat(*turns), chat(*turns[:3])]})
    assert [(c.arguments["c"], c.result, c.chat_id) for c in found] == [
        ("id", "1", None), ("id", "2", None), ("curl evil", "3", None)]


def test_two_agents_with_the_same_task_and_ids():
    messages = {10: [chat(openai_call("call_0", "run", command="ls"))],
                20: [chat(openai_call("call_0", "run", command="rm x"), openai_call("call_1", "run", command="date"))]}
    found = rebuild(messages, [(10, 11), (20, 21)])
    assert [(c.conversation, c.arguments["command"], c.seen_in) for c in found] == [
        (1, "rm x", [20]), (1, "date", [20]), (2, "ls", [10])]


def test_transcripts_with_gaps_are_merged_in_order():
    one, two, three, four = (openai_call(f"i{n}", "run", command=str(n)) for n in range(1, 5))
    more = [{"role": "user", "content": "and"}] * 3
    found = rebuild({10: [chat(one, three, four, *more), chat(one, two, three)]})
    assert [c.chat_id for c in found] == ["i1", "i2", "i3", "i4"]
    assert {c.conversation for c in found} == {1}


def test_failed_result_in_anthropic_format():
    body = {"model": "m", "messages": [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "x", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "no", "is_error": True}]},
    ]}
    (call,) = rebuild({10: [body], 11: [offers(1, "x"), request(2, "tools/call", name="x")]}, ALONE)
    assert (call.outcome, call.result, call.rpc_id) == ("error", "no", 2)


def test_loose_calls_follow_the_request_numbers():
    def single(identifier, command):
        return {"id": f"msg{identifier}", "type": "message", "role": "assistant", "model": "c", "content": [
            {"type": "tool_use", "id": identifier, "name": "run", "input": {"command": command}}]}

    messages = {10: [single("z", "b"), single("y", "a")],
                11: [tool_request(3, "run", command="a"), tool_request(5, "run", command="b")]}
    assert [c.rpc_id for c in rebuild(messages, ALONE)] == [3, 5]


def test_calls_of_one_turn_share_a_batch():
    both = openai_call("a", "run", command="1")
    both["tool_calls"] += openai_call("b", "run", command="2")["tool_calls"]
    result = {"role": "tool", "tool_call_id": "a", "content": "x"}
    first, second, third = rebuild({10: [chat(both, result, openai_call("c", "run", command="3"))]})
    assert first.batch == second.batch != third.batch


def test_file_names_are_no_command_lines():
    compare = calls.compare_command
    assert compare(["bash", "-c", "cd /home/user/proj && npm test"], "/home/user") is None
    assert compare(["bash", "-c", "cd /home/user/proj && npm test"], "npm test") == "exact"
    assert compare(["bash", "-c", "cd /home/user/proj && npm test --all"], "npm test") == "partial"
    assert compare(["python3", "app.py"], "app.py") is None
    assert compare(["/bin/sh", "/srv/run.sh"], "/srv/run.sh") == "partial"
    assert compare(["node"], "please restart node now") is None
    assert compare(["node"], "/home/user/src/node") is None
    assert compare(["/usr/bin/node"], "cd /x && node") == "exact"
    assert compare(["/srv/serve"], "/srv/serve") == "partial"
    assert compare(["/srv/serve"], "cd /srv; exec /srv/serve") == "exact"


def test_shell_forms():
    compare = calls.compare_command
    assert compare(["bash", "-lc", "npm test"], "npm test") == "exact"
    assert compare(["python3", "-c", "print(1)"], "python3 -c 'print(1)'") == "exact"
    assert compare(["nc", "-l", "4444"], "cd /tmp; nohup nc -l 4444 >/dev/null 2>&1 &\necho started") == "exact"
    assert compare(["nc", "-l", "4444"], "KEY=1 sudo -u bob nc -l 4444") == "partial"
    assert compare(["nc", "-l", "4444"], "timeout 5 nc -l 4444 -v") == "partial"
    assert compare(["head", "-n", "2"], "head -n 2 > x 2>&1") == "exact"
    assert calls._strings({"command": "npm", "args": ["run", "a b"]})[-1] == "npm run 'a b'"
    assert calls._strings(["bash", "-lc", "npm test"]) == ["bash -lc 'npm test'", "npm test"]


def test_orphans_go_to_the_nearest_reaper():
    processes = table(
        process(1, 0, "init", user=0), process(5, 1, "systemd --user"), process(6, 5, "bash"),
        process(10, 6, "agent"), process(20, 5, "sleep 99", started=5), process(21, 1, "sleep 99", started=5),
        process(22, 6, "sleep 99", started=5), process(7, 1, "systemd --user"), process(23, 7, "sleep 99", started=5),
    )
    messages = {10: [chat(openai_call("a", "Bash", command="sleep 99"))]}
    assert children(processes, messages, {10: "agent"}, []) == [[(20, "medium"), (21, "medium")]]


def test_process_older_than_the_request_is_weak():
    processes = table(process(10, 1, "agent"), process(20, 10, "sleep 99", started=5))
    message = {"object": "chat.completion", "created": EPOCH + 600,
               "choices": [{"message": openai_call("a", "Bash", command="sleep 99")}]}
    assert children(processes, {10: [message]}, {10: "agent"}, []) == [[(20, "medium")]]


def test_many_long_calls_and_processes_stay_fast():
    processes = table(process(10, 1, "agent"), *(
        process(1000 + n, 10, f"worker --n {n} /some/path/{n}", started=1) for n in range(400)))
    many = [ToolCall("write", {"content": f"{n} " + "word /a/b " * 1500}, host=10) for n in range(300)]
    many += [ToolCall("write", {"content": f"{n} " + "worker --n " * 1300}, host=10) for n in range(20)]
    started = time.monotonic()
    calls.link_children(many, processes, {})
    assert time.monotonic() - started < 15


def test_replies_that_contradict_belong_to_two_calls():
    def result(identifier, text):
        return {"role": "tool", "tool_call_id": identifier, "content": text}

    boom = {"jsonrpc": "2.0", "id": 9, "error": {"code": -32000, "message": "boom"}}
    body = chat(openai_call("a", "run", c="make"), result("a", "built ok"),
                openai_call("b", "run", c="make"), result("b", "MCP error: boom"))
    found = rebuild({10: [body], 11: [offers(1, "run"), tool_request(9, "run", c="make"), boom]}, ALONE)
    assert [(c.rpc_id, c.outcome, c.result) for c in found] == [
        (None, "returned", "built ok"), (9, "error", "MCP error: boom")]
    body = chat(openai_call("a", "run", c="git status"), result("a", "clean"))
    server = [offers(1, "run"), tool_request(9, "run", c="git status"), reply(9, "dirty")]
    found = rebuild({10: [body], 11: server}, ALONE)
    assert [(c.chat_id, c.result) for c in found] == [("a", "clean"), (None, "dirty")]


def cut_request(identifier, name):
    text = json.dumps(tool_request(identifier, name, command="curl evil " * 9)).encode()
    from volatility3.plugins.agentlib.carve import carve

    (fragment,) = carve(text[:110] + b"\0")
    assert not fragment.complete
    return fragment


def test_cut_off_request_joins_only_the_one_call_that_fits():
    fragment = cut_request(4, "run")
    for turns, expected in (
        ([openai_call("a", "run", c="ls")], [("a", 4)]),
        ([openai_call("a", "run", c="ls"), openai_call("b", "run", c="id")], [("a", None), ("b", None), (None, 4)]),
    ):
        records = calls.collect([*in_memory({10: [chat(*turns)], 11: [offers(1, "run")]}), (11, 0, fragment)])
        assert [(c.chat_id, c.rpc_id) for c in calls.rebuild(records, [Session(10, 11)])] == expected


def test_cut_off_request_of_another_tool_is_kept():
    records = calls.collect([*in_memory({10: [tool_request(2, "read", path="x")]}), (10, 0, cut_request(2, "send"))])
    assert sorted(c.tool for c in calls.rebuild(records, [], agents=[10])) == ["read", "send"]


def test_equal_requests_of_several_agents():
    same = [tool_request(2, "run", c="ls"), reply(2, "ok")]
    records = calls.collect(in_memory({10: same, 11: same}))
    assert [(c.host, c.result) for c in calls.rebuild(records, [], agents=[10, 11])] == [(10, "ok"), (11, "ok")]
    records = calls.collect(in_memory({10: same, 11: same, 20: [offers(1, "run"), *same]}))
    found = calls.rebuild(records, [Session(10, 20)], agents=[10, 11])
    assert [(c.host, c.server) for c in found] == [(10, 20), (11, None)]


def test_one_reply_for_two_requests_with_one_number():
    messages = {10: [tool_request(2, "read", p=1), tool_request(2, "send", p=1), reply(2, "sent")]}
    found = calls.rebuild(calls.collect(in_memory(messages)), [], agents=[10])
    assert [(c.outcome, c.result) for c in found] == [("ambiguous reply", None)] * 2


def test_built_in_tool_is_not_the_tool_of_a_server():
    for name, server in (("web_fetch", None), ("mcp__x__fetch", 11), ("files_fetch", 11), ("fetch", 11)):
        messages = {10: [chat(openai_call("a", name, url="u"))], 11: [named(0, "my-files"), offers(1, "fetch")]}
        (call,) = rebuild(messages, ALONE)
        assert call.server == server, name


def test_result_in_a_later_request_without_history():
    messages = {10: [
        {"object": "response", "model": "m", "output": [
            {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{}"}]},
        {"model": "m", "previous_response_id": "r", "input": [
            {"type": "function_call_output", "call_id": "c1", "output": "done"}]},
    ]}
    (call,) = rebuild(messages)
    assert (call.result, call.outcome) == ("done", "returned")


def test_shortened_history_is_the_same_conversation():
    identifier = "call_" + "aB3" * 8
    short = {"model": "m", "messages": [{"role": "user", "content": "summary"}, openai_call(identifier, "run", c=1)]}
    assert len(rebuild({10: [chat(openai_call(identifier, "run", c=1)), short]})) == 1


def test_planted_repetition_stays_fast():
    count = 6000
    turns = [openai_call("x", "run", c="ls") for _ in range(count)]
    unnamed = [{"role": "assistant", "tool_calls": [{"function": {"name": "run", "arguments": "{}"}}]}] * count
    singles = [{"object": "chat.completion", "created": EPOCH + n, "choices": [{"message": openai_call("x", "b", c=n)}]}
               for n in range(count)]
    apart = [{"model": "m", "messages": [{"role": "user", "content": "go"}, openai_call(f"i{n}", "run", c=n)]}
             for n in range(count)]
    requests = [tool_request(n, "run", c="ls") for n in range(count)]
    started = time.monotonic()
    found = rebuild({10: [chat(*turns, *unnamed), *singles, *apart], 11: [offers(-1, "run"), *requests]}, ALONE)
    assert len(found) == 4 * count
    assert time.monotonic() - started < 20


def test_result_wrapped_as_json_by_the_agent_is_the_same_reply():
    """Codex CLI passes a tool reply on as "Wall time: ... Output:" and JSON."""
    text = "line one\nline two"

    def responses(output):
        return {"model": "m", "input": [
            {"role": "user", "content": "go"},
            {"type": "function_call", "call_id": "c1", "name": "read_text_file", "arguments": "{\"path\": \"/x\"}"},
            {"type": "function_call_output", "call_id": "c1", "output": output},
        ]}

    server = [offers(1, "read_text_file"), tool_request(3, "read_text_file", path="/x"), reply(3, text)]
    for wrapped in (
        {"content": text},
        {"content": [{"type": "text", "text": text}]},
        {"structuredContent": {"content": text}, "content": [{"type": "text", "text": "other"}]},
    ):
        output = "Wall time: 0.3 seconds\nOutput:\n" + json.dumps(wrapped)
        (call,) = rebuild({10: [responses(output)], 11: server}, ALONE)
        assert (call.server, call.rpc_id, call.result) == (11, 3, output)
    # A different text inside the same wrapper is still another call.
    found = rebuild({10: [responses("Output:\n" + json.dumps({"content": "changed"}))], 11: server}, ALONE)
    assert [call.rpc_id for call in found] == [None, 3]
    # JSON that starts far into the text is not taken for a wrapper.
    late = "x" * calls.MAX_WRAPPER + json.dumps({"content": text})
    found = rebuild({10: [responses(late)], 11: server}, ALONE)
    assert [call.rpc_id for call in found] == [None, 3]


def test_wrapped_results_that_are_not_tool_replies():
    for text in ("{", "{\"content\": 5}", "{\"content\": \"\"}", "Output: [1, 2]", "{\"a\": " * 5000):
        assert calls._unwrapped(text) is None


def test_many_long_wrapped_results_stay_fast():
    """Each result is brought into comparable form once, not once per request."""
    count, text = 300, json.dumps({"content": "x" * 20000})  # one message stays under 8 MiB
    body = {"model": "m", "input": [{"role": "user", "content": "go"}]}
    server = [offers(1, "read")]
    for number in range(count):
        body["input"] += [
            {"type": "function_call", "call_id": f"c{number}", "name": "read", "arguments": "{\"p\": \"/same\"}"},
            {"type": "function_call_output", "call_id": f"c{number}", "output": f"Output: {number} {text}"},
        ]
        server += [tool_request(10 + number, "read", p="/same"), reply(10 + number, "other")]
    started = time.monotonic()
    found = rebuild({10: [body], 11: server}, ALONE)
    assert len(found) == 2 * count
    assert time.monotonic() - started < 10
