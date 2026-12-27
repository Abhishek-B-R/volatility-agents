import datetime
import time

from helpers import at, process, table
from volatility3.plugins.agentlib import timeline
from volatility3.plugins.agentlib.model import ChildLink, Finding, Session, ToolCall


def test_order_and_bounds():
    processes = table(process(10, 1, "agent", started=1.5), process(11, 10, "server", started=2.5),
                      process(20, 11, "nc -l 1", started=7.2))
    findings = {p: Finding(p, r, "", "high") for p, r in ((10, "agent"), (11, "tool_server"), (20, "agent_child"))}
    common = {"host": 10, "server": 11, "conversation": 1}
    calls = [
        ToolCall("a", {}, 1, requested=at(2), **common),
        ToolCall("b", {}, 2, **common),
        ToolCall("c", {}, 3, children=[ChildLink(20, "strong", "")], **common),
        ToolCall("d", {}, 4, requested=at(9), **common),
    ]
    events = timeline.build(processes, findings, [Session(10, 11, at(9), at(10))], calls, {10: ["Key", "Key"]})
    assert [(e.kind, e.call or e.pid) for e in events] == [
        ("process", 10), ("process", 11), ("tool call", 1), ("tool call", 2), ("tool call", 3), ("process", 3),
        ("tool call", 4), ("pipe", 10), ("pipe", 11),
    ]
    assert events[0].detail.endswith("holds 2 x Key")
    unknown = events[3]
    assert (unknown.time, unknown.after, unknown.before) == (None, at(2.5), at(7.2))
    assert timeline.describe_time(unknown) == (
        "order only: after 2026-12-01 09:00:02.500000, before 09:00:07.200000"
    )


def test_bounds_in_one_second_look_different():
    event = timeline.Event("tool call", 1, "", timeline.ORDER, after=at(18), before=at(18.402432))
    assert timeline.describe_time(event) == "order only: after 2026-12-01 09:00:18, before 09:00:18.402432"
    event.before = at(18) + datetime.timedelta(days=1)
    assert timeline.describe_time(event) == "order only: after 2026-12-01 09:00:18, before 2026-12-02 09:00:18"
    event.after = None
    assert timeline.describe_time(event) == "order only: before 2026-12-02 09:00:18"


def test_calls_without_any_anchor():
    calls = [ToolCall("a", {}, 1, rpc_id=3, host=1, server=2),
             ToolCall("b", {}, 2, rpc_id=4, host=1, server=2, complete=False), ToolCall("c", {}, 3)]
    events = timeline.build({}, {}, [], calls, {})
    assert [timeline.describe_time(e) for e in events] == [*[timeline.SERVER_ORDER] * 2, timeline.NO_ORDER]
    assert "(cut off)" in events[1].detail


def test_process_without_start_time():
    unknown = process(10, 1, "agent")
    unknown = type(unknown)(10, 1, "agent")
    events = timeline.build({10: unknown}, {10: Finding(10, "agent", "", "high")}, [], [], {})
    assert events[0].time is None


def test_calls_to_different_servers_do_not_bound_each_other():
    processes = table(process(10, 1, "agent", started=1), process(11, 10, "a", started=2),
                      process(12, 10, "b", started=30), process(20, 12, "make", started=40))
    findings = {pid: Finding(pid, "tool_server", "", "high") for pid in processes}
    calls = [
        ToolCall("x", {}, 1, rpc_id=1, host=10, server=11),
        ToolCall("y", {}, 2, rpc_id=2, host=10, server=12, children=[ChildLink(20, "strong", "")]),
    ]
    first, second = (e for e in timeline.build(processes, findings, [], calls, {}) if e.kind == "tool call")
    assert (first.after, first.before) == (at(2), None)
    assert (second.after, second.before) == (at(30), at(40))
    assert first.source == timeline.SERVER_ORDER


def test_contradicting_clocks_are_admitted():
    processes = table(process(10, 1, "agent", started=1), process(20, 10, "make", started=5))
    findings = {pid: Finding(pid, "agent", "", "high") for pid in processes}
    calls = [
        ToolCall("x", {}, 1, conversation=1, host=10, requested=at(9)),
        ToolCall("y", {}, 2, conversation=1, host=10, children=[ChildLink(20, "strong", "")]),
    ]
    events = timeline.build(processes, findings, [], calls, {})
    (event,) = (e for e in events if e.call == 2 and e.kind == "tool call")
    assert (event.after, event.before) == (None, None)
    assert timeline.describe_time(event) == timeline.CLOCKS_DISAGREE


def test_calls_asked_for_together_do_not_bound_each_other():
    processes = table(process(10, 1, "agent", started=1), process(21, 10, "sleep 1", started=10),
                      process(22, 10, "sleep 2", started=9))
    findings = {10: Finding(10, "agent", "", "high"), **{p: Finding(p, "agent_child", "", "high") for p in (21, 22)}}
    calls = [
        ToolCall("x", {}, 1, conversation=1, batch=0, host=10, children=[ChildLink(21, "strong", "")]),
        ToolCall("y", {}, 2, conversation=1, batch=0, host=10, children=[ChildLink(22, "strong", "")]),
        ToolCall("z", {}, 3, conversation=1, batch=0, host=10),
        ToolCall("w", {}, 4, conversation=1, batch=1, host=10),
    ]
    events = timeline.build(processes, findings, [], calls, {})
    asked = {e.call: (e.after, e.before) for e in events if e.kind == "tool call"}
    assert asked == {1: (at(1), at(10)), 2: (at(1), at(9)), 3: (at(1), None), 4: (at(10), None)}
    order = [f"call {e.call}" if e.kind == "tool call" else e.pid for e in events]
    assert order == [10, "call 2", 22, "call 1", "call 3", 21, "call 4"]


def test_process_older_than_its_request_keeps_its_row():
    processes = table(process(10, 1, "agent", started=1), process(20, 10, "make", started=5),
                      process(30, 10, "other", started=50))
    findings = {pid: Finding(pid, "agent_child", "", "high") for pid in processes}
    call = ToolCall("x", {}, 1, conversation=1, host=10, requested=at(60), children=[ChildLink(20, "medium", "")])
    assert [e.kind for e in timeline.build(processes, findings, [], [call], {})] == ["process"] * 3 + ["tool call"]


def test_only_sure_links_say_something_about_time():
    processes = table(process(10, 1, "agent", started=1), process(20, 10, "npm run dev", started=10))
    findings = {10: Finding(10, "agent", "", "high"), 20: Finding(20, "agent_child", "", "high")}
    link = ChildLink(20, "medium", "2 calls fit")
    calls = [ToolCall("x", {}, n, conversation=1, batch=n, host=10, children=found)
             for n, found in ((1, [link]), (2, []), (3, [link]))]
    events = timeline.build(processes, findings, [], calls, {})
    assert {(e.after, e.before) for e in events if e.kind == "tool call"} == {(at(1), None)}
    assert "(perhaps by call 1 or 3)" in next(e.detail for e in events if e.pid == 20)


def test_numbers_of_unknown_servers_order_nothing():
    calls = [ToolCall("x", {}, 1, rpc_id=2, host=10), ToolCall("y", {}, 2, rpc_id=5, host=10)]
    events = timeline.build({}, {}, [], calls, {})
    assert [timeline.describe_time(e) for e in events] == [timeline.NO_ORDER] * 2


def test_many_calls_stay_fast():
    calls = [ToolCall("x", {}, n, conversation=1, batch=n, host=10) for n in range(20_000)]
    started = time.monotonic()
    assert [e.call for e in timeline.build({}, {}, [], calls, {})] == list(range(20_000))
    assert time.monotonic() - started < 15
