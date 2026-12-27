from dataclasses import replace

from helpers import pipe, process, stdio, table, tcp
from volatility3.plugins.agentlib import detect
from volatility3.plugins.agentlib.model import Descriptor
from volatility3.plugins.agentlib.rules import load_rules

RULES = load_rules()


def run(processes, speakers=()):
    return detect.detect(processes, RULES, lambda pid: pid in speakers)


def test_unlisted_agent_and_server_are_found_by_behaviour():
    client, server = stdio(100)
    processes = table(
        process(1, 0, "init", user=0),
        process(10, 1, "python3 work.py", descriptors=client),
        process(11, 10, "python3 helper.py", descriptors=server),
        process(12, 11, "sleep 60"),
        process(13, 1, "sleep 60"),
    )
    findings, sessions = run(processes, speakers={11})
    assert {pid: f.role for pid, f in findings.items()} == {10: "agent", 11: "tool_server", 12: "agent_child"}
    assert [(s.host, s.server) for s in sessions] == [(10, 11)]
    assert "drives tool server PID 11 over stdio" in findings[10].evidence


def test_language_server_shape_alone_is_no_finding():
    client, server = stdio(100)
    processes = table(process(10, 1, "editor", descriptors=client), process(11, 10, "pylsp", descriptors=server))
    assert run(processes) == ({}, [])


def test_unix_socket_pair_as_node_uses():
    def end(number, own, peer):
        return Descriptor(number, "unix", "", own, peer, True, True)

    processes = table(
        process(10, 1, "node app.js", descriptors=[end(20, 501, 500), end(21, 503, 502)]),
        process(11, 10, "node tool.js", descriptors=[end(0, 500, 501), end(1, 502, 503)]),
    )
    findings, sessions = run(processes, speakers={11})
    assert [(s.host, s.server) for s in sessions] == [(10, 11)]
    assert findings[11].tool == "unlisted tool server"


def test_wrappers_that_share_the_pipes():
    client, server = stdio(100)
    processes = table(
        process(10, 1, "codex", descriptors=client),
        process(11, 10, "npm exec @modelcontextprotocol/server-filesystem /srv", descriptors=server),
        process(12, 11, ["sh", "-c", "mcp-server-filesystem /srv"], descriptors=server),
        process(13, 12, "node /x/bin/mcp-server-filesystem /srv", descriptors=server),
    )
    findings, sessions = run(processes, speakers={13})
    assert findings[10].role == "agent" and findings[10].confidence == "high"
    assert {(s.host, s.server) for s in sessions} == {(10, 11), (10, 13)}
    assert findings[12].role == "agent_child"


def test_server_that_moved_its_pipes():
    client, _ = stdio(100)
    moved = [pipe(6, 100, "r"), pipe(7, 101, "w")]
    child = process(11, 10, "python3 helper.py", descriptors=moved)
    stranger = process(12, 1, "python3 other.py", descriptors=moved)
    processes = table(process(10, 1, "python3 work.py", descriptors=client), child, stranger)
    findings, sessions = run(processes, speakers={11, 12})
    assert [(s.host, s.server) for s in sessions] == [(10, 11)]
    assert 12 not in findings


def test_one_way_pipeline_is_no_session():
    processes = table(
        process(10, 1, "tail -f x", descriptors=[pipe(1, 7, "w")]),
        process(11, 1, "grep y", descriptors=[pipe(0, 7, "r"), pipe(1, 8, "w")]),
        process(12, 1, "tee z", descriptors=[pipe(0, 8, "r")]),
    )
    assert detect.stdio_sessions(processes) == []


def test_model_server_client():
    server, client = ("127.0.0.1", 8080), ("127.0.0.1", 50000)
    processes = table(
        process(10, 1, "llama-server", descriptors=[tcp(3, "LISTEN", server), tcp(4, "ESTABLISHED", server, client)]),
        process(11, 1, "curl http://127.0.0.1:8080", descriptors=[tcp(5, "ESTABLISHED", client, server)]),
        process(12, 1, "curl http://127.0.0.1:9", descriptors=[tcp(5, "ESTABLISHED", ("127.0.0.1", 1), ("::1", 9))]),
    )
    findings, _ = run(processes)
    assert findings[11].role == "model_client"
    assert findings[11].connections == ["TCP to 127.0.0.1:8080 (PID 10)"]
    assert findings[10].connections == ["TCP from PID 11", "listens on 127.0.0.1:8080"]
    assert 12 not in findings


def test_same_address_in_another_network_namespace():
    server, client = ("127.0.0.1", 8080), ("127.0.0.1", 50000)
    inside = Descriptor(5, "inet", "", protocol="TCP", state="ESTABLISHED", local=client, remote=server, network=2)
    processes = table(
        process(10, 1, "llama-server", descriptors=[tcp(3, "LISTEN", server)]),
        process(11, 1, "curl", descriptors=[inside]),
    )
    assert 11 not in run(processes)[0]


def test_orphan_keeps_its_marker():
    processes = table(process(1, 0, "init"), process(50, 1, "nc -l 4444", environment={"CLAUDECODE": "1"}))
    findings, _ = run(processes)
    assert (findings[50].role, findings[50].tool) == ("agent_child", "Claude Code")


def test_name_from_the_kernel_when_arguments_are_gone():
    findings, _ = run(table(replace(process(5, 1, "opencode"), arguments=())))
    assert findings[5].tool == "opencode"


def test_loops_in_damaged_parent_links():
    processes = table(process(5, 6, "claude"), process(6, 5, "bash"), process(7, 7, "bash"))
    findings, _ = run(processes)
    assert set(findings) == {5, 6}


def test_agent_that_is_itself_driven_over_pipes():
    outer, inner = stdio(100)
    client, server = stdio(200)
    for command, tool in (("claude", "Claude Code"), ("python3 agent.py", "unlisted agent")):
        processes = table(
            process(5, 1, "python3 editor.py", descriptors=outer),
            process(10, 5, command, descriptors=[*inner, *client]),
            process(20, 10, "python3 helper.py", descriptors=server),
            process(40, 5, "python3 other.py"),
        )
        findings, sessions = run(processes, speakers={10, 20})
        assert [(s.host, s.server) for s in sessions] == [(10, 20)]
        assert {pid: f.role for pid, f in findings.items()} == {10: "agent", 20: "tool_server"}
        assert findings[10].tool == tool


def test_worker_that_copies_its_parent_is_no_server():
    client, server = stdio(100)
    processes = table(process(10, 1, "python3 work.py", descriptors=client),
                      process(11, 10, "python3 work.py", descriptors=server))
    assert run(processes, speakers={11}) == ({}, [])


def test_listed_gateway_is_server_and_client():
    outer, inner = stdio(100)
    client, server = stdio(200)
    processes = table(
        process(10, 1, "claude", descriptors=outer),
        process(11, 10, "mcp-proxy", descriptors=[*inner, *client]),
        process(12, 11, "python3 helper.py", descriptors=server),
    )
    findings, sessions = run(processes, speakers={11, 12})
    assert [(s.host, s.server) for s in sessions] == [(10, 11), (11, 12)]
    assert findings[11].role == "tool_server"
