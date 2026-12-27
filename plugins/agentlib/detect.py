"""Decide which processes are agents, model servers and tool servers."""

from __future__ import annotations

from collections import defaultdict
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .model import Descriptor, Finding, Process, Session
from .rules import RuleSet, match_process

Probe = Callable[[int], bool]


def stdio_sessions(processes: Dict[int, Process]) -> List[Session]:
    """Find programs that exchange data with one other process over two pipes.

    That is how tool servers are attached to an agent. Language servers and
    other helpers are attached the same way, so this alone proves nothing.

    The pipes start out as standard input and output. Some servers, such as
    those built with the official Python SDK, move them to other numbers so
    that stray prints cannot disturb the protocol. Other numbers are therefore
    accepted too, but only between a parent and its own child.
    """
    holders: Dict[Tuple[str, int], List[Tuple[int, Descriptor]]] = defaultdict(list)
    for process in processes.values():
        for descriptor in process.descriptors:
            if descriptor.kind in ("pipe", "unix"):
                holders[(descriptor.kind, descriptor.identity)].append((process.pid, descriptor))

    def far_ends(own: Descriptor, pid: int, writes: bool) -> Set[int]:
        wanted = own.peer if own.kind == "unix" else own.identity
        ends = set()
        for other, descriptor in holders.get((own.kind, wanted), ()):
            usable = descriptor.writable if writes else descriptor.readable
            # Programs started through a wrapper share the same standard streams.
            if other != pid and usable and (own.kind == "unix" or descriptor.number > 2):
                ends.add(other)
        return ends

    sessions = []
    for process in processes.values():
        channels = [d for d in process.descriptors if d.kind in ("pipe", "unix")]
        standard = {d.number: d for d in channels if d.number in (0, 1)}
        hosts: Set[int] = set()
        incoming = outgoing = None
        if len(standard) == 2:
            incoming, outgoing = standard[0], standard[1]
            hosts = far_ends(incoming, process.pid, writes=True) & far_ends(outgoing, process.pid, writes=False)
        if process.parent in hosts:
            hosts = {process.parent}
        if not hosts:
            sources = [d for d in channels if d.readable and process.parent in far_ends(d, process.pid, writes=True)]
            targets = [d for d in channels if d.writable and process.parent in far_ends(d, process.pid, writes=False)]
            # Two different channels: a single socket pair is ordinary messaging.
            pairs = [(a, b) for a in sources for b in targets if a.identity != b.identity]
            if pairs:
                incoming, outgoing = pairs[0]
                hosts = {process.parent}
        if incoming is None or outgoing is None:
            continue
        for host in sorted(hosts):
            sessions.append(Session(host, process.pid, incoming.last_write, outgoing.last_write))
    return sorted(sessions, key=lambda s: (s.host or 0, s.server or 0))


def tcp_links(processes: Dict[int, Process]) -> List[Tuple[int, Optional[int], Descriptor]]:
    """Return (client, server or None, client descriptor) for established TCP."""
    listeners: Dict[Tuple[int, int], List[Tuple[str, int]]] = defaultdict(list)
    accepted: Dict[Tuple[int, Tuple[str, int], Tuple[str, int]], int] = {}
    established = []
    for process in processes.values():
        for d in process.descriptors:
            if d.kind != "inet" or d.protocol != "TCP":
                continue
            if d.state == "LISTEN":
                listeners[(d.network, d.local[1])].append((d.local[0], process.pid))
            elif d.state == "ESTABLISHED":
                accepted[(d.network, d.local, d.remote)] = process.pid
                established.append((process.pid, d))
    links = []
    for pid, d in established:
        if any(owner == pid for _, owner in listeners.get((d.network, d.local[1]), ())):
            continue  # the accepting side
        server = accepted.get((d.network, d.remote, d.local))
        if server is None:
            for address, owner in listeners.get((d.network, d.remote[1]), ()):
                if address == d.remote[0] and owner != pid:
                    server = owner
        links.append((pid, server, d))
    return links


def descendants(processes: Dict[int, Process], roots: Iterable[int]) -> Dict[int, int]:
    """Map every descendant of the roots to its nearest root."""
    children = defaultdict(list)
    for process in processes.values():
        if process.pid != process.parent:
            children[process.parent].append(process.pid)
    wanted = set(roots)
    found: Dict[int, int] = {}
    for root in sorted(wanted):
        pending = [root]
        visited: Set[int] = set()
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            for child in children.get(current, ()):
                if child not in wanted:
                    found[child] = root
                    pending.append(child)
    return found


def _endpoint(address: Tuple[str, int]) -> str:
    host = f"[{address[0]}]" if ":" in address[0] else address[0]
    return f"{host}:{address[1]}"


def _tool_sessions(
    processes: Dict[int, Process], findings: Dict[int, Finding], probe: Optional[Probe]
) -> List[Tuple[Session, bool]]:
    """Pick the stdio sessions that lead to a tool server.

    The second value says whether the server holds protocol messages. Messages
    alone do not show which pipe carried them. An agent that is itself driven
    over pipes, by an editor or a script, holds those of its own tool servers.
    """
    roles = {pid: finding.role for pid, finding in findings.items()}
    likely: List[Tuple[Session, bool]] = []
    for session in stdio_sessions(processes):
        if session.host is None or session.server is None:
            continue
        client, server = processes[session.host], processes[session.server]
        named = roles.get(server.pid) == "tool_server"
        # A copy of its parent is a worker, and holds what the parent held.
        copy = server.parent == client.pid and server.arguments == client.arguments
        if roles.get(server.pid) in ("agent", "model_server") or (copy and not named):
            continue
        spoken = probe(server.pid) if probe else False
        if spoken or (named and server.parent == client.pid):
            likely.append((session, spoken))
    hosts = {session.host for session, _ in likely}
    return [
        (session, spoken) for session, spoken in likely
        if session.server not in hosts or roles.get(session.server or 0) == "tool_server"
    ]


def detect(
    processes: Dict[int, Process], rules: RuleSet, probe: Optional[Probe] = None
) -> Tuple[Dict[int, Finding], List[Session]]:
    """Return the findings by PID and the tool sessions between them.

    probe(pid) says whether the memory of a process holds valid Model Context
    Protocol messages. It is only called for programs attached over stdio.
    """
    findings: Dict[int, Finding] = {}
    for process in processes.values():
        if process.kernel_thread:
            continue
        # The kernel's own copy of the name survives when the arguments do not.
        arguments = process.arguments or (process.comm,)
        matches = match_process(rules, arguments, process.environment, process.executable)
        if not matches:
            continue
        # What a program is says more than who started it.
        main = min(matches, key=lambda m: (m.rule.role == "agent_child", m.strength != "strong"))
        findings[process.pid] = Finding(
            process.pid,
            main.rule.role,
            main.rule.name,
            "high" if main.strength == "strong" else "medium",
            [match.evidence for match in matches],
        )

    sessions = []
    for session, spoken in _tool_sessions(processes, findings, probe):
        host, server = session.host, session.server
        if host is None or server is None:
            continue
        sessions.append(session)
        known = findings.get(server)
        if known is None or known.role == "agent_child":
            known = Finding(server, "tool_server", "unlisted tool server", "high",
                            known.evidence if known else [])
            findings[server] = known
        if spoken:
            known.confidence = "high"
            known.evidence.append("valid MCP messages in memory")
        known.evidence.append(f"its input and output lead to PID {host}")
        client = findings.get(host)
        if client is None or client.role == "agent_child":
            client = Finding(host, "agent", "unlisted agent", "high", client.evidence if client else [])
            findings[host] = client
        elif client.role == "agent":
            client.confidence = "high"
        client.evidence.append(f"drives tool server PID {server} over stdio")

    for session in sessions:
        if session.host is not None and session.server is not None:
            findings[session.host].connections.append(f"stdio to PID {session.server}")
            findings[session.server].connections.append(f"stdio from PID {session.host}")

    for pid, server, descriptor in tcp_links(processes):
        target = findings.get(server) if server is not None else None
        if target and target.role == "model_server":
            if pid not in findings:
                findings[pid] = Finding(pid, "model_client", "unlisted client", "medium")
            findings[pid].evidence.append(f"connected to model server PID {server}")
        if pid in findings:
            where = f"TCP to {_endpoint(descriptor.remote)}"
            findings[pid].connections.append(where + (f" (PID {server})" if server is not None else ""))
        if target:
            target.connections.append(f"TCP from PID {pid}")
    for pid, finding in findings.items():
        _add_listeners(finding, processes[pid])

    owners = [pid for pid, f in findings.items() if f.role in ("agent", "tool_server")]
    for pid, owner in sorted(descendants(processes, owners).items()):
        evidence = f"started below {findings[owner].role} PID {owner}"
        if pid in findings:
            findings[pid].evidence.append(evidence)
        else:
            above = findings[owner]
            findings[pid] = Finding(pid, "agent_child", f"started by {above.tool}", above.confidence, [evidence])
            _add_listeners(findings[pid], processes[pid])
    return findings, sessions


def _add_listeners(finding: Finding, process: Process) -> None:
    for descriptor in process.descriptors:
        if descriptor.kind == "inet" and descriptor.state == "LISTEN":
            finding.connections.append(f"listens on {_endpoint(descriptor.local)}")
