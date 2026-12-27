"""Join processes, messages and credentials into one ordered story."""

from __future__ import annotations

import datetime
from collections import Counter
from dataclasses import dataclass
from itertools import groupby
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .calls import canonical, in_sequence
from .model import Finding, Process, Session, ToolCall
from .provenance import describe as describe_sources

KERNEL = "kernel"
MODEL_REPLY = "model reply"
PIPE = "pipe"
ORDER = "order only"
CLOCKS_DISAGREE = "order only, clocks disagree"
SERVER_ORDER = "order among calls to this server only"
NO_ORDER = "order not known"

# Finding a row takes longer the more there are. No real case comes near this
# number, but planted messages could. Further calls are listed at the end.
MAX_PLACED = 5000

SECOND = datetime.timedelta(seconds=1)


@dataclass
class Event:
    kind: str
    pid: Optional[int]
    detail: str
    source: str
    time: Optional[datetime.datetime] = None
    after: Optional[datetime.datetime] = None  # bounds when the time is unknown
    before: Optional[datetime.datetime] = None
    call: Optional[int] = None


def build(
    processes: Dict[int, Process],
    findings: Dict[int, Finding],
    sessions: Sequence[Session],
    calls: Sequence[ToolCall],
    exposures: Dict[int, List[str]],
) -> List[Event]:
    """Return the events in order.

    Memory keeps no clock next to a tool call. A call gets a time only from the
    model server's reply that asked for it. Every other call is placed by its
    position in the conversation, and its bounds come from its neighbours.
    Without a conversation, request numbers order only the calls to one server.
    """
    timed: List[Event] = []
    starters: Dict[int, List[int]] = {}
    certain: Dict[int, int] = {}
    for call in calls:
        for link in call.children:
            starters.setdefault(link.pid, []).append(call.number)
            if link.strength == "strong":
                certain[link.pid] = call.number
    for pid, finding in findings.items():
        process = processes[pid]
        detail = f"{finding.role} started: {' '.join(process.arguments) or process.comm}"
        if pid in starters:
            numbers = " or ".join(map(str, starters[pid]))
            detail += f" ({'by' if pid in certain else 'perhaps by'} call {numbers})"
        if exposures.get(pid):
            counted = Counter(exposures[pid])
            names = [name if count == 1 else f"{count} x {name}" for name, count in sorted(counted.items())]
            detail += "; holds " + ", ".join(names)
        timed.append(Event("process", pid, detail, KERNEL, process.started, call=certain.get(pid)))
    for session in sessions:
        moment: Optional[datetime.datetime]
        for moment, writer, what in (
            (session.last_request, session.host, f"last write to tool server PID {session.server}"),
            (session.last_reply, session.server, f"last write to agent PID {session.host}"),
        ):
            if moment is not None:
                timed.append(Event("pipe", writer, what, PIPE, moment))
    never = datetime.datetime.max.replace(tzinfo=datetime.timezone.utc)
    timed.sort(key=lambda event: event.time or never)

    events = list(timed)
    children: Dict[Optional[int], List[Event]] = {}
    for event in timed:
        if event.kind == "process" and event.call is not None:
            children.setdefault(event.call, []).append(event)
    chains: Dict[Any, List[Tuple[ToolCall, Event]]] = {}
    current: Dict[Any, List[Event]] = {}  # the last calls of each chain that were asked for together
    before: Dict[Any, List[Event]] = {}  # the calls just before those, and what they started
    batches: Dict[Any, Any] = {}
    placed: List[Event] = []
    for call in calls:
        arguments = canonical(call.arguments) if call.complete else "(cut off)"
        text = f"call {call.number}: {call.tool} {arguments}: {call.outcome}"
        if call.sources:
            text += f"; uses {describe_sources(call.sources)}"
        executor = call.server if call.server is not None else call.host
        if call.conversation is not None:
            source = ORDER
        else:
            source = SERVER_ORDER if in_sequence(call) else NO_ORDER
        if call.requested is not None:
            source = MODEL_REPLY
        event = Event("tool call", executor, text, source, call.requested, call=call.number)
        chain = _chain(call)
        if chain in current and batches[chain] != _batch(call):
            before[chain] = current.pop(chain)
            before[chain] += [child for earlier in before[chain] for child in children.get(earlier.call, ())]
        batches[chain] = _batch(call)
        # A call without any known order goes below the others.
        together = placed[-1:] if source == NO_ORDER else current.get(chain, [])
        if len(placed) < MAX_PLACED:
            events.insert(_place(events, event, call, before.get(chain, []), together), event)
        else:
            events.append(event)
        current.setdefault(chain, []).append(event)
        placed.append(event)
        chains.setdefault(chain, []).append((call, event))
    for members in chains.values():
        _set_bounds(members, processes)
    return events


def _chain(call: ToolCall) -> Tuple[Any, ...]:
    """Calls with the same key have a known order."""
    if call.conversation is not None:
        return (call.conversation,)
    if in_sequence(call):
        return (None, call.host, call.server)
    return (None, call.number)


def _batch(call: ToolCall) -> Any:
    """Calls with the same key ran at the same time, or in an unknown order."""
    if call.conversation is not None and call.batch is not None:
        return call.batch
    return f"call {call.number}"


def _certain_children(call: ToolCall) -> Set[int]:
    """Only a sure link says something about time."""
    return {link.pid for link in call.children if link.strength == "strong"}


def _place(
    events: List[Event], event: Event, call: ToolCall, previous: Sequence[Event], together: Sequence[Event]
) -> int:
    """Find the row for a call: after its parties started and after the call
    before it with what that started, and ahead of the processes it created."""
    parties = {call.host, call.server} - {None}
    children = _certain_children(call)
    earlier, siblings = {id(other) for other in previous}, {id(other) for other in together}
    lowest, highest, group = 0, len(events), 0
    for place, other in enumerate(events):
        if id(other) in earlier or (other.kind == "process" and other.pid in parties):
            lowest = place + 1
        elif id(other) in siblings:
            group = place + 1
        elif other.kind == "process" and other.pid in children:
            # A process older than the request does not move the request.
            if event.time is None or other.time is None or other.time >= event.time - SECOND:
                highest = min(highest, place)
    if group > lowest and highest >= group:
        lowest = group
    if event.time is None:
        return max(lowest, highest) if children else lowest
    # The reply carries whole seconds, so what happened within that second may
    # have come before or after it. Rows of the same second follow the call.
    place = lowest
    for number in range(lowest, len(events)):
        moment = events[number].time
        if moment is not None and moment < event.time:
            place = number + 1
    return max(lowest, min(place, highest))


def _set_bounds(members: Sequence[Tuple[ToolCall, Event]], processes: Dict[int, Process]) -> None:
    def started(pids: Iterable[Optional[int]]) -> List[datetime.datetime]:
        found = (processes[pid].started for pid in pids if pid is not None and pid in processes)
        return [moment for moment in found if moment is not None]

    # Calls asked for together say nothing about the time of each other.
    groups = [list(group) for _, group in groupby(members, key=lambda member: _batch(member[0]))]
    latest: List[datetime.datetime] = []
    for group in groups:
        for call, event in group:
            if event.time is None:
                event.after = max([*latest, *started((call.host, call.server))], default=None)
        for call, event in group:
            latest.extend(started(_certain_children(call)))
            if event.time is not None:
                latest.append(event.time)
    limits: List[datetime.datetime] = []
    for group in reversed(groups):
        for call, event in group:
            if event.time is None:
                event.before = min([*limits, *started(_certain_children(call))], default=None)
        for call, event in group:
            limits.extend(started(_certain_children(call)))
            if event.time is not None:
                # Model replies are rounded down to whole seconds.
                limits.append(event.time + SECOND)
    for _, event in members:
        if event.after is not None and event.before is not None and event.after > event.before:
            # The clock was set, or the model server runs on another machine.
            event.after = event.before = None
            event.source = CLOCKS_DISAGREE


def describe_time(event: Event) -> str:
    """Say where the time comes from, or the bounds when there is none."""
    if event.time is not None:
        return event.source
    parts = []
    if event.after is not None:
        parts.append(f"after {_moment(event.after)}")
    if event.before is not None:
        same_day = event.after is not None and _utc(event.after).date() == _utc(event.before).date()
        parts.append(f"before {_moment(event.before, with_date=not same_day)}")
    return f"{event.source}: {', '.join(parts)}" if parts else event.source


def _utc(moment: datetime.datetime) -> datetime.datetime:
    return moment.astimezone(datetime.timezone.utc) if moment.tzinfo is not None else moment


def _moment(moment: datetime.datetime, with_date: bool = True) -> str:
    """Whole seconds stay short. Anything finer is kept, so that two bounds in
    the same second do not look alike."""
    moment = _utc(moment)
    text = f"{moment:%Y-%m-%d %H:%M:%S}" if with_date else f"{moment:%H:%M:%S}"
    return f"{text}.{moment.microsecond:06d}" if moment.microsecond else text


def isoformat(moment: Optional[datetime.datetime]) -> Any:
    return moment.astimezone(datetime.timezone.utc).isoformat() if moment is not None else None
