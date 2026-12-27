"""Plain data shared by the plugins. Nothing here depends on Volatility."""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class Descriptor:
    """One open file descriptor."""

    number: int
    kind: str  # pipe, unix, inet, file or other
    path: str = ""
    identity: int = 0  # equal for both ends of a pipe, own number of a Unix socket
    peer: int = 0  # identity of the other end of a Unix socket
    readable: bool = False
    writable: bool = False
    protocol: str = ""
    state: str = ""
    local: Tuple[str, int] = ("", 0)
    remote: Tuple[str, int] = ("", 0)
    network: int = 0  # network namespace
    last_write: Optional[datetime.datetime] = None


@dataclass(frozen=True)
class Process:
    pid: int
    parent: int
    comm: str
    arguments: Tuple[str, ...] = ()
    environment: Dict[str, str] = field(default_factory=dict)
    executable: Optional[str] = None
    user: Optional[int] = None
    started: Optional[datetime.datetime] = None
    descriptors: Tuple[Descriptor, ...] = ()
    notes: Tuple[str, ...] = ()  # what could not be read
    kernel_thread: bool = False


@dataclass(frozen=True)
class Session:
    """A stdio connection between a client and the program it started."""

    host: Optional[int]
    server: Optional[int]
    last_request: Optional[datetime.datetime] = None
    last_reply: Optional[datetime.datetime] = None


@dataclass
class Finding:
    pid: int
    role: str
    tool: str
    confidence: str
    evidence: List[str] = field(default_factory=list)
    connections: List[str] = field(default_factory=list)


@dataclass
class MessageRecord:
    """One distinct message, with every place it was seen."""

    kind: str
    body: Dict[str, Any]
    mcp: bool
    complete: bool
    weak: bool
    places: Dict[int, List[int]] = field(default_factory=dict)  # pid -> addresses

    @property
    def copies(self) -> int:
        return sum(len(addresses) for addresses in self.places.values())


@dataclass
class ChildLink:
    pid: int
    strength: str  # strong or medium
    reason: str


@dataclass(frozen=True)
class ValueSource:
    """Values in the arguments of a call that first appeared in the result of
    an earlier call, and nowhere the person or the agent's start gave them."""

    call: int
    values: Tuple[str, ...]


@dataclass(eq=False)
class ToolCall:
    tool: str
    arguments: Any
    number: int = 0
    conversation: Optional[int] = None
    batch: Optional[int] = None  # equal for calls that the model asked for together
    chat_id: Optional[str] = None
    rpc_id: Any = None
    host: Optional[int] = None
    server: Optional[int] = None
    server_known_by: str = ""  # "request", "only candidate" or "tool list"
    result: Optional[str] = None
    outcome: str = "no reply found"  # returned, error, ambiguous reply, no reply found
    requested: Optional[datetime.datetime] = None
    seen_in: List[int] = field(default_factory=list)
    complete: bool = True
    children: List[ChildLink] = field(default_factory=list)
    # What the person or the system prompt said in this conversation. Shared by
    # every call of the conversation.
    instructions: List[str] = field(default_factory=list)
    sources: List[ValueSource] = field(default_factory=list)
