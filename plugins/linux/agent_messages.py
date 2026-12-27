"""Volatility 3 plugin: what agents asked their tools to do."""

from __future__ import annotations

import datetime
from typing import Any, Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.renderers import format_hints

from ..agentlib import analysis, calls, provenance


class AgentMessages(plugins.PluginInterface):
    """Carves tool protocol and chat messages and rebuilds the tool calls."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *analysis.common_requirements(),
            analysis.pid_requirement(),
            analysis.width_requirement(),
            analysis.reveal_requirement(),
            requirements.ChoiceRequirement(
                name="view",
                description="Show rebuilt tool calls or the carved messages behind them",
                choices=["calls", "messages"],
                optional=True,
                default="calls",
            ),
            requirements.BooleanRequirement(
                name="all-processes",
                description="Carve every process, not only the ones linux.agent_procs reports",
                optional=True,
                default=False,
            ),
        ]

    def _calls(self, run: analysis.Analysis) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        wanted = set(self.config.get("pid") or [])
        missing = renderers.NotAvailableValue()
        for call in run.tool_calls(run.messages(bool(self.config.get("all-processes")))):
            if wanted and not wanted & {call.host, call.server, *call.seen_in}:
                continue
            children = [
                f"{link.pid} ({link.strength}: {link.reason}): {run.command_line(link.pid)}" for link in call.children
            ]
            yield 0, (
                call.number,
                call.conversation if call.conversation is not None else missing,
                call.requested or missing,
                call.host if call.host is not None else missing,
                call.server if call.server is not None else missing,
                call.server_known_by or missing,
                run.text(call.tool),
                run.text(calls.canonical(call.arguments)) if call.complete else "cut off",
                call.outcome,
                run.text(call.result) if call.result is not None else missing,
                run.text(provenance.describe(call.sources)) if call.sources else renderers.NotApplicableValue(),
                run.text("; ".join(children)) if children else renderers.NotApplicableValue(),
                ", ".join(map(str, call.seen_in)),
            )

    def _messages(self, run: analysis.Analysis) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        wanted = set(self.config.get("pid") or [])
        rows = []
        for record in run.messages(bool(self.config.get("all-processes"))):
            for pid, addresses in record.places.items():
                if not wanted or pid in wanted:
                    rows.append((pid, min(addresses), record, len(addresses)))
        rows.sort(key=lambda row: row[:2])
        for pid, address, record, copies in rows:
            identifier = record.body.get("id")
            yield 0, (
                pid,
                format_hints.Hex(address),
                record.kind,
                "MCP" if record.mcp else "chat" if record.kind.startswith("chat") else "JSON-RPC",
                run.text(str(identifier)) if identifier is not None else renderers.NotApplicableValue(),
                copies,
                record.complete,
                run.text(calls.summary(record)),
            )

    def run(self) -> renderers.TreeGrid:
        run = analysis.Analysis(self.context, self.config, self._progress_callback)
        if self.config.get("view") == "messages":
            return renderers.TreeGrid(
                [
                    ("PID", int),
                    ("Address", format_hints.Hex),
                    ("Kind", str),
                    ("Protocol", str),
                    ("ID", str),
                    ("Copies", int),
                    ("Complete", bool),
                    ("Summary", str),
                ],
                self._messages(run),
            )
        return renderers.TreeGrid(
            [
                ("Call", int),
                ("Conversation", int),
                ("Requested", datetime.datetime),
                ("Agent PID", int),
                ("Server PID", int),
                ("Server known by", str),
                ("Tool", str),
                ("Arguments", str),
                ("Outcome", str),
                ("Result", str),
                ("Values from", str),
                ("Child process", str),
                ("Seen in", str),
            ],
            self._calls(run),
        )
