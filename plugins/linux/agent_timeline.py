"""Volatility 3 plugin: processes, tool calls and credentials in time order."""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.plugins import timeliner

from ..agentlib import analysis, timeline
from ..agentlib.secrets import CREDENTIAL_FILE, fingerprint, mask

REPORT_NAME = "agent_report.json"


class AgentTimeline(plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Joins agent processes, tool calls and exposed credentials in time order."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *analysis.common_requirements(),
            requirements.VersionRequirement(
                name="timeliner", component=timeliner.TimeLinerInterface, version=(1, 0, 0)
            ),
            analysis.width_requirement(),
            analysis.reveal_requirement(),
            requirements.BooleanRequirement(
                name="report",
                description=f"Also write everything to {REPORT_NAME} in the output folder",
                optional=True,
                default=False,
            ),
        ]

    def _analyse(self) -> Tuple[analysis.Analysis, List[timeline.Event], Dict[str, Any]]:
        run = analysis.Analysis(self.context, self.config, self._progress_callback)
        calls = run.tool_calls(run.messages())
        exposures = run.exposures()
        kinds: Dict[int, List[str]] = {}
        for exposure in exposures:
            kinds.setdefault(exposure.pid, []).append(exposure.type)
        events = timeline.build(run.processes, run.findings, run.sessions, calls, kinds)

        clean = run.redact.clean
        report = {
            "version": 1,
            "credentials_masked": not run.reveal,
            "processes": [
                {
                    "pid": pid,
                    "parent": run.processes[pid].parent,
                    "name": clean(run.processes[pid].comm),
                    "arguments": clean(list(run.processes[pid].arguments)),
                    "user": run.processes[pid].user,
                    "started": timeline.isoformat(run.processes[pid].started),
                    "role": finding.role,
                    "tool": finding.tool,
                    "confidence": finding.confidence,
                    "evidence": clean(finding.evidence),
                    "connections": clean(finding.connections),
                    "not_readable": list(run.processes[pid].notes),
                }
                for pid, finding in sorted(run.findings.items())
            ],
            "sessions": [
                {
                    "agent": session.host,
                    "server": session.server,
                    "last_request": timeline.isoformat(session.last_request),
                    "last_reply": timeline.isoformat(session.last_reply),
                }
                for session in run.sessions
            ],
            "tool_calls": [
                {
                    "number": call.number,
                    "conversation": call.conversation,
                    "chat_id": clean(call.chat_id),
                    "request_id": clean(call.rpc_id),
                    "agent": call.host,
                    "server": call.server,
                    "server_known_by": call.server_known_by or None,
                    "tool": clean(call.tool),
                    "arguments": clean(call.arguments),
                    "arguments_complete": call.complete,
                    "outcome": call.outcome,
                    "result": clean(call.result),
                    "requested": timeline.isoformat(call.requested),
                    "seen_in": call.seen_in,
                    "children": [
                        {"pid": link.pid, "strength": link.strength, "reason": link.reason} for link in call.children
                    ],
                    "values_from": [
                        {"call": source.call, "values": clean(list(source.values))} for source in call.sources
                    ],
                }
                for call in calls
            ],
            "credentials": [
                {
                    "pid": exposure.pid,
                    "type": exposure.type,
                    "found_in": clean(exposure.places),
                    "copies_in_memory": exposure.copies,
                    "value": clean(exposure.value)
                    if run.reveal or exposure.type == CREDENTIAL_FILE
                    else mask(exposure.value),
                    "fingerprint": fingerprint(exposure),
                    "also_held_by": exposure.also,
                }
                for exposure in exposures
            ],
            "timeline": [
                {
                    "time": timeline.isoformat(event.time),
                    "source": event.source,
                    "not_before": timeline.isoformat(event.after),
                    "not_after": timeline.isoformat(event.before),
                    "event": event.kind,
                    "pid": event.pid,
                    "call": event.call,
                    "detail": clean(event.detail),
                }
                for event in events
            ],
        }
        return run, events, report

    def _generator(self) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        run, events, report = self._analyse()
        if self.config.get("report"):
            with self.open(REPORT_NAME) as handle:
                handle.write(json.dumps(report, indent=2, ensure_ascii=True).encode("ascii") + b"\n")
        for event in events:
            process = run.processes.get(event.pid) if event.pid is not None else None
            yield 0, (
                event.time or renderers.NotAvailableValue(),
                timeline.describe_time(event),
                event.kind,
                event.pid if event.pid is not None else renderers.NotAvailableValue(),
                run.text(process.comm) if process else renderers.NotAvailableValue(),
                run.text(event.detail),
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Time", datetime.datetime),
                ("Time source", str),
                ("Event", str),
                ("PID", int),
                ("Process", str),
                ("Detail", str),
            ],
            self._generator(),
        )

    def generate_timeline(
        self,
    ) -> Iterator[Tuple[str, timeliner.TimeLinerType, datetime.datetime]]:
        """Feed the general timeliner plugin with every event that has a time."""
        run, events, _ = self._analyse()
        for event in events:
            if event.time is None:
                continue
            kind = timeliner.TimeLinerType.MODIFIED if event.kind == "pipe" else timeliner.TimeLinerType.CREATED
            yield f"PID {event.pid} {event.kind}: {run.text(event.detail)}", kind, event.time
