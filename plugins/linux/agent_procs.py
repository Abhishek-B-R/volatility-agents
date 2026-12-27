"""Volatility 3 plugin: which processes belong to AI agents and tool servers."""

from __future__ import annotations

import datetime
from typing import Any, Dict, Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins

from ..agentlib import analysis


class AgentProcs(plugins.PluginInterface):
    """Lists AI agents, local model servers, tool servers and what they started."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *analysis.common_requirements(),
            analysis.pid_requirement(),
            analysis.width_requirement(),
            analysis.reveal_requirement(),
            requirements.BooleanRequirement(
                name="no-probe",
                description="Do not read process memory to recognise unlisted tool servers",
                optional=True,
                default=False,
            ),
        ]

    def _generator(self, run: analysis.Analysis) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        wanted = set(self.config.get("pid") or run.findings)
        shown = [pid for pid in run.findings if pid in wanted]
        children: Dict[int, List[int]] = {}
        roots = []
        for pid in sorted(shown):
            parent = run.processes[pid].parent
            if parent in shown and parent != pid:
                children.setdefault(parent, []).append(pid)
            else:
                roots.append(pid)
        pending = [(0, pid) for pid in reversed(roots)]
        printed = set()
        while pending:
            depth, pid = pending.pop()
            if pid in printed:
                continue  # damaged parent links can form a loop
            printed.add(pid)
            yield depth, self._row(run, pid)
            pending.extend((depth + 1, child) for child in reversed(children.get(pid, [])))

    @staticmethod
    def _row(run: analysis.Analysis, pid: int) -> Tuple[Any, ...]:
        process, finding = run.processes[pid], run.findings[pid]
        return (
            pid,
            process.parent,
            run.text(process.comm),
            finding.role,
            finding.tool,
            finding.confidence,
            process.started or renderers.NotAvailableValue(),
            run.text("; ".join(finding.connections)) or renderers.NotApplicableValue(),
            run.text("; ".join([*finding.evidence, *process.notes])),
            run.text(run.command_line(pid)),
        )

    def run(self) -> renderers.TreeGrid:
        run = analysis.Analysis(
            self.context, self.config, self._progress_callback, probe=not self.config.get("no-probe")
        )
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("PPID", int),
                ("Process", str),
                ("Role", str),
                ("Tool", str),
                ("Confidence", str),
                ("Started", datetime.datetime),
                ("Connections", str),
                ("Evidence", str),
                ("Args", str),
            ],
            self._generator(run),
        )
