"""Volatility 3 plugin: which credentials were within reach of an agent."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins

from ..agentlib import analysis
from ..agentlib.secrets import CREDENTIAL_FILE, by_value, fingerprint, mask, printable


class AgentSecrets(plugins.PluginInterface):
    """Reports credentials exposed to agent processes, masked by default."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *analysis.common_requirements(),
            analysis.pid_requirement(),
            analysis.reveal_requirement(),
            requirements.BooleanRequirement(
                name="by-value",
                description="List each credential value once, with every process that held it",
                optional=True,
                default=False,
            ),
        ]

    def _by_value(self, run: analysis.Analysis) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        wanted = set(self.config.get("pid") or [])
        for held in by_value(run.exposures()):
            if wanted and not wanted & {exposure.pid for exposure in held.holders}:
                continue
            plain = run.reveal or held.type == CREDENTIAL_FILE
            places: Counter[str] = Counter()
            for exposure in held.holders:
                places.update(exposure.places or ["process memory only"])
            yield 0, (
                held.type,
                printable(held.value) if plain else mask(held.value),
                fingerprint(held.representative()),
                len(held.holders),
                ", ".join(f"{e.pid} {run.findings[e.pid].role}" for e in held.holders),
                printable(", ".join(
                    place if count == 1 else f"{place} ({count} processes)" for place, count in places.items()
                )),
                held.copies,
            )

    def _generator(self, run: analysis.Analysis) -> Iterator[Tuple[int, Tuple[Any, ...]]]:
        wanted = set(self.config.get("pid") or [])
        for exposure in run.exposures():
            if wanted and exposure.pid not in wanted:
                continue
            finding = run.findings[exposure.pid]
            plain = run.reveal or exposure.type == CREDENTIAL_FILE
            places = exposure.places or ["process memory only"]
            yield 0, (
                exposure.pid,
                run.text(run.processes[exposure.pid].comm),
                finding.role,
                exposure.type,
                printable(", ".join(places)),
                exposure.copies,
                printable(exposure.value) if plain else mask(exposure.value),
                fingerprint(exposure),
                ", ".join(map(str, exposure.also)) or renderers.NotApplicableValue(),
            )

    def run(self) -> renderers.TreeGrid:
        run = analysis.Analysis(self.context, self.config, self._progress_callback)
        if self.config.get("by-value"):
            return renderers.TreeGrid(
                [
                    ("Credential", str),
                    ("Value", str),
                    ("Fingerprint", str),
                    ("Processes", int),
                    ("Held by", str),
                    ("Found in", str),
                    ("Copies in memory", int),
                ],
                self._by_value(run),
            )
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Role", str),
                ("Credential", str),
                ("Found in", str),
                ("Copies in memory", int),
                ("Value", str),
                ("Fingerprint", str),
                ("Also held by", str),
            ],
            self._generator(run),
        )
