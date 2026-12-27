"""One analysis run: the steps that the four plugins share."""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Sequence

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import pslist, sockstat

from . import calls, detect, provenance
from .carve import carve
from .memory import ProcessReader
from .model import Finding, MessageRecord, Process, Session, ToolCall
from .rules import RuleError, RuleSet, load_rules
from .secrets import CREDENTIAL_FILE, Exposure, Redactor, Scanner, fold_run_ons, share, static_exposures

vollog = logging.getLogger(__name__)


def common_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.VersionRequirement(name="sockhandlers", component=sockstat.SockHandlers, version=(4, 0, 0)),
        requirements.StringRequirement(
            name="rules", description="Rules file to use instead of the built-in one", optional=True, default=None
        ),
    ]


def reveal_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.BooleanRequirement(
        name="reveal", description="Print credentials instead of masking them", optional=True, default=False
    )


def width_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.IntRequirement(
        name="width", description="Cut long text to this many characters (0: never)", optional=True, default=160
    )


def pid_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.ListRequirement(
        name="pid", description="Only show these process IDs", element_type=int, optional=True
    )


class Analysis:
    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        config: Any,
        progress: Optional[Callable[[float, str], None]] = None,
        probe: bool = True,
    ) -> None:
        self.progress = progress or (lambda _percent, _text: None)
        try:
            self.rules: RuleSet = load_rules(config.get("rules"))
        except RuleError as error:
            # The command line shows the text of this exception instead of a traceback.
            raise exceptions.RenderException(str(error)) from error
        self.reveal = bool(config.get("reveal", False))
        self.width = int(config.get("width", 0) or 0)
        self.scanner = Scanner(self.rules)
        self.reader = ProcessReader(context, config["kernel"])
        self.processes: Dict[int, Process] = self.reader.read_all(self.progress)
        self._warn_about_gaps()
        self.findings: Dict[int, Finding]
        self.sessions: List[Session]
        self.findings, self.sessions = detect.detect(
            self.processes, self.rules, self.speaks_mcp if probe else None
        )
        self._static = {pid: static_exposures(p, self.scanner) for pid, p in self.processes.items()}
        self.redact = self._redactor()

    def _warn_about_gaps(self) -> None:
        """An empty result must not look like proof when little could be read."""
        programs = [p for p in self.processes.values() if not p.kernel_thread]
        blind = [p.pid for p in programs if p.notes]
        if blind:
            listed = ", ".join(map(str, blind[:20])) + (" ..." if blind[20:] else "")
            vollog.warning(
                "Arguments or environment of %d of %d programs are not in memory, so agents among them can be "
                "missed: PID %s", len(blind), len(programs), listed,
            )
        if not programs:
            vollog.warning("No user programs could be read from this image, so an empty result means nothing")

    def _redactor(self) -> Redactor:
        known = [e.value for found in self._static.values() for e in found if e.type != CREDENTIAL_FILE]
        return Redactor(self.scanner, known, self.reveal)

    def speaks_mcp(self, pid: int) -> bool:
        """Look for one complete Model Context Protocol message in a process."""
        self.progress(0, f"Probing PID {pid} for tool messages")
        for _, data in self.reader.runs(pid):
            if any(fragment.mcp and fragment.complete for fragment in carve(data)):
                return True
        return False

    def text(self, value: str) -> str:
        """Make evidence safe to show: masked, escaped and cut to width."""
        shown = self.redact(value)
        if self.width > 0 and len(shown) > self.width:
            return shown[: self.width] + f"... ({len(shown)} characters)"
        return shown

    def command_line(self, pid: int) -> str:
        process = self.processes[pid]
        return " ".join(process.arguments) or f"[{process.comm}]"

    def messages(self, everything: bool = False) -> List[MessageRecord]:
        """Carve the memory of the processes of interest, or of all of them."""
        if everything:
            pids = [p.pid for p in self.processes.values() if not p.kernel_thread]
        else:
            pids = [pid for pid, finding in self.findings.items() if finding.role != "agent_child"]
        found = []
        for number, pid in enumerate(pids):
            self.progress(100.0 * number / len(pids), f"Carving messages from PID {pid}")
            seen = set()
            for base, data in self.reader.runs(pid):
                for fragment in carve(data):
                    address = base + fragment.offset
                    if address not in seen:
                        seen.add(address)
                        found.append((pid, address, fragment))
        return calls.collect(found, keep_unproven=not everything)

    def tool_calls(self, records: Sequence[MessageRecord]) -> List[ToolCall]:
        rebuilt = calls.rebuild(
            records, self.sessions, [pid for pid, finding in self.findings.items() if finding.role == "agent"]
        )
        calls.link_children(rebuilt, self.processes, self.findings)
        provenance.trace(rebuilt, self.processes)
        return rebuilt

    def exposures(self) -> List[Exposure]:
        """Credentials held by each process that belongs to an agent."""
        result: List[Exposure] = []
        for number, pid in enumerate(sorted(self.findings)):
            self.progress(100.0 * number / len(self.findings), f"Searching PID {pid} for credentials")
            by_value = {exposure.value: exposure for exposure in self._static[pid]}
            seen = set()
            for base, data in self.reader.runs(pid):
                for match in self.scanner.in_bytes(data):
                    address = base + match.start
                    if address in seen:
                        continue
                    seen.add(address)
                    exposure = by_value.get(match.value)
                    if exposure is None:
                        exposure = by_value[match.value] = Exposure(pid, match.type.name, match.value, token=True)
                    exposure.copies += 1
                for exposure in by_value.values():
                    if exposure.token or exposure.type == CREDENTIAL_FILE:
                        continue
                    needle = exposure.value.encode("utf-8", "replace")
                    position = data.find(needle)
                    while position != -1:
                        if base + position not in seen:
                            seen.add(base + position)
                            exposure.copies += 1
                        position = data.find(needle, position + len(needle))
            result.extend(by_value.values())
        result = fold_run_ons(result)
        share(result)
        return result
