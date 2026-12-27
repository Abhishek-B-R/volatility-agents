#!/usr/bin/env python3
"""Copy the outputs in docs/example into the matching blocks of README.md.

A newly built sample gives the same processes other PIDs. The PIDs named in
the README text ("PID 197", "--pid 197 205") are moved to the new ones by
matching each process on its command line, so no sentence has to be edited
by hand. A PID that cannot be matched stops the script instead of leaving a
wrong number in the text.
"""

import re
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
NAMES = ("procs", "calls", "held", "timeline")
PLUGINS = ("agent_procs", "agent_messages", "agent_secrets --by-value", "agent_timeline --report")

FENCE = re.compile(r"(^```.*?^```$)", re.DOTALL | re.MULTILINE)
PID_IN_TEXT = re.compile(r"(?<=\bPID )\d+\b")
PID_OPTION = re.compile(r"(?<=`--pid )[\d ]+(?=`)")


def block_pattern(plugin: str) -> "re.Pattern[str]":
    return re.compile(rf"(linux\.{re.escape(plugin)}\n```\n\n```text\n)(.*?)(\n```)", re.DOTALL)


def pids_by_command(table: str) -> Dict[str, str]:
    """Map the Args column of an agent_procs table to its PID column."""
    rows = [line.split("|") for line in table.splitlines()]
    if not rows:
        raise SystemExit("the agent_procs table is empty")
    header = [cell.strip() for cell in rows[0]]
    try:
        pid_column, args_column = header.index("PID"), header.index("Args")
    except ValueError:
        raise SystemExit("the agent_procs table has no PID or Args column") from None
    found: Dict[str, str] = {}
    for row in rows[1:]:
        command, pid = row[args_column].strip(), row[pid_column].strip()
        if command in found and found[command] != pid:
            raise SystemExit(f"two processes share the command line {command!r}; move the PIDs by hand")
        found[command] = pid
    return found


def pid_mapping(old_table: str, new_table: str) -> Dict[str, str]:
    old, new = pids_by_command(old_table), pids_by_command(new_table)
    return {pid: new[command] for command, pid in old.items() if command in new}


def move_pids(prose: str, mapping: Dict[str, str]) -> str:
    """Replace PIDs outside code blocks in one pass, so 202 -> 208 -> 214 cannot chain."""

    def new_pid(pid: str) -> str:
        if pid not in mapping:
            raise SystemExit(f"README.md names PID {pid}, which is not in the agent_procs table")
        return mapping[pid]

    def one(match: "re.Match[str]") -> str:
        return new_pid(match.group(0))

    def several(match: "re.Match[str]") -> str:
        return " ".join(new_pid(pid) for pid in match.group(0).split())

    parts: List[str] = FENCE.split(prose)
    for index in range(0, len(parts), 2):  # even parts are outside fences
        parts[index] = PID_OPTION.sub(several, PID_IN_TEXT.sub(one, parts[index]))
    return "".join(parts)


def fill(text: str, outputs: Dict[str, str]) -> Tuple[str, Dict[str, str]]:
    old_procs = block_pattern(PLUGINS[0]).search(text)
    if old_procs is None:
        raise SystemExit("README.md has no block for procs")
    mapping = pid_mapping(old_procs.group(2), outputs["procs"])
    for name, plugin in zip(NAMES, PLUGINS):
        output = outputs[name]

        # Give the replacement as a function so that backslashes stay as they are.
        def replace(match: "re.Match[str]", new: str = output) -> str:
            return match.group(1) + new + match.group(3)

        text, count = block_pattern(plugin).subn(replace, text)
        if count != 1:
            raise SystemExit(f"README.md has no block for {name}")
    return move_pids(text, mapping), mapping


def main() -> None:
    path = ROOT / "README.md"
    outputs = {
        name: (ROOT / f"docs/example/{name}.txt").read_text(encoding="utf-8").rstrip() for name in NAMES
    }
    text, mapping = fill(path.read_text(encoding="utf-8"), outputs)
    path.write_text(text, encoding="utf-8")
    moved = ", ".join(f"{old} -> {new}" for old, new in sorted(mapping.items(), key=lambda item: int(item[0])))
    print(f"README.md updated; PIDs in the text: {moved}")


if __name__ == "__main__":
    main()
