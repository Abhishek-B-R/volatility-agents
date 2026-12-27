"""docs/fill_readme.py moves the PIDs named in the README text to a new sample build."""

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fill_readme", ROOT / "docs" / "fill_readme.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fill_readme = load()

HEADER = "    | PID | Process | Role | Args"


def procs(*rows: str) -> str:
    return "\n".join((HEADER, *rows))


def readme(table: str, prose: str) -> str:
    blocks = "".join(
        f"```bash\nvol linux.{plugin}\n```\n\n```text\n{table if name == 'procs' else name}\n```\n\n"
        for name, plugin in zip(fill_readme.NAMES, fill_readme.PLUGINS)
    )
    return prose + "\n\n" + blocks + "| `--pid 202 205` | procs |\n"


OLD = procs("*   | 202 | python3 | agent | python3 agent.py", "**  | 205 | busybox | child | busybox httpd")
NEW = procs("*   | 208 | python3 | agent | python3 agent.py", "**  | 202 | busybox | child | busybox httpd")


def test_moves_pids_in_text_and_options_without_chaining() -> None:
    outputs = {name: (NEW if name == "procs" else f"new {name}") for name in fill_readme.NAMES}
    text, mapping = fill_readme.fill(readme(OLD, "Agent (PID 202) started PID 205."), outputs)
    assert mapping == {"202": "208", "205": "202"}
    assert text.startswith("Agent (PID 208) started PID 202.")
    assert "| `--pid 208 202` |" in text
    assert "new timeline" in text and "\ncalls\n" not in text


def test_running_twice_changes_nothing() -> None:
    outputs = {name: (NEW if name == "procs" else name) for name in fill_readme.NAMES}
    once, _ = fill_readme.fill(readme(OLD, "PID 202"), outputs)
    twice, _ = fill_readme.fill(once, outputs)
    assert once == twice


def test_pids_inside_code_blocks_are_left_alone() -> None:
    outputs = {name: (NEW if name == "procs" else name) for name in fill_readme.NAMES}
    text, _ = fill_readme.fill(readme(OLD, "```text\nPID 999\n```"), outputs)
    assert "PID 999" in text


def test_unknown_pid_in_text_stops() -> None:
    outputs = {name: (NEW if name == "procs" else name) for name in fill_readme.NAMES}
    with pytest.raises(SystemExit, match="PID 777"):
        fill_readme.fill(readme(OLD, "PID 777"), outputs)


def test_process_missing_from_new_build_stops() -> None:
    new = procs("*   | 208 | python3 | agent | python3 agent.py")
    outputs = {name: (new if name == "procs" else name) for name in fill_readme.NAMES}
    with pytest.raises(SystemExit, match="PID 205"):
        fill_readme.fill(readme(OLD, "PID 205"), outputs)


def test_missing_block_stops() -> None:
    with pytest.raises(SystemExit, match="no block for procs"):
        fill_readme.fill("no blocks here", {})
