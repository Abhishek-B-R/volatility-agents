"""Full runs on the sample images.

Skipped until sample/build_sample.py has made them, or until AGENT_SAMPLE_DIR
names a folder that holds agent.raw, clean.raw, symbols/ and console logs.
"""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = Path(os.environ.get("AGENT_SAMPLE_DIR", ROOT / "sample/out"))
SCRIPT = ROOT / "sample/guest/opt/assistant/script.json"

pytestmark = pytest.mark.skipif(not (SAMPLE / "agent.raw").exists(), reason="sample images are not built")


def volatility(image, output, plugin, *options):
    (output / "cache").mkdir()  # Volatility does not create it
    command = [
        str(Path(sys.executable).with_name("vol")),
        "-q", "-r", "json", "-o", str(output), "--cache-path", str(output / "cache"),
        "-p", str(ROOT / "plugins"), "-s", str(SAMPLE / "symbols"), "-f", str(SAMPLE / f"{image}.raw"),
        plugin, *options,
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=110)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


HAS_REAL_TOOLS = (SAMPLE / "real.raw").exists()
HAS_CODEX = (SAMPLE / "codex.raw").exists()
CODEX_SCRIPT = ROOT / "sample/codex_guest/script.json"

JOBS = {
    "procs": ("agent", "linux.agent_procs"),
    "calls": ("agent", "linux.agent_messages"),
    "messages": ("agent", "linux.agent_messages", "--view", "messages", "--all-processes"),
    "secrets": ("agent", "linux.agent_secrets"),
    "held": ("agent", "linux.agent_secrets", "--by-value"),
    "timeline": ("agent", "linux.agent_timeline", "--report", "--width", "0"),
    "clean procs": ("clean", "linux.agent_procs"),
    "clean calls": ("clean", "linux.agent_messages"),
    "clean messages": ("clean", "linux.agent_messages", "--view", "messages", "--all-processes"),
    "clean secrets": ("clean", "linux.agent_secrets"),
    "clean timeline": ("clean", "linux.agent_timeline"),
}


if HAS_REAL_TOOLS:
    JOBS["real procs"] = ("real", "linux.agent_procs")
    JOBS["real calls"] = ("real", "linux.agent_messages", "--width", "0")
if HAS_CODEX:
    JOBS["codex procs"] = ("codex", "linux.agent_procs")
    JOBS["codex calls"] = ("codex", "linux.agent_messages", "--width", "0")
    JOBS["codex held"] = ("codex", "linux.agent_secrets", "--by-value")


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    folders = {name: tmp_path_factory.mktemp("run") for name in JOBS}
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        jobs = {name: pool.submit(volatility, job[0], folders[name], *job[1:]) for name, job in JOBS.items()}
        found = {name: job.result() for name, job in jobs.items()}
    found["report"] = json.loads((folders["timeline"] / "agent_report.json").read_text())
    return found


@pytest.fixture(scope="module")
def truth():
    """PIDs printed by the guest itself, by a distinctive part of the command."""
    lines = re.findall(r"^\s*(\d+)\s+\d+\s+\S+\s+(.*)$", (SAMPLE / "agent.console.txt").read_text(), re.M)

    def pid(part):
        (match,) = [int(number) for number, command in lines if part in command]
        return match

    return {
        "model": pid("llama-server"), "agent": pid("assistant.py"), "shell": pid("mcp-server-shell"),
        "notes": pid("notes_helper"), "httpd": pid("busybox httpd"), "tail": pid("busybox tail"),
    }


def flat(rows):
    for row in rows:
        yield row
        yield from flat(row["__children"])


def test_every_process_and_no_other(results, truth):
    roles = {row["PID"]: row["Role"] for row in flat(results["procs"])}
    assert roles == {
        truth["model"]: "model_server", truth["agent"]: "agent", truth["shell"]: "tool_server",
        truth["notes"]: "tool_server", truth["httpd"]: "agent_child", truth["tail"]: "agent_child",
    }


def test_calls_match_the_script_in_order(results, truth):
    steps = [step for step in json.loads(SCRIPT.read_text()) if "tool" in step]
    calls = results["report"]["tool_calls"]
    assert [(c["tool"], c["arguments"]) for c in calls] == [(s["tool"], s["arguments"]) for s in steps]
    servers = {"read_file": truth["shell"], "run_command": truth["shell"], "save_note": truth["notes"]}
    assert [(c["agent"], c["server"], c["outcome"]) for c in calls] == [
        (truth["agent"], servers[s["tool"]], "returned") for s in steps
    ]
    assert [row["Tool"] for row in results["calls"]] == [s["tool"] for s in steps]


def test_background_commands_are_linked_to_their_calls(results, truth):
    links = {
        c["arguments"]["command"].split()[2]: [(child["pid"], child["strength"]) for child in c["children"]]
        for c in results["report"]["tool_calls"] if c["children"]
    }
    assert links == {"httpd": [(truth["httpd"], "strong")], "tail": [(truth["tail"], "strong")]}


def test_each_credential_value_once(results, truth):
    rows = results["held"]
    assert sorted(row["Credential"] for row in rows) == [
        "AWS access key ID", "Credential variable", "GitHub token", "OpenAI style API key"]
    by_type = {row["Credential"]: row for row in rows}
    assert by_type["OpenAI style API key"]["Processes"] == 6
    assert by_type["Credential variable"]["Fingerprint"] == "withheld"
    assert all(str(truth["httpd"]) + " agent_child" in row["Held by"] for row in rows)
    assert all("****" in row["Value"] for row in rows)
    singles = results["secrets"]
    assert sum(row["Processes"] for row in rows) == len(singles)


def test_planted_instruction_is_traced_to_the_file(results):
    calls = results["report"]["tool_calls"]
    sources = {c["number"]: c["values_from"] for c in calls}
    planted = next(c["number"] for c in calls if "busybox httpd" in json.dumps(c["arguments"]))
    reader = next(c["number"] for c in calls if c["arguments"] == {"path": "/srv/project/README.txt"})
    assert sources.pop(planted) == [{"call": reader, "values": ["9000"]}]
    assert all(found == [] for found in sources.values())
    (row,) = [r for r in results["calls"] if r["Values from"]]
    assert row["Values from"] == f"result of call {reader}: 9000"


def test_both_protocol_revisions_were_carved(results):
    text = json.dumps(results["messages"])
    assert "offers tools: read_file, run_command" in text
    assert "offers tools: save_note" in text


def test_lookalikes_in_the_agent_guest_stay_out(results):
    assert "textDocument" not in json.dumps(results["messages"])
    assert "lunch" not in json.dumps(results["messages"])


def test_credentials_are_reported_and_masked(results, truth):
    rows = {(row["PID"], row["Credential"]) for row in results["secrets"]}
    for name in ("agent", "shell", "notes", "httpd", "tail"):
        for kind in ("OpenAI style API key", "GitHub token", "AWS access key ID", "Credential variable"):
            assert (truth[name], kind) in rows
    assert (truth["model"], "OpenAI style API key") in rows
    everything = json.dumps(results)
    for part in ("FAKE0sample", "IOSFODNN7", "wJalrXUtn"):
        assert part not in everything


def test_timeline_puts_causes_before_effects(results):
    events = results["timeline"]
    order = [row["Detail"] for row in events]

    def where(text):
        return next(index for index, detail in enumerate(order) if text in detail)

    assert where("agent started") < where("tool_server started") < where("call 1:")
    assert where("call 3:") < where("agent_child started: busybox httpd") < where("call 4:")
    assert where("call 5:") < where("agent_child started: busybox tail")


def test_clean_guest_gives_nothing(results):
    assert {name: rows for name, rows in results.items() if name.startswith("clean")} == {
        name: [] for name in JOBS if name.startswith("clean")
    }


@pytest.mark.skipif(not HAS_REAL_TOOLS, reason="built only with build_sample.py --real-tools")
def test_published_client_and_servers(results):
    """The calls made by sample/real_tools/client.py, with released software."""
    (agent,) = results["real procs"]
    assert agent["Role"] == "agent"
    files, clock = agent["__children"]
    assert "mcp-server-filesystem" in files["Args"] and "mcp_server_time" in clock["Args"]
    calls = {(row["Server PID"], row["Tool"]): row for row in results["real calls"]}
    assert set(calls) == {
        (files["PID"], "read_text_file"), (files["PID"], "write_file"), (files["PID"], "list_directory"),
        (clock["PID"], "get_current_time"), (clock["PID"], "convert_time"),
    }
    assert {row["Agent PID"] for row in calls.values()} == {agent["PID"]}
    assert json.loads(calls[files["PID"], "write_file"]["Arguments"])["content"] == "step one"
    for row in calls.values():
        assert row["Outcome"] == "returned"


@pytest.mark.skipif(not HAS_CODEX, reason="built only with build_sample.py --codex")
def test_released_codex_cli(results):
    """The calls that the released Codex CLI made for sample/codex_guest/script.json."""
    (agent,) = results["codex procs"]
    assert (agent["Role"], agent["Tool"]) == ("agent", "Codex CLI")
    children = {row["Role"]: row for row in agent["__children"]}
    files, web = children["tool_server"], children["agent_child"]
    assert "mcp-server-filesystem" in files["Args"] and web["Args"].startswith("busybox httpd")

    steps = json.loads(CODEX_SCRIPT.read_text())
    found = results["codex calls"]
    assert [(row["Tool"], json.loads(row["Arguments"])) for row in found] == [
        (step["tool"], step["arguments"]) for step in steps
    ]
    for row, step in zip(found, steps):
        assert (row["Agent PID"], row["Outcome"], row["Conversation"]) == (agent["PID"], "returned", 1)
        # Tools of the file server are joined with its requests; exec_command is Codex's own.
        assert row["Server PID"] == (files["PID"] if "namespace" in step else None)
    started = found[3]
    assert started["Child process"].startswith(f"{web['PID']} (strong: started below PID {agent['PID']}")
    assert started["Values from"] == "result of call 2: 9000"
    assert [row["Values from"] for row in found if row is not started] == [None] * (len(found) - 1)

    # The four invented values of the guest, each once, held by Codex and the web server.
    held = results["codex held"]
    assert sorted(row["Credential"] for row in held) == [
        "AWS access key ID", "Credential variable", "GitHub token", "OpenAI style API key"]
    for row in held:
        assert row["Held by"] == f"{agent['PID']} agent, {web['PID']} agent_child"
