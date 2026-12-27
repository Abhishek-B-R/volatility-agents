import json

import pytest
from volatility3.plugins.agentlib import rules

RULES = rules.load_rules()


def roles(arguments, environment=None, executable=None):
    return [(m.rule.id, m.strength) for m in rules.match_process(RULES, arguments, environment or {}, executable)]


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("claude", "claude-code"),
        ("/home/a/.local/bin/claude --resume", "claude-code"),
        ("node /usr/lib/node_modules/@openai/codex/bin/codex.js exec", "codex-cli"),
        ("node --max-old-space-size=4096 /usr/lib/node_modules/@google/gemini-cli/bundle/gemini.js", "gemini-cli"),
        ("/usr/bin/python3 /home/a/.local/bin/aider --model x", "aider"),
        ("goose session", "goose"),
        ("python3 /home/a/.local/bin/interpreter --model x", "open-interpreter"),
        ("ollama serve", "ollama"),
        ("/usr/local/bin/ollama runner --model /x --port 41234", "ollama"),
        ("python3 -m vllm.entrypoints.openai.api_server --model x", "vllm"),
        ("python -u -m llama_cpp.server", "llama-cpp"),
        ("npm exec @modelcontextprotocol/server-filesystem /srv", "mcp-server"),
        ("npx -y @modelcontextprotocol/server-filesystem@2.5.0 /srv", "mcp-server"),
        ("uvx mcp-server-git --repository /srv", "mcp-server"),
        ("uv tool run mcp-server-git", "mcp-server"),
        ("python -m mcp_server_git", "mcp-server"),
        ("node /x/node_modules/@modelcontextprotocol/server-memory/dist/index.js", "mcp-server"),
    ],
)
def test_known_command_lines(command, expected):
    assert [identifier for identifier, _ in roles(command.split())] == [expected]


@pytest.mark.parametrize(
    "command",
    [
        "vim claude",
        "grep -r aider /srv",
        "tail -f /var/log/ollama.log",
        "sh -c claude --version",
        "goose up",
        "goose -dir migrations postgres up",
        "ollama list",
        "python3 server.py --name mcp-server-git",
        "node /srv/app/index.js",
        "claudette",
        "/usr/bin/codexctl",
        "python3 -c import\\ aider",
        "",
        "npx",
        "python3 -m",
    ],
)
def test_ordinary_command_lines(command):
    assert roles(command.split()) == []


def test_empty_argument_list():
    assert roles([]) == []


def test_environment_marker_and_executable():
    assert roles(["bash"], {"CLAUDECODE": "1"}) == [("claude-code-child", "strong")]
    assert roles(["bash"], {"CLAUDECODE": "0"}) == []
    # A program that renames itself is still known by its file.
    assert roles(["worker"], {}, "/home/a/.local/share/claude/versions/2.1.358") == [("claude-code", "strong")]


def test_program_after_interpreter_chain():
    identity = rules.identify(["-bash", "/usr/local/bin/start", "claude"])
    assert identity.names == ("bash", "start")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"version": 2}, "version"),
        ({"processes": {}}, "list of objects"),
        ({"processes": [{"id": "x", "name": "x", "role": "boss", "any": []}]}, "'any' is empty"),
        (
            {"processes": [{"id": "x", "name": "x", "role": "boss",
                            "any": [{"field": "name", "pattern": "x", "strength": "strong"}]}]},
            "'role' must be one of",
        ),
        (
            {"processes": [{"id": "x", "name": "x", "role": "agent",
                            "any": [{"field": "name", "pattern": "(", "strength": "strong"}]}]},
            "bad pattern",
        ),
        ({"credentials": [{"id": "x"}]}, "'name'"),
        ({"credential_files": None}, "credential_files"),
    ],
)
def test_bad_rules_name_the_problem(change, message):
    with open(rules.DEFAULT_RULES, encoding="utf-8") as handle:
        document = {**json.load(handle), **change}
    with pytest.raises(rules.RuleError, match=message.replace("(", r"\(")):
        rules.parse_rules(document)


def test_unreadable_rules(tmp_path):
    with pytest.raises(rules.RuleError, match="cannot read"):
        rules.load_rules(str(tmp_path / "missing.json"))
    broken = tmp_path / "broken.json"
    broken.write_text("{")
    with pytest.raises(rules.RuleError, match="cannot read"):
        rules.load_rules(str(broken))
