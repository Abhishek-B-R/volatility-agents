"""Rules that recognise agents, model servers and tool servers.

The rules are data (agent_rules.json). This module loads them, checks them and
applies them to the facts known about one process.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern, Sequence, Tuple

DEFAULT_RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_rules.json")

ROLES = ("agent", "model_server", "tool_server", "agent_child")
FIELDS = ("name", "path", "command", "environment")
STRENGTHS = ("medium", "strong")

# Programs whose first plain argument names the program that really runs.
INTERPRETER = re.compile(
    r"^(python[0-9.]*|node|nodejs|bun|deno|ruby|perl|(ba|da|z)?sh|npm|npx|pnpm|bunx|uv|uvx|pipx)$"
)
RUNNER_WORDS = {"npm": ("exec", "x"), "pnpm": ("dlx", "exec"), "uv": ("tool", "run"), "pipx": ("run",)}
# Options of those programs that take a separate value.
OPTIONS_WITH_VALUE = {"-X", "-W", "-r", "--require", "--import", "--loader", "--with", "--from", "--python"}
INLINE_CODE = {"-c", "-e", "--eval", "-p", "--print"}


class RuleError(ValueError):
    """The rules file cannot be used."""


@dataclass(frozen=True)
class Condition:
    field: str
    pattern: Pattern[str]
    strength: str


@dataclass(frozen=True)
class ProcessRule:
    id: str
    name: str
    role: str
    conditions: Tuple[Condition, ...]


@dataclass(frozen=True)
class CredentialType:
    id: str
    name: str
    pattern: Pattern[str]


@dataclass(frozen=True)
class RuleSet:
    processes: Tuple[ProcessRule, ...]
    credentials: Tuple[CredentialType, ...]
    credential_variables: Pattern[str]
    credential_files: Pattern[str]


@dataclass(frozen=True)
class RuleMatch:
    rule: ProcessRule
    strength: str
    evidence: str


@dataclass(frozen=True)
class ProgramIdentity:
    """What a command line says about which program runs."""

    names: Tuple[str, ...] = ()
    paths: Tuple[str, ...] = ()
    commands: Tuple[str, ...] = field(default=())


def _compile(text: Any, where: str) -> Pattern[str]:
    if not isinstance(text, str) or not text:
        raise RuleError(f"{where}: pattern must be a non-empty string")
    try:
        return re.compile(text)
    except re.error as error:
        raise RuleError(f"{where}: bad pattern: {error}") from error


def _text(entry: Dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RuleError(f"{where}: '{key}' must be a non-empty string")
    return value


def _choice(entry: Dict[str, Any], key: str, allowed: Sequence[str], where: str) -> str:
    value = _text(entry, key, where)
    if value not in allowed:
        raise RuleError(f"{where}: '{key}' must be one of {', '.join(allowed)}, not '{value}'")
    return value


def _entries(value: Any, where: str) -> List[Dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise RuleError(f"{where} must be a list of objects")
    return value


def parse_rules(document: Any) -> RuleSet:
    if not isinstance(document, dict):
        raise RuleError("the rules file must hold one JSON object")
    if document.get("version") != 1:
        raise RuleError("the rules file must have \"version\": 1")
    processes = []
    for number, entry in enumerate(_entries(document.get("processes"), "'processes'")):
        where = f"processes[{number}]"
        conditions = []
        for index, raw in enumerate(_entries(entry.get("any"), f"{where}: 'any'")):
            inner = f"{where}.any[{index}]"
            conditions.append(
                Condition(
                    _choice(raw, "field", FIELDS, inner),
                    _compile(raw.get("pattern"), inner),
                    _choice(raw, "strength", STRENGTHS, inner),
                )
            )
        if not conditions:
            raise RuleError(f"{where}: 'any' is empty")
        processes.append(
            ProcessRule(
                _text(entry, "id", where),
                _text(entry, "name", where),
                _choice(entry, "role", ROLES, where),
                tuple(conditions),
            )
        )
    credentials = []
    for number, entry in enumerate(_entries(document.get("credentials"), "'credentials'")):
        where = f"credentials[{number}]"
        credentials.append(
            CredentialType(
                _text(entry, "id", where),
                _text(entry, "name", where),
                _compile(entry.get("pattern"), where),
            )
        )
    return RuleSet(
        tuple(processes),
        tuple(credentials),
        _compile(document.get("credential_variables"), "'credential_variables'"),
        _compile(document.get("credential_files"), "'credential_files'"),
    )


def load_rules(path: Optional[str] = None) -> RuleSet:
    """Load the built-in rules, or a complete replacement file."""
    path = path or DEFAULT_RULES
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as error:
        raise RuleError(f"cannot read rules file {path}: {error}") from error
    try:
        return parse_rules(document)
    except RuleError as error:
        raise RuleError(f"mistake in rules file {path}: {error}") from error


def identify(arguments: Sequence[str], executable: Optional[str] = None) -> ProgramIdentity:
    """Work out program names from a command line, looking through interpreters.

    'node /x/@openai/codex/bin/codex.js exec' gives the names node and codex.js.
    Only positions that name a program count, so 'vim claude' or 'grep aider'
    do not look like an agent.
    """
    names: List[str] = []
    paths: List[str] = []
    commands: List[str] = []

    def program(path: str, rest: Sequence[str]) -> None:
        name = path if path.startswith("@") else path.rsplit("/", 1)[-1]
        # A package request can carry a version: @scope/tool@1.2.3
        name = re.sub(r"(?<=.)@[^/@]*$", "", name)
        if name:
            names.append(name)
            paths.append(path)
            commands.append(" ".join([name, *rest]))

    if executable:
        paths.append(executable)
        names.append(executable.rsplit("/", 1)[-1])
    remaining = list(arguments)
    # A login shell is shown with a leading dash.
    first = remaining.pop(0).lstrip("-") if remaining else ""
    program(first, remaining)
    current = first.rsplit("/", 1)[-1]
    # At most: npm exec, sh, node, script.
    for _ in range(4):
        if not INTERPRETER.match(current):
            break
        for word in RUNNER_WORDS.get(current, ()):
            if remaining and remaining[0] == word:
                remaining.pop(0)
        found = None
        while remaining:
            word = remaining.pop(0)
            if word in INLINE_CODE and current not in ("npx", "bunx"):
                return ProgramIdentity(tuple(names), tuple(paths), tuple(commands))
            if word == "-m" and current.startswith("python"):
                found = remaining.pop(0) if remaining else None
                break
            if word in OPTIONS_WITH_VALUE:
                if remaining:
                    remaining.pop(0)
                continue
            if word.startswith("-"):
                continue
            found = word
            break
        if not found:
            break
        program(found, remaining)
        current = found.rsplit("/", 1)[-1]
    return ProgramIdentity(tuple(names), tuple(paths), tuple(commands))


def match_process(
    rules: RuleSet,
    arguments: Sequence[str],
    environment: Dict[str, str],
    executable: Optional[str] = None,
) -> List[RuleMatch]:
    """Return one match for every rule that applies, strongest first."""
    identity = identify(arguments, executable)
    values = {
        "name": identity.names,
        "path": identity.paths,
        "command": identity.commands,
        "environment": tuple(f"{key}={value}" for key, value in environment.items()),
    }
    matches = []
    for rule in rules.processes:
        hits = [
            RuleMatch(rule, condition.strength, f"{condition.field} '{value}'")
            for condition in rule.conditions
            for value in values[condition.field]
            if condition.pattern.search(value)
        ]
        if hits:
            hits.sort(key=lambda hit: hit.strength != "strong")
            matches.append(hits[0])
    matches.sort(key=lambda hit: hit.strength != "strong")
    return matches
