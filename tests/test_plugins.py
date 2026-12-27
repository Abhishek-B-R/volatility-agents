"""The four plugins load as Volatility loads them and agree on the version they need."""

import re
from pathlib import Path

import pytest
from volatility3.framework import constants

ROOT = Path(__file__).resolve().parent.parent
PLUGINS = ["agent_messages", "agent_procs", "agent_secrets", "agent_timeline"]


def minimum_volatility():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    found = re.search(r'"volatility3>=(\d+)\.(\d+)\.(\d+)"', text)
    assert found, "pyproject.toml names no minimum volatility3 version"
    return tuple(int(part) for part in found.groups())


@pytest.mark.parametrize("name", PLUGINS)
def test_required_framework_matches_the_tested_minimum(name):
    module = __import__(f"volatility3.plugins.linux.{name}", fromlist=["*"])
    [plugin] = [
        value for value in vars(module).values()
        if isinstance(value, type) and value.__module__ == module.__name__
    ]
    assert plugin._required_framework_version == minimum_volatility()
    current = (constants.VERSION_MAJOR, constants.VERSION_MINOR, constants.VERSION_PATCH)
    assert current >= plugin._required_framework_version
