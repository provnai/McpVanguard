"""Regression checks for the Railway deployment template's runtime contract."""

import json
import tomllib
from pathlib import Path

from core.profiles import BALANCED


ROOT = Path(__file__).resolve().parents[1]
NIXPACKS = tomllib.loads((ROOT / "nixpacks.toml").read_text(encoding="utf-8"))


def test_railway_templates_keep_semantic_scoring_opt_in():
    railway = json.loads((ROOT / "railway.json").read_text(encoding="utf-8"))
    app = json.loads((ROOT / "app.json").read_text(encoding="utf-8"))

    start_commands = [
        railway["deploy"]["startCommand"],
        NIXPACKS["start"]["cmd"],
    ]
    for command in start_commands:
        assert "--semantic" not in command
        assert "--behavioral" in command

    semantic_env = app["env"]["VANGUARD_SEMANTIC_ENABLED"]
    assert semantic_env["required"] is False
    assert "value" not in semantic_env
    assert "reachable backend" in semantic_env["description"]
    assert BALANCED.semantic_enabled is False


def test_railway_image_smokes_the_required_re2_runtime():
    setup = NIXPACKS["phases"]["setup"]
    assert "re2" in setup["nixPkgs"]
    assert "stdenv.cc.cc.lib" in setup["nixLibs"]

    install_commands = NIXPACKS["phases"]["install"]["cmds"]
    assert any(
        "import re2" in command and "re2.search" in command
        for command in install_commands
    )


def test_railway_filesystem_example_uses_supported_node_runtime():
    setup = NIXPACKS["phases"]["setup"]
    assert "nodejs_24" in setup["nixPkgs"]

    deployment_guide = (ROOT / "docs" / "railway-deployment-guide.md").read_text(
        encoding="utf-8"
    )
    assert "server-filesystem@2.4.3" in deployment_guide
    assert "requires Node.js 24 or later" in deployment_guide
