"""Regression checks for the Railway deployment template's runtime contract."""

import json
import tomllib
from pathlib import Path

from core.profiles import BALANCED


ROOT = Path(__file__).resolve().parents[1]
NIXPACKS = tomllib.loads((ROOT / "nixpacks.toml").read_text(encoding="utf-8"))


def test_railway_templates_keep_semantic_scoring_opt_in():
    railway = (ROOT / ".railway" / "railway.ts").read_text(encoding="utf-8")
    assert not (ROOT / "railway.json").exists()
    assert not (ROOT / "railway.toml").exists()
    assert 'builder: "NIXPACKS"' in railway
    assert 'restartPolicyType: "ON_FAILURE"' in railway
    assert "restartPolicyMaxRetries: 10" in railway
    assert "variables: { managed: false }" in railway
    assert f'start: {json.dumps(NIXPACKS["start"]["cmd"])}' in railway
    app = json.loads((ROOT / "app.json").read_text(encoding="utf-8"))

    command = NIXPACKS["start"]["cmd"]
    assert "--semantic" not in command
    assert "--behavioral" in command
    assert '--server "$MCP_SERVER_COMMAND"' in command

    semantic_env = app["env"]["VANGUARD_SEMANTIC_ENABLED"]
    assert semantic_env["required"] is False
    assert "value" not in semantic_env
    assert "reachable backend" in semantic_env["description"]
    assert BALANCED.semantic_enabled is False


def test_railway_template_and_acceptance_run_use_the_64_kib_default():
    app = json.loads((ROOT / "app.json").read_text(encoding="utf-8"))
    budget = app["env"]["VANGUARD_BEH_PAYLOAD_LIMIT"]
    assert budget["required"] is False
    assert budget["value"] == "65536"
    assert "cumulative response bytes" in budget["description"]

    guide = (ROOT / "docs" / "railway-deployment-guide.md").read_text(
        encoding="utf-8"
    )
    assert "| `VANGUARD_BEH_PAYLOAD_LIMIT` | `65536` (64 KiB) |" in guide
    acceptance_script = (ROOT / "scripts" / "check_filesystem_wheel.py").read_text(
        encoding="utf-8"
    )
    assert 'env.pop("VANGUARD_BEH_PAYLOAD_LIMIT", None)' in acceptance_script
    assert 'env.update(VANGUARD_MODE="enforce", PYTHONUTF8="1")' in acceptance_script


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
