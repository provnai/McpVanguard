"""Regression checks for the Railway deployment template's runtime contract."""

import json
import tomllib
from pathlib import Path

from core.profiles import BALANCED


ROOT = Path(__file__).resolve().parents[1]


def test_railway_templates_keep_semantic_scoring_opt_in():
    railway = json.loads((ROOT / "railway.json").read_text(encoding="utf-8"))
    nixpacks = tomllib.loads((ROOT / "nixpacks.toml").read_text(encoding="utf-8"))
    app = json.loads((ROOT / "app.json").read_text(encoding="utf-8"))

    start_commands = [
        railway["deploy"]["startCommand"],
        nixpacks["start"]["cmd"],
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
    nix_packages = nixpacks_packages()
    assert "re2" in nix_packages

    install_commands = tomllib.loads(
        (ROOT / "nixpacks.toml").read_text(encoding="utf-8")
    )["phases"]["install"]["cmds"]
    assert any(
        "import re2" in command and "re2.search" in command
        for command in install_commands
    )


def nixpacks_packages() -> list[str]:
    config = tomllib.loads((ROOT / "nixpacks.toml").read_text(encoding="utf-8"))
    return config["phases"]["setup"]["nixPkgs"]
