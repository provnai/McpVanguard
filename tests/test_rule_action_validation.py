import pytest

from core.rules_engine import Rule, RulesEngine


@pytest.mark.parametrize("action", ["block", "REVIEW", "ALLOW", "LOG", "", None, {}, []])
def test_unsupported_rule_actions_are_rejected(action):
    with pytest.raises(ValueError, match="action must be BLOCK or WARN"):
        Rule({"id": "TEST", "pattern": "needle", "action": action}, "local.yaml")


@pytest.mark.parametrize("action", ["BLOCK", "WARN"])
def test_supported_rule_actions_are_accepted(action):
    assert Rule({"id": "TEST", "pattern": "needle", "action": action}, "local.yaml").action == action


def test_missing_action_defaults_to_block():
    assert Rule({"id": "TEST", "pattern": "needle"}, "local.yaml").action == "BLOCK"


@pytest.mark.parametrize("action", ["block", "REVIEW", "LOG"])
def test_runtime_yaml_rejects_unsupported_actions_without_adding_rule(action, monkeypatch):
    monkeypatch.delenv("VANGUARD_PROFILE", raising=False)
    engine = RulesEngine(rules_dir="rules")
    before = engine.get_rule_ids()
    with pytest.raises(ValueError, match="action must be BLOCK or WARN"):
        engine.add_runtime_rules(f"- id: TEST-INVALID\n  pattern: needle\n  action: {action}\n")
    assert engine.get_rule_ids() == before


def test_reload_with_invalid_action_keeps_previous_rules(monkeypatch):
    monkeypatch.delenv("VANGUARD_PROFILE", raising=False)
    engine = RulesEngine(rules_dir="rules")
    before = engine.get_rule_ids()
    monkeypatch.setattr(engine, "_verify_disk_bundle", lambda: {
        "bad.yaml": "- id: BAD\n  pattern: needle\n  action: block\n"
    })
    with pytest.raises(ValueError, match="action must be BLOCK or WARN"):
        engine.reload()
    assert engine.get_rule_ids() == before
