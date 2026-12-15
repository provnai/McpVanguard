import importlib
import sys
import types

import pytest

from core import safe_regex
from core.rules_engine import Rule


def test_python_backend_override_cannot_enable_backtracking(monkeypatch):
    monkeypatch.setenv("VANGUARD_REGEX_ENGINE", "python")
    module = importlib.reload(safe_regex)
    try:
        assert module.backend_name() == "re2"
        assert module.is_re2_pattern(module.compile(r"(a+)+$"))
    finally:
        monkeypatch.delenv("VANGUARD_REGEX_ENGINE", raising=False)
        importlib.reload(safe_regex)


def test_safe_regex_requires_re2_instead_of_falling_back(monkeypatch):
    real_import_module = importlib.import_module

    def fake_import_module(name, package=None):
        if name == "re2":
            raise ImportError("forced missing re2")
        return real_import_module(name, package)

    with monkeypatch.context() as context:
        context.setattr(importlib, "import_module", fake_import_module)
        with pytest.raises(RuntimeError, match="google-re2 is required") as error:
            importlib.reload(safe_regex)
        assert isinstance(error.value.__cause__, ImportError)
        assert str(error.value.__cause__) == "forced missing re2"
        assert "forced missing re2" in str(error.value)
    importlib.reload(safe_regex)


def test_safe_regex_can_bind_fake_re2_backend(monkeypatch):
    fake_module = types.ModuleType("re2")

    class FakeCompiled:
        def __init__(self, pattern_text):
            self.pattern_text = pattern_text

        def search(self, value):
            return "needle" if "needle" in value else None

    fake_module.compile = lambda pattern: FakeCompiled(pattern)

    monkeypatch.setenv("VANGUARD_REGEX_ENGINE", "auto")
    monkeypatch.setitem(sys.modules, "re2", fake_module)
    module = importlib.reload(safe_regex)
    try:
        compiled = module.compile("needle", module.IGNORECASE)
        assert compiled.backend == "re2"
        assert compiled.pattern_text == "needle"
        assert compiled.search("hay needle stack") == "needle"
    finally:
        monkeypatch.delenv("VANGUARD_REGEX_ENGINE", raising=False)
        sys.modules.pop("re2", None)
        importlib.reload(safe_regex)


def test_safe_regex_matches_long_nested_quantifier_input_with_re2():
    assert safe_regex.backend_name() == "re2"
    rule = Rule(
        {
            "id": "LONG-INPUT-TEST",
            "description": "Bounded regex matching regression",
            "pattern": r"(a+)+$",
        },
        "test.yaml",
    )
    assert rule._safe_search("a" * 40000 + "!") is False
    assert rule._safe_search("ordinary benign command") is False


def test_safe_regex_uses_real_re2_backend(monkeypatch):
    monkeypatch.delenv("VANGUARD_REGEX_ENGINE", raising=False)
    module = importlib.reload(safe_regex)
    try:
        assert module.backend_name() == "re2"
        compiled = module.compile(r"\d+")
        assert compiled.backend == "re2"
        assert compiled.search("value 42")
    finally:
        importlib.reload(safe_regex)
