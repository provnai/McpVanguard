from pathlib import Path

import pytest

from core.taxonomy import EXPECTED_IDS, load_mcp38_coverage


def test_default_coverage_loads_packaged_map_outside_source_tree(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    assert not (tmp_path / "rules" / "mcp38_coverage.yaml").exists()
    entries = load_mcp38_coverage()

    assert [entry.taxonomy_id for entry in entries] == EXPECTED_IDS
    assert len(entries) == 38


def test_explicit_missing_coverage_path_does_not_use_packaged_fallback(tmp_path):
    missing_path = tmp_path / "custom_coverage.yaml"

    with pytest.raises(FileNotFoundError):
        load_mcp38_coverage(missing_path)
