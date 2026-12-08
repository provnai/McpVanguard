from pathlib import Path


def test_packaged_benchmark_corpora_match_repository_corpus():
    source_dir = Path("tests/benchmarks")
    packaged_dir = Path("core/benchmark_cases")
    source_files = {path.name for path in source_dir.glob("*.yaml")}
    packaged_files = {path.name for path in packaged_dir.glob("*.yaml")}

    assert packaged_files == source_files
    for filename in sorted(source_files):
        assert (packaged_dir / filename).read_bytes() == (source_dir / filename).read_bytes(), filename
