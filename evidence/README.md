# Security handoff evidence

> Historical evidence note: after/ records the separate codex/security-handoff-review candidate, not public-main SHA cd847aed521d02a88851869a703b523aa3088745 or later revisions. Use each report and test result only for the source revision it actually covers; historical after/ counts and probe labels are not evidence for the Dec 8 public-main snapshot or newer commits.

`before/` contains the coworker’s original JSON reproducer outputs from the handoff audit. Those runs target the pinned clean clone at `cf0ef72dacfde5c49f698480a0fa3bbe6ad5dc7b`.

`after/` contains corresponding JSON results from the isolated `codex/security-handoff-review` candidate. The complete stdio e2e matrix and final full-suite output (`full-pytest-final.txt`) are included. Candidate test execution used Python 3.12.14 from `.venv-review312`, installed editable against this checkout.

All e2e and protocol probes use the bundled inert MCP witness, in-memory handlers, or temporary copies of the rule bundle. The semantic timeout stress uses a scorer bound only to `127.0.0.1`. No real filesystem, external network target, fleet service, or customer system was used. External provider credentials and semantic endpoints were disabled during pytest.

`after/logs/` holds local console captures for investigation and is intentionally ignored by Git; the machine-readable results and test summary are the committed evidence.

## Dec 8 public-main review qualifications

The JSON files in `after/` are historical candidate outputs. The independent review of public-main SHA `cd847aed521d02a88851869a703b523aa3088745` identified several files whose labels or summaries are incomplete or stale. Preserve the raw files for provenance, but do not use them alone as current proof:

- `after/tool_scope_alias_probe.json` does not contain an alias outcome and reports a null required scope. Use the collected scope-alias test and current e2e chain result for those claims.
- `after/windows_server_command_matrix.json` describes the earlier POSIX `shlex` parser. Use the Windows-only `test_windows_server_command_parser_preserves_paths_and_quotes` and its Windows CI result.
- The fleet after-probe labels the now-present manifest constant as hypothetical. Use the collected mocked signed-sync and staged-validation tests for current behavior.
- `after/upstream_response_shape_probe.json` has a stale summary sentence about exceptions that disagrees with its result rows. The collected pump tests support only malformed JSON and non-object handling; they do not prove general JSON-RPC envelope validation.
- The HTTP after-artifacts retain baseline expectations for the `file_path` case. Their `matches_expected` fields compare against those old expectations; use the candidate outcome fields and collected tests instead.
- `tests/deep_audit_verification.py` is excluded by the configured pytest filename patterns. It was retired instead of being renamed wholesale because several checks tested local mocks or mutable internals rather than product behavior. Its meaningful BEH-002 block assertion is now collected in `tests/test_behavioral.py`; related rate-limit, semantic fail-closed, and FS-009 checks exist in collected test modules. This does not imply a coverage percentage or validate unrelated audit findings.

This index records the provenance limits of the historical evidence. Check CI results for the exact commit when assessing later changes.
