# Security handoff evidence

`before/` contains the coworker’s original JSON reproducer outputs from the handoff audit. Those runs target the pinned clean clone at `cf0ef72dacfde5c49f698480a0fa3bbe6ad5dc7b`.

`after/` contains corresponding JSON results from the isolated `codex/security-handoff-review` candidate. The complete stdio e2e matrix and final full-suite output (`full-pytest-final.txt`) are included. Candidate test execution used Python 3.12.14 from `.venv-review312`, installed editable against this checkout.

All e2e and protocol probes use the bundled inert MCP witness, in-memory handlers, or temporary copies of the rule bundle. The semantic timeout stress uses a scorer bound only to `127.0.0.1`. No real filesystem, external network target, fleet service, or customer system was used. External provider credentials and semantic endpoints were disabled during pytest.

`after/logs/` holds local console captures for investigation and is intentionally ignored by Git; the machine-readable results and test summary are the committed evidence.
