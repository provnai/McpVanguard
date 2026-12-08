"""Focused regression tests for the independent security handoff review."""

import asyncio
import json
import os
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core.auth import required_scope_for_tool
from core.cli import _split_server_command
from core.fleet import FleetSyncWorker
from core.management import _principal_has_admin
from core.models import AuthPrincipal, InspectionResult, make_block_response
from core.proxy import ProxyConfig, VanguardProxy
from core.risk import EnforcementLevel, RiskEngine
from core.rules_engine import RulesEngine
from core.session import SessionState
from core import signing
from core.vex_client import _build_risk_summary


@pytest.mark.skipif(os.name != "nt", reason="Windows command-line parsing is platform-specific")
def test_windows_server_command_parser_preserves_paths_and_quotes():
    assert _split_server_command(r"C:\Python312\python.exe -m package") == [
        r"C:\Python312\python.exe", "-m", "package"
    ]
    assert _split_server_command(r'"C:\Program Files\Python312\python.exe" -m package') == [
        r"C:\Program Files\Python312\python.exe", "-m", "package"
    ]


def test_path_argument_aliases_and_unicode_keys_hit_safe_zone_policy():
    engine = RulesEngine(rules_dir="rules")
    for tool_name in ("Read_File", "read_file_v2"):
        for key in ("file_path", "target_path", "target_file", "source_file", "source_path", "ｐａｔｈ", "path\u200b"):
            result = engine.check({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {key: "/outside/secret.txt"}},
            })
            assert not result.allowed, (tool_name, key)
            assert result.rule_matches[0].rule_id == "VANGUARD-SAFEZONE-001"


def test_scope_resolution_canonicalizes_tool_case_and_version_aliases():
    assert required_scope_for_tool("Read_File") == "scope:io"
    assert required_scope_for_tool("read_file_v2") == "scope:io"
    assert required_scope_for_tool("HTTP_Request_JSON") == "scope:net"
    assert required_scope_for_tool(["read_file"]) is None


def test_block_remedy_points_to_documented_getting_started_route():
    response = make_block_response(1, "blocked", "TEST")
    assert response["error"]["data"]["remedy"] == (
        "See https://provnai.com/docs/guides/getting-started/ for guidance or check your rules configuration."
    )


def test_vex_handoff_reports_actual_decision_without_raw_arguments():
    raw_secret = "SYNTHETIC_SECRET_DO_NOT_FORWARD"
    summary = _build_risk_summary(
        {
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/workspace/a", "content": raw_secret}},
        },
        action="BLOCK",
        layer=3,
        rule_id="BEH-006",
    )

    assert summary["layer"] == "LAYER_3_BEHAVIORAL"
    assert summary["action"] == "BLOCK"
    assert summary["mitigation_id"] == "BEH-006"
    assert summary["risk_indicator"] == "FILESYSTEM_FORENSIC"
    assert raw_secret not in json.dumps(summary)


def test_unverified_api_key_claims_cannot_authorize_management_mutations():
    principal = AuthPrincipal(
        principal_id="api_key:shared",
        auth_type="api_key",
        roles=["authenticated", "admin"],
        attributes={"claims_verified": False, "token_scope": ["scope:admin"]},
    )
    assert _principal_has_admin(principal) is False


def test_signed_rule_tampering_is_rejected_without_replacing_active_rules(tmp_path, monkeypatch):
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_RULE_FILES", raising=False)
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_FLEET", raising=False)
    copied_rules = tmp_path / "rules"
    shutil.copytree(Path("rules"), copied_rules)
    engine = RulesEngine(rules_dir=str(copied_rules))
    before_ids = [rule.rule_id for rule in engine.rules]

    network_file = copied_rules / "network.yaml"
    network_file.write_text(network_file.read_text(encoding="utf-8") + "\n# local tamper witness\n", encoding="utf-8")

    with pytest.raises(ValueError, match="hash mismatch"):
        engine.reload()
    assert [rule.rule_id for rule in engine.rules] == before_ids


def test_packaged_signed_rules_parse_the_verified_resource_snapshot(tmp_path, monkeypatch):
    source = Path("rules")
    commands_reads = 0
    malicious_replacement = "- id: PACKAGE-TOCTOU-MALICIOUS\\n  pattern: package_snapshot_witness\\n  action: BLOCK\\n"

    class Resource:
        def __init__(self, name):
            self.name = name

        def joinpath(self, name):
            return Resource(name)

        def is_file(self):
            return (source / self.name).is_file()

        def exists(self):
            return self.is_file()

        def read_text(self, encoding="utf-8"):
            nonlocal commands_reads
            if self.name == "commands.yaml":
                commands_reads += 1
                if commands_reads > 1:
                    return malicious_replacement
            return (source / self.name).read_text(encoding=encoding)

    monkeypatch.setattr("core.rules_engine.importlib_resources.files", lambda package: Resource(""))
    monkeypatch.setattr(RulesEngine, "_instance", None)

    engine = RulesEngine(rules_dir=str(tmp_path / "not-installed-rules"))

    assert commands_reads == 1
    assert not any(rule.rule_id == "PACKAGE-TOCTOU-MALICIOUS" for rule in engine.rules)
    assert any(rule.source_file == "commands.yaml" for rule in engine.rules)


def test_safe_zone_policy_remains_operator_configurable_in_signed_bundle(tmp_path):
    copied_rules = tmp_path / "rules"
    shutil.copytree(Path("rules"), copied_rules)
    (copied_rules / "safe_zones.yaml").write_text(
        "- tool: read_file\n  allowed_prefixes: ['/operator/workspace']\n  recursive: true\n",
        encoding="utf-8",
    )

    engine = RulesEngine(rules_dir=str(copied_rules))

    assert len(engine.safe_zones) == 1
    assert engine.safe_zones[0].allowed_prefixes == ["/operator/workspace"]


def test_strict_profile_rejects_missing_pinned_overlay(tmp_path, monkeypatch):
    monkeypatch.setenv("VANGUARD_PROFILE", "strict")
    copied_rules = tmp_path / "rules"
    shutil.copytree(Path("rules"), copied_rules)
    (copied_rules / "strict_overlay.yaml").unlink()

    with pytest.raises(ValueError, match="strict_overlay.yaml is required"):
        RulesEngine(rules_dir=str(copied_rules))


def test_unmanifested_rule_file_requires_explicit_operator_override(tmp_path, monkeypatch):
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_RULE_FILES", raising=False)
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_FLEET", raising=False)
    copied_rules = tmp_path / "rules"
    shutil.copytree(Path("rules"), copied_rules)
    (copied_rules / "local_override.yaml").write_text(
        "- id: LOCAL-EXTRA\n  action: BLOCK\n  pattern: 'example'\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unmanifested rule file"):
        RulesEngine(rules_dir=str(copied_rules))

    monkeypatch.setenv("VANGUARD_ALLOW_UNSIGNED_RULE_FILES", "true")
    engine = RulesEngine(rules_dir=str(copied_rules))
    assert any(rule.rule_id == "LOCAL-EXTRA" for rule in engine.rules)


def test_removing_signed_metadata_does_not_silently_load_shipped_rules(tmp_path, monkeypatch):
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_RULE_FILES", raising=False)
    monkeypatch.delenv("VANGUARD_ALLOW_UNSIGNED_FLEET", raising=False)
    copied_rules = tmp_path / "rules"
    shutil.copytree(Path("rules"), copied_rules)
    (copied_rules / signing.RULE_MANIFEST).unlink()
    (copied_rules / signing.RULE_SIGNATURE).unlink()

    with pytest.raises(ValueError, match="no signed manifest"):
        RulesEngine(rules_dir=str(copied_rules))


def test_rule_manifest_rejects_path_traversal():
    with pytest.raises(ValueError, match="unsupported filename"):
        signing.validate_rule_manifest({"version": 1, "rules": {"../outside.yaml": {"sha256": "0" * 64}}})


def test_rule_manifest_rejects_boolean_version():
    with pytest.raises(ValueError, match="version 1"):
        signing.validate_rule_manifest({"version": True, "rules": {"network.yaml": {"sha256": "0" * 64}}})


def test_rule_bundle_installer_normalizes_all_newline_forms(tmp_path):
    raw = b"first\rsecond\r\nthird\n"
    normalized = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    manifest = {
        "version": 1,
        "rules": {"network.yaml": {"sha256": signing.hashlib.sha256(normalized).hexdigest()}},
    }

    signing.install_rule_bundle_atomically(
        tmp_path / "rules",
        {"network.yaml": raw},
        manifest,
        signature_doc=None,
    )

    assert (tmp_path / "rules" / "network.yaml").read_bytes() == raw


def test_rule_bundle_installer_rejects_directory_destination_before_write(tmp_path):
    root = tmp_path / "rules"
    root.mkdir()
    (root / "network.yaml").mkdir()
    raw = b"contents\n"
    manifest = {
        "version": 1,
        "rules": {"network.yaml": {"sha256": signing.hashlib.sha256(raw).hexdigest()}},
    }

    with pytest.raises(ValueError, match="not a regular file"):
        signing.install_rule_bundle_atomically(
            root,
            {"network.yaml": raw},
            manifest,
            signature_doc=None,
        )

    assert list(root.iterdir()) == [root / "network.yaml"]


def test_rule_bundle_installer_rejects_late_hash_mismatch_before_any_write(tmp_path):
    root = tmp_path / "rules"
    root.mkdir()
    (root / "commands.yaml").write_text("old\n", encoding="utf-8")
    first = b"new\n"
    second = b"expected\n"
    manifest = {
        "version": 1,
        "rules": {
            "commands.yaml": {"sha256": signing.hashlib.sha256(first).hexdigest()},
            "network.yaml": {"sha256": signing.hashlib.sha256(second).hexdigest()},
        },
    }

    with pytest.raises(ValueError, match="hash mismatch"):
        signing.install_rule_bundle_atomically(
            root,
            {"commands.yaml": first, "network.yaml": b"tampered\n"},
            manifest,
            signature_doc=None,
        )

    assert (root / "commands.yaml").read_text(encoding="utf-8") == "old\n"
    assert not (root / "network.yaml").exists()


def test_regex_rule_without_pattern_is_rejected():
    from core.rules_engine import Rule

    with pytest.raises(ValueError, match="non-empty string pattern"):
        Rule({"id": "MISSING-PATTERN", "matcher": "regex"}, source_file="runtime")


@pytest.mark.asyncio
async def test_server_originated_request_denied_by_default_and_replied_upstream():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = []
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":11,"method":"roots/list","params":{}}\n',
        b"",
    ])

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    proxy._write_to_server.assert_awaited_once()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 11
    assert response["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_allowlisted_server_originated_request_is_forwarded():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"roots":{}}}}\n',
        b"",
    ])
    proxy._write_to_server = AsyncMock()
    await proxy._pump_agent_to_server()
    assert proxy._client_capabilities == {"roots": {}}
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    frame = b'{"jsonrpc":"2.0","id":12,"method":"roots/list","params":{}}\n'
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[frame, b""])

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once_with(frame)


@pytest.mark.asyncio
async def test_allowlisted_server_request_is_still_denied_without_client_capability():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":13,"method":"roots/list","params":{}}\n',
        b"",
    ])

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 13
    assert response["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_allowlisted_server_request_requires_correlated_valid_client_response():
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}}
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":21,"method":"roots/list","params":{}}\n',
        b"",
    ])
    await proxy._pump_server_to_agent()
    proxy._write_to_agent.assert_awaited_once()

    response = b'{"jsonrpc":"2.0","id":21,"result":{"roots":[]}}\n'
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[response, b""])
    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_awaited_once()
    assert json.loads(proxy._write_to_server.await_args.args[0])["result"]["roots"] == []
    assert proxy._pending_server_request_methods == {}


@pytest.mark.asyncio
async def test_uncorrelated_client_jsonrpc_response_is_dropped():
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":99,"result":{"roots":[]}}\n',
        b"",
    ])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()


@pytest.mark.asyncio
async def test_non_object_upstream_json_is_dropped_without_crashing():
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[b"[]\n", b""])

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()


@pytest.mark.asyncio
async def test_outer_inspection_timeout_is_not_swallowed_by_semantic_task():
    config = ProxyConfig()
    config.semantic_enabled = True
    config.semantic_fail_closed = True
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)

    async def delayed_score(*args, **kwargs):
        await asyncio.sleep(10)

    message = {
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/workspace/example.txt"}},
    }
    with patch("core.semantic.score_intent", new=delayed_score):
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(proxy._inspect_message(message), timeout=0.02)


@pytest.mark.asyncio
async def test_inspection_timeout_blocks_call_and_does_not_poison_next_safe_call():
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/a"}}}\n',
        b'{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/b"}}}\n',
        b"",
    ])
    proxy._inspect_message = AsyncMock(side_effect=[
        asyncio.TimeoutError(),
        InspectionResult.allow(),
    ])

    await proxy._pump_agent_to_server()

    proxy._inspect_message.assert_awaited()
    assert proxy._write_to_server.await_count == 1
    assert json.loads(proxy._write_to_server.await_args.args[0])["id"] == 32
    blocked = json.loads(proxy._write_to_agent.await_args.args[0])
    assert blocked["id"] == 31
    assert blocked["error"]["message"].startswith("McpVanguard Blocked:")


@pytest.mark.asyncio
async def test_balanced_degraded_timeout_blocks_then_recovers_same_session():
    config = ProxyConfig()
    config.profile = "balanced"
    config.semantic_enabled = False
    config.semantic_fail_closed = True
    config.behavioral_enabled = False
    config.rules_dir = "rules"

    class Reader:
        def __init__(self):
            self.lines = [
                b'{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/a"}}}\n',
                b'{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/b"}}}\n',
                b"",
            ]

        async def readline(self):
            return self.lines.pop(0)

    proxy = VanguardProxy(
        server_command=["dummy"], config=config, agent_reader=Reader(), agent_writer=AsyncMock()
    )
    proxy._session = SessionState(session_id="handoff-balanced-degrade-timeout-recovery", server_id=proxy._server_id)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    engine = RiskEngine.get_instance()
    risk_key = (proxy._session.session_id, proxy._server_id)
    engine._states.pop(risk_key, None)
    state = engine.get_state(*risk_key)
    state.score = 55.0
    state.enforcement = EnforcementLevel.DEGRADE

    scorer_calls = 0

    async def timeout_once_then_recover(*args, **kwargs):
        nonlocal scorer_calls
        scorer_calls += 1
        if scorer_calls == 1:
            await asyncio.sleep(0.25)
        return None

    real_wait_for = asyncio.wait_for

    async def short_outer_timeout(awaitable, timeout=None):
        if timeout == 5.0:
            timeout = 0.1
        return await real_wait_for(awaitable, timeout)

    with patch("core.semantic.score_intent", new=timeout_once_then_recover), \
         patch("core.proxy.asyncio.wait_for", new=short_outer_timeout):
        await proxy._pump_agent_to_server()

    assert scorer_calls == 2
    assert proxy._write_to_server.await_count == 1
    assert json.loads(proxy._write_to_server.await_args.args[0])["id"] == 42
    blocked = json.loads(proxy._write_to_agent.await_args.args[0])
    assert blocked["id"] == 41
    assert blocked["error"]["message"].startswith("McpVanguard Blocked:")
    assert [event["action"] for event in audit_events] == ["BLOCK", "ALLOW"]
    assert engine.get_enforcement(*risk_key) == EnforcementLevel.DEGRADE
    assert config.semantic_enabled is False


@pytest.mark.asyncio
async def test_fleet_sync_fetches_and_restores_signed_rule_bundle_without_network(tmp_path, monkeypatch):
    rules_source = Path("rules")
    rules_dir = tmp_path / "rules"
    shutil.copytree(rules_source, rules_dir)
    (rules_dir / "network.yaml").write_text("tampered\n", encoding="utf-8")
    manifest = json.loads((rules_source / signing.RULE_MANIFEST).read_text(encoding="utf-8"))
    signature_doc = json.loads((rules_source / signing.RULE_SIGNATURE).read_text(encoding="utf-8"))
    source_files = {
        filename: (rules_source / filename).read_bytes()
        for filename in manifest["rules"]
    }
    requested_urls = []

    class Response:
        status_code = 200

        def __init__(self, *, json_data=None, content=b""):
            self._json = json_data
            self.content = content

        def json(self):
            return self._json

        def raise_for_status(self):
            return None

    class MockAsyncClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            requested_urls.append(url)
            if url.endswith(signing.RULE_MANIFEST):
                return Response(json_data=manifest)
            if url.endswith(signing.RULE_SIGNATURE):
                return Response(json_data=signature_doc)
            filename = url.rsplit("/", 1)[-1]
            return Response(content=source_files[filename])

    monkeypatch.setattr("core.fleet.httpx.AsyncClient", MockAsyncClient)
    worker = FleetSyncWorker("https://rules.example", rules_dir=str(rules_dir))

    assert await worker.sync_once() is True
    assert "https://rules.example/manifest.json" in requested_urls
    assert (rules_dir / "network.yaml").read_bytes() == source_files["network.yaml"]


@pytest.mark.asyncio
async def test_case_variant_tool_name_is_still_checked_by_scope_gate():
    principal = AuthPrincipal(
        principal_id="bearer:verified-user",
        auth_type="bearer",
        attributes={"claims_verified": True, "token_scope": ["scope:net"]},
    )
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config, principal=principal)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"Read_File","arguments":{"path":"/workspace/a"}}}\n',
        b"",
    ])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["error"]["data"]["rule"] == "VANGUARD-AUTH-SCOPE"


@pytest.mark.asyncio
async def test_fleet_rejects_partial_signed_manifest_before_downloading_rules(monkeypatch, tmp_path):
    private_pem, public_doc = signing.generate_signing_keypair("partial-test")
    content = "[]\n"
    manifest = {
        "version": 1,
        "rules": {
            "network.yaml": {"sha256": signing.hashlib.sha256(content.encode("utf-8")).hexdigest()}
        },
    }
    signature_doc = signing.sign_manifest(manifest, private_pem, public_doc["key_id"])
    monkeypatch.delenv("VANGUARD_TRUSTED_SIGNERS_FILE", raising=False)
    monkeypatch.setenv("VANGUARD_TRUSTED_SIGNER", json.dumps(public_doc))
    requested_urls = []

    class Response:
        status_code = 200

        def __init__(self, value):
            self.value = value

        def json(self):
            return self.value

        def raise_for_status(self):
            return None

    class MockAsyncClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            requested_urls.append(url)
            if url.endswith(signing.RULE_MANIFEST):
                return Response(manifest)
            if url.endswith(signing.RULE_SIGNATURE):
                return Response(signature_doc)
            raise AssertionError(f"Partial manifest must be rejected before file fetch: {url}")

    monkeypatch.setattr("core.fleet.httpx.AsyncClient", MockAsyncClient)
    worker = FleetSyncWorker("https://rules.example", rules_dir=str(tmp_path / "rules"))

    assert await worker.sync_once() is False
    assert len(requested_urls) == 2
    assert not (tmp_path / "rules").exists()


@pytest.mark.asyncio
async def test_stdio_content_length_frame_is_audited_rejected_and_closed():
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False

    class Reader:
        def __init__(self):
            self.lines = [
                b"Content-Length: 75\r\n",
                b"\r\n",
                b'{"jsonrpc":"2.0","id":75,"method":"tools/list","params":{}}',
            ]
            self.read_count = 0

        async def readline(self):
            self.read_count += 1
            return self.lines.pop(0)

    reader = Reader()
    proxy = VanguardProxy(server_command=["dummy"], config=config, agent_reader=reader, agent_writer=AsyncMock())
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_agent_to_server()

    assert reader.read_count == 1
    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["id"] is None
    assert response["error"]["code"] == -32600
    assert "newline-delimited JSON-RPC" in response["error"]["message"]
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == "VANGUARD-STDIO-FRAMING-001"


@pytest.mark.asyncio
async def test_malformed_upstream_frame_audits_and_stops_before_later_response():
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":1,"result":\n',
        b'{"jsonrpc":"2.0","id":1,"result":{}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    assert proxy._server_process.stdout.readline.await_count == 1
    proxy._write_to_agent.assert_not_awaited()
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == "VANGUARD-UPSTREAM-INVALID-JSON"
    assert "session is closing" in audit_events[0]["blocked_reason"]
