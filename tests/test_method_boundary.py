import json
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from core.models import InspectionResult, SafeZone
from core.proxy import ProxyConfig, VanguardProxy
from core.rules_engine import RulesEngine


def _proxy_for_frames(frames, config=None):
    reader = MagicMock()
    reader.readline = AsyncMock(side_effect=[*frames, b""])
    config = config or ProxyConfig()
    config.log_file = str(Path(tempfile.gettempdir()) / f"mcpvanguard-method-boundary-{uuid.uuid4().hex}.log")
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(
        server_command=["synthetic-server"],
        config=config,
        agent_reader=reader,
        agent_writer=AsyncMock(),
    )
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._inspect_message = AsyncMock(return_value=InspectionResult.allow())
    proxy.audit_events = []
    proxy._log_audit_event = lambda **event: proxy.audit_events.append(event)
    return proxy


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["audit", "enforce"])
async def test_invalid_tool_calls_and_preflight_failures_are_audited_once(mode):
    config = ProxyConfig()
    config.mode = mode
    config.max_string_len = 256
    nested = "private-marker"
    for _ in range(52):
        nested = [nested]
    calls = [
        {"name": "", "arguments": {}},
        {"name": "example", "arguments": ["private-marker"]},
        {"name": "example", "arguments": {"data": nested}},
        {"name": "example", "arguments": {"data": "private-marker" * 20}},
    ]
    frames = [
        json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params}).encode()
        for i, params in enumerate(calls)
    ]
    frames.append(b'{"jsonrpc":"2.0","id":4,"method":"ping"}')
    proxy = _proxy_for_frames(frames, config)

    await proxy._pump_agent_to_server()

    replies = [json.loads(call.args[0]) for call in proxy._write_to_agent.await_args_list]
    assert [reply["id"] for reply in replies] == [0, 1, 2, 3]
    assert [reply["error"]["code"] for reply in replies] == [-32602, -32602, -32001, -32001]
    proxy._write_to_server.assert_awaited_once()
    assert json.loads(proxy._write_to_server.await_args.args[0])["id"] == 4
    rejected = [event for event in proxy.audit_events if event["method"] == "tools/call"]
    assert [event["rule_id"] for event in rejected] == [
        "VANGUARD-MCP-INVALID-PARAMS", "VANGUARD-MCP-INVALID-PARAMS",
        "VANGUARD-DEPTH-001", "VANGUARD-SIZE-001",
    ]
    assert all(event["action"] == "BLOCK" for event in rejected)
    assert "private-marker" not in json.dumps(rejected)
    assert proxy._stats["blocked"] == 4
    assert proxy._stats["total"] == 5


@pytest.mark.asyncio
async def test_unknown_method_is_denied_and_audited_before_upstream():
    proxy = _proxy_for_frames([
        b'{"jsonrpc":"2.0","id":9,"method":"x/exec","params":{"command":"whoami"}}',
    ])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["id"] == 9
    assert response["error"]["code"] == -32601
    assert proxy.audit_events[-1]["rule_id"] == "VANGUARD-MCP-METHOD-UNSUPPORTED"
    assert proxy.audit_events[-1]["action"] == "BLOCK"


@pytest.mark.asyncio
async def test_unknown_notification_is_denied_without_invalid_response():
    proxy = _proxy_for_frames([
        b'{"jsonrpc":"2.0","method":"x/exec","params":{"command":"whoami"}}',
    ])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    proxy._write_to_agent.assert_not_awaited()
    assert proxy.audit_events[-1]["action"] == "BLOCK"


@pytest.mark.asyncio
async def test_explicitly_allowlisted_extension_still_enters_inspection_pipeline(monkeypatch):
    monkeypatch.setenv("VANGUARD_MCP_EXTENSION_METHODS", "x/custom")
    config = ProxyConfig()
    frame = b'{"jsonrpc":"2.0","id":"ext-1","method":"x/custom","params":{"value":"synthetic"}}'
    proxy = _proxy_for_frames([frame], config)

    await proxy._pump_agent_to_server()

    proxy._inspect_message.assert_awaited_once()
    proxy._write_to_server.assert_awaited_once()
    forwarded = json.loads(proxy._write_to_server.await_args.args[0])
    assert forwarded["method"] == "x/custom"


@pytest.mark.asyncio
async def test_jsonrpc_10_style_request_is_rejected_before_upstream():
    proxy = _proxy_for_frames([
        b'{"jsonrpc":"1.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{}}}',
    ])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["id"] == 4
    assert response["error"]["code"] == -32600
    assert proxy.audit_events[-1]["rule_id"] == "VANGUARD-MCP-JSONRPC-INVALID"


@pytest.mark.asyncio
async def test_supported_tools_call_still_reaches_inspection_pipeline():
    frame = b'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{}}}'
    proxy = _proxy_for_frames([frame])

    await proxy._pump_agent_to_server()

    proxy._inspect_message.assert_awaited_once()
    proxy._write_to_server.assert_awaited_once()


def test_file_resource_read_requires_a_read_resource_safe_zone(tmp_path, monkeypatch):
    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "ALLOW")
    allowed_root = tmp_path / "resources"
    allowed_root.mkdir()
    allowed_file = allowed_root / "public.txt"
    allowed_file.write_text("synthetic", encoding="utf-8")
    outside_file = tmp_path / "private.txt"
    outside_file.write_text("synthetic", encoding="utf-8")

    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = []

    denied_without_zone = engine.check({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/read",
        "params": {"uri": outside_file.as_uri()},
    })
    assert not denied_without_zone.allowed
    assert denied_without_zone.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"

    engine.safe_zones = [
        SafeZone(tool="read_resource", allowed_prefixes=[str(allowed_root)], recursive=True)
    ]
    allowed = engine.check({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": {"uri": allowed_file.as_uri()},
    })
    assert allowed.allowed

    denied_outside_root = engine.check({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": {"uri": outside_file.as_uri()},
    })
    assert not denied_outside_root.allowed
    assert denied_outside_root.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"


def test_file_resource_read_rejects_remote_authorities(tmp_path):
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [
        SafeZone(tool="read_resource", allowed_prefixes=[str(tmp_path)], recursive=True)
    ]

    result = engine.check({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": {"uri": "file://attacker/share/secret.txt"},
    })

    assert not result.allowed
    assert result.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"

    unc_uri = engine.check({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "resources/read",
        "params": {"uri": "file:////attacker/share/secret.txt"},
    })
    assert not unc_uri.allowed
    assert unc_uri.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"


@pytest.mark.asyncio
async def test_sdk_style_null_params_are_treated_as_omitted():
    frame = b'{"jsonrpc":"2.0","id":6,"method":"tools/list","params":null}'
    proxy = _proxy_for_frames([frame])

    await proxy._pump_agent_to_server()

    proxy._inspect_message.assert_awaited_once()
    proxy._write_to_server.assert_awaited_once()


@pytest.mark.asyncio
async def test_correlated_client_response_to_server_request_is_forwarded():
    frame = b'{"jsonrpc":"2.0","id":7,"result":{"roots":[]}}'
    proxy = _proxy_for_frames([frame])
    response_key = proxy._server_request_id_key(7)
    proxy._pending_server_request_methods[response_key] = "roots/list"

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_awaited_once()
    proxy._write_to_agent.assert_not_awaited()
    assert proxy.audit_events[-1]["rule_id"] == "VANGUARD-SERVER-RESPONSE-CORRELATED"


def test_file_resource_read_rejects_encoded_traversal_and_malformed_escapes(tmp_path):
    allowed_root = tmp_path / "resources"
    allowed_root.mkdir()
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [
        SafeZone(tool="read_resource", allowed_prefixes=[str(allowed_root)], recursive=True)
    ]

    encoded_traversal = engine.check({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": {"uri": allowed_root.as_uri() + "/%2e%2e/private.txt"},
    })
    assert not encoded_traversal.allowed
    assert encoded_traversal.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"

    malformed_escape = engine.check({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "resources/read",
        "params": {"uri": "file:///workspace/resources/bad%escape.txt"},
    })
    assert not malformed_escape.allowed
    assert malformed_escape.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"

    relative_uri = engine.check({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "resources/read",
        "params": {"uri": "file:relative.txt"},
    })
    assert not relative_uri.allowed
    assert relative_uri.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"


@pytest.mark.asyncio
async def test_file_resource_outside_safe_zone_is_blocked_before_forwarding(tmp_path, monkeypatch):
    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "ALLOW")
    allowed_root = tmp_path / "resources"
    allowed_root.mkdir()
    outside_file = tmp_path / "private.txt"
    outside_file.write_text("synthetic", encoding="utf-8")
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [
        SafeZone(tool="read_resource", allowed_prefixes=[str(allowed_root)], recursive=True)
    ]
    proxy = _proxy_for_frames([
        json.dumps({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": {"uri": outside_file.as_uri()},
        }).encode("utf-8"),
    ])

    async def inspect_with_resource_zone(message, **kwargs):
        return engine.check(message)

    proxy._inspect_message = AsyncMock(side_effect=inspect_with_resource_zone)
    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["id"] == 8
    assert proxy.audit_events[-1]["rule_id"] == "VANGUARD-RESOURCE-SAFEZONE-001"


@pytest.mark.asyncio
async def test_server_to_client_notification_method_is_not_allowed_client_to_server():
    frame = b'{"jsonrpc":"2.0","method":"notifications/elicitation/complete","params":{"elicitationId":"synthetic"}}'
    proxy = _proxy_for_frames([frame])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    proxy._write_to_agent.assert_not_awaited()
    assert proxy.audit_events[-1]["rule_id"] == "VANGUARD-MCP-METHOD-UNSUPPORTED"
def test_client_mcp_params_arrays_remain_invalid_even_with_null_compatibility():
    error = VanguardProxy._validate_jsonrpc_envelope(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/list",
            "params": [],
        },
        allow_null_params=True,
    )

    assert error == "params must be an object"
