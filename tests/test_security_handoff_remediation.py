"""Focused regression tests for the independent security handoff review."""

import asyncio
import json
import os
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

from core.auth import parse_tool_scope_map, required_scope_for_tool
from core import behavioral
from core.cli import _split_server_command
from core.fleet import FleetSyncWorker
from core.management import _principal_has_admin
from core.models import AuthPrincipal, InspectionResult, RuleMatch, SafeZone, make_block_response
from core.proxy import MAX_PENDING_SERVER_REQUESTS, ProxyConfig, VanguardProxy
from core.risk import EnforcementLevel, RiskEngine
from core.rules_engine import Rule, RulesEngine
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


def test_sensitive_path_policy_normalizes_and_covers_credential_stores(monkeypatch, tmp_path):
    monkeypatch.setenv("VANGUARD_PROFILE", "balanced")
    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "ALLOW")
    engine = RulesEngine(rules_dir="rules")
    monkeypatch.setattr(engine, "safe_zones", [])

    blocked_paths = [
        ("/etc/./passwd", "FS-001"),
        ("/etc//./passwd", "FS-001"),
        (r"C:\\etc\\.\\passwd", "FS-001"),
        ("/etc/ssh/ssh_host_ed25519_key", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.ssh", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.gnupg", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.aws/config", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.kube/config", "FS-BUILTIN-CREDENTIAL-PATH"),
        (r"C:\\Users\\alice\\.docker\\config.json", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.netrc", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("project/.npmrc", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("~/.config/gcloud/application_default_credentials.json", "FS-BUILTIN-CREDENTIAL-PATH"),
        ("file:///home/user/.ssh/id_rsa", "FS-002"),
    ]
    for path, expected_rule in blocked_paths:
        result = engine.check({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": path}},
        })
        assert not result.allowed, path
        assert result.rule_matches[0].rule_id == expected_rule, path

    legacy_ssh_path = engine.check({
        "jsonrpc": "2.0",
        "id": 16,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/home/user/.ssh/id_rsa"}},
    })
    assert not legacy_ssh_path.allowed
    assert legacy_ssh_path.rule_matches[0].rule_id == "FS-002"

    top_level_path = engine.check({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {"name": "read_file", "path": "/etc/./passwd"},
    })
    assert not top_level_path.allowed
    assert top_level_path.rule_matches[0].rule_id == "FS-001"

    for request_id, target in enumerate(
        ("/home/user/.kube/config", "C://Users/alice/.kube/config"),
        start=14,
    ):
        target_alias = engine.check({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"target": target}},
        })
        assert not target_alias.allowed, target
        assert target_alias.rule_matches[0].rule_id == "FS-BUILTIN-CREDENTIAL-PATH", target

    benign_git_config = engine.check({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/workspace/project/.gitconfig"}},
    })
    assert benign_git_config.allowed

    hosts_read = engine.check({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/etc/./hosts"}},
    })
    assert hosts_read.allowed

    remote_url = engine.check({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {"name": "fetch_url", "arguments": {"url": "https://example.test/.ssh/id_ed25519"}},
    })
    assert remote_url.allowed

    file_uri_root = str(tmp_path)
    kube_config = tmp_path / ".kube" / "config"
    kube_config.parent.mkdir()
    kube_config.write_text("synthetic kube config", encoding="utf-8")
    ssh_key = tmp_path / ".ssh" / "id_ed25519"
    ssh_key.parent.mkdir()
    ssh_key.write_text("synthetic test key", encoding="utf-8")
    encoded_kube_uri = kube_config.as_uri().replace(".kube", "%2Ekube")
    ssh_resource_uri = ssh_key.as_uri()
    monkeypatch.setattr(
        engine,
        "safe_zones",
        [SafeZone(tool="read_resource", allowed_prefixes=[file_uri_root], recursive=True)],
    )
    ssh_file_resource = engine.check({
        "jsonrpc": "2.0",
        "id": 18,
        "method": "resources/read",
        "params": {"uri": ssh_resource_uri},
    })
    assert not ssh_file_resource.allowed
    assert ssh_file_resource.rule_matches[0].rule_id == "FS-002"

    encoded_file_resource = engine.check({
        "jsonrpc": "2.0",
        "id": 17,
        "method": "resources/read",
        "params": {"uri": encoded_kube_uri},
    })
    assert not encoded_file_resource.allowed
    assert encoded_file_resource.rule_matches[0].rule_id == "FS-BUILTIN-CREDENTIAL-PATH"

    traversal = engine.check({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/workspace/../tmp/file.txt"}},
    })
    assert not traversal.allowed
    assert traversal.rule_matches[0].rule_id == "FS-003"


def test_warn_match_does_not_override_default_deny(monkeypatch):
    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "DENY")
    engine = RulesEngine(rules_dir="rules")
    monkeypatch.setattr(engine, "safe_zones", [])
    engine.rules = [
        Rule(
            {
                "id": "TEST-ADVISORY-WARN",
                "severity": "MEDIUM",
                "action": "WARN",
                "match_fields": ["params.arguments.path"],
                "pattern": "review-me",
                "message": "Advisory warning only.",
            },
            "test.yaml",
        )
    ]
    message = {
        "jsonrpc": "2.0",
        "id": 15,
        "method": "tools/call",
        "params": {"name": "custom_tool", "arguments": {"path": "/workspace/review-me"}},
    }

    denied = engine.check(message)
    assert denied.action == "BLOCK"
    assert denied.rule_matches[0].rule_id == "TEST-ADVISORY-WARN"

    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "ALLOW")
    warned = engine.check(message)
    assert warned.action == "WARN"
    assert warned.allowed


def test_official_filesystem_profile_covers_path_tools_and_multiple_paths():
    profile_path = (
        Path(__file__).parent.parent
        / "docs"
        / "examples"
        / "filesystem-server-2.4.3.safe_zones.yaml"
    )
    profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [SafeZone(**entry) for entry in profile]

    path_tools = {
        "read_text_file": {"path": "/workspace/input.txt"},
        "read_file": {"path": "/workspace/input.txt"},
        "read_media_file": {"path": "/workspace/image.png"},
        "read_multiple_files": {"paths": ["/workspace/a.txt", "/workspace/b.txt"]},
        "write_file": {"path": "/workspace/output/output.txt"},
        "append_file": {"path": "/workspace/output/output.txt"},
        "edit_file": {"path": "/workspace/output/output.txt"},
        "create_directory": {"path": "/workspace/output/new-dir"},
        "list_directory": {"path": "/workspace"},
        "list_directory_with_sizes": {"path": "/workspace"},
        "directory_tree": {"path": "/workspace"},
        "search_files": {"path": "/workspace"},
        "get_file_info": {"path": "/workspace/input.txt"},
        "move_file": {"source": "/workspace/a.txt", "destination": "/workspace/output/b.txt"},
        "copy_file": {"source": "/workspace/a.txt", "destination": "/workspace/output/b.txt"},
    }

    def inspect(tool_name, arguments, request_id):
        return engine.check({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        })

    for request_id, (tool_name, allowed_arguments) in enumerate(path_tools.items(), start=1):
        allowed = inspect(tool_name, allowed_arguments, request_id)
        assert allowed.allowed, tool_name

        if tool_name == "read_multiple_files":
            outside_arguments = {"paths": ["/workspace/a.txt", "/outside/secret.txt"]}
        elif tool_name in {"move_file", "copy_file"}:
            outside_arguments = {"source": "/workspace/a.txt", "destination": "/outside/b.txt"}
        else:
            outside_arguments = {"path": "/outside/secret.txt"}

        blocked = inspect(tool_name, outside_arguments, request_id + 100)
        assert not blocked.allowed, tool_name
        assert any(match.rule_id == "VANGUARD-SAFEZONE-001" for match in blocked.rule_matches), tool_name

    for tool_name in ("move_file", "copy_file"):
        blocked_source = inspect(
            tool_name,
            {"source": "/outside/a.txt", "destination": "/workspace/output/b.txt"},
            200,
        )
        assert not blocked_source.allowed, tool_name
        assert any(match.rule_id == "VANGUARD-SAFEZONE-001" for match in blocked_source.rule_matches)

        blocked_destination = inspect(
            tool_name,
            {"source": "/workspace/a.txt", "destination": "/workspace/b.txt"},
            201,
        )
        assert not blocked_destination.allowed, tool_name
        assert any(match.rule_id == "VANGUARD-SAFEZONE-001" for match in blocked_destination.rule_matches)


def test_packaged_safe_zones_cover_current_and_namespaced_filesystem_tools():
    engine = RulesEngine(rules_dir="rules")

    def inspect(tool_name, arguments, request_id):
        return engine.check({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        })

    cases = [
        ("read_text_file", {"path": "/outside/secret.txt"}),
        ("read_media_file", {"path": "/outside/image.png"}),
        ("read_multiple_files", {"paths": ["/workspace/a.txt", "/outside/secret.txt"]}),
        ("get_file_info", {"path": "/outside/secret.txt"}),
        ("append_file", {"path": "/workspace/input.txt"}),
        ("edit_file", {"path": "/workspace/input.txt"}),
        ("create_directory", {"path": "/workspace/input/new"}),
        ("list_directory_with_sizes", {"path": "/outside"}),
        ("directory_tree", {"path": "/outside"}),
        ("search_files", {"path": "/outside"}),
        ("fs__read_text_file", {"path": "/outside/secret.txt"}),
        ("fs__read_file_v2", {"path": "/outside/secret.txt"}),
        ("filesystem.read_text_file", {"path": "/outside/secret.txt"}),
        ("mcp.filesystem.read_multiple_files", {"paths": ["/outside/secret.txt"]}),
        ("vendor__edit_file", {"path": "/workspace/input.txt"}),
        ("filesystem__copy_file", {"source": "/workspace/a.txt", "destination": "/workspace/b.txt"}),
    ]

    for request_id, (tool_name, arguments) in enumerate(cases, start=1):
        result = inspect(tool_name, arguments, request_id)
        assert not result.allowed, (tool_name, arguments)
        assert any(match.rule_id == "VANGUARD-SAFEZONE-001" for match in result.rule_matches), tool_name

    assert inspect("fs__read_text_file", {"path": "/workspace/input.txt"}, 100).allowed
    assert inspect("filesystem.edit_file", {"path": "/workspace/output/report.txt"}, 101).allowed
    assert inspect(
        "filesystem__copy_file",
        {"source": "/workspace/input.txt", "destination": "/workspace/output/copy.txt"},
        102,
    ).allowed


def test_packaged_safe_zones_apply_to_file_resource_reads():
    engine = RulesEngine(rules_dir="rules")
    if os.name == "nt":
        allowed_uri = "file:///C:/mcp-workspace/safe.txt"
        denied_uri = "file:///C:/outside/secret.txt"
    else:
        allowed_uri = "file:///workspace/safe.txt"
        denied_uri = "file:///outside/secret.txt"

    def inspect(uri, request_id):
        return engine.check({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "resources/read",
            "params": {"uri": uri},
        })

    assert inspect(allowed_uri, 1).allowed
    denied = inspect(denied_uri, 2)
    assert not denied.allowed
    assert denied.rule_matches[0].rule_id == "VANGUARD-RESOURCE-SAFEZONE-001"


def test_exact_filesystem_tool_zone_overrides_shared_alias_fallback():
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [
        SafeZone(tool="write_file", allowed_prefixes=["/workspace/output"]),
        SafeZone(tool="append_file", allowed_prefixes=["/workspace/logs"]),
    ]

    def inspect(tool_name, path):
        return engine.check({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": {"path": path}},
        })

    assert inspect("append_file", "/workspace/logs/a.log").allowed
    assert inspect("fs__append_file", "/workspace/logs/a.log").allowed
    assert not inspect("append_file", "/workspace/output/a.log").allowed
    assert inspect("write_file", "/workspace/output/a.log").allowed
    assert not inspect("write_file", "/workspace/logs/a.log").allowed


def test_safe_zone_explicit_empty_argument_roots_fail_closed():
    engine = RulesEngine(rules_dir="rules")
    engine.safe_zones = [
        SafeZone(
            tool="copy_file",
            allowed_prefixes=[],
            allowed_prefixes_by_key={
                "source": ["/workspace"],
                "destination": [],
            },
        )
    ]
    result = engine.check({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "copy_file",
            "arguments": {"source": "/workspace/input.txt", "destination": "/workspace/output.txt"},
        },
    })
    assert not result.allowed
    assert result.rule_matches[0].rule_id == "VANGUARD-SAFEZONE-001"


def test_scope_resolution_canonicalizes_tool_case_and_version_aliases():
    assert required_scope_for_tool("Read_File") == "scope:io"
    assert required_scope_for_tool("read_file_v2") == "scope:io"
    assert required_scope_for_tool("HTTP_Request_JSON") == "scope:net"
    assert required_scope_for_tool(["read_file"]) is None


def test_scope_resolution_covers_known_aliases_namespaces_and_custom_mappings():
    assert required_scope_for_tool("read_text_file") == "scope:io"
    assert required_scope_for_tool("filesystem.read_text_file") == "scope:io"
    assert required_scope_for_tool("fs__read_multiple_files") == "scope:io"
    assert required_scope_for_tool("run_command") == "scope:exec"
    assert required_scope_for_tool("bash") == "scope:exec"
    assert required_scope_for_tool("http_get") == "scope:net"

    custom = parse_tool_scope_map('{"warehouse_lookup":"crm:read"}')
    assert required_scope_for_tool("sales.warehouse_lookup_v2", custom) == "crm:read"
    assert required_scope_for_tool("unclassified_tool", custom) is None


def test_tool_scope_map_rejects_ambiguous_or_malformed_configuration():
    with pytest.raises(ValueError, match="duplicate normalized"):
        parse_tool_scope_map('{"lookup":"crm:read","Lookup_v2":"crm:write"}')
    with pytest.raises(ValueError, match="JSON object"):
        parse_tool_scope_map('["lookup"]')
    with pytest.raises(ValueError, match="duplicate JSON object keys"):
        parse_tool_scope_map('{"lookup":"crm:read","lookup":"crm:write"}')
    with pytest.raises(ValueError, match="scope strings"):
        parse_tool_scope_map('{"lookup":42}')


def test_proxy_config_loads_custom_and_unmapped_tool_scopes(monkeypatch):
    monkeypatch.setenv("VANGUARD_TOOL_SCOPE_MAP_JSON", '{"invoice_lookup":"billing:read"}')
    monkeypatch.setenv("VANGUARD_UNMAPPED_TOOL_SCOPE", "tools:invoke")

    config = ProxyConfig()

    assert required_scope_for_tool("invoice_lookup", config.tool_scope_map, config.unmapped_tool_scope) == "billing:read"
    assert required_scope_for_tool("custom_tool", config.tool_scope_map, config.unmapped_tool_scope) == "tools:invoke"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "required_scope"),
    [
        ("read_text_file", "scope:io"),
        ("filesystem.read_text_file", "scope:io"),
        ("fs__read_multiple_files", "scope:io"),
        ("run_command", "scope:exec"),
        ("bash", "scope:exec"),
        ("http_get", "scope:net"),
    ],
)
async def test_scope_gate_blocks_known_aliases_before_forwarding(tool_name, required_scope):
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    principal = AuthPrincipal(
        principal_id="bearer:verified-user",
        auth_type="bearer",
        attributes={"claims_verified": True, "token_scope": ["scope:unrelated"]},
    )
    proxy = VanguardProxy(server_command=["dummy"], config=config, principal=principal)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    request = {
        "jsonrpc": "2.0",
        "id": "scope-alias",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": {}},
    }
    proxy.agent_reader.readline = AsyncMock(side_effect=[json.dumps(request).encode("utf-8") + b"\n", b""])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["id"] == "scope-alias"
    assert response["error"]["data"]["rule"] == "VANGUARD-AUTH-SCOPE"
    assert response["error"]["data"]["required_scope"] == required_scope


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "scope_map", "unmapped_scope", "required_scope"),
    [
        ("crm_lookup", '{"crm_lookup":"crm:read"}', "", "crm:read"),
        ("opaque_custom_tool", "{}", "tools:invoke", "tools:invoke"),
    ],
)
async def test_scope_gate_applies_operator_custom_and_unmapped_policies(
    monkeypatch, tool_name, scope_map, unmapped_scope, required_scope
):
    monkeypatch.setenv("VANGUARD_TOOL_SCOPE_MAP_JSON", scope_map)
    monkeypatch.setenv("VANGUARD_UNMAPPED_TOOL_SCOPE", unmapped_scope)
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(
        server_command=["dummy"],
        config=config,
        principal=AuthPrincipal(
            principal_id="bearer:verified-user",
            auth_type="bearer",
            attributes={"claims_verified": True, "token_scope": ["scope:net"]},
        ),
    )
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    request = {
        "jsonrpc": "2.0",
        "id": "configured-scope",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": {}},
    }
    proxy.agent_reader.readline = AsyncMock(side_effect=[json.dumps(request).encode("utf-8") + b"\n", b""])

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    response = json.loads(proxy._write_to_agent.await_args.args[0])
    assert response["error"]["data"]["rule"] == "VANGUARD-AUTH-SCOPE"
    assert response["error"]["data"]["required_scope"] == required_scope


@pytest.mark.asyncio
async def test_configured_api_key_scope_allows_filesystem_alias_without_claims():
    config = ProxyConfig()
    config.semantic_enabled = False
    config.behavioral_enabled = False
    proxy = VanguardProxy(
        server_command=["dummy"],
        config=config,
        principal=AuthPrincipal(
            principal_id="api_key:shared",
            auth_type="api_key",
            attributes={"claims_verified": False, "token_scope": ["scope:io"]},
        ),
    )
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    request = {
        "jsonrpc": "2.0",
        "id": "api-key-scope",
        "method": "tools/call",
        "params": {"name": "read_text_file", "arguments": {}},
    }
    proxy.agent_reader.readline = AsyncMock(side_effect=[json.dumps(request).encode("utf-8") + b"\n", b""])

    await proxy._pump_agent_to_server()

    proxy._write_to_agent.assert_not_awaited()
    proxy._write_to_server.assert_awaited_once()


def test_block_remedy_points_to_documented_getting_started_route():
    budget = make_block_response(2, "blocked", "BEH-004")["error"]["data"]["remedy"]
    assert "may have completed" in budget and "VANGUARD_BEH_PAYLOAD_LIMIT" in budget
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
async def test_stateless_profile_closes_on_legacy_server_originated_request():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.protocol_profile = "mcp_2026_07_28_stateless"
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}}
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":12,"method":"roots/list","params":{}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    assert proxy._server_process.stdout.readline.await_count == 1
    proxy._write_to_agent.assert_not_awaited()
    proxy._write_to_server.assert_not_awaited()
    assert proxy._pending_server_request_methods == {}
    assert audit_events[0]["action"] == "BLOCK"
    assert "unsupported in the active MCP protocol profile" in audit_events[0]["blocked_reason"]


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
async def test_behavior_blocked_allowlisted_server_request_is_replied_upstream_and_never_pending():
    config = ProxyConfig()
    config.behavioral_enabled = True
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}}
    proxy._session = MagicMock(session_id="test-session")
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":41,"method":"roots/list","params":{}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)
    blocked = InspectionResult.block(
        "session response budget exceeded",
        layer=3,
        rule_matches=[RuleMatch(rule_id="BEH-004", severity="HIGH")],
    )

    async def inspect_before_decision(*args, **kwargs):
        assert proxy._pending_server_request_methods == {}
        assert proxy._stats["allowed"] == 0
        assert audit_events == []
        return blocked

    with patch("core.proxy.behavioral.inspect_response", new=AsyncMock(side_effect=inspect_before_decision)):
        await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    proxy._write_to_server.assert_awaited_once()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 41
    assert response["error"]["code"] == -32601
    assert proxy._pending_server_request_methods == {}
    assert proxy._stats["allowed"] == 0
    assert proxy._stats["blocked"] == 1
    assert [(event["action"], event["rule_id"]) for event in audit_events] == [("BLOCK", "BEH-004")]


@pytest.mark.asyncio
async def test_allowlisted_server_request_consumes_cumulative_response_budget(monkeypatch):
    monkeypatch.setattr(behavioral, "ENABLED", True)
    monkeypatch.setattr(behavioral, "MAX_RESPONSE_BYTES", 1)
    config = ProxyConfig()
    config.behavioral_enabled = True
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config, server_id="budget-server")
    proxy._client_capabilities = {"roots": {}}
    proxy._session = MagicMock(session_id="budget-session")
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    frame = b'{"jsonrpc":"2.0","id":45,"method":"roots/list","params":{}}\n'
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[frame, b""])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    proxy._write_to_server.assert_awaited_once()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 45
    assert response["error"]["code"] == -32601
    assert proxy._pending_server_request_methods == {}
    assert proxy._stats["allowed"] == 0
    assert proxy._stats["blocked"] == 1
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == "BEH-004"
    assert behavioral.get_state("budget-session", "budget-server").total_response_bytes == len(frame.decode("utf-8"))


@pytest.mark.asyncio
async def test_behavior_inspection_error_fails_closed_for_allowlisted_server_request():
    config = ProxyConfig()
    config.behavioral_enabled = True
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}}
    proxy._session = MagicMock(session_id="test-session")
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":42,"method":"roots/list","params":{}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    async def fail_after_checking_order(*args, **kwargs):
        assert proxy._pending_server_request_methods == {}
        assert proxy._stats["allowed"] == 0
        assert audit_events == []
        raise RuntimeError("inspection failed")

    with patch("core.proxy.behavioral.inspect_response", new=AsyncMock(side_effect=fail_after_checking_order)):
        await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 42
    assert response["error"]["code"] == -32601
    assert proxy._pending_server_request_methods == {}
    assert proxy._stats["allowed"] == 0
    assert proxy._stats["blocked"] == 1
    assert audit_events[0]["rule_id"] == "VANGUARD-SERVER-REQUEST-INSPECTION-ERROR"


@pytest.mark.asyncio
async def test_server_request_pending_limit_rejects_without_growing_map():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}}
    proxy._pending_server_request_methods = {
        json.dumps(request_id): "roots/list"
        for request_id in range(MAX_PENDING_SERVER_REQUESTS)
    }
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":77,"method":"roots/list","params":{}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    response = json.loads(proxy._write_to_server.await_args.args[0])
    assert response["id"] == 77
    assert response["error"]["code"] == -32601
    assert len(proxy._pending_server_request_methods) == MAX_PENDING_SERVER_REQUESTS
    assert proxy._stats["blocked"] == 1
    assert audit_events[0]["rule_id"] == "VANGUARD-SERVER-REQUEST-PENDING-LIMIT"


@pytest.mark.asyncio
async def test_proxy_shutdown_clears_server_request_correlations():
    proxy = VanguardProxy(server_command=["dummy"], config=ProxyConfig())
    proxy._pending_server_request_methods = {json.dumps(81): "roots/list"}

    await proxy._shutdown()

    assert proxy._pending_server_request_methods == {}


@pytest.mark.asyncio
async def test_duplicate_in_flight_server_request_id_closes_pump_without_overwriting_correlation():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list", "sampling/createMessage"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}, "sampling": {}}
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":43,"method":"roots/list","params":{}}\n',
        b'{"jsonrpc":"2.0","id":43,"method":"sampling/createMessage","params":{}}\n',
        b'{"jsonrpc":"2.0","id":44,"method":"roots/list","params":{}}\n',
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    assert proxy._server_process.stdout.readline.await_count == 2
    proxy._write_to_agent.assert_awaited_once()
    proxy._write_to_server.assert_not_awaited()
    assert proxy._pending_server_request_methods == {json.dumps(43): "roots/list"}
    assert proxy._stats["allowed"] == 1
    assert proxy._stats["blocked"] == 1
    assert audit_events[-1]["rule_id"] == "VANGUARD-SERVER-REQUEST-DUPLICATE-ID"


@pytest.mark.asyncio
async def test_server_request_replies_can_arrive_out_of_order():
    config = ProxyConfig()
    config.behavioral_enabled = False
    config.allowed_server_requests = ["roots/list", "sampling/createMessage"]
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._client_capabilities = {"roots": {}, "sampling": {}}
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":51,"method":"roots/list","params":{}}\n',
        b'{"jsonrpc":"2.0","id":52,"method":"sampling/createMessage","params":{}}\n',
        b"",
    ])
    await proxy._pump_server_to_agent()

    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":52,"result":{}}\n',
        b'{"jsonrpc":"2.0","id":51,"result":{"roots":[]}}\n',
        b"",
    ])
    await proxy._pump_agent_to_server()

    assert proxy._write_to_server.await_count == 2
    assert [json.loads(call.args[0])["id"] for call in proxy._write_to_server.await_args_list] == [52, 51]
    assert proxy._pending_server_request_methods == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("frame", [
    b'{"jsonrpc":"1.0","id":1,"result":{}}\n',
    b'{"id":1,"result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"method":"roots/list","params":{},"result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"bad"}}\n',
    b'{"jsonrpc":"2.0","result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"error":"bad"}\n',
    b'{"jsonrpc":"2.0","id":1,"error":{"code":"bad","message":"error"}}\n',
    b'{"jsonrpc":"2.0","id":1,"error":{"code":true,"message":"error"}}\n',
    b'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":1}}\n',
    b'{"jsonrpc":"2.0","id":true,"method":"roots/list","params":{}}\n',
    b'{"jsonrpc":"2.0","id":null,"method":"roots/list","params":{}}\n',
    b'{"jsonrpc":"2.0","id":1.5,"method":"roots/list","params":{}}\n',
    b'{"jsonrpc":"2.0","id":null,"result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"method":"","params":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"method":"roots/list","params":null}\n',
    b'{"jsonrpc":"2.0","id":1,"method":"roots/list","params":[]}\n',
    b'{"jsonrpc":"2.0","jsonrpc":"1.0","id":1,"result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":1,"value":2}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":NaN}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":Infinity}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":-Infinity}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":1e999}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{"value":-1e999}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":"\xff"}\n',
])
async def test_invalid_object_shaped_upstream_jsonrpc_envelopes_close_pump(frame):
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[
        frame,
        b'{"jsonrpc":"2.0","id":1,"result":{}}\n',
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    assert proxy._server_process.stdout.readline.await_count == 1
    proxy._write_to_agent.assert_not_awaited()
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] in {
        "VANGUARD-UPSTREAM-INVALID-JSON",
        "VANGUARD-UPSTREAM-INVALID-ENVELOPE",
    }


@pytest.mark.asyncio
async def test_upstream_mcp_response_with_scalar_result_is_rejected():
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    frame = b'{"jsonrpc":"2.0","id":61,"result":"ok"}\n'
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[frame, b""])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_not_awaited()
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == "VANGUARD-UPSTREAM-INVALID-ENVELOPE"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("result_type", "expected_rule"),
    [
        ("input_required", "VANGUARD-MCP-MRTR-UNSUPPORTED"),
        ("future_extension", "VANGUARD-MCP-RESULT-TYPE-UNSUPPORTED"),
        (None, "VANGUARD-MCP-RESULT-TYPE-UNSUPPORTED"),
        (7, "VANGUARD-MCP-RESULT-TYPE-UNSUPPORTED"),
        (["complete"], "VANGUARD-MCP-RESULT-TYPE-UNSUPPORTED"),
    ],
)
async def test_stateless_upstream_result_type_fails_closed(result_type, expected_rule):
    config = ProxyConfig()
    config.protocol_profile = "mcp_2026_07_28_stateless"
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._pending_methods = {88: "tools/call"}
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    frame = json.dumps({
        "jsonrpc": "2.0",
        "id": 88,
        "result": {"resultType": result_type, "content": []},
    }).encode("utf-8") + b"\n"
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[frame, b""])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once()
    blocked = json.loads(proxy._write_to_agent.await_args.args[0])
    assert blocked["id"] == 88
    assert blocked["error"]["data"]["rule"] == expected_rule
    assert proxy._pending_methods == {}
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == expected_rule


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "result_payload",
    [
        {"content": []},
        {"resultType": "complete", "content": []},
    ],
)
async def test_stateless_upstream_complete_result_type_is_forwarded(result_payload):
    config = ProxyConfig()
    config.protocol_profile = "mcp_2026_07_28_stateless"
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._pending_methods = {89: "tools/call"}
    proxy._write_to_agent = AsyncMock()
    proxy._server_process = MagicMock()
    frame = json.dumps({
        "jsonrpc": "2.0",
        "id": 89,
        "result": result_payload,
    }).encode("utf-8") + b"\n"
    proxy._server_process.stdout.readline = AsyncMock(side_effect=[frame, b""])

    await proxy._pump_server_to_agent()

    proxy._write_to_agent.assert_awaited_once()
    forwarded = json.loads(proxy._write_to_agent.await_args.args[0])
    assert forwarded["id"] == 89
    assert forwarded["result"]["resultType"] == "complete"
    assert proxy._pending_methods == {}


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
@pytest.mark.parametrize("frame", [
    b'{"id":99,"result":{"roots":[]}}\n',
    b'{"jsonrpc":"1.0","id":99,"result":{"roots":[]}}\n',
    b'{"jsonrpc":"2.0","id":99,"result":{},"error":{"code":-1,"message":"bad"}}\n',
    b'{"jsonrpc":"2.0","id":99,"error":{"message":"bad"}}\n',
    b'{"jsonrpc":"2.0","id":99,"error":{"code":-1,"message":1}}\n',
    b'{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{},"result":{}}\n',
    b'{"jsonrpc":"2.0","id":99,"method":7,"result":{}}\n',
])
async def test_malformed_correlated_client_response_is_rejected(frame):
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._pending_server_request_methods = {json.dumps(99): "roots/list"}
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[frame, b""])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_awaited_once()
    forwarded = json.loads(proxy._write_to_server.await_args.args[0])
    assert forwarded["id"] == 99
    assert forwarded["error"]["code"] == -32602
    assert proxy._pending_server_request_methods == {}
    assert audit_events[0]["action"] == "BLOCK"
    assert audit_events[0]["rule_id"] == "VANGUARD-SERVER-RESPONSE-DENIED"


@pytest.mark.asyncio
async def test_invalid_utf8_client_frame_is_rejected_before_json_parsing():
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"\xff"}}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    proxy._write_to_agent.assert_awaited_once()
    parse_error = json.loads(proxy._write_to_agent.await_args.args[0])
    assert parse_error["error"]["code"] == -32700
    assert proxy._stats["blocked"] == 1
    assert audit_events[0]["rule_id"] == "VANGUARD-AGENT-INVALID-UTF8"


@pytest.mark.asyncio
async def test_duplicate_key_client_response_is_rejected_and_audited():
    config = ProxyConfig()
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._pending_server_request_methods = {json.dumps(100): "roots/list"}
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","jsonrpc":"2.0","id":100,"result":{"roots":[]}}\n',
        b"",
    ])
    audit_events = []
    proxy._log_audit_event = lambda **event: audit_events.append(event)

    await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    proxy._write_to_agent.assert_awaited_once()
    assert proxy._pending_server_request_methods == {json.dumps(100): "roots/list"}
    assert proxy._stats["blocked"] == 1
    assert audit_events[0]["rule_id"] == "VANGUARD-AGENT-INVALID-JSON"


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


@pytest.mark.parametrize(
    ("configured_timeout", "expected_timeout"),
    [(2.0, 5.0), (20.0, 22.0)],
)
def test_outer_inspection_watchdog_tracks_semantic_budget(configured_timeout, expected_timeout):
    config = ProxyConfig()
    config.semantic_enabled = True
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)

    with patch("core.proxy.semantic._get_settings") as get_settings:
        get_settings.return_value.timeout = configured_timeout
        assert proxy._inspection_timeout_secs() == expected_timeout

    config.semantic_enabled = False
    assert proxy._inspection_timeout_secs() == 5.0

    proxy._risk_degraded = True
    with patch("core.proxy.semantic._get_settings") as get_settings:
        assert proxy._inspection_timeout_secs() == 5.0
        get_settings.assert_not_called()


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
async def test_outer_watchdog_cancellation_is_timing_stable_and_blocks_before_upstream(monkeypatch):
    # This test targets timeout cancellation, not filesystem jail behavior.
    monkeypatch.setenv("VANGUARD_DEFAULT_POLICY", "ALLOW")
    config = ProxyConfig()
    config.semantic_enabled = True
    config.semantic_fail_closed = True
    config.behavioral_enabled = False
    proxy = VanguardProxy(server_command=["dummy"], config=config)
    proxy._write_to_agent = AsyncMock()
    proxy._write_to_server = AsyncMock()
    proxy.agent_reader = MagicMock()
    proxy.agent_reader.readline = AsyncMock(side_effect=[
        b'{"jsonrpc":"2.0","id":"timing-stable-timeout","method":"tools/call","params":{"name":"timeout_test","arguments":{}}}\n',
        b"",
    ])

    scorer_started = asyncio.Event()
    scorer_cancelled = asyncio.Event()
    scorer_never_completes = asyncio.Event()

    async def pending_score(*args, **kwargs):
        scorer_started.set()
        try:
            await scorer_never_completes.wait()
        finally:
            scorer_cancelled.set()

    real_wait_for = asyncio.wait_for

    async def expire_outer_inspection(awaitable, timeout=None):
        inspection = asyncio.ensure_future(awaitable)
        try:
            await real_wait_for(scorer_started.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            inspection.cancel()
            try:
                await real_wait_for(inspection, timeout=1.0)
            except asyncio.CancelledError:
                pass
            pytest.fail("semantic scoring did not start before the outer watchdog")

        inspection.cancel()
        try:
            await real_wait_for(inspection, timeout=1.0)
        except asyncio.CancelledError:
            pass
        except asyncio.TimeoutError:
            pytest.fail("inspection did not stop after the outer watchdog cancelled it")
        else:
            pytest.fail("inspection returned after the outer watchdog cancelled it")

        assert scorer_cancelled.is_set()
        raise asyncio.TimeoutError

    with patch("core.semantic.score_intent", new=pending_score):
        with patch("core.proxy.asyncio.wait_for", new=expire_outer_inspection):
            await proxy._pump_agent_to_server()

    proxy._write_to_server.assert_not_awaited()
    blocked = json.loads(proxy._write_to_agent.await_args.args[0])
    assert blocked["id"] == "timing-stable-timeout"
    assert blocked["error"]["message"].startswith("McpVanguard Blocked:")
    assert scorer_cancelled.is_set()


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
    config.semantic_enabled = True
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
        if timeout is not None and timeout >= 5.0:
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
    assert config.semantic_enabled is True


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", [False, True])
@pytest.mark.parametrize("profile, explicit", [("balanced", False), ("balanced", True), ("strict", True)])
async def test_degraded_opt_out_is_local(monkeypatch, provider, profile, explicit):
    monkeypatch.setenv("VANGUARD_PROFILE", profile)
    if explicit:
        monkeypatch.setenv("VANGUARD_SEMANTIC_ENABLED", "false")
    else:
        monkeypatch.delenv("VANGUARD_SEMANTIC_ENABLED", raising=False)
    if provider:
        monkeypatch.setenv("VANGUARD_SEMANTIC_CUSTOM_URL", "https://mock.invalid")
    config = ProxyConfig()
    assert not config.semantic_enabled
    assert config.profile == profile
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
    proxy._session = SessionState(session_id="local-degrade", server_id=proxy._server_id)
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

    try:
        with patch("core.semantic.score_intent", new_callable=AsyncMock) as scorer:
            await proxy._pump_agent_to_server()
            scorer.assert_not_called()
        proxy._write_to_server.assert_not_called()
        assert audit_events[0]["action"] == "BLOCK"
        assert audit_events[0]["rule_id"] == "RISK-REVIEW-DISABLED"
    finally:
        engine._states.pop(risk_key, None)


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
