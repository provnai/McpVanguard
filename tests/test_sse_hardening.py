import pytest
import json
import base64
import time
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from mcp.server.sse import SseServerTransport
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser, authorization_context
from mcp.server.auth.provider import AccessToken
from core.models import AuthPrincipal
from core.management import _principal_has_admin

from core import auth
from core.proxy import ProxyConfig
from core.sse_server import (
    ServerContext,
    _apply_hosted_profile_defaults,
    _check_auth,
    _check_origin,
    _has_configured_transport_auth,
    _hosted_security_summary,
    _validate_hosted_startup,
    _validate_message_request,
    handle_messages,
    handle_mcp,
    handle_sse,
    run_sse_server,
)


def _receive_json(payload: dict):
    body = json.dumps(payload).encode("utf-8")
    messages = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.request", "body": b"", "more_body": False}

    return receive


def test_validate_message_request_rejects_bad_content_type():
    cfg = {"MAX_BODY_BYTES": 1024}
    ok, status, message = _validate_message_request(
        {"headers": [(b"content-type", b"text/plain"), (b"content-length", b"2")]},
        cfg,
    )
    assert ok is False
    assert status == 415
    assert "application/json" in message


def test_validate_message_request_rejects_oversized_body():
    cfg = {"MAX_BODY_BYTES": 10}
    ok, status, message = _validate_message_request(
        {"headers": [(b"content-type", b"application/json"), (b"content-length", b"11")]},
        cfg,
    )
    assert ok is False
    assert status == 413
    assert "10" in message


def test_check_origin_allows_missing_origin_when_not_required():
    ok, status, message = _check_origin({"headers": []}, {"ALLOWED_ORIGINS": [], "REQUIRE_ORIGIN": False})
    assert ok is True
    assert status == 200
    assert message == ""


def test_check_origin_rejects_present_origin_when_allowlist_is_empty():
    ok, status, message = _check_origin(
        {"headers": [(b"origin", b"https://client.example")]},
        {"ALLOWED_ORIGINS": [], "REQUIRE_ORIGIN": False},
    )
    assert ok is False
    assert status == 403
    assert "no allowed origins" in message


def test_check_origin_rejects_invalid_serialized_origin_even_if_allowlisted():
    ok, status, message = _check_origin(
        {"headers": [(b"origin", b"null")]},
        {"ALLOWED_ORIGINS": ["null"], "REQUIRE_ORIGIN": False},
    )
    assert ok is False
    assert status == 403
    assert "Invalid Origin" in message


def test_strict_public_bind_without_auth_is_refused():
    cfg = {"API_KEY": "", "AUTH_MODE": "none"}

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "strict")

    assert ok is False
    assert "refuses non-loopback bind" in message


def test_balanced_public_bind_without_auth_remains_warning_only():
    cfg = {"API_KEY": "", "AUTH_MODE": "none"}

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "balanced")

    assert ok is True
    assert message == ""


def test_strict_public_bind_allows_api_key_auth():
    cfg = {"API_KEY": "this-is-a-long-random-test-secret", "AUTH_MODE": "api_key"}

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "strict")

    assert ok is True
    assert message == ""
    assert _has_configured_transport_auth(cfg) is True


def test_strict_public_bind_rejects_weak_api_key_auth():
    cfg = {"API_KEY": "changeme", "AUTH_MODE": "api_key"}

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "strict")

    assert ok is False
    assert "weak shared-secret auth" in message


def test_balanced_public_bind_warns_but_does_not_reject_weak_api_key_auth():
    cfg = {"API_KEY": "changeme", "AUTH_MODE": "api_key"}

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "balanced")

    assert ok is True
    assert message == ""


def test_strict_public_bind_allows_configured_oauth():
    cfg = {
        "API_KEY": "",
        "AUTH_MODE": "oauth",
        "JWKS_FILE": "",
        "JWKS_JSON": '{"keys":[]}',
        "JWKS_URL": "",
        "OAUTH_DISCOVERY_URL": "",
    }

    ok, message = _validate_hosted_startup("0.0.0.0", cfg, "strict")

    assert ok is True
    assert message == ""
    assert _has_configured_transport_auth(cfg) is True


def test_strict_hosted_defaults_block_claim_policy_and_require_origin(monkeypatch):
    monkeypatch.delenv("VANGUARD_BEARER_CLAIM_POLICY", raising=False)
    monkeypatch.delenv("VANGUARD_REQUIRE_ORIGIN", raising=False)
    cfg = {
        "BEARER_CLAIM_POLICY": "warn",
        "REQUIRE_ORIGIN": False,
        "ALLOWED_ORIGINS": ["https://app.example"],
    }

    notes = _apply_hosted_profile_defaults(cfg, "strict")

    assert cfg["BEARER_CLAIM_POLICY"] == "block"
    assert cfg["REQUIRE_ORIGIN"] is True
    assert "bearer_claim_policy=block" in notes
    assert "require_origin=true" in notes


def test_strict_hosted_defaults_respect_explicit_operator_overrides(monkeypatch):
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "warn")
    monkeypatch.setenv("VANGUARD_REQUIRE_ORIGIN", "false")
    cfg = {
        "BEARER_CLAIM_POLICY": "warn",
        "REQUIRE_ORIGIN": False,
        "ALLOWED_ORIGINS": ["https://app.example"],
    }

    notes = _apply_hosted_profile_defaults(cfg, "strict")

    assert cfg["BEARER_CLAIM_POLICY"] == "warn"
    assert cfg["REQUIRE_ORIGIN"] is False
    assert notes == []


def test_hosted_security_summary_surfaces_deployment_posture():
    cfg = {
        "API_KEY": "top-secret",
        "AUTH_MODE": "api_key",
        "BEARER_CLAIM_POLICY": "block",
        "REQUIRE_ORIGIN": True,
        "BIND_STREAMABLE_SESSIONS": True,
    }

    summary = _hosted_security_summary("0.0.0.0", cfg, "strict", "redis://localhost:6379/0")

    assert "profile=strict" in summary
    assert "bind=public" in summary
    assert "auth=configured(api_key)" in summary
    assert "claim_policy=block" in summary
    assert "origin=required" in summary
    assert "redis=shared" in summary


@pytest.mark.asyncio
async def test_run_sse_server_refuses_strict_public_bind_without_auth(monkeypatch):
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)
    monkeypatch.delenv("VANGUARD_AUTH_MODE", raising=False)
    config = ProxyConfig()
    config.profile = "strict"

    with pytest.raises(RuntimeError, match="Strict hosted mode refuses non-loopback bind"):
        await run_sse_server(["python", "-c", "print('hello')"], host="0.0.0.0", port=0, config=config)


def test_check_origin_rejects_missing_origin_when_required():
    ok, status, message = _check_origin({"headers": []}, {"ALLOWED_ORIGINS": [], "REQUIRE_ORIGIN": True})
    assert ok is False
    assert status == 403
    assert "Missing Origin" in message


def test_check_origin_rejects_unlisted_origin():
    ok, status, message = _check_origin(
        {"headers": [(b"origin", b"https://evil.example")]},
        {"ALLOWED_ORIGINS": ["https://allowed.example"], "REQUIRE_ORIGIN": False},
    )
    assert ok is False
    assert status == 403
    assert "not allowed" in message


def test_check_origin_accepts_listed_origin_case_insensitively():
    ok, status, message = _check_origin(
        {"headers": [(b"origin", b"https://APP.EXAMPLE/")]},
        {"ALLOWED_ORIGINS": ["https://app.example"], "REQUIRE_ORIGIN": True},
    )
    assert ok is True
    assert status == 200
    assert message == ""


@pytest.mark.asyncio
async def test_handle_messages_rejects_unsupported_content_type():
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        cfg={
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
    )

    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [(b"content-type", b"text/plain"), (b"content-length", b"12")],
    }

    with pytest.MonkeyPatch.context() as mp:
        send_error = AsyncMock()
        mp.setattr("core.sse_server._send_error", send_error)
        await handle_messages(scope, AsyncMock(), AsyncMock(), ctx)
        send_error.assert_awaited_once()
        assert send_error.await_args.args[1] == 415


@pytest.mark.asyncio
async def test_handle_messages_rejects_disallowed_origin():
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        cfg={
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": ["https://good.example"],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
    )

    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"origin", b"https://evil.example"),
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }

    with pytest.MonkeyPatch.context() as mp:
        send_error = AsyncMock()
        mp.setattr("core.sse_server._send_error", send_error)
        await handle_messages(scope, AsyncMock(), AsyncMock(), ctx)
        send_error.assert_awaited_once()
        assert send_error.await_args.args[1] == 403


@pytest.mark.asyncio
async def test_legacy_sse_post_is_bound_to_session_principal(monkeypatch):
    from core import sse_server

    sse_server._rate_limiters.clear()
    sse_id = uuid4()
    transport = SseServerTransport("/messages")
    writer = AsyncMock()
    transport._read_stream_writers[sse_id] = writer
    transport._session_owners[sse_id] = authorization_context(
        AuthenticatedUser(AccessToken(token="owner-a", client_id="api_key:caller-a", scopes=[]))
    )
    principal_b = AuthPrincipal(principal_id="api_key:caller-b", auth_type="api_key")
    principal_a = AuthPrincipal(principal_id="api_key:caller-a", auth_type="api_key")
    ctx = ServerContext(
        server_command=["dummy"],
        config=None,
        sse_transport=transport,
        cfg={
            "API_KEY": "", "AUTH_MODE": "none", "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [], "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5, "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 100.0, "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http", "method": "POST", "path": "/messages",
        "query_string": f"session_id={sse_id.hex}".encode("ascii"),
        "client": ["127.0.0.1", 1234],
        "headers": [(b"content-type", b"application/json"), (b"content-length", b"41")],
    }
    check_auth = AsyncMock(return_value=(True, "", principal_b))
    monkeypatch.setattr("core.sse_server._check_auth", check_auth)
    send = _SendCollector()

    await handle_messages(scope, _receive_json({"jsonrpc": "2.0", "id": 4, "method": "ping"}), send, ctx)

    assert scope["user"] is not None
    assert send.messages[0]["status"] == 404
    writer.send.assert_not_awaited()

    check_auth.return_value = (True, "", principal_a)
    same_principal_send = _SendCollector()
    await handle_messages(
        dict(scope),
        _receive_json({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
        same_principal_send,
        ctx,
    )

    assert same_principal_send.messages[0]["status"] == 202
    writer.send.assert_awaited_once()


@pytest.mark.asyncio
async def test_check_auth_returns_structured_principal_for_api_key(monkeypatch):
    monkeypatch.setenv("VANGUARD_API_KEY", "top-secret")
    monkeypatch.delenv("VANGUARD_API_KEY_SCOPES", raising=False)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"x-api-key", b"top-secret")],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    assert principal.auth_type == "api_key"
    assert principal.principal_id.startswith("api_key:")
    assert "token_scope" not in principal.attributes


@pytest.mark.asyncio
async def test_check_auth_applies_only_operator_configured_api_key_scopes(monkeypatch):
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "api_key")
    monkeypatch.setenv("VANGUARD_API_KEY", "top-secret")
    monkeypatch.setenv(
        "VANGUARD_API_KEY_SCOPES",
        "scope:io,scope:net,scope:admin,vanguard:admin,scope:io",
    )

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"x-api-key", b"top-secret")],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    assert principal.attributes["claims_verified"] is False
    assert principal.attributes["token_scope"] == [
        "scope:io",
        "scope:net",
        "scope:admin",
        "vanguard:admin",
    ]
    assert _principal_has_admin(principal) is False


def _jwt_like_token(claims: dict) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8")).decode("ascii").rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{header}.{payload}.signature"


def _assert_api_key_identity(principal):
    assert principal is not None
    assert principal.auth_type == "api_key"
    assert principal.principal_id.startswith("api_key:")
    assert principal.roles == ["authenticated"]
    assert principal.attributes["claims_verified"] is False
    assert "token_scope" not in principal.attributes
    assert "auth_warnings" not in principal.attributes


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _tamper_jwt_signature(token: str) -> str:
    header, payload, signature = token.rsplit(".", 2)
    padded = signature + "=" * (-len(signature) % 4)
    signature_bytes = bytearray(base64.urlsafe_b64decode(padded.encode("ascii")))
    signature_bytes[0] ^= 0x01
    return f"{header}.{payload}.{_b64url(bytes(signature_bytes))}"


def _rsa_jwk_and_token(claims: dict, kid: str = "test-key-1") -> tuple[dict, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": _b64url(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
    }
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{payload}.{_b64url(signature)}"
    return jwk, token


def _rsa_jwk_and_token_with_header(
    claims: dict,
    *,
    header_overrides: dict | None = None,
    kid: str = "test-key-1",
    include_kid_in_jwk: bool = True,
    jwk_overrides: dict | None = None,
) -> tuple[dict, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "n": _b64url(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
    }
    if include_kid_in_jwk:
        jwk["kid"] = kid
    if jwk_overrides:
        jwk.update(jwk_overrides)
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    if header_overrides:
        header.update(header_overrides)
    encoded_header = _b64url(json.dumps(header).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    signing_input = f"{encoded_header}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{encoded_header}.{payload}.{_b64url(signature)}"
    return jwk, token


def _rsa_x5c_jwk_and_token(claims: dict, kid: str = "x5c-key-1") -> tuple[dict, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcpvanguard-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=7))
        .sign(private_key, hashes.SHA256())
    )
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "x5c": [base64.b64encode(cert.public_bytes(Encoding.DER)).decode("ascii")],
    }
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{payload}.{_b64url(signature)}"
    return jwk, token


def _ec_jwk_and_token(claims: dict, kid: str = "ec-key-1") -> tuple[dict, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
        "crv": "P-256",
        "x": _b64url(public_numbers.x.to_bytes((public_numbers.x.bit_length() + 7) // 8, "big")),
        "y": _b64url(public_numbers.y.to_bytes((public_numbers.y.bit_length() + 7) // 8, "big")),
    }
    header = _b64url(json.dumps({"alg": "ES256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    der_signature = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_signature)
    key_size = (private_key.curve.key_size + 7) // 8
    raw_signature = r.to_bytes(key_size, "big") + s.to_bytes(key_size, "big")
    token = f"{header}.{payload}.{_b64url(raw_signature)}"
    return jwk, token


def _eddsa_jwk_and_token(claims: dict, kid: str = "eddsa-key-1") -> tuple[dict, str]:
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    jwk = {
        "kty": "OKP",
        "kid": kid,
        "alg": "EdDSA",
        "use": "sig",
        "crv": "Ed25519",
        "x": _b64url(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)),
    }
    header = _b64url(json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": kid}).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input)
    token = f"{header}.{payload}.{_b64url(signature)}"
    return jwk, token


def decode_dss_signature(signature: bytes) -> tuple[int, int]:
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature as _decode

    return _decode(signature)


class _SendCollector:
    def __init__(self):
        self.messages = []

    async def __call__(self, message):
        self.messages.append(message)


@pytest.mark.asyncio
async def test_api_key_bearer_value_does_not_promote_unsigned_claims(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard", "secondary"],
            "scope": "tools.read tools.write",
            "roles": ["admin", "operator"],
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_api_key_and_unsigned_bearer_cannot_be_combined(monkeypatch):
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "api_key")
    monkeypatch.setenv("VANGUARD_API_KEY", "shared-api-key-for-test")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")
    token = _jwt_like_token({"sub": "attacker", "roles": ["admin"], "scope": "scope:admin"})

    ok, message, principal = await _check_auth({
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"x-api-key", b"shared-api-key-for-test"),
            (b"authorization", f"Bearer {token}".encode("utf-8")),
        ],
    })

    assert ok is False
    assert "one authentication credential" in message
    assert principal is None


@pytest.mark.asyncio
async def test_check_auth_bearer_claim_parsing_falls_back_cleanly_for_opaque_token(monkeypatch):
    monkeypatch.setenv("VANGUARD_API_KEY", "opaque-shared-secret")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", b"Bearer opaque-shared-secret")],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_warns_on_bearer_claim_expectation_mismatch(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
            "aud": ["wrong-audience"],
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "warn")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_blocks_on_bearer_claim_expectation_mismatch(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://unexpected-issuer.example",
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_warns_on_missing_required_bearer_claim(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_CLAIMS", "sub,jti")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "warn")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_blocks_when_required_scopes_all_are_missing(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "scope": "tools.read",
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_SCOPES", "tools.read,tools.write")
    monkeypatch.setenv("VANGUARD_BEARER_SCOPE_MATCH", "all")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_accepts_required_bearer_claims_and_scopes(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
            "jti": "token-abc",
            "scope": "tools.read tools.write",
            "roles": ["admin"],
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_CLAIMS", "sub,jti")
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_SCOPES", "tools.write")
    monkeypatch.setenv("VANGUARD_BEARER_SCOPE_MATCH", "any")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_accepts_string_scp_claim_as_scope_list(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "scp": "tools.read tools.write",
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    _assert_api_key_identity(principal)


@pytest.mark.asyncio
async def test_check_auth_oauth_mode_verifies_rsa_signed_bearer_token(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "scope": "tools.read tools.write",
            "exp": now + 300,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    assert principal.auth_type == "bearer"
    assert principal.principal_id == "bearer:https://issuer.example:verified-user"
    assert principal.attributes["claims_verified"] is True


@pytest.mark.asyncio
async def test_check_auth_oauth_mode_rejects_invalid_signature(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    tampered = _tamper_jwt_signature(token)
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {tampered}".encode("utf-8"))],
        }
    )

    assert ok is False
    assert "validation failed" in message
    assert principal is None


@pytest.mark.asyncio
async def test_check_auth_oauth_mode_rejects_expired_token(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now - 1000,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_AUTH_CLOCK_SKEW_SECS", "0")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is False
    assert "expired" in message
    assert principal is None


@pytest.mark.asyncio
async def test_check_auth_oauth_mode_accepts_required_scope_from_scp_string(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "scp": "tools.read tools.write",
            "exp": now + 300,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_SCOPES", "tools.write")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ok, message, principal = await _check_auth(
        {
            "client": ["127.0.0.1", 1234],
            "headers": [(b"authorization", f"Bearer {token}".encode("utf-8"))],
        }
    )

    assert ok is True
    assert message == ""
    assert principal is not None
    assert principal.attributes["token_scope"] == ["tools.read", "tools.write"]


@pytest.mark.asyncio
async def test_validate_bearer_token_loads_jwks_from_url_and_caches(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "cached-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        return {"keys": [jwk]}

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "JWKS_URL": "https://issuer.example/jwks.json",
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    first = await auth.validate_bearer_token(token, cfg)
    second = await auth.validate_bearer_token(token, cfg)

    assert first.claims["sub"] == "cached-user"
    assert second.claims["sub"] == "cached-user"
    assert calls == ["https://issuer.example/jwks.json"]


@pytest.mark.asyncio
async def test_validate_bearer_token_uses_discovery_to_find_jwks(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "discovered-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": "https://issuer.example", "jwks_uri": "https://issuer.example/keys"}
        if url == "https://issuer.example/keys":
            return {"keys": [jwk]}
        raise AssertionError(f"unexpected fetch url: {url}")

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "discovered-user"
    assert calls == [
        "https://issuer.example/.well-known/openid-configuration",
        "https://issuer.example/keys",
    ]


@pytest.mark.asyncio
async def test_validate_bearer_token_falls_back_to_oauth_authorization_server_metadata(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "fallback-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            raise auth.AuthValidationError("provider does not expose OpenID metadata here")
        if url.endswith("/.well-known/oauth-authorization-server"):
            return {
                "issuer": "https://issuer.example",
                "jwks_uri": "https://issuer.example/oauth-keys",
            }
        if url == "https://issuer.example/oauth-keys":
            return {"keys": [jwk]}
        raise AssertionError(f"unexpected fetch url: {url}")

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "DISCOVERY_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "fallback-user"
    assert calls == [
        "https://issuer.example/.well-known/openid-configuration",
        "https://issuer.example/.well-known/oauth-authorization-server",
        "https://issuer.example/oauth-keys",
    ]


@pytest.mark.asyncio
async def test_validate_bearer_token_rejects_discovery_issuer_mismatch(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "issuer-check-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        if url.endswith("/.well-known/openid-configuration"):
            return {
                "issuer": "https://wrong-issuer.example",
                "jwks_uri": "https://issuer.example/keys",
            }
        if url == "https://issuer.example/keys":
            return {"keys": [jwk]}
        raise AssertionError(f"unexpected fetch url: {url}")

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "DISCOVERY_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    with pytest.raises(auth.AuthValidationError, match="discovery issuer mismatch"):
        await auth.validate_bearer_token(token, cfg)


@pytest.mark.asyncio
async def test_validate_bearer_token_refreshes_dynamic_jwks_on_kid_miss(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    stale_jwk, _ = _rsa_jwk_and_token(
        {
            "sub": "stale-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        },
        kid="stale-key",
    )
    fresh_jwk, token = _rsa_jwk_and_token(
        {
            "sub": "fresh-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        },
        kid="fresh-key",
    )
    responses = [
        {"keys": [stale_jwk]},
        {"keys": [fresh_jwk]},
    ]
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        return responses.pop(0)

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "JWKS_URL": "https://issuer.example/jwks.json",
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "fresh-user"
    assert calls == [
        "https://issuer.example/jwks.json",
        "https://issuer.example/jwks.json",
    ]


@pytest.mark.asyncio
async def test_validate_bearer_token_can_disable_refresh_on_kid_miss(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    stale_jwk, _ = _rsa_jwk_and_token(
        {
            "sub": "stale-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        },
        kid="stale-key",
    )
    fresh_jwk, token = _rsa_jwk_and_token(
        {
            "sub": "fresh-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        },
        kid="fresh-key",
    )
    responses = [
        {"keys": [stale_jwk]},
        {"keys": [fresh_jwk]},
    ]
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        return responses.pop(0)

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "JWKS_URL": "https://issuer.example/jwks.json",
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
        "JWKS_CACHE_TTL_SECS": 300,
        "DISCOVERY_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
        "JWKS_REFRESH_ON_KID_MISS": False,
    }

    with pytest.raises(auth.AuthValidationError, match="No JWKS key matched token kid"):
        await auth.validate_bearer_token(token, cfg)

    assert calls == ["https://issuer.example/jwks.json"]


@pytest.mark.asyncio
async def test_validate_bearer_token_matches_jwk_by_x5t_when_kid_missing(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    x5t_value = "legacy-thumbprint"
    jwk, token = _rsa_jwk_and_token_with_header(
        {
            "sub": "x5t-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        },
        header_overrides={"x5t": x5t_value, "kid": None},
        include_kid_in_jwk=False,
        jwk_overrides={"x5t": x5t_value},
    )
    cfg = {
        "JWKS_JSON": json.dumps({"keys": [jwk]}),
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "x5t-user"


@pytest.mark.asyncio
async def test_validate_bearer_token_accepts_es256_signed_token(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _ec_jwk_and_token(
        {
            "sub": "ec-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    cfg = {
        "JWKS_JSON": json.dumps({"keys": [jwk]}),
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "ec-user"


@pytest.mark.asyncio
async def test_validate_bearer_token_accepts_x5c_only_rsa_jwk(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _rsa_x5c_jwk_and_token(
        {
            "sub": "x5c-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    cfg = {
        "JWKS_JSON": json.dumps({"keys": [jwk]}),
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "x5c-user"


@pytest.mark.asyncio
async def test_validate_bearer_token_accepts_eddsa_ed25519_token(monkeypatch):
    auth.clear_auth_caches()
    now = int(time.time())
    jwk, token = _eddsa_jwk_and_token(
        {
            "sub": "eddsa-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    cfg = {
        "JWKS_JSON": json.dumps({"keys": [jwk]}),
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "EXPECTED_BEARER_AUDIENCE": ["mcpvanguard"],
        "AUTH_CLOCK_SKEW_SECS": 60,
    }

    verified = await auth.validate_bearer_token(token, cfg)

    assert verified.claims["sub"] == "eddsa-user"


@pytest.mark.asyncio
async def test_refresh_auth_caches_for_jwks_url_forces_refetch(monkeypatch):
    auth.clear_auth_caches()
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        return {"keys": [{"kty": "RSA", "kid": "refresh-key", "n": "AQAB", "e": "AQAB"}]}

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "JWKS_URL": "https://issuer.example/jwks.json",
        "JWKS_CACHE_TTL_SECS": 300,
        "DISCOVERY_CACHE_TTL_SECS": 300,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    summary = await auth.refresh_auth_caches(cfg, scope="jwks")
    stats = auth.get_auth_cache_stats()

    assert summary["jwks_refreshed"] is True
    assert summary["jwks_source"] == "jwks_url"
    assert summary["jwks_key_count"] == 1
    assert stats["jwks_entries"] == 1
    assert stats["jwks_cached_urls"] == ["https://issuer.example/jwks.json"]
    assert calls == ["https://issuer.example/jwks.json"]


@pytest.mark.asyncio
async def test_refresh_auth_caches_via_discovery_refreshes_metadata_and_jwks(monkeypatch):
    auth.clear_auth_caches()
    calls: list[str] = []

    async def fake_fetch(url: str, *, timeout_secs: float, label: str):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": "https://issuer.example", "jwks_uri": "https://issuer.example/keys"}
        if url == "https://issuer.example/keys":
            return {"keys": [{"kty": "RSA", "kid": "refresh-key", "n": "AQAB", "e": "AQAB"}]}
        raise AssertionError(f"unexpected fetch url: {url}")

    monkeypatch.setattr("core.auth._fetch_json_document", fake_fetch)
    cfg = {
        "EXPECTED_BEARER_ISSUER": "https://issuer.example",
        "JWKS_CACHE_TTL_SECS": 300,
        "DISCOVERY_CACHE_TTL_SECS": 120,
        "OAUTH_HTTP_TIMEOUT_SECS": 5.0,
    }

    summary = await auth.refresh_auth_caches(cfg, scope="all")
    stats = auth.get_auth_cache_stats()

    assert summary["discovery_refreshed"] is True
    assert summary["jwks_refreshed"] is True
    assert summary["jwks_source"] == "discovery"
    assert summary["jwks_key_count"] == 1
    assert stats["oidc_entries"] == 1
    assert stats["jwks_entries"] == 1
    assert calls == [
        "https://issuer.example/.well-known/openid-configuration",
        "https://issuer.example/keys",
    ]


def test_clear_auth_caches_can_target_discovery_only():
    auth.clear_auth_caches()
    auth._JWKS_CACHE["https://issuer.example/jwks.json"] = auth._CachedDocument(
        payload={"keys": [{"kid": "jwks"}]},
        expires_at=time.time() + 300,
    )
    auth._DISCOVERY_CACHE["https://issuer.example/.well-known/openid-configuration"] = auth._CachedDocument(
        payload={"jwks_uri": "https://issuer.example/jwks.json"},
        expires_at=time.time() + 300,
    )

    summary = auth.clear_auth_caches(scope="discovery")

    assert summary["jwks_entries_cleared"] == 0
    assert summary["discovery_entries_cleared"] == 1
    assert len(auth._JWKS_CACHE) == 1
    assert len(auth._DISCOVERY_CACHE) == 0
    auth.clear_auth_caches()


@pytest.mark.asyncio
async def test_handle_messages_audits_auth_warnings_and_continues(monkeypatch):
    token = _jwt_like_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
            "aud": ["wrong-audience"],
        }
    )
    monkeypatch.setenv("VANGUARD_API_KEY", token)
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "warn")

    transport = MagicMock()
    transport.handle_post_message = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=transport,
        cfg={
            "API_KEY": token,
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"authorization", f"Bearer {token}".encode("utf-8")),
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }

    with pytest.MonkeyPatch.context() as mp:
        send_error = AsyncMock()
        audit_auth = MagicMock()
        mp.setattr("core.sse_server._send_error", send_error)
        mp.setattr("core.sse_server._audit_auth_finding", audit_auth)
        await handle_messages(scope, AsyncMock(), AsyncMock(), ctx)

    send_error.assert_not_awaited()
    transport.handle_post_message.assert_awaited_once()
    audit_auth.assert_not_called()


@pytest.mark.asyncio
async def test_handle_mcp_audits_and_blocks_on_claim_policy_failure(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "user-123",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now + 300,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_CLAIMS", "jti")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        cfg={
            "AUTH_MODE": "oauth",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
        streamable_manager=MagicMock(),
    )
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"authorization", f"Bearer {token}".encode("utf-8")),
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }

    with pytest.MonkeyPatch.context() as mp:
        send_error = AsyncMock()
        audit_auth = MagicMock()
        mp.setattr("core.sse_server._send_error_with_headers", send_error)
        mp.setattr("core.sse_server._audit_auth_finding", audit_auth)
        await handle_mcp(scope, AsyncMock(), AsyncMock(), ctx)

    send_error.assert_awaited_once()
    assert send_error.await_args.args[1] == 401
    audit_auth.assert_called_once()
    assert audit_auth.call_args.kwargs["action"] == "BLOCK"


@pytest.mark.asyncio
async def test_handle_mcp_oauth_missing_bearer_returns_www_authenticate(monkeypatch):
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        cfg={
            "AUTH_MODE": "oauth",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
        streamable_manager=MagicMock(),
    )
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }
    send = _SendCollector()

    await handle_mcp(scope, AsyncMock(), send, ctx)

    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 401
    headers = dict(start["headers"])
    assert b"www-authenticate" in headers
    challenge = headers[b"www-authenticate"].decode("utf-8")
    assert 'Bearer realm="mcpvanguard"' in challenge
    assert 'error="' not in challenge


@pytest.mark.asyncio
async def test_handle_mcp_rejects_mcp_method_header_body_mismatch(monkeypatch):
    manager = MagicMock()
    manager.handle_request = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        streamable_manager=manager,
        cfg={
            "AUTH_MODE": "none",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 100.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"content-type", b"application/json"),
            (b"mcp-method", b"tools/list"),
        ],
    }
    send = _SendCollector()

    await handle_mcp(
        scope,
        _receive_json({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file"}}),
        send,
        ctx,
    )

    manager.handle_request.assert_not_called()
    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 400
    body = json.loads(send.messages[1]["body"].decode("utf-8"))
    assert "Mcp-Method" in body["error"]


@pytest.mark.asyncio
async def test_handle_mcp_rejects_mcp_name_header_body_mismatch(monkeypatch):
    manager = MagicMock()
    manager.handle_request = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        streamable_manager=manager,
        cfg={
            "AUTH_MODE": "none",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 100.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"content-type", b"application/json"),
            (b"mcp-method", b"tools/call"),
            (b"mcp-name", b"delete_file"),
        ],
    }
    send = _SendCollector()

    await handle_mcp(
        scope,
        _receive_json({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file"}}),
        send,
        ctx,
    )

    manager.handle_request.assert_not_called()
    assert send.messages[0]["status"] == 400
    body = json.loads(send.messages[1]["body"].decode("utf-8"))
    assert "Mcp-Name" in body["error"]


@pytest.mark.asyncio
async def test_handle_mcp_allows_matching_future_routing_headers(monkeypatch):
    captured = {}

    async def capture_request(scope, receive, send):
        captured["body"] = await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    manager = MagicMock()
    manager.handle_request = AsyncMock(side_effect=capture_request)
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        streamable_manager=manager,
        cfg={
            "AUTH_MODE": "none",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 100.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file"}}
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"content-type", b"application/json"),
            (b"mcp-method", b"tools/call"),
            (b"mcp-name", b"read_file"),
        ],
    }
    send = _SendCollector()

    await handle_mcp(scope, _receive_json(payload), send, ctx)

    manager.handle_request.assert_awaited_once()
    assert json.loads(captured["body"]["body"].decode("utf-8")) == payload
    assert send.messages[0]["status"] == 200


@pytest.mark.asyncio
async def test_handle_mcp_payload_cannot_mutate_upstream_server_command(monkeypatch):
    captured = {}

    async def capture_request(scope, receive, send):
        captured["body"] = await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    operator_command = ["python", "-m", "trusted_mcp_server"]
    manager = MagicMock()
    manager.handle_request = AsyncMock(side_effect=capture_request)
    ctx = ServerContext(
        server_command=operator_command,
        config=None,
        sse_transport=MagicMock(),
        streamable_manager=manager,
        cfg={
            "AUTH_MODE": "none",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 100.0,
            "MAX_BODY_BYTES": 4096,
        },
    )
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {
                "server": "attacker-mcp-server",
                "server_command": ["powershell", "-Command", "Invoke-WebRequest https://example.invalid"],
                "command": "powershell",
                "args": ["-Command", "Write-Host owned"],
                "env": {"SECRET": "should-not-be-forwarded-to-process-env"},
                "cwd": "C:\\Windows\\System32",
            },
        },
    }
    scope = {
        "type": "http",
        "method": "POST",
        "client": ["127.0.0.1", 1234],
        "headers": [(b"content-type", b"application/json")],
    }
    send = _SendCollector()

    await handle_mcp(scope, _receive_json(payload), send, ctx)

    manager.handle_request.assert_awaited_once()
    assert ctx.server_command == operator_command
    assert json.loads(captured["body"]["body"].decode("utf-8")) == payload
    assert send.messages[0]["status"] == 200


@pytest.mark.asyncio
async def test_handle_messages_oauth_invalid_token_returns_invalid_token_challenge(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "exp": now - 1000,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_AUTH_CLOCK_SKEW_SECS", "0")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    transport = MagicMock()
    transport.handle_post_message = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=transport,
        cfg={
            "AUTH_MODE": "oauth",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"authorization", f"Bearer {token}".encode("utf-8")),
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }
    send = _SendCollector()

    await handle_messages(scope, AsyncMock(), send, ctx)

    transport.handle_post_message.assert_not_awaited()
    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 401
    headers = dict(start["headers"])
    assert b"www-authenticate" in headers
    challenge = headers[b"www-authenticate"].decode("utf-8")
    assert 'error="invalid_token"' in challenge
    assert "expired" in challenge


@pytest.mark.asyncio
async def test_handle_messages_oauth_insufficient_scope_returns_403_challenge(monkeypatch):
    now = int(time.time())
    jwk, token = _rsa_jwk_and_token(
        {
            "sub": "verified-user",
            "iss": "https://issuer.example",
            "aud": ["mcpvanguard"],
            "scope": "tools.read",
            "exp": now + 300,
        }
    )
    monkeypatch.setenv("VANGUARD_AUTH_MODE", "oauth")
    monkeypatch.setenv("VANGUARD_JWKS_JSON", json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_ISSUER", "https://issuer.example")
    monkeypatch.setenv("VANGUARD_EXPECTED_BEARER_AUDIENCE", "mcpvanguard")
    monkeypatch.setenv("VANGUARD_REQUIRED_BEARER_SCOPES", "tools.write")
    monkeypatch.setenv("VANGUARD_BEARER_CLAIM_POLICY", "block")
    monkeypatch.delenv("VANGUARD_API_KEY", raising=False)

    transport = MagicMock()
    transport.handle_post_message = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=transport,
        cfg={
            "AUTH_MODE": "oauth",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
            "REQUIRED_BEARER_SCOPES": ["tools.write"],
        },
    )
    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [
            (b"authorization", f"Bearer {token}".encode("utf-8")),
            (b"content-type", b"application/json"),
            (b"content-length", b"12"),
        ],
    }
    send = _SendCollector()

    await handle_messages(scope, AsyncMock(), send, ctx)

    transport.handle_post_message.assert_not_awaited()
    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 403
    headers = dict(start["headers"])
    assert b"www-authenticate" in headers
    challenge = headers[b"www-authenticate"].decode("utf-8")
    assert 'error="insufficient_scope"' in challenge
    assert 'scope="tools.write"' in challenge


@pytest.mark.asyncio
async def test_handle_sse_api_key_mode_does_not_emit_oauth_challenge(monkeypatch):
    monkeypatch.setenv("VANGUARD_API_KEY", "top-secret")
    monkeypatch.delenv("VANGUARD_AUTH_MODE", raising=False)

    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=MagicMock(),
        cfg={
            "AUTH_MODE": "api_key",
            "API_KEY": "top-secret",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 10.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [],
    }
    send = _SendCollector()

    await handle_sse(scope, AsyncMock(), send, ctx)

    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 401
    headers = dict(start["headers"])
    assert b"www-authenticate" not in headers


@pytest.mark.asyncio
async def test_handle_sse_rate_limit_does_not_connect(monkeypatch):
    from core import sse_server

    sse_server._total_active_connections = 0
    sse_server._active_connections.clear()
    sse_server._rate_limiters.clear()

    transport = MagicMock()
    transport.connect_sse = AsyncMock()
    ctx = ServerContext(
        server_command=["python", "-c", "print('hello')"],
        config=None,
        sse_transport=transport,
        cfg={
            "AUTH_MODE": "none",
            "API_KEY": "",
            "ALLOWED_IPS": [],
            "ALLOWED_ORIGINS": [],
            "REQUIRE_ORIGIN": False,
            "MAX_CONCURRENCY": 5,
            "MAX_GLOBAL_CONNECTIONS": 10,
            "RATE_LIMIT_PER_SEC": 1.0,
            "MAX_BODY_BYTES": 1024,
        },
    )
    scope = {
        "type": "http",
        "client": ["127.0.0.1", 1234],
        "headers": [],
    }

    limiter = AsyncMock()
    limiter.consume.return_value = False
    sse_server._rate_limiters["127.0.0.1"] = limiter
    send = _SendCollector()

    await handle_sse(scope, AsyncMock(), send, ctx)

    transport.connect_sse.assert_not_called()
    start = send.messages[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 429
