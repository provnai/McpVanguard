"""
core/signing.py
Detached signature utilities for signed rule updates.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RULE_SIGNATURE = "manifest.sig.json"
RULE_MANIFEST = "manifest.json"
SIGNATURE_VERSION = 1
SIGNATURE_ALGORITHM = "ed25519"
RULE_FILES = frozenset({
    "commands.yaml", "filesystem.yaml", "network.yaml", "privilege.yaml", "jailbreak.yaml",
})

# Strict overlay rules ship with the source tree but are not part of the
# detached upstream manifest. Pin this vendor policy until the signing key can
# publish a manifest that covers it. Safe Zones are intentionally operator-
# owned and configurable, so they are not vendor-signature inputs.
PINNED_VENDOR_POLICY_FILES = {
    "strict_overlay.yaml": "1f59e7c6005deed78eebcc0e3170a3aff519f244810c7cfe1cb7d7091ef7a44b",
}

# Pinned signers trusted for official McpVanguard rule updates.
# The public key value is a base64-encoded 32-byte Ed25519 public key.
TRUSTED_SIGNERS: dict[str, dict[str, str]] = {
    "provnai-rules-2026q2": {
        "algorithm": SIGNATURE_ALGORITHM,
        "public_key": "Xwalc9ft9nnmzk18TC9Z8+fdErfFltJJDfxtDrBgaUw=",
    }
}


def canonicalize_manifest(manifest: dict[str, Any]) -> bytes:
    """Return the canonical byte representation used for detached signatures."""
    rules = manifest.get("rules")
    if not isinstance(rules, dict) or not rules:
        raise ValueError("Manifest is missing the required 'rules' mapping.")

    payload = {
        "version": int(manifest.get("version", 1)),
        "rules": rules,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def manifest_sha256(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize_manifest(manifest)).hexdigest()


def validate_rule_manifest(manifest: Any) -> dict[str, dict[str, str]]:
    """Validate the rule bundle's schema and constrain entries to known files."""
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("version")) is not int
        or manifest.get("version") != 1
    ):
        raise ValueError("Rule manifest must be an object with version 1.")
    rules = manifest.get("rules")
    if not isinstance(rules, dict) or not rules:
        raise ValueError("Rule manifest is missing the required 'rules' mapping.")
    validated: dict[str, dict[str, str]] = {}
    for filename, entry in rules.items():
        if not isinstance(filename, str) or filename not in RULE_FILES:
            raise ValueError(f"Rule manifest contains unsupported filename: {filename!r}.")
        if not isinstance(entry, dict):
            raise ValueError(f"Rule manifest entry for {filename} must be an object.")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError(f"Rule manifest entry for {filename} has an invalid SHA-256 digest.")
        validated[filename] = {"sha256": digest}
    return validated


def _decode_public_key(public_key_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Trusted signer public key is not valid base64.") from exc
    if len(raw) != 32:
        raise ValueError("Trusted signer public key must decode to 32 raw Ed25519 bytes.")
    return raw


def _decode_signature(signature_b64: str) -> bytes:
    try:
        raw = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Manifest signature is not valid base64.") from exc
    if len(raw) != 64:
        raise ValueError("Manifest signature must decode to 64 raw Ed25519 bytes.")
    return raw


def load_trusted_signers(extra_signers: Optional[list[dict[str, str]]] = None) -> dict[str, dict[str, str]]:
    signers = {key_id: dict(entry) for key_id, entry in TRUSTED_SIGNERS.items()}

    env_path = os.getenv("VANGUARD_TRUSTED_SIGNERS_FILE")
    if env_path:
        extra_signers = list(extra_signers or []) + [load_signer_file(env_path)]

    env_inline = os.getenv("VANGUARD_TRUSTED_SIGNER")
    if env_inline:
        try:
            inline_entry = json.loads(env_inline)
        except json.JSONDecodeError as exc:
            raise ValueError("VANGUARD_TRUSTED_SIGNER must contain a JSON signer document.") from exc
        extra_signers = list(extra_signers or []) + [inline_entry]

    for entry in extra_signers or []:
        key_id = entry.get("key_id")
        algorithm = entry.get("algorithm", SIGNATURE_ALGORITHM)
        public_key = entry.get("public_key")
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("Trusted signer entry is missing key_id.")
        if algorithm != SIGNATURE_ALGORITHM:
            raise ValueError(f"Unsupported trusted signer algorithm: {algorithm}.")
        if not isinstance(public_key, str) or not public_key.strip():
            raise ValueError(f"Trusted signer '{key_id}' is missing a public_key.")
        signers[key_id] = {
            "algorithm": algorithm,
            "public_key": public_key,
        }

    return signers


def load_signer_file(path: str | os.PathLike[str]) -> dict[str, str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if "keys" in data:
        raise ValueError("Signer registry files are not supported here; provide a single signer document.")
    return data


def generate_signing_keypair(key_id: str) -> tuple[bytes, dict[str, str]]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    public_doc = {
        "version": SIGNATURE_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "public_key": public_b64,
    }
    return private_pem, public_doc


def sign_manifest(manifest: dict[str, Any], private_key_pem: bytes, key_id: str) -> dict[str, Any]:
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Signing key must be an Ed25519 private key in PEM PKCS8 format.")

    payload = canonicalize_manifest(manifest)
    signature = private_key.sign(payload)
    return {
        "version": SIGNATURE_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_manifest_signature(
    manifest: dict[str, Any],
    signature_doc: dict[str, Any],
    trusted_signers: dict[str, dict[str, str]],
) -> None:
    if not isinstance(signature_doc, dict):
        raise ValueError("Manifest signature document is invalid.")

    algorithm = signature_doc.get("algorithm")
    if algorithm != SIGNATURE_ALGORITHM:
        raise ValueError(f"Unsupported manifest signature algorithm: {algorithm}.")

    key_id = signature_doc.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("Manifest signature is missing key_id.")

    signer = trusted_signers.get(key_id)
    if signer is None:
        raise ValueError(f"Manifest signer '{key_id}' is not trusted by this McpVanguard build.")

    expected_digest = signature_doc.get("manifest_sha256")
    if not isinstance(expected_digest, str) or not expected_digest.strip():
        raise ValueError("Manifest signature is missing manifest_sha256.")
    actual_digest = manifest_sha256(manifest)
    if expected_digest != actual_digest:
        raise ValueError("Manifest signature metadata does not match the manifest digest.")

    public_key_bytes = _decode_public_key(signer["public_key"])
    signature_bytes = _decode_signature(signature_doc.get("signature", ""))
    public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)

    try:
        public_key.verify(signature_bytes, canonicalize_manifest(manifest))
    except InvalidSignature as exc:
        raise ValueError("Detached manifest signature verification failed.") from exc


def build_rules_manifest(rules_dir: str | os.PathLike[str], filenames: list[str]) -> dict[str, Any]:
    rules_path = Path(rules_dir)
    rules: dict[str, dict[str, str]] = {}
    for filename in filenames:
        if filename not in RULE_FILES:
            raise ValueError(f"Unsupported rule filename: {filename!r}.")
        content = (rules_path / filename).read_text(encoding="utf-8")
        rules[filename] = {
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest()
        }
    return {
        "version": 1,
        "rules": rules,
    }


def install_rule_bundle_atomically(
    rules_dir: str | os.PathLike[str],
    rule_files: dict[str, bytes],
    manifest: dict[str, Any],
    signature_doc: dict[str, Any] | None,
    trusted_signers: dict[str, dict[str, str]] | None = None,
) -> None:
    """Verify staged file hashes, then replace a rule bundle with rollback on error."""
    validated = validate_rule_manifest(manifest)
    if signature_doc is not None:
        verify_manifest_signature(
            manifest,
            signature_doc,
            trusted_signers if trusted_signers is not None else load_trusted_signers(),
        )
    for filename, content in rule_files.items():
        if filename not in validated or not isinstance(content, bytes):
            raise ValueError(f"Invalid staged rule file {filename!r}.")
        normalized_content = content.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        actual = hashlib.sha256(normalized_content).hexdigest()
        if actual != validated[filename]["sha256"]:
            raise ValueError(f"Staged rule hash mismatch for {filename}.")

    root = Path(rules_dir)
    root.mkdir(parents=True, exist_ok=True)
    payloads = {name: content for name, content in rule_files.items()}
    payloads[RULE_MANIFEST] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    if signature_doc is not None:
        payloads[RULE_SIGNATURE] = (json.dumps(signature_doc, indent=2) + "\n").encode("utf-8")
    names = list(payloads)
    if signature_doc is None and (root / RULE_SIGNATURE).exists():
        names.append(RULE_SIGNATURE)

    for name in names:
        destination = root / name
        if destination.is_symlink() or (destination.exists() and not destination.is_file()):
            raise ValueError(f"Rule bundle destination is not a regular file: {name}.")

    snapshots = {name: (root / name).read_bytes() if (root / name).is_file() else None for name in names}
    staged: dict[str, Path] = {}
    try:
        for name, content in payloads.items():
            fd, temp_name = tempfile.mkstemp(prefix=f".{name}.", suffix=".stage", dir=root)
            temp_path = Path(temp_name)
            staged[name] = temp_path
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())

        # Install rules first and trust metadata last. A process crash mid-swap
        # leaves a detectable hash/signature mismatch, so reload remains closed.
        order = [name for name in rule_files if name in staged]
        order.extend([RULE_MANIFEST, RULE_SIGNATURE] if signature_doc is not None else [RULE_MANIFEST])
        for name in order:
            os.replace(staged.pop(name), root / name)
        if signature_doc is None:
            (root / RULE_SIGNATURE).unlink(missing_ok=True)
    except Exception:
        for name, original in snapshots.items():
            destination = root / name
            if original is None:
                destination.unlink(missing_ok=True)
                continue
            fd, temp_name = tempfile.mkstemp(prefix=f".{name}.", suffix=".rollback", dir=root)
            with os.fdopen(fd, "wb") as handle:
                handle.write(original)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, destination)
        raise
    finally:
        for temp_path in staged.values():
            temp_path.unlink(missing_ok=True)
