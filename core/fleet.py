"""
core/fleet.py
Automated fleet synchronization for McpVanguard policies.
Polls a configured remote registry for signed rule updates.
"""

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Optional, Dict

import httpx
from core import signing
from core.rules_engine import RulesEngine


logger = logging.getLogger("vanguard.fleet")


class FleetSyncWorker:
    """
    Background worker that periodically polls a remote fleet registry
    for signed security signatures and hot-reloads the RulesEngine.
    """

    def __init__(
        self,
        fleet_url: str,
        rules_dir: str = "rules",
        interval_secs: int = 60,
        allow_unsigned: bool = False,
        auth_token: Optional[str] = None,
        signature_filename: str = "manifest.sig.json",
    ):
        self.fleet_url = fleet_url.rstrip("/")
        self.rules_dir = Path(rules_dir)
        self.interval_secs = interval_secs
        self.allow_unsigned = allow_unsigned
        self.auth_token = auth_token
        self.signature_filename = signature_filename
        self._running = False
        self._task: Optional[asyncio.Task] = None

    def _headers(self) -> Dict[str, str]:
        h = {}
        if self.auth_token:
            h["Authorization"] = f"Bearer {self.auth_token}"
        return h

    async def start(self):
        """Start the background sync loop."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._run_loop())
        logger.info(f"FleetSync: Started polling {self.fleet_url} every {self.interval_secs}s")

    async def stop(self):
        """Stop the background sync loop."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("FleetSync: Stopped.")

    async def _run_loop(self):
        # Initial delay to avoid spiking during server boot
        await asyncio.sleep(5)
        while self._running:
            try:
                updated = await self.sync_once()
                if updated:
                    count = RulesEngine.get_instance().reload()
                    logger.info(f"FleetSync: Hot-reload triggered. {count} rules now active.")
            except Exception as e:
                logger.error(f"FleetSync: Error during synchronization: {e}")
            
            await asyncio.sleep(self.interval_secs)

    async def sync_once(self) -> bool:
        """
        Perform a single sync pass.
        Returns True if new rules were successfully downloaded and verified.
        """
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            # 1. Fetch Manifest
            try:
                manifest_url = f"{self.fleet_url}/{signing.RULE_MANIFEST}"
                resp = await client.get(manifest_url, headers=self._headers())
                if resp.status_code == 404:
                    logger.debug("FleetSync: No remote manifest found.")
                    return False
                resp.raise_for_status()
                manifest = resp.json()
            except Exception as e:
                logger.warning(f"FleetSync: Failed to fetch manifest: {e}")
                return False

            # 2. Fetch & Verify Signature
            signature_doc = None
            try:
                sig_url = f"{self.fleet_url}/{self.signature_filename}"
                resp = await client.get(sig_url, headers=self._headers())
                if resp.status_code == 200:
                    signature_doc = resp.json()
            except Exception:
                pass

            if not signature_doc and not self.allow_unsigned:
                logger.error("FleetSync: Remote manifest is unsigned and allow_unsigned=False. Aborting sync.")
                return False

            try:
                remote_rules = signing.validate_rule_manifest(manifest)
            except Exception as e:
                logger.error("FleetSync: Invalid rule manifest: %s", e)
                return False
            if set(remote_rules) != set(signing.RULE_FILES):
                logger.error("FleetSync: Manifest does not cover the complete vendor rule set. Aborting sync.")
                return False

            if signature_doc:
                try:
                    trusted_signers = signing.load_trusted_signers()
                    signing.verify_manifest_signature(manifest, signature_doc, trusted_signers)
                    logger.debug("FleetSync: Manifest signature verified.")
                except Exception as e:
                    logger.error(f"FleetSync: Signature verification failed: {e}")
                    return False

            # 3. Check for updates based on SHA256 hashes in manifest
            download_list: list[str] = []
            
            for filename, entry in remote_rules.items():
                local_file = self.rules_dir / filename
                remote_sha = entry.get("sha256")
                
                if not local_file.exists():
                    download_list.append(filename)
                    continue
                
                local_sha = hashlib.sha256(local_file.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
                if local_sha != remote_sha:
                    download_list.append(filename)

            expected_manifest = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
            metadata_stale = not (self.rules_dir / signing.RULE_MANIFEST).is_file() or (
                (self.rules_dir / signing.RULE_MANIFEST).read_bytes() != expected_manifest
            )
            if signature_doc is not None:
                expected_signature = (json.dumps(signature_doc, indent=2) + "\n").encode("utf-8")
                metadata_stale = metadata_stale or not (self.rules_dir / signing.RULE_SIGNATURE).is_file() or (
                    (self.rules_dir / signing.RULE_SIGNATURE).read_bytes() != expected_signature
                )
            else:
                metadata_stale = metadata_stale or (self.rules_dir / signing.RULE_SIGNATURE).exists()

            if not download_list and not metadata_stale:
                logger.debug("FleetSync: Local rules are already up to date.")
                return False

            # 4. Download changed rules
            logger.info(f"FleetSync: Downloading {len(download_list)} updated rule(s) from {self.fleet_url}")
            staged_rules: dict[str, bytes] = {}
            for filename in download_list:
                rule_url = f"{self.fleet_url}/{filename}"
                resp = await client.get(rule_url, headers=self._headers())
                resp.raise_for_status()
                content = resp.content
                
                # Double-verify against manifest hash
                expected_sha = remote_rules[filename]["sha256"]
                actual_sha = hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest()
                if actual_sha != expected_sha:
                    logger.error(f"FleetSync: Integrity mismatch for {filename} (expected {expected_sha}, got {actual_sha})")
                    return False

                staged_rules[filename] = content

            # Validate every remote item before the first local write, then
            # install with rollback on ordinary filesystem errors.
            try:
                signing.install_rule_bundle_atomically(
                    self.rules_dir,
                    staged_rules,
                    manifest,
                    signature_doc,
                )
            except Exception as e:
                logger.error("FleetSync: Atomic rule installation failed: %s", e)
                return False
            for filename in download_list:
                logger.info("FleetSync: Updated %s", filename)

            return True


# Provider function for use in sse_server lifespan
_worker: Optional[FleetSyncWorker] = None

async def start_fleet_sync(config: dict, rules_dir: str):
    global _worker
    fleet_url = os.getenv("VANGUARD_FLEET_URL")
    auth_token = None
    if not fleet_url:
        logger.info("VANGUARD_FLEET_URL not set; skipping automated fleet synchronization.")
        return

    interval = int(os.getenv("VANGUARD_FLEET_SYNC_INTERVAL", "60"))
    allow_unsigned = os.getenv("VANGUARD_ALLOW_UNSIGNED_FLEET", "false").lower() == "true"

    _worker = FleetSyncWorker(
        fleet_url=fleet_url,
        rules_dir=rules_dir,
        interval_secs=interval,
        allow_unsigned=allow_unsigned,
        auth_token=auth_token,
    )
    await _worker.start()

async def stop_fleet_sync():
    global _worker
    if _worker:
        await _worker.stop()
        _worker = None
