"""Outbound-only control-plane client for the CyberShield customer agent."""
from __future__ import annotations
import hmac, secrets, shutil, time
from typing import Any
import httpx
from backend.agent.policy import ENABLED_CAPABILITIES, validate_control_plane_url
from backend.agent.protocol import sign_agent_payload, verify_signed_job
from backend.agent.storage import load_config, load_private_key
from backend.agent.worker import execute_capability
from pathlib import Path

AGENT_VERSION = "0.4.0"

class AgentClient:
    def __init__(self):
        self.config = load_config()
        self.agent_id = self.config["agent_id"]
        self.org_id = self.config["organization_id"]
        self.private_key = load_private_key(self.agent_id)
        try:
            self.base_url = validate_control_plane_url(self.config["control_plane_url"])
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        self.data_dir = Path(self.config["data_dir"]).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "inputs").mkdir(exist_ok=True)
        self.client = httpx.Client(base_url=self.base_url, timeout=httpx.Timeout(15.0, connect=5.0),
                                   verify=True, follow_redirects=False, trust_env=False)
        self.public_key = self._pinned_signing_key()

    def _pinned_signing_key(self) -> str:
        """Fetch the control-plane signing key and require it to match the key pinned at enrollment.

        Without pinning, anyone who can answer this request (DNS/TLS interception, a hostile
        control plane) could substitute a key and have the agent run jobs they signed (AR-05).
        """
        pinned = self.config.get("signing_key_pin")
        if not pinned:
            raise RuntimeError("No signing-key pin stored. Run: cybershield-agent repin --yes (after verifying the "
                               "fingerprint out of band), or re-enroll.")
        current = self.client.get("/api/agents/signing-key").raise_for_status().json()["public_key"]
        if not hmac.compare_digest(str(current).encode(), str(pinned).encode()):
            raise RuntimeError("Control-plane signing key does not match the pinned key; refusing to run jobs. "
                               "If the key was rotated deliberately, run: cybershield-agent repin --yes")
        return pinned

    def _auth(self) -> dict[str, Any]:
        body = {"agent_id": self.agent_id, "nonce": secrets.token_urlsafe(32), "timestamp": int(time.time())}
        return {"nonce": body["nonce"], "timestamp": body["timestamp"],
                "signature": sign_agent_payload(self.private_key, body)}

    def heartbeat(self) -> None:
        body = {"agent_id": self.agent_id, "nonce": secrets.token_urlsafe(32),
                "timestamp": int(time.time()), "agent_version": AGENT_VERSION}
        body["signature"] = sign_agent_payload(self.private_key, body)
        self.client.post(f"/api/agents/{self.agent_id}/heartbeat", json=body).raise_for_status()

    def poll_once(self) -> bool:
        claimed = self.client.post(f"/api/agents/{self.agent_id}/jobs/next", json=self._auth()).raise_for_status().json()
        envelope = claimed.get("job")
        if not envelope:
            return False
        job = verify_signed_job(envelope, self.public_key, expected_agent_id=self.agent_id,
                                expected_organization_id=self.org_id,
                                allowed_capabilities=set(ENABLED_CAPABILITIES))
        job["job_id"] = envelope["job_id"]
        staged = self.data_dir / "inputs" / f"{job['job_id']}.input"
        try:
            output = execute_capability(job, self.data_dir)
            status = "succeeded"
        except Exception as exc:
            output = {"error": type(exc).__name__, "message": str(exc)[:300]}
            status = "failed"
        finally:
            # One job consumes one staged input. Remove it after processing.
            staged.unlink(missing_ok=True)
            shutil.rmtree(self.data_dir / "inputs" / f"{job['job_id']}.dir", ignore_errors=True)
        result = {"agent_id": self.agent_id, "job_id": job["job_id"], "status": status,
                  "output": output, "nonce": secrets.token_urlsafe(32), "timestamp": int(time.time())}
        result["signature"] = sign_agent_payload(self.private_key, result)
        self.client.post(f"/api/agents/{self.agent_id}/jobs/result", json=result).raise_for_status()
        return True

    def run_forever(self, poll_seconds: int = 5) -> None:
        import time as _time
        while True:
            try:
                self.heartbeat()
                self.poll_once()
            except KeyboardInterrupt:
                raise
            except Exception:
                # Avoid tight retry loops; detailed secrets/payloads are never logged.
                _time.sleep(min(max(poll_seconds, 5), 60))
            _time.sleep(poll_seconds)
