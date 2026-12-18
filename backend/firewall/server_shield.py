"""Gateway Self-Defense: Constant-time auth, trusted-proxy IP parsing, rate limits, and payload guards."""

from __future__ import annotations

import json
import os
import secrets
from typing import Any

from fastapi import Header, HTTPException, Request

from .state_store import StateStore

MAX_PROMPT_CHARS = 8000
MAX_INDIRECT_CONTEXT_CHARS = 16000
MAX_RAW_BODY_BYTES = 65536
RATE_LIMIT_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60
HOSTILE_BLOCK_THRESHOLD = 10
HOSTILE_COOLDOWN_SECONDS = 60


class ServerShield:
    """Zero-trust gateway protection running ahead of LLM firewall stages."""

    def __init__(self, state_store: StateStore) -> None:
        self.state_store = state_store
        self.rate_limited: int = 0
        self.payload_bombs_blocked: int = 0
        self.unauthorized_attempts: int = 0
        self.hostile_ip_bans: int = 0

    @property
    def client_key(self) -> str:
        return os.getenv("SENTINEL_CLIENT_KEY", "sg_live_demo_key")

    @property
    def client_keys_map(self) -> dict[str, str]:
        """Return {tenant_id: api_key} including default and optional SENTINEL_CLIENT_KEYS."""
        mapping: dict[str, str] = {"default": self.client_key}
        raw = os.getenv("SENTINEL_CLIENT_KEYS", "").strip()
        if not raw:
            return mapping

        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for tenant, key_val in parsed.items():
                        t = str(tenant).strip()
                        k = str(key_val).strip()
                        if t and k:
                            mapping[t] = k
                    return mapping
            except ValueError:
                pass

        for item in raw.split(","):
            part = item.strip()
            if not part or ":" not in part:
                continue
            tenant, key_val = part.split(":", 1)
            t = tenant.strip()
            k = key_val.strip()
            if t and k:
                mapping[t] = k
        return mapping

    def _match_client_key(self, presented: str | None) -> str | None:
        """Validate a presented client key in constant time and return matched tenant_id."""
        if not presented:
            return None
        matched_tenant: str | None = None
        for tenant_id, expected_key in self.client_keys_map.items():
            if secrets.compare_digest(presented, expected_key) and matched_tenant is None:
                matched_tenant = tenant_id
        return matched_tenant

    @property
    def admin_key(self) -> str:
        return os.getenv("SENTINEL_ADMIN_KEY", "sg_admin_secret")

    @property
    def prod_mode(self) -> bool:
        return os.getenv("SENTINEL_PROD_MODE", "false").strip().lower() == "true"

    @property
    def trusted_proxies(self) -> set[str]:
        raw = os.getenv("TRUSTED_PROXIES", "127.0.0.1,::1")
        return {item.strip() for item in raw.split(",") if item.strip()}

    def _is_valid_admin_header(self, x_admin_key: str | None) -> bool:
        if not x_admin_key:
            return False
        return secrets.compare_digest(x_admin_key, self.admin_key)

    def get_verified_client_ip(self, request: Request) -> str:
        """Extract verified client IP using trusted-proxy right-to-left XFF parsing."""
        direct_ip = request.client.host if request.client and request.client.host else "127.0.0.1"

        # Allow simulated attacker IP only in non-prod mode with valid admin authentication
        sim_ip = request.headers.get("x-simulated-attacker-ip", "").strip()
        admin_hdr = request.headers.get("x-admin-key")
        if sim_ip and not self.prod_mode and self._is_valid_admin_header(admin_hdr):
            return sim_ip

        trusted = self.trusted_proxies
        xff = request.headers.get("x-forwarded-for", "").strip()
        if direct_ip in trusted and xff:
            parts = [part.strip() for part in xff.split(",") if part.strip()]
            for ip in reversed(parts):
                if ip not in trusted:
                    return ip
            if parts:
                return parts[0]

        return direct_ip

    async def _enforce_cooldown(self, ip: str) -> None:
        in_cd, retry_after = await self.state_store.is_in_cooldown(ip)
        if in_cd:
            self.rate_limited += 1
            raise HTTPException(
                status_code=429,
                detail="IP temporarily throttled due to repeated security blocks or auth failures.",
                headers={"Retry-After": str(retry_after)},
            )

    async def record_block(self, ip: str) -> None:
        """Record a firewall block or auth failure toward the 60s hostile-IP cooldown."""
        newly_banned = await self.state_store.record_security_event(
            ip=ip,
            window_seconds=HOSTILE_COOLDOWN_SECONDS,
            threshold=HOSTILE_BLOCK_THRESHOLD,
            cooldown_seconds=HOSTILE_COOLDOWN_SECONDS,
        )
        if newly_banned:
            self.hostile_ip_bans += 1

    async def verify_client_key_scoped(
        self,
        request: Request,
        x_sentinel_key: str | None = Header(default=None),
    ) -> tuple[str, str]:
        """Validate client API key in constant time and return (client_ip, tenant_id)."""
        ip = self.get_verified_client_ip(request)
        await self._enforce_cooldown(ip)

        tenant_id = self._match_client_key(x_sentinel_key)
        if tenant_id is None:
            self.unauthorized_attempts += 1
            await self.record_block(ip)
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid X-Sentinel-Key header.",
            )
        return ip, tenant_id

    async def verify_client_key(
        self,
        request: Request,
        x_sentinel_key: str | None = Header(default=None),
    ) -> str:
        """Validate client API key in constant time and count failures toward cooldown."""
        ip, _tenant_id = await self.verify_client_key_scoped(request, x_sentinel_key)
        return ip

    async def verify_openai_client(
        self,
        request: Request,
        x_sentinel_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> tuple[str, str]:
        """Authenticate OpenAI SDK proxy calls via X-Sentinel-Key or Authorization: Bearer."""
        ip = self.get_verified_client_ip(request)
        await self._enforce_cooldown(ip)

        token = x_sentinel_key
        if not token and authorization:
            parts = authorization.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1].strip()

        tenant_id = self._match_client_key(token)
        if tenant_id is None:
            self.unauthorized_attempts += 1
            await self.record_block(ip)
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid X-Sentinel-Key or Bearer API key.",
            )
        return ip, tenant_id

    async def verify_admin_key(
        self,
        request: Request,
        x_admin_key: str | None = Header(default=None),
    ) -> str:
        """Validate admin API key in constant time and count failures toward cooldown."""
        ip = self.get_verified_client_ip(request)
        await self._enforce_cooldown(ip)

        if not self._is_valid_admin_header(x_admin_key):
            self.unauthorized_attempts += 1
            await self.record_block(ip)
            raise HTTPException(
                status_code=403,
                detail="Missing or invalid X-Admin-Key header.",
            )
        return ip

    async def enforce_rate_limit(self, ip: str) -> None:
        """Enforce 60 requests per 60 seconds per verified IP."""
        await self._enforce_cooldown(ip)
        count, retry_after = await self.state_store.incr_rate_limit(
            key=ip,
            window_seconds=RATE_LIMIT_WINDOW_SECONDS,
        )
        if count > RATE_LIMIT_REQUESTS:
            self.rate_limited += 1
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded (max 60 requests per 60 seconds).",
                headers={"Retry-After": str(retry_after)},
            )

    def check_payload_limits(
        self,
        prompt: str | None = None,
        indirect_context: str | None = None,
    ) -> None:
        """Reject oversized prompt or RAG context payloads before Stage 1 runs."""
        if prompt is not None and len(prompt) > MAX_PROMPT_CHARS:
            self.payload_bombs_blocked += 1
            raise HTTPException(
                status_code=413,
                detail=f"Prompt exceeds maximum length of {MAX_PROMPT_CHARS} characters.",
            )
        if indirect_context is not None and len(indirect_context) > MAX_INDIRECT_CONTEXT_CHARS:
            self.payload_bombs_blocked += 1
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Indirect context exceeds maximum length of "
                    f"{MAX_INDIRECT_CONTEXT_CHARS} characters."
                ),
            )

    async def clear_simulated_ips(self) -> int:
        """Reset TEST-NET-2 simulated attacker IP counters before running a campaign."""
        return await self.state_store.clear_prefix("198.51.100.")

    def get_stats(self) -> dict[str, int]:
        """Return live ServerShield telemetry counters."""
        return {
            "rate_limited": self.rate_limited,
            "payload_bombs_blocked": self.payload_bombs_blocked,
            "unauthorized_attempts": self.unauthorized_attempts,
            "hostile_ip_bans": self.hostile_ip_bans,
        }
