"""Distributed-ready async StateStore with Redis support and bounded local LRU/TTL fallback."""

from __future__ import annotations

import json
import os
import time
from collections import OrderedDict
from typing import Any

try:
    import redis.asyncio as aioredis
    from redis.exceptions import RedisError
except ImportError:  # pragma: no cover - optional when redis not installed
    aioredis = None  # type: ignore[assignment]

    class RedisError(Exception):  # type: ignore[no-redef]
        """Fallback exception type when redis is unavailable."""


MAX_SESSIONS = 5000
TTL_SECONDS = 3600


class StateStore:
    """Async state store backing rate limits, hostile-IP cooldowns, and Crescendo histories."""

    def __init__(
        self,
        redis_url: str | None = None,
        max_sessions: int = MAX_SESSIONS,
        ttl_seconds: int = TTL_SECONDS,
    ) -> None:
        resolved_url = redis_url if redis_url is not None else os.getenv("REDIS_URL", "").strip()
        self._redis_url: str | None = resolved_url or None
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds

        self._redis_client: Any = None
        self._redis_failed: bool = False
        if self._redis_url and aioredis is not None:
            try:
                self._redis_client = aioredis.from_url(
                    self._redis_url,
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
            except Exception:
                self._redis_client = None
                self._redis_failed = True

        # Pure-Python bounded LRU/TTL storage for offline/fallback operation
        self._sessions: OrderedDict[str, tuple[float, list[float]]] = OrderedDict()
        self._rate_windows: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._security_events: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._cooldowns: OrderedDict[str, float] = OrderedDict()
        self._egress_tickets: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    @property
    def mode(self) -> str:
        """Return active storage mode ('redis' or 'local_memory')."""
        if self._redis_client is not None and not self._redis_failed:
            return "redis"
        return "local_memory"

    def _evict_expired_and_overflow(self, store: OrderedDict[str, Any], now: float) -> None:
        expired_keys = [k for k, v in store.items() if isinstance(v, tuple) and v[0] <= now]
        for k in expired_keys:
            store.pop(k, None)
        while len(store) > self.max_sessions:
            store.popitem(last=False)

    def _fallback_to_local(self) -> None:
        self._redis_failed = True

    # ------------------------------------------------------------------
    # Multi-turn Crescendo Risk History (capped at 5 turns, TTL 3600s)
    # ------------------------------------------------------------------

    def push_session_risk_sync(self, session_id: str, risk: float) -> list[float]:
        """Synchronously append a turn risk score in local bounded LRU/TTL storage."""
        now = time.monotonic()
        self._evict_expired_and_overflow(self._sessions, now)

        existing = self._sessions.get(session_id)
        if existing and existing[0] > now:
            history = list(existing[1])
            self._sessions.move_to_end(session_id)
        else:
            history = []

        history.append(round(float(risk), 4))
        if len(history) > 5:
            history = history[-5:]

        self._sessions[session_id] = (now + self.ttl_seconds, history)
        self._evict_expired_and_overflow(self._sessions, now)
        return list(history)

    def get_session_risks_sync(self, session_id: str) -> list[float]:
        """Synchronously fetch stored Crescendo risk scores from local storage."""
        now = time.monotonic()
        entry = self._sessions.get(session_id)
        if not entry or entry[0] <= now:
            self._sessions.pop(session_id, None)
            return []
        self._sessions.move_to_end(session_id)
        return list(entry[1])

    def clear_session_sync(self, session_id: str) -> bool:
        """Synchronously remove a session's drift history from local storage."""
        return self._sessions.pop(session_id, None) is not None

    async def push_session_risk(self, session_id: str, risk: float) -> list[float]:
        """Append a turn risk score (Redis LPUSH+LTRIM+EXPIRE or local LRU/TTL)."""
        rounded = round(float(risk), 4)
        if self.mode == "redis":
            key = f"sg:session:{session_id}"
            try:
                pipe = self._redis_client.pipeline()
                pipe.lpush(key, str(rounded))
                pipe.ltrim(key, 0, 4)
                pipe.expire(key, self.ttl_seconds)
                pipe.lrange(key, 0, 4)
                results = await pipe.execute()
                raw_items = results[3] or []
                return [float(x) for x in reversed(raw_items)]
            except (RedisError, OSError):
                self._fallback_to_local()

        return self.push_session_risk_sync(session_id, rounded)

    async def get_session_risks(self, session_id: str) -> list[float]:
        """Fetch stored Crescendo risk scores in chronological order."""
        if self.mode == "redis":
            key = f"sg:session:{session_id}"
            try:
                raw_items = await self._redis_client.lrange(key, 0, 4)
                return [float(x) for x in reversed(raw_items or [])]
            except (RedisError, OSError):
                self._fallback_to_local()

        now = time.monotonic()
        entry = self._sessions.get(session_id)
        if not entry or entry[0] <= now:
            self._sessions.pop(session_id, None)
            return []
        self._sessions.move_to_end(session_id)
        return list(entry[1])

    async def clear_session(self, session_id: str) -> bool:
        """Delete multi-turn risk history for a session."""
        if self.mode == "redis":
            key = f"sg:session:{session_id}"
            try:
                deleted = await self._redis_client.delete(key)
                local_deleted = self.clear_session_sync(session_id)
                return bool(deleted) or local_deleted
            except (RedisError, OSError):
                self._fallback_to_local()

        return self.clear_session_sync(session_id)

    # ------------------------------------------------------------------
    # Per-IP Rate Limiter (atomic INCR + EXPIRE in Redis)
    # ------------------------------------------------------------------

    async def incr_rate_limit(self, key: str, window_seconds: int = 60) -> tuple[int, int]:
        """Increment a per-window counter and return (count, retry_after_seconds)."""
        if self.mode == "redis":
            redis_key = f"sg:rate:{key}"
            try:
                count = int(await self._redis_client.incr(redis_key))
                if count == 1:
                    await self._redis_client.expire(redis_key, window_seconds)
                ttl = int(await self._redis_client.ttl(redis_key))
                return count, max(1, ttl if ttl > 0 else window_seconds)
            except (RedisError, OSError):
                self._fallback_to_local()

        now = time.monotonic()
        self._evict_expired_and_overflow(self._rate_windows, now)
        entry = self._rate_windows.get(key)
        if entry and entry[0] > now:
            expires_at, count = entry
            count += 1
            self._rate_windows[key] = (expires_at, count)
            self._rate_windows.move_to_end(key)
            retry_after = max(1, int(expires_at - now) + 1)
            return count, retry_after

        expires_at = now + window_seconds
        self._rate_windows[key] = (expires_at, 1)
        self._evict_expired_and_overflow(self._rate_windows, now)
        return 1, window_seconds

    # ------------------------------------------------------------------
    # Hostile-IP Cooldown Tracker (blocks + auth failures)
    # ------------------------------------------------------------------

    async def record_security_event(
        self,
        ip: str,
        window_seconds: int = 60,
        threshold: int = 10,
        cooldown_seconds: int = 60,
    ) -> bool:
        """Record a firewall block or auth failure; return True if IP entered cooldown."""
        if self.mode == "redis":
            evt_key = f"sg:events:{ip}"
            cd_key = f"sg:cooldown:{ip}"
            try:
                count = int(await self._redis_client.incr(evt_key))
                if count == 1:
                    await self._redis_client.expire(evt_key, window_seconds)
                if count >= threshold:
                    already = await self._redis_client.exists(cd_key)
                    await self._redis_client.set(cd_key, "1", ex=cooldown_seconds)
                    return not bool(already)
                return False
            except (RedisError, OSError):
                self._fallback_to_local()

        now = time.monotonic()
        self._evict_expired_and_overflow(self._security_events, now)

        entry = self._security_events.get(ip)
        if entry and entry[0] > now:
            expires_at, count = entry
            count += 1
            self._security_events[ip] = (expires_at, count)
            self._security_events.move_to_end(ip)
        else:
            count = 1
            self._security_events[ip] = (now + window_seconds, count)

        if count >= threshold:
            existing_cd = self._cooldowns.get(ip, 0.0)
            newly_banned = existing_cd <= now
            self._cooldowns[ip] = now + cooldown_seconds
            return newly_banned
        return False

    async def is_in_cooldown(self, ip: str) -> tuple[bool, int]:
        """Check whether an IP is currently in hostile cooldown."""
        if self.mode == "redis":
            cd_key = f"sg:cooldown:{ip}"
            try:
                ttl = int(await self._redis_client.ttl(cd_key))
                if ttl > 0:
                    return True, ttl
                return False, 0
            except (RedisError, OSError):
                self._fallback_to_local()

        now = time.monotonic()
        expires_at = self._cooldowns.get(ip)
        if expires_at is None:
            return False, 0
        if expires_at <= now:
            self._cooldowns.pop(ip, None)
            return False, 0
        return True, max(1, int(expires_at - now) + 1)

    async def clear_prefix(self, prefix: str = "198.51.100.") -> int:
        """Clear rate-limit, security-event, and cooldown entries matching an IP prefix."""
        removed = 0
        if self.mode == "redis":
            try:
                for ns in ("sg:rate:", "sg:events:", "sg:cooldown:"):
                    pattern = f"{ns}{prefix}*"
                    keys = [k async for k in self._redis_client.scan_iter(match=pattern)]
                    if keys:
                        removed += int(await self._redis_client.delete(*keys))
            except (RedisError, OSError):
                self._fallback_to_local()

        for store in (self._rate_windows, self._security_events, self._cooldowns):
            matching = [k for k in list(store.keys()) if str(k).startswith(prefix)]
            for key in matching:
                store.pop(key, None)
                removed += 1
        return removed

    # ------------------------------------------------------------------
    # Sidecar Egress Canary Tickets (TTL-bounded Redis or local LRU)
    # ------------------------------------------------------------------

    async def save_egress_ticket(
        self, check_id: str, payload: dict[str, Any], ttl_seconds: int = 900
    ) -> None:
        """Persist a short-lived server-side canary ticket for /v1/inspect/output."""
        if self.mode == "redis":
            key = f"sg:ticket:{check_id}"
            try:
                await self._redis_client.set(key, json.dumps(payload), ex=ttl_seconds)
                return
            except (RedisError, OSError):
                self._fallback_to_local()

        now = time.monotonic()
        self._evict_expired_and_overflow(self._egress_tickets, now)
        self._egress_tickets[check_id] = (now + ttl_seconds, dict(payload))
        self._evict_expired_and_overflow(self._egress_tickets, now)

    async def get_egress_ticket(self, check_id: str) -> dict[str, Any] | None:
        """Look up a server-side canary ticket without consuming it."""
        if self.mode == "redis":
            key = f"sg:ticket:{check_id}"
            try:
                raw = await self._redis_client.get(key)
                return json.loads(raw) if raw else None
            except (RedisError, OSError, ValueError):
                self._fallback_to_local()

        now = time.monotonic()
        entry = self._egress_tickets.get(check_id)
        if not entry or entry[0] <= now:
            self._egress_tickets.pop(check_id, None)
            return None
        self._egress_tickets.move_to_end(check_id)
        return dict(entry[1])

    async def delete_egress_ticket(self, check_id: str) -> bool:
        """Consume and delete a single-use server-side canary ticket."""
        deleted = False
        if self.mode == "redis":
            key = f"sg:ticket:{check_id}"
            try:
                deleted = bool(await self._redis_client.delete(key))
            except (RedisError, OSError):
                self._fallback_to_local()
        local_deleted = self._egress_tickets.pop(check_id, None) is not None
        return deleted or local_deleted

    async def reset_all_local_limits(self) -> None:
        """Clear local rate-limit and cooldown tables (useful for clean test runs)."""
        self._rate_windows.clear()
        self._security_events.clear()
        self._cooldowns.clear()
        self._egress_tickets.clear()
