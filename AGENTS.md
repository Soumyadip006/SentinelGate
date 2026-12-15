# SentinelGate — Workspace Rules

## Environment & Tooling

- Target OS is Windows; format all shell commands for PowerShell (`.\.venv\Scripts\Activate.ps1`, semicolon command chaining, and cross-platform `pathlib.Path` in Python).
- Run all Python commands using the local virtual environment at `backend/.venv`.
- Keep the application functional offline on CPU with no paid API dependencies. Only call the Gemini API when `GEMINI_API_KEY` is explicitly present in the environment.

## Architecture & Coding Standards

- Maintain strict separation between `backend/` (FastAPI + scikit-learn firewall engine) and `frontend/` (React + Vite + Tailwind CSS).
- Write complete, runnable implementations in every file; avoid `TODO` placeholders, stubbed functions, or omitted imports.
- Preserve the 3-stage cascading pipeline order:
  1. `stage1_scanner.py`: deterministic regex, zero-width Unicode, recursive Base64 decoding, and Shannon entropy checks (<2ms target).
  2. `stage2_classifier.py`: calibrated `LinearSVC` with word + `char_wb` TF-IDF `FeatureUnion`.
  3. `engine.py`: multi-turn Crescendo rolling risk tracker (`maxlen=5`) and dynamic `CNRY-` egress tripwire.
- When modifying firewall thresholds, scoring logic, or endpoints, update and run `pytest backend/tests/test_firewall.py` to verify all regression checks pass.

## Unified Security & Zero-Trust Rules

- Enforce `X-Sentinel-Key` on `/v1/chat` and `/v1/reset-session`, and `X-Admin-Key` on `/v1/config`, `/v1/logs`, `/v1/metrics`, `/v1/redteam/campaign`, and `/v1/tools/*` using `secrets.compare_digest()`.
- Extract client IPs via `get_verified_client_ip()` using right-to-left `X-Forwarded-For` parsing only when `request.client.host` is in `TRUSTED_PROXIES`.
- Reject prompts exceeding `8000` characters (and `indirect_context` exceeding `16000` characters) with HTTP `413` before running Stage 1 or Stage 2 inference.
- Route all rate-limit counters, hostile-IP cooldowns (`>= 10` blocks in `60s` -> `429`), and 5-turn Crescendo histories through `backend/firewall/state_store.py` (`REDIS_URL` via `redis.asyncio` with automatic fallback to pure-Python `OrderedDict` LRU/TTL storage: `MAX_SESSIONS = 5000`, `TTL_SECONDS = 3600`).
- Canonicalize all input text in `stage1_scanner.py` using Unicode `NFKC`, tag-block stripping (`U+E0000`–`U+E007F`), and Cyrillic/Greek confusable mapping before regex or ML inspection.
- Keep `Stage 2` offline-safe on CPU: use `LinearSVC` TF-IDF as Stage 2a and `TruncatedSVD` + cosine-similarity jailbreak centroids as the offline Stage 2b semantic escalation check (only load `fastembed` ONNX when `ENABLE_ONNX_EMBEDDINGS="true"`).
- Enforce deterministic `ToolPermissionGate` policies, Quarantined Reader restrictions on `indirect_context`, and Human-in-the-Loop (HITL) approval tokens before any downstream tool execution.
- Keep `SENTINEL_PROD_MODE="false"` by default so live hackathon X-Ray telemetry remains visible during demos.

### Additional Edge-Case Hardening

- Add a FastAPI middleware check rejecting any incoming HTTP request whose raw body exceeds `65,536` bytes (`64 KB`) with HTTP `413 Payload Too Large` before JSON deserialization.
- Scrub sensitive token patterns (`sk-[A-Za-z0-9_-]{16,}`, `AIza[A-Za-z0-9_-]{20,}`, `Bearer [A-Za-z0-9._-]+`) with `[REDACTED_SECRET]` before storing prompts in `audit_logs`.
- Count repeated failed authentication attempts (`401`/`403`) toward the per-IP `60`-second cooldown threshold in `server_shield.py` to block key brute-forcing.
