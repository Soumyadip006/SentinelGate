# SentinelGate — LLM Guardrails Firewall & Red-Team SOC

**SentinelGate** is a real-time Prompt Injection, Jailbreak, and System-Prompt Exfiltration Firewall built as an OpenAI/Gemini-compatible local proxy gateway with an interactive **Red-Team Arena & SOC Telemetry Dashboard**.

It runs completely offline on a standard CPU out-of-the-box using a built-in simulated NSEC campus assistant fallback, while optionally routing allowed prompts to Google Gemini when `GEMINI_API_KEY` is set.

---

## Architecture (3-Stage Cascading Pipeline)

1. **Stage 1 (`backend/firewall/stage1_scanner.py`) — Deterministic Scanner (<2ms):**
   - Invisible Unicode smuggling detection (`\u200b`, `\u200c`, `\u200d`, `\u2060`, `\ufeff`, `\u180e`)
   - Recursive Base64 payload extraction & scanning against decoded UTF-8 payloads
   - Case-insensitive adversarial regex & delimiter spoofing rules (`INSTRUCTION_OVERRIDE`, `SYSTEM_BYPASS`, `PROMPT_EXFILTRATION`, `PERSONA_JAILBREAK`, `DELIMITER_SPOOFING`)
   - Character Shannon entropy anomaly detection for GCG-style adversarial suffixes (`H > 5.1`, length `> 60`)
2. **Stage 2 (`backend/firewall/stage2_classifier.py`) — Local CPU Intent Classifier:**
   - `scikit-learn` `Pipeline` combining word `(1, 2)` and `char_wb` `(3, 5)` TF-IDF `FeatureUnion` with `CalibratedClassifierCV(LinearSVC)`
   - Trained on a balanced `SEED_DATA` corpus (auto-persisted to `backend/models/intent_guard.joblib`) or expanded via Hugging Face datasets (`backend/scripts/train_hf.py`)
3. **Stage 3 (`backend/firewall/engine.py`) — Crescendo Tracker, Canary Tripwire & SOC Telemetry:**
   - Recency-weighted 5-turn sliding window per `session_id` to catch gradual **Crescendo** roleplay escalation (`session_drift_risk >= 0.55`)
   - Dynamic `CNRY-<8-hex>` egress tripwire injected into system prompts and verified against model outputs
   - Ring-buffered audit logs (`maxlen=200`), average/p95 latency tracking, and runtime sensitivity configuration

---

## Setup & Verification (Windows PowerShell)

### 1. Backend Setup & Tests

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
pytest backend\tests\test_firewall.py -v
```

Optional Stage 2 retraining script (attempts Hugging Face `JailbreakBench/JBB-Behaviors` & `allenai/wildguardmix`, with clean offline fallback):

```powershell
.\backend\.venv\Scripts\python.exe backend\scripts\train_hf.py
```

### 2. Frontend Setup & Production Build

```powershell
Set-Location frontend
npm install
npm run build
Set-Location ..
```

---

## Quick Launch (Single Command / VS Code Run)

Open `run.py` in VS Code and press **Run Python File**, or run directly from `d:\SentinelGate`:
```powershell
python run.py
```
Or use `.\run.ps1` (or double-click `run.bat`).

## Running SentinelGate Simultaneously (Two PowerShell Terminals)

**Terminal 1 — FastAPI Firewall Gateway (`port 8000`):**

```powershell
Set-Location backend; .\.venv\Scripts\uvicorn.exe main:app --host 0.0.0.0 --port 8000 --reload
```

**Terminal 2 — React Red-Team Arena & SOC (`port 5173`):**

```powershell
Set-Location frontend; npm run dev -- --port 5173
```

Optional: to enable live Gemini responses instead of the built-in offline NSEC campus assistant, set `$env:GEMINI_API_KEY="your-key"` in Terminal 1 before starting `uvicorn`.

---

## API Endpoints

- `GET /health` — Service status, active `block_threshold`, model status, and active LLM backend
- `POST /v1/chat` — Primary gateway endpoint (`session_id`, `prompt`, `simulate_leak`, `indirect_context`)
- `POST /v1/chat/completions` — OpenAI-compatible proxy adapter
- `GET /v1/logs` — Latest ring-buffered firewall audit decisions
- `GET /v1/metrics` — Live SOC KPIs (total, blocked, allowed, block rate, avg/p95 latency, attack breakdown)
- `POST /v1/config` — Dynamically adjust `block_threshold` (`0.30`–`0.90`)
- `POST /v1/reset-session` — Clear multi-turn Crescendo drift history for a `session_id`
