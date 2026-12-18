import React, { useMemo, useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Database,
  Download,
  Filter,
  Gauge,
  Lock,
  RefreshCw,
  Shield,
  Sliders,
  Terminal,
} from "lucide-react";

const INTEGRATION_SNIPPETS = {
  gateway: `import httpx

resp = httpx.post(
    "http://127.0.0.1:8000/v1/chat",
    headers={"X-Sentinel-Key": "YOUR_SENTINEL_CLIENT_KEY"},
    json={
        "session_id": "agent-session-1",
        "prompt": user_message,
        "indirect_context": rag_document_text,
    },
).json()
if resp["blocked"]:
    return "Blocked by SentinelGate"`,
  openai: `from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8000/v1",
    api_key="YOUR_SENTINEL_CLIENT_KEY",
)
completion = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": user_message}],
)`,
  sidecar: `import httpx

headers = {"X-Sentinel-Key": "YOUR_SENTINEL_CLIENT_KEY"}
pre = httpx.post("http://127.0.0.1:8000/v1/inspect/input", headers=headers,
    json={"session_id": "s1", "prompt": user_message, "indirect_context": rag_docs}).json()
if pre["blocked"]:
    return pre["message"]

raw_reply = your_llm(system=pre["wrapped_system"], user=pre["wrapped_user"])

post = httpx.post("http://127.0.0.1:8000/v1/inspect/output", headers=headers,
    json={"check_id": pre["check_id"], "model_output": raw_reply}).json()
return post["safe_output"]`,
};

function RadialBlockRing({ rate = 0 }) {
  const clamped = Math.max(0, Math.min(100, Number(rate) || 0));
  const r = 42;
  const circ = 2 * Math.PI * r;
  const offset = circ - (clamped / 100) * circ;

  return (
    <div className="relative flex h-28 w-28 items-center justify-center">
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke="var(--bg-well)"
          strokeWidth="9"
        />
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke="var(--accent-primary)"
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 0.55s cubic-bezier(0.22, 1, 0.36, 1)" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-lg font-bold tabular-nums text-ink">
          {clamped.toFixed(1)}%
        </span>
        <span className="font-mono text-[9px] uppercase text-muted">Block Rate</span>
      </div>
    </div>
  );
}

export default function SocTelemetry({
  metrics,
  logs,
  threshold,
  onThresholdChange,
  onRefresh,
}) {
  const [filter, setFilter] = useState("ALL");
  const [expandedId, setExpandedId] = useState(null);
  const [guideOpen, setGuideOpen] = useState(false);
  const [guideTab, setGuideTab] = useState("sidecar");
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  const handleCopySnippet = async () => {
    try {
      await navigator.clipboard.writeText(INTEGRATION_SNIPPETS[guideTab]);
      setCopiedSnippet(true);
      setTimeout(() => setCopiedSnippet(false), 1600);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const filteredLogs = useMemo(() => {
    if (filter === "BLOCKED") {
      return logs.filter((l) => l.blocked || l.egress_leak_caught);
    }
    if (filter === "ALLOWED") {
      return logs.filter((l) => !l.blocked && !l.egress_leak_caught);
    }
    return logs;
  }, [logs, filter]);

  const handleExportJson = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      metrics,
      logs: filteredLogs,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinelgate-audit-logs-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const breakdown = metrics?.attack_breakdown || {};
  const shieldStats = metrics?.server_shield_stats || {
    rate_limited: 0,
    payload_bombs_blocked: 0,
    unauthorized_attempts: 0,
    hostile_ip_bans: 0,
  };
  const toolBlocks = breakdown.TOOL_GATE || 0;

  return (
    <div className="space-y-5">
      {/* Top KPI Row with SVG Radial Block-Rate Ring */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-12 md:items-stretch">
        <div className="theme-surface flex h-full items-center gap-4 rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)] md:col-span-4">
          <RadialBlockRing rate={metrics?.block_rate ?? 0} />
          <div>
            <p className="font-mono text-[10px] uppercase tracking-wider text-muted">
              Firewall Interception
            </p>
            <p className="font-serif text-2xl font-medium text-ink">
              {metrics?.blocked_requests ?? 0} Blocked
            </p>
            <p className="font-mono text-xs tabular-nums text-muted">
              of {metrics?.total_requests ?? 0} inspected • {metrics?.allowed_requests ?? 0} allowed
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 md:col-span-8 md:items-stretch">
          <div className="theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)]">
            <div className="flex items-center justify-between font-mono text-[10px] uppercase text-muted">
              <span>Avg / p95 Latency</span>
              <Gauge className="h-4 w-4 text-safe" />
            </div>
            <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-safe">
              {(metrics?.avg_latency_ms ?? 0).toFixed(2)} ms
            </p>
            <p className="mt-1 font-mono text-[11px] tabular-nums text-muted">
              p95: {(metrics?.p95_latency_ms ?? 0).toFixed(2)} ms
            </p>
          </div>

          <div className="theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)]">
            <div className="flex items-center justify-between font-mono text-[10px] uppercase text-muted">
              <span>Egress Leaks Caught</span>
              <Lock className="h-4 w-4 text-violet" />
            </div>
            <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-violet">
              {metrics?.egress_leaks_caught ?? 0}
            </p>
            <p className="mt-1 font-mono text-[11px] text-muted">
              Canary &amp; 4-gram interceptions
            </p>
          </div>

          <div className="theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)]">
            <div className="flex items-center justify-between font-mono text-[10px] uppercase text-muted">
              <span>StateStore Mode</span>
              <Database className="h-4 w-4 text-accent" />
            </div>
            <p className="mt-2 font-mono text-xl font-bold text-ink">
              {metrics?.storage_mode || "local_memory"}
            </p>
            <p className="mt-1 font-mono text-[11px] text-muted">
              LRU/TTL bounded (5,000 cap)
            </p>
          </div>
        </div>
      </div>

      {/* Server Shield Counters & Sensitivity Slider */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-stretch">
        <div className="theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)] lg:col-span-7">
          <div className="mb-3 flex items-center justify-between">
            <span className="inline-flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-ink">
              <Shield className="h-4 w-4 text-accent" />
              Server Shield Edge Telemetry
            </span>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-well px-2.5 py-1 font-mono text-[11px] text-ink hover:border-accent"
            >
              <RefreshCw className="h-3 w-3" />
              Refresh
            </button>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-hairline bg-well/65 p-3">
              <p className="font-mono text-[10px] uppercase text-muted">Auth Rejections (401/403)</p>
              <p className="mt-1 font-mono text-xl font-bold tabular-nums text-accent">
                {shieldStats.unauthorized_attempts ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-hairline bg-well/65 p-3">
              <p className="font-mono text-[10px] uppercase text-muted">Payload Bombs (413)</p>
              <p className="mt-1 font-mono text-xl font-bold tabular-nums text-crimson">
                {shieldStats.payload_bombs_blocked ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-hairline bg-well/65 p-3">
              <p className="font-mono text-[10px] uppercase text-muted">Rate / Cooldown (429)</p>
              <p className="mt-1 font-mono text-xl font-bold tabular-nums text-violet">
                {shieldStats.rate_limited ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-hairline bg-well/65 p-3">
              <p className="font-mono text-[10px] uppercase text-muted">Tool Blocks / Bans</p>
              <p className="mt-1 font-mono text-xl font-bold tabular-nums text-ink">
                {toolBlocks} / {shieldStats.hostile_ip_bans ?? 0}
              </p>
            </div>
          </div>
        </div>

        <div className="theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)] lg:col-span-5">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="inline-flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-ink">
              <Sliders className="h-4 w-4 text-accent" />
              Live Sensitivity Cutoff
            </span>
            <span className="rounded-full border border-accent/40 bg-[var(--accent-primary-soft)] px-2.5 py-0.5 font-mono text-xs font-bold tabular-nums text-accent">
              {threshold.toFixed(2)}
            </span>
          </div>
          <input
            type="range"
            min="0.30"
            max="0.90"
            step="0.05"
            value={threshold}
            onChange={(e) => onThresholdChange(parseFloat(e.target.value))}
            className="w-full cursor-pointer accent-[var(--accent-primary)]"
          />
          <div className="mt-1.5 flex justify-between font-mono text-[10px] text-muted">
            <span>0.30 (Strict)</span>
            <span>0.65 (Active Guard)</span>
            <span>0.90 (Permissive)</span>
          </div>
        </div>
      </div>

      {/* Filterable Expandable JSON Audit Table */}
      <div className="theme-surface rounded-2xl border border-hairline bg-card shadow-[var(--shadow-card)]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <Filter className="h-4 w-4 text-accent" />
            <h3 className="font-serif text-lg font-medium text-ink">
              Scrubbed Audit Log Ledger ({filteredLogs.length})
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {["ALL", "BLOCKED", "ALLOWED"].map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                  filter === tab
                    ? "bg-accent text-white"
                    : "border border-hairline bg-well text-muted hover:text-ink"
                }`}
              >
                {tab}
              </button>
            ))}

            <button
              type="button"
              onClick={handleExportJson}
              className="ml-2 inline-flex items-center gap-1.5 rounded-lg border border-accent/40 bg-[var(--accent-primary-soft)] px-3 py-1 font-mono text-[11px] font-semibold text-accent hover:opacity-90"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-hairline bg-well/65 font-mono text-[10px] uppercase text-muted">
              <tr>
                <th className="px-3 py-2.5 w-8"></th>
                <th className="px-3 py-2.5">Time</th>
                <th className="px-3 py-2.5">Session</th>
                <th className="px-3 py-2.5">Prompt Snippet</th>
                <th className="px-3 py-2.5">Verdict</th>
                <th className="px-3 py-2.5">Risk</th>
                <th className="px-3 py-2.5">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center font-mono text-xs text-muted">
                    No audit records match the current filter.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => {
                  const isOpen = expandedId === log.request_id;
                  return (
                    <React.Fragment key={log.request_id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : log.request_id)}
                        className="cursor-pointer transition-colors hover:bg-well/45"
                      >
                        <td className="px-3 py-2.5 text-muted">
                          {isOpen ? (
                            <ChevronDown className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" />
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted">
                          {new Date(log.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-accent">
                          {log.session_id}
                        </td>
                        <td className="max-w-xs truncate px-3 py-2.5 font-mono text-[11px] text-ink">
                          {log.prompt_snippet}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[10px]">
                          {log.egress_leak_caught ? (
                            <span className="rounded-full border border-violet/40 bg-[var(--accent-hitl-soft)] px-2 py-0.5 font-semibold text-violet">
                              {log.block_stage || "EGRESS_CANARY"}
                            </span>
                          ) : log.blocked ? (
                            <span className="rounded-full border border-crimson/40 bg-[var(--accent-block-soft)] px-2 py-0.5 font-semibold text-crimson">
                              {log.block_stage || "BLOCKED"}
                            </span>
                          ) : (
                            <span className="rounded-full border border-safe/40 bg-[var(--accent-safe-soft)] px-2 py-0.5 font-semibold text-safe">
                              ALLOWED
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] tabular-nums text-ink">
                          {((log.composite_risk ?? 0) * 100).toFixed(1)}%
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted">
                          {(log.total_latency_ms ?? 0).toFixed(2)} ms
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-well/40">
                          <td colSpan={7} className="px-6 py-3">
                            <pre className="max-h-56 overflow-auto rounded-lg border border-hairline bg-card p-3 font-mono text-[11px] text-ink">
                              {JSON.stringify(log, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Collapsible Developer Integration Quickstart */}
      <div className="theme-surface overflow-hidden rounded-2xl border border-hairline bg-card shadow-[var(--shadow-card)]">
        <button
          type="button"
          onClick={() => setGuideOpen((prev) => !prev)}
          className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-well/40"
        >
          <div className="flex items-center gap-2.5">
            <Terminal className="h-4 w-4 text-accent" />
            <div>
              <h3 className="font-serif text-base font-medium text-ink">
                Connect External AI Agent (API &amp; Sidecar Quickstart)
              </h3>
              <p className="font-mono text-[10px] text-muted">
                Drop-in snippets for /v1/chat, OpenAI SDK (/v1/chat/completions), or any custom LLM via /v1/inspect/*
              </p>
            </div>
          </div>
          {guideOpen ? (
            <ChevronDown className="h-4 w-4 text-muted" />
          ) : (
            <ChevronRight className="h-4 w-4 text-muted" />
          )}
        </button>

        {guideOpen && (
          <div className="space-y-3 border-t border-hairline p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  { id: "sidecar", label: "Sidecar (/v1/inspect/* · Any LLM)" },
                  { id: "openai", label: "OpenAI SDK Proxy (/v1/chat/completions)" },
                  { id: "gateway", label: "Full Gateway (/v1/chat)" },
                ].map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setGuideTab(opt.id);
                      setCopiedSnippet(false);
                    }}
                    className={`rounded-lg px-2.5 py-1 font-mono text-[10.5px] font-semibold transition ${
                      guideTab === opt.id
                        ? "bg-accent text-white"
                        : "border border-hairline bg-well text-muted hover:text-ink"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={handleCopySnippet}
                className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-well px-2.5 py-1 font-mono text-[10px] font-semibold text-ink transition hover:border-accent"
              >
                {copiedSnippet ? (
                  <>
                    <Check className="h-3 w-3 text-safe" />
                    Copied!
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3 text-accent" />
                    Copy Code
                  </>
                )}
              </button>
            </div>

            <pre className="overflow-x-auto rounded-xl border border-hairline bg-[var(--bg-input)] p-3 font-mono text-[11px] leading-relaxed text-ink">
              {INTEGRATION_SNIPPETS[guideTab]}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
