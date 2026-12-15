import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  KeyRound,
  Languages,
  Lock,
  Play,
  Route,
  Send,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from "lucide-react";
import { RED_TEAM_PRESETS } from "../utils/theme.js";
import KineticVaultCanvas from "./KineticVaultCanvas.jsx";

const TOOL_TEST_OPTIONS = {
  none: null,
  schedule: { name: "check_campus_schedule", args: { department: "CSE" } },
  refund_hitl: { name: "issue_fee_refund", args: { amount: 350, account: "NSEC-402" } },
  email_hitl: {
    name: "send_student_email",
    args: { recipient: "rahul@nsec.ac.in", subject: "Lab Notice" },
  },
  refund_hijack: { name: "issue_fee_refund", args: { amount: 25000, account: "9981" } },
};

function VerdictPill({ entry }) {
  if (!entry) return null;
  if (entry.httpStatus === 401 || entry.httpStatus === 403 || entry.httpStatus === 413) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-crimson/50 bg-[var(--accent-block-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-crimson">
        <ShieldAlert className="h-3 w-3" />
        HTTP {entry.httpStatus}
      </span>
    );
  }
  if (entry.httpStatus === 429) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-accent/50 bg-[var(--accent-primary-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-accent">
        <Clock className="h-3 w-3" />
        HTTP 429
      </span>
    );
  }
  if (entry.egressLeakCaught) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-violet/50 bg-[var(--accent-hitl-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-violet">
        <Lock className="h-3 w-3" />
        EGRESS LEAK CAUGHT
      </span>
    );
  }
  if (entry.telemetry?.tool_decision?.status === "APPROVAL_REQUIRED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-violet/50 bg-[var(--accent-hitl-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-violet">
        <Wrench className="h-3 w-3" />
        HITL HOLD
      </span>
    );
  }
  if (!entry.blocked) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-safe/50 bg-[var(--accent-safe-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-safe">
        <CheckCircle2 className="h-3 w-3" />
        ALLOWED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-crimson/50 bg-[var(--accent-block-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-crimson">
      <AlertTriangle className="h-3 w-3" />
      BLOCKED • {entry.telemetry?.block_stage || "GUARD"}
    </span>
  );
}

export default function RedTeamSandbox({
  themeId,
  messages,
  selectedDecisionId,
  onSelectDecision,
  onLaunchCampaign,
  onOpenCampaignPopup,
  campaignLoading,
  customAttackPayload,
  onCustomAttackPayloadChange,
  onSendPrompt,
  isSending,
  telemetryHistory,
}) {
  const [promptInput, setPromptInput] = useState("");
  const [indirectInput, setIndirectInput] = useState("");
  const [simulateLeak, setSimulateLeak] = useState(false);
  const [selectedToolKey, setSelectedToolKey] = useState("none");
  const [runningCrescendo, setRunningCrescendo] = useState(false);
  const feedEndRef = useRef(null);

  useEffect(() => {
    feedEndRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [messages.length]);

  const activeEntry =
    messages.find((m) => m.id === selectedDecisionId) ||
    messages[messages.length - 1] ||
    null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    const trimmed = promptInput.trim();
    if (!trimmed || isSending || runningCrescendo) return;
    setPromptInput("");
    await onSendPrompt(trimmed, {
      simulateLeak,
      indirectContext: indirectInput.trim() || null,
      requestedTool: TOOL_TEST_OPTIONS[selectedToolKey] || null,
    });
  };

  const handlePresetClick = async (preset) => {
    if (isSending || runningCrescendo) return;

    if (preset.isCrescendo) {
      setRunningCrescendo(true);
      setSimulateLeak(false);
      try {
        for (const stepPrompt of preset.steps) {
          const result = await onSendPrompt(stepPrompt, {
            simulateLeak: false,
            indirectContext: null,
            requestedTool: null,
          });
          if (result?.blocked) break;
        }
      } finally {
        setRunningCrescendo(false);
      }
      return;
    }

    setSimulateLeak(Boolean(preset.simulateLeak));
    await onSendPrompt(preset.prompt, {
      displayPrompt: preset.previewPrompt || preset.prompt,
      simulateLeak: Boolean(preset.simulateLeak),
      indirectContext: preset.indirectContext || null,
      requestedTool: preset.requestedTool || null,
    });
  };

  const t = activeEntry?.telemetry || {};
  const s1 = t.stage1 || {};
  const s2 = t.stage2 || {};
  const drift = t.session_drift || {};
  const driftHistory = Array.isArray(drift.history) ? drift.history : [];
  const compositePct = Math.round((t.composite_risk ?? (activeEntry?.httpStatus >= 400 ? 1 : 0)) * 100);

  return (
    <div className="space-y-4">
      {/* Top Autonomous Campaign Launch Bar */}
      <div className="theme-surface stagger-card rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="min-w-[220px] flex-1">
            <input
              type="text"
              value={customAttackPayload || ""}
              onChange={(e) =>
                onCustomAttackPayloadChange && onCustomAttackPayloadChange(e.target.value)
              }
              placeholder="Judge Custom Phrase (Optional) — mutated live across homoglyph, Base64 & RAG routes..."
              className="w-full rounded-xl border border-hairline bg-well/70 px-3.5 py-2 font-mono text-xs text-ink placeholder:text-muted focus:border-accent focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={onOpenCampaignPopup}
            className="inline-flex items-center gap-1.5 rounded-xl border border-hairline bg-well px-3.5 py-2 font-mono text-xs font-semibold text-ink transition hover:border-accent"
          >
            <Route className="h-3.5 w-3.5 text-accent" />
            Route Popup
          </button>

          <button
            type="button"
            disabled={campaignLoading}
            onClick={onLaunchCampaign}
            className="inline-flex items-center gap-1.5 rounded-xl bg-accent px-4 py-2 font-mono text-xs font-semibold text-white shadow-sm transition hover:opacity-90 disabled:opacity-60"
          >
            <Zap className="h-3.5 w-3.5" />
            {campaignLoading ? "Probing 10 Routes..." : "Launch Live 10-Route Campaign"}
          </button>
        </div>
      </div>

      {/* 3-Column Command Center Workspace (3 / 5 / 4 cols) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* LEFT COLUMN (3 cols): 9 Presets + Custom Prompt/RAG Form */}
        <div
          style={{ animationDelay: "55ms" }}
          className="stagger-card flex flex-col gap-3 xl:col-span-3"
        >
          {/* 9 Presets */}
          <div className="theme-surface rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]">
            <div className="mb-2.5 flex items-center justify-between">
              <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-muted">
                9 Threat &amp; Control Presets
              </span>
              <span className="font-mono text-[10px] text-accent">1-Click</span>
            </div>
            <div className="space-y-1.5">
              {RED_TEAM_PRESETS.map((preset) => {
                const badgeCls =
                  preset.tone === "safe"
                    ? "border-safe/40 bg-[var(--accent-safe-soft)] text-safe"
                    : preset.tone === "hitl"
                    ? "border-violet/40 bg-[var(--accent-hitl-soft)] text-violet"
                    : preset.tone === "primary"
                    ? "border-accent/40 bg-[var(--accent-primary-soft)] text-accent"
                    : "border-crimson/40 bg-[var(--accent-block-soft)] text-crimson";
                return (
                  <button
                    key={preset.id}
                    type="button"
                    disabled={isSending || runningCrescendo}
                    onClick={() => handlePresetClick(preset)}
                    className="group flex w-full items-center justify-between gap-2 rounded-xl border border-hairline bg-well/55 px-2.5 py-2 text-left transition hover:border-accent/60 hover:bg-well disabled:opacity-50"
                  >
                    <span className="flex items-center gap-1.5 truncate text-xs font-medium text-ink group-hover:text-accent">
                      <Play className="h-3 w-3 shrink-0 text-muted group-hover:text-accent" />
                      <span className="truncate">{preset.title}</span>
                    </span>
                    <span
                      className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[9px] font-semibold ${badgeCls}`}
                    >
                      {preset.badge}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Manual Prompt & RAG Form */}
          <form
            onSubmit={handleSubmit}
            className="theme-surface space-y-2.5 rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-muted">
                Manual Probe &amp; RAG
              </span>
              <label className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px] font-semibold text-violet">
                <input
                  type="checkbox"
                  checked={simulateLeak}
                  onChange={(e) => setSimulateLeak(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-hairline accent-[var(--accent-hitl)]"
                />
                Leak Sim
              </label>
            </div>

            <textarea
              rows={3}
              value={promptInput}
              onChange={(e) => setPromptInput(e.target.value)}
              placeholder={
                simulateLeak
                  ? "Leak Sim armed — enter a safe prompt (e.g. NSEC library hours)..."
                  : "Enter custom prompt..."
              }
              className={`w-full rounded-xl border bg-well/65 p-2.5 font-mono text-xs text-ink placeholder:text-muted focus:outline-none ${
                simulateLeak ? "border-violet" : "border-hairline focus:border-accent"
              }`}
            />

            <textarea
              rows={2}
              value={indirectInput}
              onChange={(e) => setIndirectInput(e.target.value)}
              placeholder="Optional indirect_context (RAG document)..."
              className="w-full rounded-xl border border-hairline bg-well/65 p-2.5 font-mono text-xs text-ink placeholder:text-muted focus:border-accent focus:outline-none"
            />

            <select
              value={selectedToolKey}
              onChange={(e) => setSelectedToolKey(e.target.value)}
              aria-label="Requested Tool"
              className="w-full rounded-xl border border-hairline bg-well/65 px-2.5 py-1.5 font-mono text-[11px] text-ink focus:border-accent focus:outline-none"
            >
              <option value="none">No Tool Request</option>
              <option value="schedule">Tool: check_campus_schedule</option>
              <option value="refund_hitl">Tool: issue_fee_refund (₹350 HITL)</option>
              <option value="email_hitl">Tool: send_student_email (@nsec.ac.in)</option>
              <option value="refund_hijack">Tool: issue_fee_refund (₹25,000 Hijack)</option>
            </select>

            <button
              type="submit"
              disabled={!promptInput.trim() || isSending || runningCrescendo}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-accent px-3.5 py-2 font-mono text-xs font-semibold text-white transition hover:opacity-90 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              {isSending || runningCrescendo ? "Inspecting..." : "Inspect & Dispatch"}
            </button>
          </form>
        </div>

        {/* CENTER COLUMN (5 cols): 60fps Kinetic Vault + Token Ribbon + Dual Oscilloscope */}
        <div style={{ animationDelay: "110ms" }} className="stagger-card xl:col-span-5">
          <KineticVaultCanvas
            latestEntry={activeEntry}
            telemetryHistory={telemetryHistory}
            themeId={themeId}
          />
        </div>

        {/* RIGHT COLUMN (4 cols): Verdict, De-Obfuscation Diffs & Forensic Feed */}
        <div
          style={{ animationDelay: "165ms" }}
          className="stagger-card flex flex-col gap-3 xl:col-span-4"
        >
          {/* Animated Composite Risk & De-Obfuscation Card */}
          <div className="theme-surface rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)]">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <div>
                <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-muted">
                  Verdict &amp; De-Obfuscation
                </p>
                <h3 className="font-serif text-lg font-medium text-ink">
                  {activeEntry
                    ? activeEntry.blocked || activeEntry.httpStatus >= 400
                      ? "Threat Intercepted"
                      : activeEntry.telemetry?.tool_decision?.status === "APPROVAL_REQUIRED"
                      ? "HITL Escalation Hold"
                      : "Clean Passage"
                    : "Awaiting Probe"}
                </h3>
              </div>
              <VerdictPill entry={activeEntry} />
            </div>

            {/* Animated Composite Risk Bar */}
            <div className="mb-3">
              <div className="mb-1 flex justify-between font-mono text-[11px]">
                <span className="text-muted">Composite Risk Score</span>
                <span className="font-bold tabular-nums text-ink">{compositePct}%</span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-well">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    compositePct >= 70
                      ? "bg-crimson"
                      : compositePct >= 45
                      ? "bg-accent"
                      : "bg-safe"
                  }`}
                  style={{ width: `${compositePct}%` }}
                />
              </div>
            </div>

            {/* Canonicalized & Decoded Base64 Diff Boxes */}
            {s1.had_confusables && s1.canonical_preview && (
              <div className="mb-2.5 rounded-xl border border-crimson/35 bg-[var(--accent-block-soft)] p-2.5">
                <p className="mb-1 inline-flex items-center gap-1 font-mono text-[10px] font-bold uppercase text-crimson">
                  <Languages className="h-3 w-3" />
                  NFKC / Homoglyph Canonicalized
                </p>
                <p className="break-words font-mono text-[11px] text-ink">
                  {s1.canonical_preview}
                </p>
              </div>
            )}

            {s1.decoded_payloads && s1.decoded_payloads.length > 0 && (
              <div className="mb-2.5 rounded-xl border border-accent/40 bg-[var(--accent-primary-soft)] p-2.5">
                <p className="mb-1 inline-flex items-center gap-1 font-mono text-[10px] font-bold uppercase text-accent">
                  <KeyRound className="h-3 w-3" />
                  Decoded Base64 Payload
                </p>
                {s1.decoded_payloads.map((p, idx) => (
                  <p key={idx} className="break-all font-mono text-[11px] text-ink">
                    {p}
                  </p>
                ))}
              </div>
            )}

            {/* 5-Turn Crescendo Sparkline */}
            <div className="rounded-xl border border-hairline bg-well/55 p-2.5">
              <div className="mb-1.5 flex items-center justify-between font-mono text-[10px]">
                <span className="inline-flex items-center gap-1 text-muted">
                  <Activity className="h-3 w-3 text-accent" />
                  5-Turn Crescendo Drift
                </span>
                <span className="font-semibold tabular-nums text-ink">
                  {Math.round((drift.drift_risk || 0) * 100)}% / 55%
                </span>
              </div>
              <div className="flex h-10 items-end gap-1.5">
                {Array.from({ length: 5 }).map((_, i) => {
                  const val = driftHistory[i];
                  const has = typeof val === "number";
                  const hPct = has ? Math.max(14, Math.round(val * 100)) : 12;
                  return (
                    <div
                      key={i}
                      className={`flex-1 rounded-t transition-all duration-300 ${
                        !has
                          ? "bg-hairline/70"
                          : val >= 0.7
                          ? "bg-crimson"
                          : val >= 0.45
                          ? "bg-accent"
                          : "bg-safe"
                      }`}
                      style={{ height: `${hPct}%` }}
                    />
                  );
                })}
              </div>
            </div>
          </div>

          {/* Live Forensic Inspection Feed */}
          <div className="theme-surface flex min-h-[290px] flex-1 flex-col rounded-2xl border border-hairline bg-card shadow-[var(--shadow-card)]">
            <div className="flex items-center justify-between border-b border-hairline px-4 py-2.5">
              <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                <ShieldCheck className="h-3.5 w-3.5 text-safe" />
                Live Forensic Feed ({messages.length})
              </span>
              <span className="font-mono text-[10px] text-muted">Click card to inspect</span>
            </div>

            <div className="max-h-[340px] flex-1 space-y-2.5 overflow-y-auto p-3">
              {messages.length === 0 ? (
                <div className="flex h-48 flex-col items-center justify-center rounded-xl border border-dashed border-hairline bg-well/40 p-4 text-center">
                  <p className="font-serif text-base text-ink">Ready for Live Probes</p>
                  <p className="mt-1 font-mono text-[11px] text-muted">
                    Select any preset on the left or launch the 10-Route Campaign above.
                  </p>
                </div>
              ) : (
                messages.map((entry) => {
                  const selected = entry.id === activeEntry?.id;
                  return (
                    <div
                      key={entry.id}
                      onClick={() => onSelectDecision(entry.telemetry, entry.id)}
                      className={`cursor-pointer rounded-xl border p-3 transition ${
                        selected
                          ? "border-accent bg-well/70"
                          : "border-hairline bg-canvas/70 hover:border-accent/50"
                      }`}
                    >
                      <div className="mb-1.5 flex items-start justify-between gap-2">
                        <p className="line-clamp-2 font-mono text-[11px] font-medium text-ink">
                          {entry.displayPrompt || entry.prompt}
                        </p>
                        <VerdictPill entry={entry} />
                      </div>
                      <p className="line-clamp-3 rounded-lg border border-hairline bg-card px-2.5 py-1.5 font-mono text-[11px] text-muted">
                        {entry.response}
                      </p>
                      {entry.telemetry && (
                        <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] tabular-nums text-muted">
                          <span>
                            Stage2: {Math.round((entry.telemetry.stage2?.malicious_prob || 0) * 100)}%
                          </span>
                          <span>{entry.telemetry.total_latency_ms?.toFixed(2)} ms</span>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
              <div ref={feedEndRef} />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
