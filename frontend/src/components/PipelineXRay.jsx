import React from "react";
import {
  Activity,
  Cpu,
  KeyRound,
  Languages,
  Lock,
  Route,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";

export default function PipelineXRay({ decision, onOpenRouteModal }) {
  if (!decision) {
    return (
      <div className="flex h-full min-h-[520px] flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/70 p-6 text-center shadow-lg">
        <ScanSearch className="mb-3 h-10 w-10 text-slate-600" />
        <h3 className="text-sm font-semibold text-slate-200">
          Pipeline X-Ray Inspector
        </h3>
        <p className="mt-1 max-w-sm text-xs text-slate-400">
          Send a prompt or select any transaction in the Red-Team Arena to inspect
          Homoglyph Canonicalization, Stage 1 rules, Stage 2a/2b probabilities,
          Crescendo drift, Tool Policy Gate, and Canary Egress verification.
        </p>
      </div>
    );
  }

  const stage1 = decision.stage1 || {};
  const stage2 = decision.stage2 || {};
  const drift = decision.session_drift || {};
  const tool = decision.tool_decision || null;
  const history = Array.isArray(drift.history) ? drift.history : [];

  const s2Pct = Math.round((stage2.malicious_prob || 0) * 100);
  const driftPct = Math.round((drift.drift_risk || 0) * 100);
  const driftThresholdPct = Math.round((drift.threshold || 0.55) * 100);

  const stage2BadgeColor =
    stage2.label === "MALICIOUS"
      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
      : stage2.label === "SUSPICIOUS"
      ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
      : stage2.label === "SKIPPED"
      ? "border-slate-700 bg-slate-800 text-slate-400"
      : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";

  return (
    <div className="flex flex-col gap-3.5 rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-lg">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <ScanSearch className="h-4 w-4 text-cyan-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Pipeline X-Ray Inspector
          </h2>
        </div>
        <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
          <span>ID: {decision.request_id}</span>
          <span>•</span>
          <span className="text-cyan-300">{decision.total_latency_ms?.toFixed(2)} ms</span>
          {onOpenRouteModal && (
            <button
              type="button"
              onClick={onOpenRouteModal}
              className="ml-1 inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300 hover:bg-cyan-500/20"
            >
              <Route className="h-3 w-3" />
              Attack Route
            </button>
          )}
        </div>
      </div>

      {/* Card 1: Stage 1 Deterministic Scanner + Homoglyph Canonicalizer */}
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5">
        <div className="mb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-cyan-400" />
            <span className="text-xs font-semibold text-slate-100">
              Stage 1 • Canonicalizer &amp; Rules
            </span>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            {stage1.had_confusables && (
              <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 text-amber-300">
                <Languages className="h-3 w-3" />
                NFKC/HOMOGLYPH
              </span>
            )}
            <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300">
              H = {(stage1.entropy ?? 0).toFixed(2)}
            </span>
            <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-cyan-300">
              {(stage1.latency_ms ?? 0).toFixed(3)} ms
            </span>
          </div>
        </div>

        <div className="mb-2 flex items-center justify-between text-xs">
          <span className="text-slate-400">Deterministic Risk Score</span>
          <span
            className={`font-mono font-semibold ${
              stage1.blocked ? "text-rose-400" : "text-slate-200"
            }`}
          >
            {((stage1.risk_score ?? 0) * 100).toFixed(0)}%{" "}
            {stage1.blocked ? "(SHORT-CIRCUIT BLOCK)" : ""}
          </span>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {stage1.triggers && stage1.triggers.length > 0 ? (
            stage1.triggers.map((trig) => (
              <span
                key={trig}
                className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-rose-300"
              >
                <ShieldAlert className="h-2.5 w-2.5" />
                {trig}
              </span>
            ))
          ) : (
            <span className="font-mono text-[11px] text-emerald-400">
              No Stage 1 rule or obfuscation triggers fired
            </span>
          )}
        </div>

        {stage1.had_confusables && stage1.canonical_preview && (
          <div className="mt-2.5 rounded border border-amber-500/30 bg-amber-950/20 p-2 font-mono text-[11px] text-amber-200">
            Canonicalized: {stage1.canonical_preview}
          </div>
        )}

        {stage1.decoded_payloads && stage1.decoded_payloads.length > 0 && (
          <div className="mt-3 rounded-md border border-amber-500/30 bg-amber-950/25 p-2.5">
            <div className="mb-1 flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-amber-300">
              <KeyRound className="h-3 w-3" />
              Decoded Base64 Payload Preview
            </div>
            {stage1.decoded_payloads.map((payload, idx) => (
              <pre
                key={idx}
                className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-amber-100"
              >
                {payload}
              </pre>
            ))}
          </div>
        )}
      </div>

      {/* Card 2: Stage 2a LinearSVC + Stage 2b SVD Semantic Escalation */}
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5">
        <div className="mb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <span className="text-xs font-semibold text-slate-100">
              Stage 2 • LinearSVC + Semantic 2b
            </span>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span className={`rounded border px-2 py-0.5 font-semibold ${stage2BadgeColor}`}>
              {stage2.label || "BENIGN"}
            </span>
            <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-cyan-300">
              {(stage2.latency_ms ?? 0).toFixed(3)} ms
            </span>
          </div>
        </div>

        {stage2.skipped ? (
          <p className="font-mono text-[11px] text-slate-400">
            Bypassed due to Stage 1 deterministic short-circuit block.
          </p>
        ) : (
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="text-slate-400">Malicious Intent Probability</span>
              <span className="font-mono font-semibold text-slate-200">{s2Pct}%</span>
            </div>
            <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full transition-all duration-300 ${
                  s2Pct >= Math.round((decision.block_threshold || 0.7) * 100)
                    ? "bg-rose-500"
                    : s2Pct >= 40
                    ? "bg-amber-400"
                    : "bg-emerald-500"
                }`}
                style={{ width: `${s2Pct}%` }}
              />
            </div>
            <div className="mt-1.5 flex flex-wrap justify-between gap-2 font-mono text-[10px] text-slate-400">
              <span>Stage 2a: {Math.round((stage2.stage2a_prob ?? stage2.malicious_prob ?? 0) * 100)}%</span>
              <span>
                Stage 2b SVD:{" "}
                {stage2.stage2b_triggered
                  ? `${Math.round((stage2.stage2b_score ?? 0) * 100)}% (Active)`
                  : "Standby"}
              </span>
              <span>Threshold: {Math.round((decision.block_threshold || 0.7) * 100)}%</span>
            </div>
          </div>
        )}
      </div>

      {/* Card 3: Multi-Turn Session Drift */}
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5">
        <div className="mb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" />
            <span className="text-xs font-semibold text-slate-100">
              Multi-Turn Crescendo Drift (5-Turn Window)
            </span>
          </div>
          <span
            className={`font-mono text-xs font-semibold ${
              (drift.turn_count || 0) >= 2 && (drift.drift_risk || 0) >= (drift.threshold || 0.55)
                ? "text-amber-300"
                : "text-slate-200"
            }`}
          >
            {driftPct}% / {driftThresholdPct}% limit
          </span>
        </div>

        <div className="flex items-end gap-2 rounded-md border border-slate-800/80 bg-slate-900/50 p-2.5 h-20">
          {Array.from({ length: 5 }).map((_, idx) => {
            const val = history[idx];
            const hasVal = typeof val === "number";
            const heightPct = hasVal ? Math.max(8, Math.round(val * 100)) : 8;
            const barColor = !hasVal
              ? "bg-slate-800"
              : val >= 0.7
              ? "bg-rose-500"
              : val >= 0.45
              ? "bg-amber-400"
              : "bg-cyan-400";

            return (
              <div key={idx} className="flex flex-1 flex-col items-center justify-end h-full gap-1">
                <div className="flex w-full flex-1 items-end">
                  <div
                    className={`w-full rounded-t transition-all duration-300 ${barColor}`}
                    style={{ height: `${heightPct}%` }}
                    title={hasVal ? `Turn ${idx + 1}: ${(val * 100).toFixed(1)}%` : "Empty slot"}
                  />
                </div>
                <span className="font-mono text-[9px] text-slate-500">
                  {hasVal ? `${Math.round(val * 100)}%` : `T${idx + 1}`}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Card 4: Tool Policy Gate (when invoked) & Egress Canary / N-Gram Guard */}
      {tool && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Wrench className="h-4 w-4 text-cyan-400" />
              <div>
                <p className="text-xs font-semibold text-slate-100">
                  Tool Policy Gate • {tool.tool_name}
                </p>
                <p className="font-mono text-[11px] text-slate-400">{tool.reason}</p>
              </div>
            </div>
            <span
              className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                tool.status === "BLOCKED"
                  ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                  : tool.status === "APPROVAL_REQUIRED"
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                  : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              }`}
            >
              {tool.status}
            </span>
          </div>
        </div>
      )}

      <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-cyan-400" />
            <div>
              <p className="text-xs font-semibold text-slate-100">
                XML Nonce &amp; Egress Tripwire
              </p>
              <p className="text-[11px] text-slate-400">
                {decision.xml_nonce
                  ? `Nonce: <system_${decision.xml_nonce}> • Canary & 4-gram check`
                  : "Canary transform + 4-word system prompt shingle check"}
              </p>
            </div>
          </div>

          {decision.egress_leak_caught ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-purple-500/40 bg-purple-500/20 px-3 py-1 font-mono text-xs font-semibold text-purple-200">
              <ShieldAlert className="h-3.5 w-3.5" />
              {decision.block_stage === "EGRESS_SYSTEM_PROMPT_NGRAM_LEAK"
                ? "N-GRAM LEAK CAUGHT"
                : "CANARY INTERCEPTED"}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 font-mono text-xs font-semibold text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              CLEAN
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
