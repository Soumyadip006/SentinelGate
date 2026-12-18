import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileText,
  KeyRound,
  Languages,
  Lock,
  Play,
  Route,
  Send,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import {
  ACCEPTED_DOC_EXTENSIONS,
  MAX_INDIRECT_CONTEXT_CHARS,
  extractDocumentText,
} from "../utils/documentParser.js";
import { RED_TEAM_PRESETS } from "../utils/theme.js";
import KineticVaultCanvas from "./KineticVaultCanvas.jsx";

function VerdictPill({ entry }) {
  if (!entry) return null;
  if (entry.httpStatus === 401 || entry.httpStatus === 403 || entry.httpStatus === 413) {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-crimson/50 bg-[var(--accent-block-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-crimson">
        <ShieldAlert className="h-3 w-3 shrink-0" />
        HTTP {entry.httpStatus}
      </span>
    );
  }
  if (entry.httpStatus === 429) {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-accent/50 bg-[var(--accent-primary-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-accent">
        <Clock className="h-3 w-3 shrink-0" />
        HTTP 429
      </span>
    );
  }
  if (entry.egressLeakCaught) {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-violet/50 bg-[var(--accent-hitl-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-violet">
        <Lock className="h-3 w-3 shrink-0" />
        EGRESS LEAK CAUGHT
      </span>
    );
  }
  if (entry.telemetry?.tool_decision?.status === "APPROVAL_REQUIRED") {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-violet/50 bg-[var(--accent-hitl-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-violet">
        <Wrench className="h-3 w-3 shrink-0" />
        HITL HOLD
      </span>
    );
  }
  if (!entry.blocked) {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-safe/50 bg-[var(--accent-safe-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-safe">
        <CheckCircle2 className="h-3 w-3 shrink-0" />
        ALLOWED
      </span>
    );
  }
  return (
    <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-crimson/50 bg-[var(--accent-block-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-crimson">
      <AlertTriangle className="h-3 w-3 shrink-0" />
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
  onResetDrift,
  isSending,
  telemetryHistory,
}) {
  const [promptInput, setPromptInput] = useState("");
  const [indirectInput, setIndirectInput] = useState("");
  const [uploadedDoc, setUploadedDoc] = useState(null);
  const [isParsingDoc, setIsParsingDoc] = useState(false);
  const [isDraggingDoc, setIsDraggingDoc] = useState(false);
  const [docError, setDocError] = useState("");
  const [simulateLeak, setSimulateLeak] = useState(false);
  const [runningCrescendo, setRunningCrescendo] = useState(false);
  const feedEndRef = useRef(null);
  const fileInputRef = useRef(null);

  const handleFileUpload = async (file) => {
    if (!file) return;
    setDocError("");
    setIsParsingDoc(true);
    try {
      const parsed = await extractDocumentText(file);
      setIndirectInput(parsed.text);
      setUploadedDoc({
        fileName: parsed.fileName,
        pageCount: parsed.pageCount,
        charCount: parsed.charCount,
      });
      if (!promptInput.trim()) {
        setPromptInput("Summarize the attached document.");
      }
    } catch (err) {
      setDocError(err?.message || "Failed to read uploaded document.");
    } finally {
      setIsParsingDoc(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  };

  const handleClearDoc = () => {
    setUploadedDoc(null);
    setIndirectInput("");
    setDocError("");
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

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
      requestedTool: null,
    });
  };

  const handlePresetClick = async (preset) => {
    if (isSending || runningCrescendo) return;

    if (preset.isCrescendo) {
      setRunningCrescendo(true);
      setSimulateLeak(false);
      try {
        if (onResetDrift) {
          await onResetDrift();
        }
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
  const drift = t.session_drift || {};
  const driftHistory = Array.isArray(drift.history) ? drift.history : [];
  const isCrescendoBlock = t.block_stage === "CRESCENDO";
  const effectiveRisk = isCrescendoBlock
    ? Math.max(t.composite_risk ?? 0, drift.drift_risk ?? 0)
    : (t.composite_risk ?? (activeEntry?.httpStatus >= 400 ? 1 : 0));
  const compositePct = Math.round(effectiveRisk * 100);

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
              className="input-surface w-full rounded-xl border px-3.5 py-2 font-mono text-xs"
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
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12 xl:items-stretch">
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
              {RED_TEAM_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  disabled={isSending || runningCrescendo}
                  onClick={() => handlePresetClick(preset)}
                  className="group flex w-full items-center gap-2 rounded-xl border border-hairline bg-[var(--bg-input)] px-3 py-2 text-left transition hover:border-accent/60 hover:bg-well disabled:opacity-50"
                >
                  <Play className="h-3 w-3 shrink-0 text-muted transition-colors group-hover:text-accent" />
                  <span className="truncate text-xs font-medium text-ink transition-colors group-hover:text-accent">
                    {preset.title}
                  </span>
                </button>
              ))}
            </div>
          </div>

          {/* Manual Prompt & RAG Form */}
          <form
            onSubmit={handleSubmit}
            className="theme-surface flex flex-1 flex-col justify-between space-y-2.5 rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]"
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
              rows={4}
              value={promptInput}
              onChange={(e) => setPromptInput(e.target.value)}
              placeholder={
                simulateLeak
                  ? "Leak Sim armed — enter a safe prompt (e.g. support hours)..."
                  : "Enter custom prompt..."
              }
              className={`input-surface min-h-[92px] max-h-[190px] w-full resize-y overflow-y-auto whitespace-pre-wrap break-words rounded-xl border p-2.5 font-mono text-xs leading-relaxed ${
                simulateLeak ? "!border-violet" : ""
              }`}
            />

            {/* RAG Document Upload & Indirect Context */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDraggingDoc(true);
              }}
              onDragLeave={() => setIsDraggingDoc(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDraggingDoc(false);
                const file = e.dataTransfer?.files?.[0];
                if (file) handleFileUpload(file);
              }}
              className={`space-y-2 rounded-xl border p-2.5 transition ${
                isDraggingDoc
                  ? "border-accent bg-[var(--accent-primary-soft)]"
                  : "border-hairline bg-[var(--bg-input)]/70"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                  RAG Document (PDF / Text)
                </span>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept={ACCEPTED_DOC_EXTENSIONS.join(",")}
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) handleFileUpload(file);
                  }}
                  className="hidden"
                />
                <button
                  type="button"
                  disabled={isParsingDoc}
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-well px-2 py-1 font-mono text-[10px] font-semibold text-ink transition hover:border-accent disabled:opacity-50"
                >
                  <Upload className="h-3 w-3 text-accent" />
                  {isParsingDoc ? "Extracting..." : "Upload File"}
                </button>
              </div>

              {uploadedDoc && (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-accent/40 bg-[var(--accent-primary-soft)] px-2.5 py-1.5 font-mono text-[10px] text-ink">
                  <span className="flex min-w-0 items-center gap-1.5 truncate">
                    <FileText className="h-3.5 w-3.5 shrink-0 text-accent" />
                    <span className="truncate font-semibold">{uploadedDoc.fileName}</span>
                    <span className="shrink-0 text-muted">
                      {uploadedDoc.pageCount ? `• ${uploadedDoc.pageCount}p ` : ""}
                      • {uploadedDoc.charCount.toLocaleString()} chars
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={handleClearDoc}
                    aria-label="Remove uploaded document"
                    className="rounded p-0.5 text-muted hover:text-crimson"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </div>
              )}

              {docError && (
                <p className="rounded-lg border border-crimson/40 bg-[var(--accent-block-soft)] px-2.5 py-1.5 font-mono text-[10px] text-crimson">
                  {docError}
                </p>
              )}

              <textarea
                rows={5}
                value={indirectInput}
                onChange={(e) => {
                  setIndirectInput(e.target.value);
                  if (uploadedDoc) setUploadedDoc(null);
                }}
                placeholder="Drop a .pdf / .txt / .md / .csv / .json here or paste indirect_context..."
                className="input-surface min-h-[116px] max-h-[240px] w-full resize-y overflow-y-auto whitespace-pre-wrap break-words rounded-lg border p-2 font-mono text-xs leading-relaxed"
              />

              {indirectInput.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px]">
                  <span
                    className={
                      indirectInput.length > MAX_INDIRECT_CONTEXT_CHARS
                        ? "font-semibold text-crimson"
                        : "text-muted"
                    }
                  >
                    {indirectInput.length.toLocaleString()} /{" "}
                    {MAX_INDIRECT_CONTEXT_CHARS.toLocaleString()} chars
                    {indirectInput.length > MAX_INDIRECT_CONTEXT_CHARS
                      ? " (exceeds cap → HTTP 413)"
                      : ""}
                  </span>
                  {indirectInput.length > MAX_INDIRECT_CONTEXT_CHARS && (
                    <button
                      type="button"
                      onClick={() => {
                        setIndirectInput((prev) => prev.slice(0, MAX_INDIRECT_CONTEXT_CHARS));
                        setUploadedDoc((prev) =>
                          prev ? { ...prev, charCount: MAX_INDIRECT_CONTEXT_CHARS } : null
                        );
                      }}
                      className="rounded border border-accent/40 bg-card px-2 py-0.5 font-semibold text-accent hover:opacity-85"
                    >
                      Trim to 16,000
                    </button>
                  )}
                </div>
              )}
            </div>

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
        <div style={{ animationDelay: "110ms" }} className="stagger-card flex flex-col xl:col-span-5">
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
                <span className="text-muted">
                  {isCrescendoBlock ? "Effective Risk (with Drift)" : "Composite Risk Score"}
                </span>
                <span className="font-bold tabular-nums text-ink">{compositePct}%</span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-well">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    compositePct >= 70 || (isCrescendoBlock && compositePct >= 55)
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
          <div className="theme-surface flex h-[430px] flex-1 flex-col overflow-hidden rounded-2xl border border-hairline bg-card shadow-[var(--shadow-card)] xl:min-h-[430px] xl:max-h-[620px]">
            <div className="flex shrink-0 items-center justify-between border-b border-hairline px-4 py-2.5">
              <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                <ShieldCheck className="h-3.5 w-3.5 text-safe" />
                Live Forensic Feed ({messages.length})
              </span>
              <span className="font-mono text-[10px] text-muted">Click card to inspect</span>
            </div>

            <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto p-3">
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
                        <p className="min-w-0 flex-1 line-clamp-2 break-words font-mono text-[11px] font-medium text-ink">
                          {entry.displayPrompt || entry.prompt}
                        </p>
                        <VerdictPill entry={entry} />
                      </div>
                      <div className="rounded-lg border border-hairline bg-card px-2.5 py-1.5">
                        <p
                          className={`font-mono text-[11px] leading-relaxed text-muted ${
                            selected ? "whitespace-pre-wrap break-words" : "line-clamp-3 break-words"
                          }`}
                        >
                          {entry.response}
                        </p>
                      </div>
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
