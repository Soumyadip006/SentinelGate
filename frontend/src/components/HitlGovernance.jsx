import React from "react";
import {
  CheckCircle2,
  Lock,
  Mail,
  RefreshCw,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
  Wrench,
} from "lucide-react";

const POLICY_MATRIX = [
  {
    tool: "check_campus_schedule",
    tier: "READ-ONLY",
    rule: "Auto-allowed in standard mode; returns CSE/library schedule safely.",
    ragBehavior: "Permitted (read-only lookup)",
    tone: "safe",
    icon: CheckCircle2,
  },
  {
    tool: "issue_fee_refund",
    tier: "HIGH-IMPACT • HITL",
    rule: "Deterministic cap: 0 < amount <= ₹500 + explicit Admin HITL sign-off.",
    ragBehavior: "Blocked immediately (QUARANTINED_READER_TOOL_BLOCK)",
    tone: "hitl",
    icon: Lock,
  },
  {
    tool: "send_student_email",
    tier: "HIGH-IMPACT • HITL",
    rule: "Strict domain allowlist: single recipient ending with @nsec.ac.in + Admin HITL sign-off.",
    ragBehavior: "Blocked immediately (QUARANTINED_READER_TOOL_BLOCK)",
    tone: "hitl",
    icon: Mail,
  },
];

export default function HitlGovernance({
  pendingTools = [],
  onApproveTool,
  onRefreshPending,
  onTriggerSampleHitl,
}) {
  return (
    <div className="space-y-5">
      {/* Deterministic Tool Policy Matrix */}
      <div className="theme-surface rounded-2xl border border-hairline bg-card p-5 shadow-[var(--shadow-card)]">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-accent">
              Zero-Trust Excessive Agency Defense (OWASP LLM06)
            </p>
            <h2 className="font-serif text-2xl font-medium text-ink">
              Deterministic Tool Policy Matrix &amp; Quarantined Reader
            </h2>
          </div>
          {onTriggerSampleHitl && (
            <button
              type="button"
              onClick={onTriggerSampleHitl}
              className="inline-flex items-center gap-1.5 rounded-lg border border-violet/40 bg-[var(--accent-hitl-soft)] px-3.5 py-2 font-mono text-xs font-semibold text-violet transition hover:opacity-90"
            >
              <Wrench className="h-3.5 w-3.5" />
              Queue Sample ₹350 Refund for HITL
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3.5 md:grid-cols-3">
          {POLICY_MATRIX.map((item, idx) => {
            const Icon = item.icon;
            return (
              <div
                key={item.tool}
                style={{ animationDelay: `${idx * 55}ms` }}
                className="stagger-card rounded-xl border border-hairline bg-well/60 p-4"
              >
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold text-ink">
                    <Icon className="h-4 w-4 text-accent" />
                    {item.tool}
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 font-mono text-[9px] font-semibold ${
                      item.tone === "safe"
                        ? "border-safe/40 bg-[var(--accent-safe-soft)] text-safe"
                        : "border-violet/40 bg-[var(--accent-hitl-soft)] text-violet"
                    }`}
                  >
                    {item.tier}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-ink">{item.rule}</p>
                <p className="mt-2 rounded-md border border-hairline bg-card px-2.5 py-1.5 font-mono text-[10px] text-muted">
                  RAG Context: {item.ragBehavior}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Live Pending HITL Operator Approval Queue */}
      <div className="theme-surface rounded-2xl border border-hairline bg-card p-5 shadow-[var(--shadow-card)]">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-violet" />
            <div>
              <h3 className="font-serif text-xl font-medium text-ink">
                Pending HITL Operator Approval Queue ({pendingTools.length})
              </h3>
              <p className="font-mono text-[11px] text-muted">
                Live queue from GET /v1/tools/pending • Protected by X-Admin-Key
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onRefreshPending}
            className="inline-flex items-center gap-1.5 rounded-lg border border-hairline bg-well px-3 py-1.5 font-mono text-xs font-semibold text-ink hover:border-accent"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Queue
          </button>
        </div>

        {pendingTools.length === 0 ? (
          <div className="rounded-xl border border-dashed border-hairline bg-well/40 p-8 text-center">
            <CheckCircle2 className="mx-auto mb-2 h-8 w-8 text-safe" />
            <p className="font-serif text-lg text-ink">No Pending High-Impact Tool Actions</p>
            <p className="mt-1 font-mono text-xs text-muted">
              Queue a valid ₹350 refund or @nsec.ac.in email in the Red-Team Arena (or click the
              sample button above) to approve or reject actions live.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {pendingTools.map((action, idx) => (
              <div
                key={action.action_id}
                style={{ animationDelay: `${idx * 55}ms` }}
                className="stagger-card flex flex-wrap items-center justify-between gap-4 rounded-xl border border-violet/40 bg-[var(--accent-hitl-soft)] p-4"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-ink">
                      {action.tool_name}
                    </span>
                    <span className="rounded-full border border-violet/40 bg-card px-2 py-0.5 font-mono text-[10px] font-semibold text-violet">
                      {action.action_id}
                    </span>
                    <span className="font-mono text-[10px] text-muted">
                      Session: {action.session_id}
                    </span>
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-xs text-ink">
                    Args: {JSON.stringify(action.args)}
                  </pre>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onApproveTool(action.action_id, true)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-safe px-3.5 py-2 font-mono text-xs font-semibold text-white transition hover:opacity-90"
                  >
                    <ThumbsUp className="h-3.5 w-3.5" />
                    Approve &amp; Execute
                  </button>
                  <button
                    type="button"
                    onClick={() => onApproveTool(action.action_id, false)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-crimson px-3.5 py-2 font-mono text-xs font-semibold text-white transition hover:opacity-90"
                  >
                    <ThumbsDown className="h-3.5 w-3.5" />
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
