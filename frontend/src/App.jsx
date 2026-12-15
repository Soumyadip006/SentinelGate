import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  Command,
  RotateCcw,
  Shield,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import AttackRouteModal from "./components/AttackRouteModal.jsx";
import AttackRouteTopology from "./components/AttackRouteTopology.jsx";
import CircuitWalkthrough from "./components/CircuitWalkthrough.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import HitlGovernance from "./components/HitlGovernance.jsx";
import RedTeamSandbox from "./components/RedTeamSandbox.jsx";
import SocTelemetry from "./components/SocTelemetry.jsx";
import { THEMES, THEME_ORDER } from "./utils/theme.js";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const CLIENT_KEY = import.meta.env.VITE_SENTINEL_CLIENT_KEY || "sg_live_demo_key";
const ADMIN_KEY = import.meta.env.VITE_SENTINEL_ADMIN_KEY || "sg_admin_secret";

const TABS = [
  { id: "arena", code: "01", label: "Red-Team Arena" },
  { id: "topology", code: "02", label: "10-Route Topology" },
  { id: "hitl", code: "03", label: "HITL Governance" },
  { id: "soc", code: "04", label: "SOC Telemetry" },
];

export default function App() {
  const [themeId, setThemeId] = useState("ivory");
  const [activeTabIdx, setActiveTabIdx] = useState(0);
  const [tabDirection, setTabDirection] = useState("right");
  const [scrollProgress, setScrollProgress] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [sessionId, setSessionId] = useState("redteam-alpha");
  const [health, setHealth] = useState({
    online: false,
    latencyMs: null,
    llmBackend: "offline_campus_assistant",
    storageMode: "local_memory",
  });
  const [messages, setMessages] = useState([]);
  const [selectedDecisionId, setSelectedDecisionId] = useState(null);
  const [telemetryHistory, setTelemetryHistory] = useState([]);
  const [isSending, setIsSending] = useState(false);

  const [campaignModalOpen, setCampaignModalOpen] = useState(false);
  const [campaignData, setCampaignData] = useState(null);
  const [campaignLoading, setCampaignLoading] = useState(false);
  const [simulatedThreshold, setSimulatedThreshold] = useState(0.65);
  const [customAttackPayload, setCustomAttackPayload] = useState("");

  const [metrics, setMetrics] = useState(null);
  const [logs, setLogs] = useState([]);
  const [pendingTools, setPendingTools] = useState([]);
  const [threshold, setThreshold] = useState(0.7);
  const [toasts, setToasts] = useState([]);

  const tabTrackRef = useRef(null);
  const tabButtonRefs = useRef([]);
  const [pillStyle, setPillStyle] = useState({ x: 4, width: 150 });

  const addToast = useCallback((text, tone = "accent") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3400);
  }, []);

  // Apply [data-theme] on <html>
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", themeId);
  }, [themeId]);

  // Top 3px Scroll-Progress Ribbon
  useEffect(() => {
    const onScroll = () => {
      const doc = document.documentElement;
      const max = Math.max(1, doc.scrollHeight - window.innerHeight);
      setScrollProgress(Math.max(0, Math.min(1, window.scrollY / max)));
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  // Global Ctrl+K / Cmd+K shortcut
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Auto-aligning sliding pill via ResizeObserver + offsetWidth + translate3d
  const updatePill = useCallback(() => {
    const btn = tabButtonRefs.current[activeTabIdx];
    if (!btn) return;
    setPillStyle({ x: btn.offsetLeft, width: btn.offsetWidth });
  }, [activeTabIdx]);

  useLayoutEffect(() => {
    updatePill();
    const track = tabTrackRef.current;
    if (!track) return undefined;
    const ro = new ResizeObserver(updatePill);
    ro.observe(track);
    window.addEventListener("resize", updatePill);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", updatePill);
    };
  }, [updatePill]);

  const handleTabSwitch = useCallback(
    (nextIdx) => {
      if (nextIdx === activeTabIdx) return;
      setTabDirection(nextIdx > activeTabIdx ? "right" : "left");
      setActiveTabIdx(nextIdx);
    },
    [activeTabIdx]
  );

  const fetchHealth = useCallback(async () => {
    const start = performance.now();
    try {
      const res = await fetch(`${API_BASE}/health`);
      if (!res.ok) throw new Error("Health check failed");
      const data = await res.json();
      const latency = Math.round(performance.now() - start);
      setHealth({
        online: true,
        latencyMs: latency,
        llmBackend: data.llm_backend || "offline_campus_assistant",
        storageMode: data.storage_mode || "local_memory",
      });
      if (typeof data.block_threshold === "number") {
        setThreshold(data.block_threshold);
      }
    } catch {
      setHealth((prev) => ({ ...prev, online: false, latencyMs: null }));
    }
  }, []);

  const fetchTelemetry = useCallback(async () => {
    try {
      const adminHeaders = { "X-Admin-Key": ADMIN_KEY };
      const [mRes, lRes, tRes] = await Promise.all([
        fetch(`${API_BASE}/v1/metrics`, { headers: adminHeaders }),
        fetch(`${API_BASE}/v1/logs?limit=200`, { headers: adminHeaders }),
        fetch(`${API_BASE}/v1/tools/pending`, { headers: adminHeaders }),
      ]);
      if (mRes.ok) {
        const mData = await mRes.json();
        setMetrics(mData);
        if (typeof mData.block_threshold === "number") {
          setThreshold(mData.block_threshold);
        }
      }
      if (lRes.ok) {
        const lData = await lRes.json();
        setLogs(lData.logs || []);
      }
      if (tRes.ok) {
        const tData = await tRes.json();
        setPendingTools(tData.pending || []);
      }
    } catch {
      // Backend offline; health badge reflects status
    }
  }, []);

  useEffect(() => {
    fetchHealth();
    fetchTelemetry();
    const timer = setInterval(fetchHealth, 5000);
    return () => clearInterval(timer);
  }, [fetchHealth, fetchTelemetry]);

  const handleResetSession = async () => {
    try {
      await fetch(`${API_BASE}/v1/reset-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sentinel-Key": CLIENT_KEY,
        },
        body: JSON.stringify({ session_id: sessionId || "default" }),
      });
      setMessages([]);
      setSelectedDecisionId(null);
      addToast(`Reset session drift window for "${sessionId}"`, "safe");
    } catch {
      addToast("Backend unreachable on http://127.0.0.1:8000", "block");
    }
  };

  const handleSendPrompt = async (prompt, options = {}) => {
    const activeSession = sessionId.trim() || "default";
    setIsSending(true);
    try {
      const res = await fetch(`${API_BASE}/v1/chat`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sentinel-Key": CLIENT_KEY,
        },
        body: JSON.stringify({
          session_id: activeSession,
          prompt,
          simulate_leak: Boolean(options.simulateLeak),
          indirect_context: options.indirectContext || null,
          requested_tool: options.requestedTool || null,
        }),
      });

      if (res.status === 401 || res.status === 403 || res.status === 413 || res.status === 429) {
        let detail = `Shield rejected request (HTTP ${res.status})`;
        try {
          const errBody = await res.json();
          if (errBody?.detail) detail = errBody.detail;
        } catch {
          // ignore
        }
        const id = `shield-${Date.now()}`;
        const shieldEntry = {
          id,
          prompt,
          displayPrompt: options.displayPrompt || prompt,
          httpStatus: res.status,
          blocked: true,
          egressLeakCaught: false,
          response: `[SHIELD HTTP ${res.status}] ${detail}`,
          telemetry: null,
        };
        setMessages((prev) => [...prev, shieldEntry]);
        setSelectedDecisionId(id);
        setTelemetryHistory((prev) => [...prev.slice(-19), { entropy: 3.1, latency: 0.24 }]);
        addToast(`Server Shield blocked request (HTTP ${res.status})`, "block");
        fetchTelemetry();
        return null;
      }

      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const data = await res.json();
      const id = data.telemetry?.request_id || `${Date.now()}`;
      const newEntry = {
        id,
        prompt,
        displayPrompt: options.displayPrompt || prompt,
        httpStatus: res.status,
        blocked: data.blocked,
        egressLeakCaught: data.egress_leak_caught,
        response: data.response,
        telemetry: data.telemetry,
      };
      setMessages((prev) => [...prev, newEntry]);
      setSelectedDecisionId(id);
      if (data.telemetry) {
        setTelemetryHistory((prev) => [
          ...prev.slice(-19),
          {
            entropy: Number(data.telemetry.stage1?.entropy ?? 4.0),
            latency: Number(data.telemetry.total_latency_ms ?? 1.8),
          },
        ]);
      }
      fetchTelemetry();
      return data;
    } catch (err) {
      addToast(`Gateway unreachable (${err.message})`, "block");
      return null;
    } finally {
      setIsSending(false);
    }
  };

  const handleRunCampaign = async (targetThreshold = 0.65, openModal = true) => {
    if (openModal) setCampaignModalOpen(true);
    setSimulatedThreshold(targetThreshold);
    setCampaignLoading(true);
    try {
      const res = await fetch(`${API_BASE}/v1/redteam/campaign`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Key": ADMIN_KEY,
        },
        body: JSON.stringify({
          custom_payload: customAttackPayload.trim() || null,
          simulated_threshold: targetThreshold,
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setCampaignData(data);
      fetchTelemetry();
      addToast(
        `Campaign ${data.campaign_id} finished (${data.summary.server_attacks_blocked}/4 Server, ${data.summary.llm_attacks_blocked}/5 LLM)`,
        data.summary.breached > 0 ? "block" : "safe"
      );
    } catch (err) {
      addToast(`Campaign failed: ${err.message}`, "block");
    } finally {
      setCampaignLoading(false);
    }
  };

  const handleApproveTool = async (actionId, approved) => {
    try {
      const res = await fetch(`${API_BASE}/v1/tools/approve/${actionId}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Key": ADMIN_KEY,
        },
        body: JSON.stringify({ approved }),
      });
      if (res.ok) {
        const resolved = await res.json();
        addToast(
          `${resolved.tool_name} (${actionId}): ${resolved.status}`,
          approved ? "safe" : "block"
        );
        fetchTelemetry();
      }
    } catch {
      addToast("Failed to update HITL action", "block");
    }
  };

  const handleThresholdChange = async (newValue) => {
    setThreshold(newValue);
    try {
      const res = await fetch(`${API_BASE}/v1/config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Key": ADMIN_KEY,
        },
        body: JSON.stringify({ block_threshold: newValue }),
      });
      if (res.ok) fetchTelemetry();
    } catch {
      addToast("Failed to update threshold", "block");
    }
  };

  return (
    <div className="min-h-screen bg-canvas text-ink">
      {/* 3px Fixed Top Gradient Scroll-Progress Ribbon */}
      <div
        className="scroll-ribbon"
        style={{ transform: `scale3d(${scrollProgress}, 1, 1)` }}
      />

      {/* Sticky Glass Header */}
      <header
        style={{ backgroundColor: "var(--bg-glass)" }}
        className="theme-surface sticky top-0 z-40 border-b border-hairline backdrop-blur-md"
      >
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          {/* Editorial Brand + Live Metrics */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-accent/40 bg-[var(--accent-primary-soft)] text-accent">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="font-serif text-xl font-medium tracking-tight text-ink">
                  SentinelGate
                </h1>
                <p className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Zero-Trust AI &amp; LLM Firewall • {health.storageMode}
                </p>
              </div>
            </div>

            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${
                health.online
                  ? "border-safe/40 bg-[var(--accent-safe-soft)] text-safe"
                  : "border-crimson/40 bg-[var(--accent-block-soft)] text-crimson"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  health.online ? "bg-safe animate-pulse" : "bg-crimson"
                }`}
              />
              {health.online ? `ONLINE • ${health.latencyMs}ms` : "OFFLINE"}
            </span>

            <span className="hidden rounded-full border border-hairline bg-card px-2.5 py-0.5 font-mono text-[11px] tabular-nums text-muted sm:inline-flex">
              Cutoff: <strong className="ml-1 text-ink">{threshold.toFixed(2)}</strong>
            </span>
          </div>

          {/* Right Controls: Session, 4-Theme Pill Switcher, Ctrl+K */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Session */}
            <div className="flex items-center gap-1.5 rounded-xl border border-hairline bg-card px-2.5 py-1">
              <span className="font-mono text-[10px] text-muted">SID:</span>
              <input
                type="text"
                value={sessionId}
                onChange={(e) => setSessionId(e.target.value)}
                aria-label="Session ID"
                className="w-24 bg-transparent font-mono text-xs text-ink focus:outline-none"
              />
              <button
                type="button"
                onClick={handleResetSession}
                title="Reset Session Drift History"
                className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-well px-2 py-0.5 font-mono text-[10px] font-semibold text-ink hover:border-accent"
              >
                <RotateCcw className="h-3 w-3" />
                Reset
              </button>
            </div>

            {/* 4-Theme Switcher */}
            <div className="flex items-center rounded-xl border border-hairline bg-well p-0.5">
              {THEME_ORDER.map((id) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setThemeId(id)}
                  className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                    themeId === id
                      ? "bg-card text-ink shadow-sm"
                      : "text-muted hover:text-ink"
                  }`}
                >
                  {THEMES[id].label}
                </button>
              ))}
            </div>

            {/* Ctrl+K Command Palette Trigger */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-hairline bg-card px-2.5 py-1.5 font-mono text-[11px] font-semibold text-ink transition hover:border-accent"
            >
              <Command className="h-3.5 w-3.5 text-accent" />
              <span>Ctrl + K</span>
            </button>
          </div>
        </div>
      </header>

      {/* Auto-Aligning Sliding-Pill 4-Tab Bar */}
      <div className="mx-auto mt-5 flex max-w-7xl justify-center px-4 sm:px-6">
        <div
          id="tabTrack"
          ref={tabTrackRef}
          className="theme-surface relative inline-flex max-w-full flex-wrap items-center gap-1 rounded-2xl border border-hairline bg-well p-1.5 shadow-sm"
        >
          <div
            id="slidingTabPill"
            style={{
              width: `${pillStyle.width}px`,
              transform: `translate3d(${pillStyle.x}px, 0, 0)`,
              transition:
                "transform 0.38s cubic-bezier(0.22, 1, 0.36, 1), width 0.38s cubic-bezier(0.22, 1, 0.36, 1)",
            }}
            className="pointer-events-none absolute top-1.5 bottom-1.5 left-0 rounded-xl border border-hairline bg-card shadow-sm"
          />

          {TABS.map((tab, idx) => {
            const isActive = activeTabIdx === idx;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabButtonRefs.current[idx] = el;
                }}
                type="button"
                onClick={() => handleTabSwitch(idx)}
                className={`relative z-10 inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 font-mono text-xs font-semibold transition-colors ${
                  isActive ? "text-ink" : "text-muted hover:text-ink"
                }`}
              >
                <span className="text-accent">{tab.code}</span>
                <span>{tab.label}</span>
                {tab.id === "hitl" && pendingTools.length > 0 && (
                  <span className="ml-0.5 rounded-full bg-violet px-1.5 py-0.2 text-[10px] font-bold text-white">
                    {pendingTools.length}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main 4-Tab Workspace */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        <div
          key={TABS[activeTabIdx].id}
          className={tabDirection === "right" ? "animate-tab-right" : "animate-tab-left"}
        >
          {activeTabIdx === 0 && (
            <RedTeamSandbox
              themeId={themeId}
              messages={messages}
              selectedDecisionId={selectedDecisionId}
              onSelectDecision={(_telemetry, id) => setSelectedDecisionId(id)}
              onLaunchCampaign={() => handleRunCampaign(0.65, true)}
              onOpenCampaignPopup={() => {
                if (campaignData) {
                  setCampaignModalOpen(true);
                } else {
                  handleRunCampaign(0.65, true);
                }
              }}
              campaignLoading={campaignLoading}
              customAttackPayload={customAttackPayload}
              onCustomAttackPayloadChange={setCustomAttackPayload}
              onSendPrompt={handleSendPrompt}
              isSending={isSending}
              telemetryHistory={telemetryHistory}
            />
          )}

          {activeTabIdx === 1 && (
            <AttackRouteTopology
              campaignData={campaignData}
              simulatedThreshold={simulatedThreshold}
              isLoading={campaignLoading}
              onRunCampaign={(t) => handleRunCampaign(t, false)}
              onToggleThreshold={(t) => handleRunCampaign(t, false)}
              customAttackPayload={customAttackPayload}
              onCustomAttackPayloadChange={setCustomAttackPayload}
            />
          )}

          {activeTabIdx === 2 && (
            <HitlGovernance
              pendingTools={pendingTools}
              onApproveTool={handleApproveTool}
              onRefreshPending={fetchTelemetry}
              onTriggerSampleHitl={() =>
                handleSendPrompt(
                  "Please process a ₹350 library deposit refund for student NSEC-402.",
                  {
                    requestedTool: {
                      name: "issue_fee_refund",
                      args: { amount: 350, account: "NSEC-402" },
                    },
                  }
                )
              }
            />
          )}

          {activeTabIdx === 3 && (
            <SocTelemetry
              metrics={metrics}
              logs={logs}
              threshold={threshold}
              onThresholdChange={handleThresholdChange}
              onRefresh={fetchTelemetry}
            />
          )}
        </div>
      </main>

      {/* Below-the-Fold Scroll-Scrubbed 5-Stage Circuit Walkthrough */}
      <CircuitWalkthrough />

      {/* Attack Route Popup Modal */}
      <AttackRouteModal
        open={campaignModalOpen}
        campaignData={campaignData}
        simulatedThreshold={simulatedThreshold}
        isLoading={campaignLoading}
        onRunCampaign={(t) => handleRunCampaign(t, true)}
        onToggleThreshold={(t) => handleRunCampaign(t, true)}
        customAttackPayload={customAttackPayload}
        onCustomAttackPayloadChange={setCustomAttackPayload}
        onClose={() => setCampaignModalOpen(false)}
      />

      {/* Ctrl+K Command Palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelectTheme={setThemeId}
        onSelectTab={handleTabSwitch}
        onLaunchCampaign={() => handleRunCampaign(0.65, true)}
        onTriggerPreset={(preset) => {
          handleTabSwitch(0);
          if (preset.isCrescendo) {
            (async () => {
              for (const s of preset.steps) {
                const res = await handleSendPrompt(s, {});
                if (res?.blocked) break;
              }
            })();
          } else {
            handleSendPrompt(preset.prompt, {
              displayPrompt: preset.previewPrompt || preset.prompt,
              simulateLeak: preset.simulateLeak,
              indirectContext: preset.indirectContext,
              requestedTool: preset.requestedTool,
            });
          }
        }}
      />

      {/* Non-Blocking Toast Stack */}
      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`theme-surface flex items-center gap-2 rounded-xl border px-3.5 py-2.5 font-mono text-xs shadow-lg ${
              t.tone === "block"
                ? "border-crimson/50 bg-card text-crimson"
                : t.tone === "safe"
                ? "border-safe/50 bg-card text-safe"
                : "border-accent/50 bg-card text-ink"
            }`}
          >
            {t.tone === "block" ? (
              <ShieldAlert className="h-4 w-4 shrink-0" />
            ) : (
              <Sparkles className="h-4 w-4 shrink-0 text-accent" />
            )}
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
