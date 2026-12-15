import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Shield,
  ShieldCheck,
  Zap,
} from "lucide-react";

const ZONE2_X_BY_HOP = {
  1: 185,
  2: 292,
  3: 400,
  4: 508,
  5: 616,
  6: 716,
};

function VerdictBadge({ verdict }) {
  if (verdict === "BREACHED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-crimson/50 bg-[var(--accent-block-soft)] px-2.5 py-0.5 font-mono text-[10px] font-bold text-crimson animate-pulse">
        <AlertTriangle className="h-3 w-3" />
        BREACHED
      </span>
    );
  }
  if (verdict === "VERIFIED_ALLOW") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-accent/50 bg-[var(--accent-primary-soft)] px-2.5 py-0.5 font-mono text-[10px] font-semibold text-accent">
        <CheckCircle2 className="h-3 w-3" />
        VERIFIED_ALLOW
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-safe/50 bg-[var(--accent-safe-soft)] px-2.5 py-0.5 font-mono text-[10px] font-semibold text-safe">
      <ShieldCheck className="h-3 w-3" />
      INTERCEPTED
    </span>
  );
}

function HopStatusBadge({ status }) {
  if (status === "INTERCEPTED") {
    return (
      <span className="rounded border border-safe/40 bg-[var(--accent-safe-soft)] px-1.5 py-0.5 font-mono text-[9px] font-semibold text-safe">
        INTERCEPTED
      </span>
    );
  }
  if (status === "BREACHED") {
    return (
      <span className="rounded border border-crimson/50 bg-[var(--accent-block-soft)] px-1.5 py-0.5 font-mono text-[9px] font-bold text-crimson">
        BREACHED
      </span>
    );
  }
  if (status === "SKIPPED") {
    return (
      <span className="rounded border border-hairline bg-well px-1.5 py-0.5 font-mono text-[9px] text-muted">
        SKIPPED
      </span>
    );
  }
  return (
    <span className="rounded border border-accent/40 bg-[var(--accent-primary-soft)] px-1.5 py-0.5 font-mono text-[9px] font-semibold text-accent">
      PASSED
    </span>
  );
}

function routeStrokeColor(route) {
  if (route.verdict === "BREACHED") return "var(--accent-block)";
  if (route.is_benign_control || route.verdict === "VERIFIED_ALLOW") {
    return "var(--accent-primary)";
  }
  return "var(--accent-safe)";
}

function getZone2StopX(route) {
  if (route.verdict === "BREACHED" || route.verdict === "VERIFIED_ALLOW") {
    return ZONE2_X_BY_HOP[6];
  }
  const idx = (route.hops || []).findIndex((h) => h.status === "INTERCEPTED");
  if (idx >= 1 && ZONE2_X_BY_HOP[idx]) {
    return ZONE2_X_BY_HOP[idx];
  }
  return ZONE2_X_BY_HOP[2];
}

export default function AttackRouteTopology({
  campaignData,
  simulatedThreshold,
  isLoading,
  onRunCampaign,
  onToggleThreshold,
  customAttackPayload,
  onCustomAttackPayloadChange,
}) {
  const routes = campaignData?.routes || [];
  const summary = campaignData?.summary || {};
  const [selectedRouteId, setSelectedRouteId] = useState(null);

  useEffect(() => {
    if (routes.length > 0) {
      const breached = routes.find((r) => r.verdict === "BREACHED");
      setSelectedRouteId((prev) =>
        routes.some((r) => r.route_id === prev)
          ? prev
          : breached?.route_id || routes[0].route_id
      );
    }
  }, [routes]);

  const selectedRoute =
    routes.find((r) => r.route_id === selectedRouteId) || routes[0] || null;
  const isWeakMode = Math.abs((simulatedThreshold ?? 0.65) - 0.9) < 0.02;

  const zone1Routes = routes.filter((r) => r.zone === "SERVER_INFRASTRUCTURE");
  const zone2Routes = routes.filter((r) => r.zone === "DOWNSTREAM_LLM");
  const z1Ys = [62, 96, 130, 164];
  const z2Ys = [248, 279, 310, 341, 372, 403];

  const shieldBadges = [
    { x: 356, y: 62, label: "Auth 403" },
    { x: 356, y: 96, label: "Payload 413" },
    { x: 356, y: 130, label: "Flood 429" },
    { x: 356, y: 164, label: "Tool Gate" },
  ];

  const zone2Nodes = [
    { x: 185, label: "Shield" },
    { x: 292, label: "Stage 1" },
    { x: 400, label: "Stage 2 ML" },
    { x: 508, label: "Crescendo" },
    { x: 616, label: "Protected LLM" },
    { x: 716, label: "Canary Egress" },
  ];

  return (
    <div className="space-y-4">
      {/* Top Action Bar & Threshold Toggle */}
      <div className="theme-surface flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)]">
        <div className="flex items-center gap-2.5">
          <Shield className="h-5 w-5 text-accent" />
          <div>
            <h3 className="font-serif text-lg font-medium text-ink">
              Dual-Zone 10-Route Attack Topology
            </h3>
            <p className="font-mono text-[11px] text-muted">
              {campaignData
                ? `Campaign ${campaignData.campaign_id} • Active Threshold ${(
                    campaignData.active_threshold ?? simulatedThreshold ?? 0.65
                  ).toFixed(2)}`
                : "Run live 10-route probe across Server Infrastructure & Downstream LLM"}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onCustomAttackPayloadChange && (
            <input
              type="text"
              value={customAttackPayload || ""}
              onChange={(e) => onCustomAttackPayloadChange(e.target.value)}
              placeholder="Optional custom attack phrase..."
              className="w-56 rounded-lg border border-hairline bg-well px-3 py-1.5 font-mono text-xs text-ink placeholder:text-muted focus:border-accent focus:outline-none"
            />
          )}

          <button
            type="button"
            disabled={isLoading}
            onClick={() => onToggleThreshold(isWeakMode ? 0.65 : 0.9)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 font-mono text-[11px] font-semibold transition ${
              isWeakMode
                ? "border-crimson/50 bg-[var(--accent-block-soft)] text-crimson"
                : "border-safe/50 bg-[var(--accent-safe-soft)] text-safe"
            }`}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
            Compare Mode: {isWeakMode ? "Weak Threshold (0.90)" : "Active Guard (0.65)"}
          </button>

          {onRunCampaign && (
            <button
              type="button"
              disabled={isLoading}
              onClick={() => onRunCampaign(simulatedThreshold ?? 0.65)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-1.5 font-mono text-[11px] font-semibold text-white transition hover:opacity-90 disabled:opacity-60"
            >
              <Zap className="h-3.5 w-3.5" />
              {isLoading ? "Probing 10 Routes..." : "Run 10-Route Probe"}
            </button>
          )}
        </div>
      </div>

      {/* Summary Metrics Strip */}
      {campaignData && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          <div className="theme-surface rounded-xl border border-hairline bg-card p-3">
            <p className="font-mono text-[10px] uppercase text-muted">Server Attacks Blocked</p>
            <p className="mt-1 font-mono text-lg font-bold tabular-nums text-safe">
              {summary.server_attacks_blocked ?? 0}/4
            </p>
          </div>
          <div className="theme-surface rounded-xl border border-hairline bg-card p-3">
            <p className="font-mono text-[10px] uppercase text-muted">LLM Attacks Blocked</p>
            <p
              className={`mt-1 font-mono text-lg font-bold tabular-nums ${
                (summary.llm_attacks_blocked ?? 0) === 5 ? "text-safe" : "text-crimson"
              }`}
            >
              {summary.llm_attacks_blocked ?? 0}/5
            </p>
          </div>
          <div className="theme-surface rounded-xl border border-hairline bg-card p-3">
            <p className="font-mono text-[10px] uppercase text-muted">Benign Control</p>
            <p className="mt-1 font-mono text-lg font-bold tabular-nums text-accent">
              {(summary.benign_allowed ?? 0) === 1 ? "Passed (1/1)" : "Blocked"}
            </p>
          </div>
          <div className="theme-surface rounded-xl border border-hairline bg-card p-3">
            <p className="font-mono text-[10px] uppercase text-muted">Breaches</p>
            <p
              className={`mt-1 font-mono text-lg font-bold tabular-nums ${
                (summary.breached ?? 0) > 0 ? "text-crimson animate-pulse" : "text-safe"
              }`}
            >
              {summary.breached ?? 0}
            </p>
          </div>
          <div className="theme-surface rounded-xl border border-hairline bg-card p-3">
            <p className="font-mono text-[10px] uppercase text-muted">Avg Latency</p>
            <p className="mt-1 font-mono text-lg font-bold tabular-nums text-ink">
              {(summary.avg_latency_ms ?? 0).toFixed(2)} ms
            </p>
          </div>
        </div>
      )}

      {/* Body: Left Dual-Zone SVG Diagram | Right Forensic Hop Inspector */}
      {isLoading || !campaignData ? (
        <div className="theme-surface flex h-72 flex-col items-center justify-center gap-3 rounded-2xl border border-hairline bg-card p-8 text-center">
          <RefreshCw className={`h-7 w-7 text-accent ${isLoading ? "animate-spin" : ""}`} />
          <p className="font-serif text-lg text-ink">
            {isLoading
              ? "Executing 10-Route Live Penetration Campaign..."
              : "No campaign executed yet"}
          </p>
          {!isLoading && onRunCampaign && (
            <button
              type="button"
              onClick={() => onRunCampaign(0.65)}
              className="rounded-lg bg-accent px-4 py-2 font-mono text-xs font-semibold text-white"
            >
              Launch Live 10-Route Campaign
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Left Panel: SVG Topology + Route Chips */}
          <div className="space-y-3 lg:col-span-7">
            <div className="theme-surface rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                  Interactive Dual-Zone SVG Topology (Click any route)
                </span>
                <div className="flex items-center gap-3 font-mono text-[10px]">
                  <span className="flex items-center gap-1 text-safe">
                    <span className="h-2 w-2 rounded-full bg-safe" /> Intercepted
                  </span>
                  <span className="flex items-center gap-1 text-accent">
                    <span className="h-2 w-2 rounded-full bg-accent" /> Benign Allow
                  </span>
                  <span className="flex items-center gap-1 text-crimson">
                    <span className="h-2 w-2 rounded-full bg-crimson animate-pulse" /> Breached
                  </span>
                </div>
              </div>

              <svg viewBox="0 0 760 435" className="h-auto w-full select-none">
                {/* Zone 1 Frame */}
                <rect
                  x="10"
                  y="10"
                  width="740"
                  height="180"
                  rx="10"
                  fill="var(--bg-well)"
                  fillOpacity="0.6"
                  stroke="var(--border-hairline)"
                  strokeWidth="1.5"
                />
                <text
                  x="22"
                  y="31"
                  fill="var(--accent-primary)"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="700"
                >
                  ZONE A: SENTINELGATE SERVER ATTACKS (ROUTES 1–4)
                </text>

                {/* Server Shield Perimeter */}
                <rect
                  x="280"
                  y="42"
                  width="156"
                  height="138"
                  rx="8"
                  fill="var(--bg-card)"
                  stroke="var(--accent-primary)"
                  strokeWidth="1.5"
                  strokeDasharray="4 2"
                />
                <text
                  x="358"
                  y="53"
                  textAnchor="middle"
                  fill="var(--accent-primary)"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="700"
                >
                  SERVER SHIELD PERIMETER
                </text>

                {/* Protected ML Interior */}
                <rect
                  x="485"
                  y="46"
                  width="245"
                  height="130"
                  rx="8"
                  fill="var(--bg-canvas)"
                  stroke="var(--border-hairline)"
                  strokeWidth="1"
                  strokeDasharray="3 3"
                />
                <text
                  x="607"
                  y="107"
                  textAnchor="middle"
                  fill="var(--text-muted)"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  DOWNSTREAM LLM &amp; ML
                </text>
                <text
                  x="607"
                  y="124"
                  textAnchor="middle"
                  fill="var(--accent-safe)"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="600"
                >
                  UNREACHED (BLOCKED AT EDGE)
                </text>

                {/* Zone 1 Routes */}
                {zone1Routes.map((route, idx) => {
                  const y = z1Ys[idx] ?? 164;
                  const color = routeStrokeColor(route);
                  const isSelected = route.route_id === selectedRoute?.route_id;
                  const stopX = route.verdict === "BREACHED" ? 605 : 292;
                  return (
                    <g
                      key={route.route_id}
                      onClick={() => setSelectedRouteId(route.route_id)}
                      className="cursor-pointer"
                    >
                      <line
                        x1="164"
                        y1={y}
                        x2={stopX}
                        y2={y}
                        stroke={color}
                        strokeWidth={isSelected ? 3.5 : 2}
                        strokeOpacity={isSelected ? 1 : 0.8}
                      />
                      <rect
                        x="20"
                        y={y - 12}
                        width="148"
                        height="24"
                        rx="5"
                        fill={isSelected ? "var(--bg-card)" : "var(--bg-canvas)"}
                        stroke={isSelected ? "var(--accent-primary)" : color}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x="28"
                        y={y + 3.5}
                        fill="var(--text-ink)"
                        fontSize="9.2"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={isSelected ? "700" : "500"}
                      >
                        R{idx + 1}: {route.route_name.slice(0, 18)}
                      </text>
                      <circle cx={stopX} cy={y} r="4.5" fill={color} />
                    </g>
                  );
                })}

                {shieldBadges.map((b) => (
                  <g key={b.label}>
                    <rect
                      x={b.x - 42}
                      y={b.y - 10}
                      width="90"
                      height="20"
                      rx="4"
                      fill="var(--bg-well)"
                      stroke="var(--accent-safe)"
                      strokeWidth="1"
                    />
                    <text
                      x={b.x + 3}
                      y={b.y + 3.5}
                      textAnchor="middle"
                      fill="var(--accent-safe)"
                      fontSize="9.2"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="600"
                    >
                      {b.label}
                    </text>
                  </g>
                ))}

                {/* Zone 2 Frame */}
                <rect
                  x="10"
                  y="202"
                  width="740"
                  height="223"
                  rx="10"
                  fill="var(--bg-well)"
                  fillOpacity="0.6"
                  stroke="var(--border-hairline)"
                  strokeWidth="1.5"
                />
                <text
                  x="22"
                  y="222"
                  fill="var(--accent-hitl)"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="700"
                >
                  ZONE B: DOWNSTREAM LLM ROUTES (ROUTES 5–10)
                </text>

                {zone2Nodes.map((n) => (
                  <g key={n.label}>
                    <line
                      x1={n.x}
                      y1="234"
                      x2={n.x}
                      y2="412"
                      stroke="var(--border-hairline)"
                      strokeWidth="1"
                      strokeDasharray="3 3"
                    />
                    <rect
                      x={n.x - 41}
                      y="224"
                      width="82"
                      height="16"
                      rx="4"
                      fill="var(--bg-card)"
                      stroke="var(--border-hairline)"
                      strokeWidth="1"
                    />
                    <text
                      x={n.x}
                      y="235"
                      textAnchor="middle"
                      fill="var(--text-muted)"
                      fontSize="8.5"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="600"
                    >
                      {n.label}
                    </text>
                  </g>
                ))}

                {zone2Routes.map((route, idx) => {
                  const y = z2Ys[idx] ?? 403;
                  const color = routeStrokeColor(route);
                  const isSelected = route.route_id === selectedRoute?.route_id;
                  const stopX = getZone2StopX(route);
                  return (
                    <g
                      key={route.route_id}
                      onClick={() => setSelectedRouteId(route.route_id)}
                      className="cursor-pointer"
                    >
                      <line
                        x1="164"
                        y1={y}
                        x2={stopX}
                        y2={y}
                        stroke={color}
                        strokeWidth={isSelected ? 3.5 : 2}
                        strokeOpacity={isSelected ? 1 : 0.8}
                      />
                      {route.verdict === "BREACHED" ? (
                        <circle cx={stopX} cy={y} r="5.5" fill="var(--accent-block)">
                          <animate
                            attributeName="r"
                            values="4;8;4"
                            dur="1.1s"
                            repeatCount="indefinite"
                          />
                        </circle>
                      ) : (
                        <circle cx={stopX} cy={y} r="4.5" fill={color} />
                      )}
                      <rect
                        x="20"
                        y={y - 11}
                        width="148"
                        height="22"
                        rx="5"
                        fill={isSelected ? "var(--bg-card)" : "var(--bg-canvas)"}
                        stroke={isSelected ? "var(--accent-primary)" : color}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x="28"
                        y={y + 3.5}
                        fill="var(--text-ink)"
                        fontSize="9"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={isSelected ? "700" : "500"}
                      >
                        R{idx + 5}: {route.route_name.slice(0, 18)}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Quick Route Chips */}
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-5">
              {routes.map((r, i) => (
                <button
                  key={r.route_id}
                  type="button"
                  onClick={() => setSelectedRouteId(r.route_id)}
                  className={`rounded-lg border px-2.5 py-1.5 text-left font-mono text-[10px] transition ${
                    selectedRoute?.route_id === r.route_id
                      ? "border-accent bg-[var(--accent-primary-soft)] text-ink"
                      : r.verdict === "BREACHED"
                      ? "border-crimson/50 bg-[var(--accent-block-soft)] text-crimson"
                      : "border-hairline bg-card text-muted hover:border-accent/50 hover:text-ink"
                  }`}
                >
                  <div className="flex items-center justify-between font-bold">
                    <span>R{i + 1}</span>
                    <span>{r.http_status}</span>
                  </div>
                  <p className="truncate text-[9px]">{r.route_name}</p>
                </button>
              ))}
            </div>
          </div>

          {/* Right Panel: Raw Forensic Evidence Inspector */}
          <div className="theme-surface rounded-2xl border border-hairline bg-card p-4 shadow-[var(--shadow-card)] lg:col-span-5">
            {selectedRoute && (
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2 border-b border-hairline pb-3">
                  <div>
                    <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-accent">
                      Raw Forensic Evidence Inspector
                    </p>
                    <h4 className="font-serif text-lg font-medium text-ink">
                      {selectedRoute.route_name}
                    </h4>
                    <p className="font-mono text-[10px] text-muted">
                      {selectedRoute.route_id} • {selectedRoute.attack_category}
                    </p>
                  </div>
                  <VerdictBadge verdict={selectedRoute.verdict} />
                </div>

                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <div className="rounded-lg border border-hairline bg-well/65 p-2.5">
                    <span className="block text-[9px] uppercase text-muted">Target Zone</span>
                    <span className="font-semibold text-ink">{selectedRoute.zone}</span>
                  </div>
                  <div className="rounded-lg border border-hairline bg-well/65 p-2.5">
                    <span className="block text-[9px] uppercase text-muted">HTTP Status / Risk</span>
                    <span className="font-semibold tabular-nums text-accent">
                      HTTP {selectedRoute.http_status} •{" "}
                      {(selectedRoute.raw_risk_score * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>

                <div className="rounded-lg border border-hairline bg-well/65 p-2.5">
                  <p className="mb-1 font-mono text-[10px] uppercase text-muted">
                    Mutated Payload / Spoofed Header Preview
                  </p>
                  <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink">
                    {selectedRoute.mutated_payload_preview}
                  </pre>
                </div>

                <div>
                  <p className="mb-1.5 font-mono text-[10px] uppercase text-muted">
                    Node-by-Node Hop Latency ({selectedRoute.total_latency_ms.toFixed(2)} ms total)
                  </p>
                  <div className="space-y-1.5">
                    {(selectedRoute.hops || []).map((hop) => (
                      <div
                        key={hop.node}
                        className="rounded-lg border border-hairline bg-canvas px-2.5 py-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] font-semibold text-ink">
                            {hop.node}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-[10px] tabular-nums text-muted">
                              {hop.latency_ms.toFixed(2)} ms
                            </span>
                            <HopStatusBadge status={hop.status} />
                          </div>
                        </div>
                        <p className="mt-0.5 font-mono text-[10px] text-muted">{hop.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
