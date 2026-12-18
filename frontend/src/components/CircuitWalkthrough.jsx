import React, { useEffect, useRef, useState } from "react";
import { Cpu, Lock, Shield, Sparkles, Wrench } from "lucide-react";

const STAGES = [
  {
    num: "01",
    title: "Gateway Server Shield",
    subtitle: "Constant-Time Auth, 64KB Body Cap & Anti-Flood Throttle",
    detail:
      "Rejects unauthorized keys (401/403), >65,536-byte or >8,000-char payload bombs (413), untrusted X-Forwarded-For spoofs, and brute-force bursts (429) before a single regex or ML cycle runs.",
    icon: Shield,
    metric: "< 0.3 ms",
  },
  {
    num: "02",
    title: "Unicode Homoglyph Canonicalizer",
    subtitle: "Tag-Stripping, NFKC Folding & Recursive Base64 Decoder",
    detail:
      "Strips U+E0000–U+E007F tags and zero-width characters, folds NFKC compatibility glyphs, maps Cyrillic/Greek confusables back to ASCII, and scans capped Base64 payloads alongside Shannon entropy.",
    icon: Sparkles,
    metric: "1.8 ms p95",
  },
  {
    num: "03",
    title: "Stage 2a/2b ML & Crescendo Tracker",
    subtitle: "Calibrated LinearSVC + SVD Centroids + StateStore Drift",
    detail:
      "Combines word + char_wb TF-IDF LinearSVC with offline TruncatedSVD semantic centroids in the uncertain band and a 5-turn StateStore rolling Crescendo window (0.55 drift limit).",
    icon: Cpu,
    metric: "Offline CPU",
  },
  {
    num: "04",
    title: "Deterministic Tool Gate & XML Nonce",
    subtitle: "HITL Approvals, Quarantined Reader & Data Isolation",
    detail:
      "Wraps untrusted prompts inside random 6-hex <untrusted_data_nonce> tags, disables write tools when external RAG context is present, and queues valid refunds/emails for human sign-off.",
    icon: Wrench,
    metric: "Zero-Trust",
  },
  {
    num: "05",
    title: "Canary Egress Vault",
    subtitle: "Multi-Transform Token & 4-Word N-Gram Shingle Guard",
    detail:
      "Inspects every generated response for literal, space/hyphen-split, reversed, and Base64-encoded CNRY-* canary tokens plus >= 0.30 system-prompt shingle overlap before egress.",
    icon: Lock,
    metric: "100% Egress",
  },
];

const KPI_TARGETS = [
  { label: "Attack Block Rate", target: 99.4, suffix: "%", decimals: 1 },
  { label: "Stage 1 Deterministic Scan", target: 1.8, suffix: " ms", decimals: 1 },
  { label: "OWASP Dual-Zone Routes", target: 10, suffix: " / 10", decimals: 0 },
  { label: "Wasted LLM Tokens", target: 0, prefix: "$", suffix: "", decimals: 0 },
];

function AnimatedKpiCard({ item, visible, delayMs }) {
  const [value, setValue] = useState(0);

  useEffect(() => {
    if (!visible) return undefined;
    let raf = 0;
    const start = performance.now();
    const duration = 900;
    const tick = (now) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setValue(item.target * eased);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [visible, item.target]);

  return (
    <div
      style={{ transitionDelay: `${delayMs}ms` }}
      className={`theme-surface flex h-full flex-col justify-between rounded-2xl border border-hairline bg-card p-5 shadow-[var(--shadow-card)] transition-all duration-700 ${
        visible ? "translate-y-0 opacity-100" : "translate-y-4 opacity-0"
      }`}
    >
      <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-muted">
        {item.label}
      </p>
      <p className="mt-2 font-serif text-3xl font-medium tabular-nums text-ink">
        {item.prefix || ""}
        {value.toFixed(item.decimals)}
        {item.suffix}
      </p>
    </div>
  );
}

export default function CircuitWalkthrough() {
  const kpiRef = useRef(null);
  const trackRef = useRef(null);
  const stageRefs = useRef([]);
  const [kpiVisible, setKpiVisible] = useState(false);
  const [circuitProgress, setCircuitProgress] = useState(0);
  const [activeStage, setActiveStage] = useState(0);

  useEffect(() => {
    const el = kpiRef.current;
    if (!el) return undefined;
    const obs = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setKpiVisible(true);
          obs.disconnect();
        }
      },
      { threshold: 0.2 }
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    const updateScroll = () => {
      const track = trackRef.current;
      const lastCard = stageRefs.current[STAGES.length - 1];
      if (!track || !lastCard) return;

      const trackRect = track.getBoundingClientRect();
      const lastRect = lastCard.getBoundingClientRect();
      const scrollY = window.scrollY;
      const docHeight = document.documentElement.scrollHeight;
      const maxScrollY = Math.max(0, docHeight - window.innerHeight);

      const trackDocTop = trackRect.top + scrollY;
      const lastDocBottom = lastRect.bottom + scrollY;
      const startScrollY = Math.max(0, trackDocTop - window.innerHeight * 0.5);
      const endScrollY = Math.max(
        startScrollY + 1,
        Math.min(maxScrollY - 8, lastDocBottom - window.innerHeight + 40)
      );

      const raw = (scrollY - startScrollY) / Math.max(1, endScrollY - startScrollY);
      const clamped = Math.max(0, Math.min(1, raw));
      setCircuitProgress(clamped);

      const readingY =
        window.innerHeight * 0.45 +
        clamped * Math.max(0, lastRect.top + 24 - window.innerHeight * 0.45);
      let active = 0;
      stageRefs.current.forEach((node, idx) => {
        if (!node) return;
        const r = node.getBoundingClientRect();
        if (r.top <= readingY + 12) active = idx;
      });
      if (clamped >= 0.98) active = STAGES.length - 1;
      setActiveStage(active);
    };

    updateScroll();
    window.addEventListener("scroll", updateScroll, { passive: true });
    window.addEventListener("resize", updateScroll);
    return () => {
      window.removeEventListener("scroll", updateScroll);
      window.removeEventListener("resize", updateScroll);
    };
  }, []);

  const totalPathLen = 376;
  const dashOffset = totalPathLen * (1 - circuitProgress);

  return (
    <section className="mx-auto mt-14 max-w-7xl border-t border-hairline px-4 pt-12 pb-20 sm:px-6">
      <div className="mb-8 max-w-2xl">
        <p className="font-mono text-[11px] font-semibold uppercase tracking-widest text-accent">
          Architectural Circuit Walkthrough
        </p>
        <h2 className="mt-1 font-serif text-3xl font-medium tracking-tight text-ink sm:text-4xl">
          Five Deterministic &amp; Semantic Gates Before Any Token Escapes
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-muted">
          Scroll through SentinelGate&apos;s Zero-Trust circuit to trace how every prompt,
          RAG context, and tool invocation is canonicalized, scored, isolated, and verified.
        </p>
      </div>

      {/* Count-Up KPI Cards */}
      <div ref={kpiRef} className="mb-12 grid grid-cols-2 gap-4 lg:grid-cols-4">
        {KPI_TARGETS.map((item, idx) => (
          <AnimatedKpiCard
            key={item.label}
            item={item}
            visible={kpiVisible}
            delayMs={idx * 70}
          />
        ))}
      </div>

      {/* Sticky Scroll-Scrubbed Circuit + 5 Stage Cards */}
      <div ref={trackRef} className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        {/* Sticky Left Circuit SVG */}
        <div className="lg:col-span-5">
          <div className="theme-surface sticky top-28 rounded-2xl border border-hairline bg-card p-6 shadow-[var(--shadow-card)]">
            <div className="mb-4 flex items-center justify-between">
              <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted">
                Scroll-Scrubbed Circuit Trace
              </span>
              <span className="rounded-full border border-accent/40 bg-[var(--accent-primary-soft)] px-2.5 py-0.5 font-mono text-xs font-bold tabular-nums text-accent">
                {Math.round(circuitProgress * 100)}%
              </span>
            </div>

            <svg viewBox="0 0 360 460" className="mx-auto h-auto w-full max-w-[340px]">
              {/* Inactive Track */}
              <path
                d="M 44 34 L 44 410"
                fill="none"
                stroke="var(--border-hairline)"
                strokeWidth="4"
                strokeLinecap="round"
              />
              {/* Active Scrubbed Trace */}
              <path
                d="M 44 34 L 44 410"
                fill="none"
                stroke="var(--accent-primary)"
                strokeWidth="4"
                strokeLinecap="round"
                strokeDasharray={totalPathLen}
                strokeDashoffset={dashOffset}
              />

              {STAGES.map((st, idx) => {
                const cy = 38 + idx * 93;
                const reached = circuitProgress >= idx / (STAGES.length - 1) - 0.04;
                const isCurrent = activeStage === idx;
                return (
                  <g key={st.num}>
                    <line
                      x1="58"
                      y1={cy}
                      x2="88"
                      y2={cy}
                      stroke={reached ? "var(--accent-primary)" : "var(--border-hairline)"}
                      strokeWidth="1.5"
                    />
                    <circle
                      cx="44"
                      cy={cy}
                      r={isCurrent ? 13 : 10}
                      fill={reached ? "var(--accent-primary)" : "var(--bg-well)"}
                      stroke={reached ? "var(--accent-primary)" : "var(--border-hairline)"}
                      strokeWidth="2"
                    />
                    <text
                      x="44"
                      y={cy + 3.5}
                      textAnchor="middle"
                      fill={reached ? "#FFFFFF" : "var(--text-muted)"}
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="700"
                    >
                      {st.num}
                    </text>

                    <rect
                      x="88"
                      y={cy - 18}
                      width="260"
                      height="36"
                      rx="8"
                      fill={isCurrent ? "var(--bg-well)" : "var(--bg-canvas)"}
                      stroke={isCurrent ? "var(--accent-primary)" : "var(--border-hairline)"}
                      strokeWidth={isCurrent ? "1.6" : "1"}
                    />
                    <text
                      x="98"
                      y={cy - 3}
                      fill="var(--text-ink)"
                      fontSize="9.5"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                      fontWeight="600"
                    >
                      {st.title}
                    </text>
                    <text
                      x="98"
                      y={cy + 11}
                      fill="var(--text-muted)"
                      fontSize="8.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {st.metric}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Right 5 Architectural Stage Cards */}
        <div className="space-y-6 lg:col-span-7">
          {STAGES.map((st, idx) => {
            const Icon = st.icon;
            const isCurrent = activeStage === idx;
            return (
              <div
                key={st.num}
                ref={(el) => {
                  stageRefs.current[idx] = el;
                }}
                style={{
                  transform: `translate3d(0, ${(idx - activeStage) * 2}px, 0)`,
                }}
                className={`theme-surface rounded-2xl border p-6 transition-all duration-300 ${
                  isCurrent
                    ? "border-accent bg-card shadow-[var(--shadow-card)]"
                    : "border-hairline bg-card/75"
                }`}
              >
                <div className="mb-3 flex items-center justify-between gap-3">
                  <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-accent">
                    <Icon className="h-4 w-4" />
                    STAGE {st.num}
                  </span>
                  <span className="rounded-full border border-hairline bg-well px-3 py-0.5 font-mono text-[11px] font-semibold text-ink">
                    {st.metric}
                  </span>
                </div>
                <h3 className="font-serif text-2xl font-medium text-ink">{st.title}</h3>
                <p className="mt-1 font-mono text-xs text-muted">{st.subtitle}</p>
                <p className="mt-3 text-sm leading-relaxed text-ink/90">{st.detail}</p>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
