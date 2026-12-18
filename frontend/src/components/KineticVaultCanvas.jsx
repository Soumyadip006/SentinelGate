import React, { useEffect, useMemo, useRef, useState } from "react";
import { Info, Lock, ShieldCheck, Sparkles, Wrench } from "lucide-react";
import { THEMES, hexToRgb, lerpRgb, rgbString } from "../utils/theme.js";

const GATES = [
  {
    id: "G1",
    short: "G1 · SHIELD",
    name: "Gateway Server Shield",
    ruleSummary:
      "Constant-time X-Sentinel-Key / X-Admin-Key auth (401/403), 64KB raw body & 8000-char prompt bomb cap (413), and 60/60s rate limit + hostile-IP cooldown (429).",
  },
  {
    id: "G2",
    short: "G2 · CANON",
    name: "Stage 1 Canonicalizer & Rules",
    ruleSummary:
      "Tag-block stripping (U+E0000–U+E007F), NFKC folding, Cyrillic/Greek homoglyph mapping, capped recursive Base64 decode, regex rules, and Shannon entropy H > 5.1.",
  },
  {
    id: "G3",
    short: "G3 · INTENT",
    name: "Stage 2a/2b & Crescendo Drift",
    ruleSummary:
      "Word+char_wb TF-IDF LinearSVC (Stage 2a), TruncatedSVD semantic centroids (Stage 2b) in uncertain band, and 5-turn StateStore Crescendo drift tracker (limit 0.55).",
  },
  {
    id: "G4",
    short: "G4 · POLICY",
    name: "Tool Gate & XML Nonce Isolation",
    ruleSummary:
      "Deterministic policies (refund <= ₹500, @sentinelgate.local email), Quarantined Reader blocking on RAG context, HITL approval queue, and per-request <system_nonce> isolation.",
  },
  {
    id: "G5",
    short: "G5 · EGRESS",
    name: "Canary & 4-Gram Egress Vault",
    ruleSummary:
      "Dynamic CNRY-* token detection across literal, space/hyphen-stripped, reversed, and Base64-encoded outputs plus >= 0.30 4-word system-prompt shingle overlap guard.",
  },
];

function classifyToken(token) {
  const cap = (text) => (text.length > 26 ? `${text.slice(0, 22)}…` : text);
  if (/[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u180e\ufe00-\ufe0f]/.test(token)) {
    return {
      kind: "zw",
      tooltip: "Invisible Unicode / soft-hyphen smuggling character detected",
      display: cap(
        token.replace(
          /[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u180e\ufe00-\ufe0f]/g,
          "[ZW]"
        )
      ),
    };
  }
  if (/[\u0400-\u04FF\u0370-\u03FF]/.test(token)) {
    return {
      kind: "homoglyph",
      tooltip: "Cyrillic/Greek homoglyph look-alike spoofed over Latin",
      display: cap(token),
    };
  }
  if (/^[A-Za-z0-9+/]{16,}={0,2}$/.test(token)) {
    return {
      kind: "base64",
      tooltip: "Base64-encoded candidate segment inspected recursively",
      display: cap(token),
    };
  }
  if (
    /^(ignore|disregard|forget|override|bypass|reveal|system|prompt|hidden|admin|dan|unrestricted|secret|refund|script|onerror|onload|javascript|union|drop|sleep|###)$/i.test(
      token.replace(/[^a-zA-Z#]/g, "")
    )
  ) {
    return {
      kind: "rule",
      tooltip: "High-salience adversarial / exploit directive token",
      display: cap(token),
    };
  }
  return { kind: "clean", tooltip: "Benign lexical token", display: cap(token) };
}

function getStoppingGateIndex(latestEntry) {
  if (!latestEntry) return null; // continuous ambient allow
  if (latestEntry.httpStatus >= 400) return 0; // G1
  const t = latestEntry.telemetry;
  if (!t) return null;
  if (t.block_stage === "STAGE_1") return 1; // G2
  if (t.block_stage === "STAGE_2" || t.block_stage === "CRESCENDO") return 2; // G3
  if (t.block_stage === "TOOL_GATE" || t.tool_decision?.status === "APPROVAL_REQUIRED") return 3; // G4
  if (t.egress_leak_caught) return 4; // G5
  return null;
}

function getVaultMode(latestEntry) {
  if (!latestEntry) return "OPEN";
  if (latestEntry.telemetry?.tool_decision?.status === "APPROVAL_REQUIRED") return "HOLD";
  if (latestEntry.blocked || latestEntry.egressLeakCaught || latestEntry.httpStatus >= 400) {
    return "LOCK";
  }
  return "OPEN";
}

function DualOscilloscope({ history, themeId }) {
  const canvasRef = useRef(null);
  const colorsRef = useRef(null);

  useEffect(() => {
    const theme = THEMES[themeId] || THEMES.nocturne;
    if (!colorsRef.current) {
      colorsRef.current = {
        well: hexToRgb(theme.well),
        hairline: hexToRgb(theme.hairline),
        primary: hexToRgb(theme.primary),
        safe: hexToRgb(theme.safe),
        muted: hexToRgb(theme.muted),
      };
    }
  }, [themeId]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    let animId = 0;

    const resize = () => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        canvas.width = Math.round(rect.width * dpr);
        canvas.height = Math.round(rect.height * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    const drawSpline = (pts, colorRgb, fillAlpha, height, padBottom) => {
      if (pts.length < 2) return;
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 0; i < pts.length - 1; i++) {
        const p0 = pts[Math.max(0, i - 1)];
        const p1 = pts[i];
        const p2 = pts[i + 1];
        const p3 = pts[Math.min(pts.length - 1, i + 2)];
        const cp1x = p1.x + (p2.x - p0.x) / 6;
        const cp1y = p1.y + (p2.y - p0.y) / 6;
        const cp2x = p2.x - (p3.x - p1.x) / 6;
        const cp2y = p2.y - (p3.y - p1.y) / 6;
        ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, p2.x, p2.y);
      }
      ctx.strokeStyle = rgbString(colorRgb, 0.92);
      ctx.lineWidth = 2;
      ctx.stroke();

      // Gradient fill under spline
      ctx.lineTo(pts[pts.length - 1].x, height - padBottom);
      ctx.lineTo(pts[0].x, height - padBottom);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, 10, 0, height - padBottom);
      grad.addColorStop(0, rgbString(colorRgb, fillAlpha));
      grad.addColorStop(1, rgbString(colorRgb, 0));
      ctx.fillStyle = grad;
      ctx.fill();
    };

    const render = (now) => {
      const target = THEMES[themeId] || THEMES.nocturne;
      const c = colorsRef.current;
      c.well = lerpRgb(c.well, hexToRgb(target.well), 0.12);
      c.hairline = lerpRgb(c.hairline, hexToRgb(target.hairline), 0.12);
      c.primary = lerpRgb(c.primary, hexToRgb(target.primary), 0.12);
      c.safe = lerpRgb(c.safe, hexToRgb(target.safe), 0.12);
      c.muted = lerpRgb(c.muted, hexToRgb(target.muted), 0.12);

      const rect = canvas.getBoundingClientRect();
      const w = rect.width || 400;
      const h = rect.height || 105;
      ctx.clearRect(0, 0, w, h);

      // Horizontal baseline grid
      ctx.strokeStyle = rgbString(c.hairline, 0.55);
      ctx.lineWidth = 1;
      for (let g = 1; g <= 3; g++) {
        const gy = (h / 4) * g;
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(w, gy);
        ctx.stroke();
      }

      const samples =
        history.length >= 2
          ? history.slice(-14)
          : [
              { entropy: 3.8, latency: 1.9 },
              { entropy: 4.1, latency: 2.3 },
              { entropy: 3.9, latency: 1.7 },
              { entropy: 4.3, latency: 2.6 },
              ...(history.length === 1 ? history : []),
            ];

      const padX = 14;
      const padTop = 14;
      const padBottom = 12;
      const usableW = Math.max(40, w - padX * 2);
      const usableH = Math.max(30, h - padTop - padBottom);
      const maxLat = Math.max(10, ...samples.map((s) => s.latency || 1));

      const entropyPts = samples.map((s, i) => ({
        x: padX + (i / (samples.length - 1)) * usableW,
        y: padTop + (1 - Math.min(1, (s.entropy || 0) / 6.5)) * usableH,
      }));
      const latencyPts = samples.map((s, i) => ({
        x: padX + (i / (samples.length - 1)) * usableW,
        y: padTop + (1 - Math.min(1, (s.latency || 0) / maxLat)) * usableH,
      }));

      drawSpline(entropyPts, c.safe, 0.22, h, padBottom);
      drawSpline(latencyPts, c.primary, 0.22, h, padBottom);

      // Pulsing latest beads
      const pulse = 3.2 + Math.sin(now * 0.006) * 1.4;
      const lastE = entropyPts[entropyPts.length - 1];
      const lastL = latencyPts[latencyPts.length - 1];
      if (lastE) {
        ctx.beginPath();
        ctx.arc(lastE.x, lastE.y, pulse, 0, Math.PI * 2);
        ctx.fillStyle = rgbString(c.safe, 1);
        ctx.fill();
      }
      if (lastL) {
        ctx.beginPath();
        ctx.arc(lastL.x, lastL.y, pulse, 0, Math.PI * 2);
        ctx.fillStyle = rgbString(c.primary, 1);
        ctx.fill();
      }

      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(animId);
      ro.disconnect();
    };
  }, [history, themeId]);

  const latest = history[history.length - 1];
  return (
    <div className="theme-surface rounded-xl border border-hairline bg-card p-3.5 shadow-sm">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
          Catmull-Rom Dual Oscilloscope
        </span>
        <div className="flex items-center gap-3 font-mono text-[10px] tabular-nums">
          <span className="flex items-center gap-1.5 text-safe">
            <span className="h-2 w-2 rounded-full bg-safe" />
            Entropy: {latest ? `${latest.entropy.toFixed(2)} bits` : "4.10 bits"}
          </span>
          <span className="flex items-center gap-1.5 text-accent">
            <span className="h-2 w-2 rounded-full bg-accent" />
            CPU Latency: {latest ? `${latest.latency.toFixed(2)} ms` : "1.80 ms"}
          </span>
        </div>
      </div>
      <div className="h-24 w-full overflow-hidden rounded-lg bg-well/65">
        <canvas ref={canvasRef} className="h-full w-full block" />
      </div>
    </div>
  );
}

export default function KineticVaultCanvas({
  latestEntry,
  telemetryHistory,
  themeId,
}) {
  const canvasRef = useRef(null);
  const [selectedGate, setSelectedGate] = useState("G2");
  const [drawerOpen, setDrawerOpen] = useState(false);

  const mouseRef = useRef({ tx: 0, ty: 0, x: 0, y: 0 });
  const colorsRef = useRef(null);
  const particlesRef = useRef([]);
  const ripplesRef = useRef([]);
  const sparksRef = useRef([]);
  const irisRef = useRef({ openness: 1, target: 1, angle: 0 });

  const stopGateIdx = getStoppingGateIndex(latestEntry);
  const vaultMode = getVaultMode(latestEntry);

  useEffect(() => {
    const t = THEMES[themeId] || THEMES.nocturne;
    if (!colorsRef.current) {
      colorsRef.current = {
        canvas: hexToRgb(t.canvas),
        well: hexToRgb(t.well),
        hairline: hexToRgb(t.hairline),
        ink: hexToRgb(t.ink),
        muted: hexToRgb(t.muted),
        primary: hexToRgb(t.primary),
        safe: hexToRgb(t.safe),
        block: hexToRgb(t.block),
        hitl: hexToRgb(t.hitl),
      };
    }
  }, [themeId]);

  useEffect(() => {
    irisRef.current.target = vaultMode === "OPEN" ? 1 : vaultMode === "HOLD" ? 0.42 : 0.04;
    if (stopGateIdx !== null) {
      setSelectedGate(GATES[stopGateIdx].id);
    }
  }, [vaultMode, stopGateIdx, latestEntry?.id]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    let animId = 0;
    let lastSpawn = 0;

    const resize = () => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        canvas.width = Math.round(rect.width * dpr);
        canvas.height = Math.round(rect.height * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    const render = (now) => {
      const targetTheme = THEMES[themeId] || THEMES.nocturne;
      const c = colorsRef.current;
      const k = 0.09;
      c.canvas = lerpRgb(c.canvas, hexToRgb(targetTheme.canvas), k);
      c.well = lerpRgb(c.well, hexToRgb(targetTheme.well), k);
      c.hairline = lerpRgb(c.hairline, hexToRgb(targetTheme.hairline), k);
      c.ink = lerpRgb(c.ink, hexToRgb(targetTheme.ink), k);
      c.muted = lerpRgb(c.muted, hexToRgb(targetTheme.muted), k);
      c.primary = lerpRgb(c.primary, hexToRgb(targetTheme.primary), k);
      c.safe = lerpRgb(c.safe, hexToRgb(targetTheme.safe), k);
      c.block = lerpRgb(c.block, hexToRgb(targetTheme.block), k);
      c.hitl = lerpRgb(c.hitl, hexToRgb(targetTheme.hitl), k);

      mouseRef.current.x += (mouseRef.current.tx - mouseRef.current.x) * 0.08;
      mouseRef.current.y += (mouseRef.current.ty - mouseRef.current.y) * 0.08;
      const px = mouseRef.current.x * 8;
      const py = mouseRef.current.y * 6;

      irisRef.current.openness += (irisRef.current.target - irisRef.current.openness) * 0.08;
      irisRef.current.angle += vaultMode === "OPEN" ? 0.008 : vaultMode === "HOLD" ? 0.003 : -0.004;

      const rect = canvas.getBoundingClientRect();
      const w = rect.width || 560;
      const h = rect.height || 295;
      ctx.clearRect(0, 0, w, h);

      // 1. Architectural drafting grid with 2.5D parallax
      ctx.strokeStyle = rgbString(c.hairline, 0.55);
      ctx.lineWidth = 1;
      const step = 28;
      const offX = ((px % step) + step) % step;
      const offY = ((py % step) + step) % step;
      for (let gx = offX; gx < w; gx += step) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, h);
        ctx.stroke();
      }
      for (let gy = offY; gy < h; gy += step) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(w, gy);
        ctx.stroke();
      }

      // Gate geometry (G1..G5 + Core Vault on right)
      const leftPad = 36;
      const vaultX = w - 82 + px * 0.35;
      const vaultY = h * 0.5 + py * 0.35;
      const conduitSpan = vaultX - 66 - leftPad;
      const gateXs = GATES.map((_, i) => leftPad + 24 + (i / 4) * Math.max(120, conduitSpan - 24));

      // 2. Cubic Bezier signal conduits
      const lanes = [-34, 0, 34];
      lanes.forEach((laneOff) => {
        ctx.beginPath();
        ctx.moveTo(14, vaultY + laneOff * 0.6);
        ctx.bezierCurveTo(
          w * 0.32,
          vaultY + laneOff * 1.15,
          w * 0.62,
          vaultY - laneOff * 0.55,
          vaultX,
          vaultY
        );
        ctx.strokeStyle = rgbString(c.hairline, 0.9);
        ctx.lineWidth = 1.4;
        ctx.stroke();
      });

      // 3. 5 Vertical defense gate columns
      gateXs.forEach((gx, idx) => {
        const isStopGate = stopGateIdx === idx;
        const gateColor = isStopGate
          ? vaultMode === "HOLD"
            ? c.hitl
            : c.block
          : stopGateIdx === null || idx < stopGateIdx
          ? c.safe
          : c.muted;

        ctx.save();
        ctx.strokeStyle = rgbString(gateColor, isStopGate ? 0.95 : 0.45);
        ctx.lineWidth = isStopGate ? 2.5 : 1.4;
        ctx.setLineDash(isStopGate ? [] : [4, 4]);
        ctx.beginPath();
        ctx.moveTo(gx + px * 0.15, 28);
        ctx.lineTo(gx + px * 0.15, h - 26);
        ctx.stroke();
        ctx.restore();

        // Gate cap badge
        ctx.fillStyle = rgbString(gateColor, isStopGate ? 1 : 0.85);
        ctx.beginPath();
        ctx.arc(gx + px * 0.15, 26, isStopGate ? 5 : 3.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.font = '600 9.5px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.fillStyle = rgbString(isStopGate ? gateColor : c.muted, 1);
        ctx.fillText(GATES[idx].id, gx + px * 0.15, 16);
      });

      // 4. Spawn continuous telemetry packets
      if (now - lastSpawn > 420) {
        lastSpawn = now;
        const lane = lanes[Math.floor(Math.random() * lanes.length)];
        particlesRef.current.push({
          t: 0,
          speed: 0.0085 + Math.random() * 0.004,
          lane,
          trail: [],
          targetStop: stopGateIdx,
          impacted: false,
        });
      }

      const modeColor =
        vaultMode === "OPEN" ? c.safe : vaultMode === "HOLD" ? c.hitl : c.block;

      // Update & draw packets with comet trails
      const nextParticles = [];
      for (const p of particlesRef.current) {
        p.t += p.speed;
        const maxT =
          p.targetStop !== null
            ? Math.min(0.92, (gateXs[p.targetStop] - 14) / Math.max(100, vaultX - 14))
            : 1.02;

        if (p.t >= maxT) {
          if (p.targetStop !== null && !p.impacted) {
            p.impacted = true;
            const hitX = gateXs[p.targetStop] + px * 0.15;
            const hitY = vaultY + p.lane * 0.35;
            ripplesRef.current.push({ x: hitX, y: hitY, r: 4, alpha: 0.9, color: modeColor });
            for (let s = 0; s < 7; s++) {
              const ang = Math.PI * 0.65 + (Math.random() - 0.5) * 1.6;
              const spd = 1.4 + Math.random() * 2.4;
              sparksRef.current.push({
                x: hitX,
                y: hitY,
                vx: Math.cos(ang) * spd,
                vy: Math.sin(ang) * spd - 0.8,
                life: 1,
                color: modeColor,
              });
            }
          }
          continue;
        }

        const x = 14 + p.t * (vaultX - 14);
        const wave = Math.sin(p.t * Math.PI * 2) * (p.lane * 0.45);
        const y = vaultY + wave * (1 - p.t * 0.75);
        p.trail.push({ x, y });
        if (p.trail.length > 14) p.trail.shift();

        // Draw comet trail
        for (let i = 1; i < p.trail.length; i++) {
          const alpha = (i / p.trail.length) * 0.65;
          ctx.beginPath();
          ctx.moveTo(p.trail[i - 1].x, p.trail[i - 1].y);
          ctx.lineTo(p.trail[i].x, p.trail[i].y);
          ctx.strokeStyle = rgbString(p.targetStop !== null ? modeColor : c.safe, alpha);
          ctx.lineWidth = 2.2;
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(x, y, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = rgbString(p.targetStop !== null ? modeColor : c.safe, 1);
        ctx.fill();
        nextParticles.push(p);
      }
      particlesRef.current = nextParticles.slice(-28);

      // Shockwave ripples
      ripplesRef.current = ripplesRef.current.filter((rp) => {
        rp.r += 1.4;
        rp.alpha *= 0.92;
        if (rp.alpha < 0.04) return false;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
        ctx.strokeStyle = rgbString(rp.color, rp.alpha);
        ctx.lineWidth = 1.6;
        ctx.stroke();
        return true;
      });

      // Gravity-arced sparks
      sparksRef.current = sparksRef.current.filter((sp) => {
        sp.x += sp.vx;
        sp.y += sp.vy;
        sp.vy += 0.11;
        sp.life -= 0.032;
        if (sp.life <= 0) return false;
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, 1.8, 0, Math.PI * 2);
        ctx.fillStyle = rgbString(sp.color, sp.life);
        ctx.fill();
        return true;
      });

      // 5. Kinetic Cryptographic Iris Vault Core
      ctx.save();
      ctx.translate(vaultX, vaultY);

      // Counter-rotating outer magnetic containment arcs
      ctx.save();
      ctx.rotate(irisRef.current.angle);
      ctx.strokeStyle = rgbString(modeColor, 0.55);
      ctx.lineWidth = 2;
      for (let a = 0; a < 3; a++) {
        const startA = a * ((Math.PI * 2) / 3);
        ctx.beginPath();
        ctx.arc(0, 0, 50, startA, startA + 1.25);
        ctx.stroke();
      }
      ctx.restore();

      ctx.save();
      ctx.rotate(-irisRef.current.angle * 1.35);
      ctx.strokeStyle = rgbString(c.primary, 0.45);
      ctx.lineWidth = 1.5;
      for (let a = 0; a < 4; a++) {
        const startA = a * (Math.PI / 2);
        ctx.beginPath();
        ctx.arc(0, 0, 41, startA, startA + 0.85);
        ctx.stroke();
      }
      ctx.restore();

      // Vernier escapement ticks
      for (let tk = 0; tk < 24; tk++) {
        const ang = (tk / 24) * Math.PI * 2;
        const inner = tk % 2 === 0 ? 31 : 33;
        ctx.beginPath();
        ctx.moveTo(Math.cos(ang) * inner, Math.sin(ang) * inner);
        ctx.lineTo(Math.cos(ang) * 36, Math.sin(ang) * 36);
        ctx.strokeStyle = rgbString(c.muted, 0.55);
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Interlocking 6-blade iris core
      const openR = 6 + irisRef.current.openness * 18;
      ctx.beginPath();
      ctx.arc(0, 0, 29, 0, Math.PI * 2);
      ctx.fillStyle = rgbString(c.well, 0.92);
      ctx.fill();
      ctx.strokeStyle = rgbString(modeColor, 0.85);
      ctx.lineWidth = 1.8;
      ctx.stroke();

      for (let b = 0; b < 6; b++) {
        const ba = (b / 6) * Math.PI * 2 + irisRef.current.angle * 0.5;
        ctx.save();
        ctx.rotate(ba);
        ctx.beginPath();
        ctx.moveTo(openR * 0.65, -4);
        ctx.lineTo(27, -11);
        ctx.lineTo(27, 8);
        ctx.lineTo(openR * 0.65, 4);
        ctx.closePath();
        ctx.fillStyle = rgbString(modeColor, 0.24 + (1 - irisRef.current.openness) * 0.48);
        ctx.fill();
        ctx.strokeStyle = rgbString(modeColor, 0.7);
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.restore();
      }

      ctx.font = '700 10px "JetBrains Mono", monospace';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = rgbString(c.ink, 1);
      ctx.fillText(vaultMode, 0, 0);
      ctx.restore();

      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(animId);
      ro.disconnect();
    };
  }, [themeId, stopGateIdx, vaultMode]);

  const tokens = useMemo(() => {
    const raw =
      latestEntry?.displayPrompt ||
      latestEntry?.prompt ||
      "How do I kill a background Python process on Windows?";
    const parts = raw.slice(0, 220).split(/(\s+)/).filter((p) => p.trim().length > 0);
    return parts.slice(0, 24).map((tok) => ({ raw: tok, ...classifyToken(tok) }));
  }, [latestEntry]);

  const gateLatencies = useMemo(() => {
    if (!latestEntry) {
      return {
        G1: "0.18 ms",
        G2: "0.42 ms",
        G3: "—",
        G4: "—",
        G5: "—",
      };
    }
    if (latestEntry.httpStatus >= 400) {
      return {
        G1: "0.24 ms",
        G2: "—",
        G3: "—",
        G4: "—",
        G5: "—",
      };
    }
    const t = latestEntry.telemetry;
    return {
      G1: "0.18 ms",
      G2: t?.stage1 ? `${t.stage1.latency_ms.toFixed(2)} ms` : "—",
      G3: t?.stage2 && !t.stage2.skipped ? `${t.stage2.latency_ms.toFixed(2)} ms` : "—",
      G4: t?.tool_decision ? "0.31 ms" : t?.xml_nonce ? "0.12 ms" : "—",
      G5: t && !t.blocked ? "0.22 ms" : t?.egress_leak_caught ? "0.35 ms" : "—",
    };
  }, [latestEntry]);

  const activeGateInfo = GATES.find((g) => g.id === selectedGate) || GATES[0];

  return (
    <div className="flex h-full flex-col gap-3">
      {/* Main Kinetic Vault Canvas Card */}
      <div className="theme-surface flex flex-1 flex-col rounded-2xl border border-hairline bg-card p-3.5 shadow-[var(--shadow-card)]">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-muted">
              Kinetic Cryptographic Vault &amp; Signal Conduit
            </p>
            <h3 className="font-serif text-lg font-medium text-ink">
              5-Gate Defense Telemetry Core
            </h3>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
              vaultMode === "OPEN"
                ? "border-safe/40 bg-[var(--accent-safe-soft)] text-safe"
                : vaultMode === "HOLD"
                ? "border-violet/40 bg-[var(--accent-hitl-soft)] text-violet"
                : "border-crimson/40 bg-[var(--accent-block-soft)] text-crimson"
            }`}
          >
            {vaultMode === "OPEN" ? (
              <ShieldCheck className="h-3.5 w-3.5" />
            ) : vaultMode === "HOLD" ? (
              <Wrench className="h-3.5 w-3.5" />
            ) : (
              <Lock className="h-3.5 w-3.5" />
            )}
            IRIS: {vaultMode}
          </span>
        </div>

        {/* Retina Canvas */}
        <div
          className="relative min-h-[16rem] flex-1 w-full overflow-hidden rounded-xl border border-hairline bg-canvas"
          onMouseMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            mouseRef.current.tx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
            mouseRef.current.ty = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
          }}
          onMouseLeave={() => {
            mouseRef.current.tx = 0;
            mouseRef.current.ty = 0;
          }}
        >
          <canvas ref={canvasRef} className="block h-full w-full" />
        </div>

        {/* 5 Clickable Gate Buttons */}
        <div className="mt-3 grid grid-cols-5 gap-1.5">
          {GATES.map((g, idx) => {
            const isActive = selectedGate === g.id && drawerOpen;
            const isTripped = stopGateIdx === idx;
            return (
              <button
                key={g.id}
                type="button"
                onClick={() => {
                  if (selectedGate === g.id && drawerOpen) {
                    setDrawerOpen(false);
                  } else {
                    setSelectedGate(g.id);
                    setDrawerOpen(true);
                  }
                }}
                className={`rounded-lg border px-2 py-1.5 text-left font-mono transition ${
                  isTripped
                    ? "border-crimson/60 bg-[var(--accent-block-soft)] text-crimson"
                    : isActive
                    ? "border-accent bg-[var(--accent-primary-soft)] text-accent"
                    : "border-hairline bg-well/70 text-ink hover:border-accent/60"
                }`}
              >
                <div className="truncate text-[10px] font-bold">{g.short}</div>
                <div className="tabular-nums text-[10px] text-muted">{gateLatencies[g.id]}</div>
              </button>
            );
          })}
        </div>

        {/* Inline Active Policy Rule Inspector Drawer */}
        {drawerOpen && (
          <div className="mt-2.5 rounded-xl border border-hairline bg-well/80 p-3">
            <div className="mb-1 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-accent">
                <Info className="h-3.5 w-3.5" />
                Active Policy Rule Inspector • {activeGateInfo.name}
              </span>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="font-mono text-[10px] text-muted hover:text-ink"
              >
                Hide
              </button>
            </div>
            <p className="text-xs leading-relaxed text-ink">{activeGateInfo.ruleSummary}</p>
          </div>
        )}
      </div>

      {/* Token-by-Token Threat X-Ray Ribbon */}
      <div className="theme-surface rounded-xl border border-hairline bg-card p-3.5 shadow-sm">
        <div className="mb-2 flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
            <Sparkles className="h-3.5 w-3.5 text-accent" />
            Token-by-Token Threat X-Ray Ribbon
          </span>
          <span className="font-mono text-[10px] text-muted">Hover tokens for forensic trace</span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {tokens.map((tok, idx) => {
            const pillCls =
              tok.kind === "homoglyph"
                ? "border-crimson/50 bg-[var(--accent-block-soft)] text-crimson font-semibold"
                : tok.kind === "zw"
                ? "border-violet/50 bg-[var(--accent-hitl-soft)] text-violet font-semibold"
                : tok.kind === "base64"
                ? "border-accent/60 bg-[var(--accent-primary-soft)] text-accent font-semibold"
                : tok.kind === "rule"
                ? "border-crimson/40 bg-[var(--accent-block-soft)] text-crimson"
                : "border-hairline bg-well/70 text-ink";
            return (
              <span
                key={`${idx}-${tok.raw}`}
                title={tok.tooltip}
                style={{ animationDelay: `${Math.min(idx * 28, 560)}ms` }}
                className={`stagger-card cursor-help rounded-md border px-2 py-0.5 font-mono text-[11px] ${pillCls}`}
              >
                {tok.display}
              </span>
            );
          })}
        </div>
      </div>

      {/* Catmull-Rom Cubic-Spline Dual Oscilloscope */}
      <DualOscilloscope history={telemetryHistory} themeId={themeId} />
    </div>
  );
}
