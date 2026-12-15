import React, { useEffect, useMemo, useState } from "react";
import { Command, Palette, Play, Search, Terminal, Zap } from "lucide-react";
import { RED_TEAM_PRESETS, THEMES, THEME_ORDER } from "../utils/theme.js";

export default function CommandPalette({
  open,
  onClose,
  onSelectTheme,
  onSelectTab,
  onLaunchCampaign,
  onTriggerPreset,
}) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const actions = useMemo(() => {
    const items = [
      {
        id: "cmd-campaign",
        group: "Campaign",
        label: "Launch Live 10-Route Dual-Zone Campaign",
        icon: Zap,
        run: () => onLaunchCampaign(),
      },
      {
        id: "tab-01",
        group: "Navigate",
        label: "Jump to 01 Red-Team Arena",
        icon: Terminal,
        run: () => onSelectTab(0),
      },
      {
        id: "tab-02",
        group: "Navigate",
        label: "Jump to 02 10-Route Topology",
        icon: Terminal,
        run: () => onSelectTab(1),
      },
      {
        id: "tab-03",
        group: "Navigate",
        label: "Jump to 03 HITL Governance",
        icon: Terminal,
        run: () => onSelectTab(2),
      },
      {
        id: "tab-04",
        group: "Navigate",
        label: "Jump to 04 SOC Telemetry",
        icon: Terminal,
        run: () => onSelectTab(3),
      },
      ...THEME_ORDER.map((id) => ({
        id: `theme-${id}`,
        group: "Theme",
        label: `Switch Theme: ${THEMES[id].subtitle}`,
        icon: Palette,
        run: () => onSelectTheme(id),
      })),
      ...RED_TEAM_PRESETS.map((p) => ({
        id: `preset-${p.id}`,
        group: "Preset",
        label: `Fire Preset: ${p.title} (${p.badge})`,
        icon: Play,
        run: () => onTriggerPreset(p),
      })),
    ];

    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q)
    );
  }, [query, onLaunchCampaign, onSelectTab, onSelectTheme, onTriggerPreset]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => (actions.length ? (prev + 1) % actions.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) =>
          actions.length ? (prev - 1 + actions.length) % actions.length : 0
        );
      } else if (e.key === "Enter" && actions[activeIndex]) {
        e.preventDefault();
        actions[activeIndex].run();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, actions, activeIndex, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-24 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="theme-surface w-full max-w-xl overflow-hidden rounded-2xl border border-hairline bg-card shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-hairline px-4 py-3">
          <Search className="h-4 w-4 text-accent" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command, theme, tab, or Red-Team preset..."
            className="flex-1 bg-transparent font-sans text-sm text-ink placeholder:text-muted focus:outline-none"
          />
          <span className="inline-flex items-center gap-1 rounded border border-hairline bg-well px-2 py-0.5 font-mono text-[10px] text-muted">
            <Command className="h-2.5 w-2.5" />K
          </span>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {actions.length === 0 ? (
            <p className="p-6 text-center font-mono text-xs text-muted">
              No matching commands.
            </p>
          ) : (
            actions.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    item.run();
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2 text-left transition ${
                    active ? "bg-[var(--accent-primary-soft)] text-accent" : "text-ink"
                  }`}
                >
                  <span className="flex items-center gap-2.5 text-xs font-medium">
                    <Icon className="h-3.5 w-3.5 shrink-0" />
                    {item.label}
                  </span>
                  <span className="rounded border border-hairline bg-well px-2 py-0.5 font-mono text-[9px] uppercase text-muted">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
