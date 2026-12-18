import React from "react";
import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import AttackRouteTopology from "./AttackRouteTopology.jsx";

export default function AttackRouteModal({
  open,
  campaignData,
  simulatedThreshold,
  isLoading,
  onRunCampaign,
  onToggleThreshold,
  customAttackPayload,
  onCustomAttackPayloadChange,
  onClose,
}) {
  return (
    <AnimatePresence>
      {open ? (
        <motion.div
          key="attack-route-modal"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.2 }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-2 sm:p-4 backdrop-blur-md"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 14 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 14 }}
            transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
            className="theme-surface flex max-h-[95vh] w-full max-w-6xl flex-col overflow-hidden rounded-2xl border border-hairline bg-canvas shadow-2xl"
          >
            <div className="flex items-center justify-between border-b border-hairline bg-card px-4 py-2.5">
              <div>
                <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-accent">
                  Attack Route Structure Popup
                </p>
                <h2 className="font-serif text-xl font-medium text-ink">
                  Dual-Zone Live Penetration &amp; Forensic Trace
                </h2>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close Attack Route Modal"
                className="rounded-lg border border-hairline bg-well p-1.5 text-muted transition hover:border-accent hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4">
              <AttackRouteTopology
                campaignData={campaignData}
                simulatedThreshold={simulatedThreshold}
                isLoading={isLoading}
                onRunCampaign={onRunCampaign}
                onToggleThreshold={onToggleThreshold}
                customAttackPayload={customAttackPayload}
                onCustomAttackPayloadChange={onCustomAttackPayloadChange}
              />
            </div>

            <div className="flex items-center justify-between border-t border-hairline bg-card px-5 py-2.5">
              <span className="font-mono text-[11px] text-muted">
                TEST-NET-2 simulated IPs (198.51.100.*) — presenter 127.0.0.1 session isolated
              </span>
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg bg-accent px-4 py-1.5 font-mono text-xs font-semibold text-white hover:opacity-90"
              >
                Close
              </button>
            </div>
          </motion.div>
        </motion.div>
      ) : null}
    </AnimatePresence>
  );
}
