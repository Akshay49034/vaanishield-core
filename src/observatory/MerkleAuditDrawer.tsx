import { useEffect } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  AlertTriangle,
  Download,
  FileKey2,
  ShieldCheck,
  Skull,
  X,
} from 'lucide-react';
import type { AuditEntry } from '../engines/types';

interface MerkleAuditDrawerProps {
  open: boolean;
  onClose: () => void;
  entries: AuditEntry[];
  chainValid: boolean;
  brokenAtIndex: number | null;
  onSimulateTamper: () => Promise<void>;
  onExportProof: () => void;
}

export function MerkleAuditDrawer({
  open,
  onClose,
  entries,
  chainValid,
  brokenAtIndex,
  onSimulateTamper,
  onExportProof,
}: MerkleAuditDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex flex-col justify-end bg-slate-950/35 backdrop-blur-[1px]"
          onClick={onClose}
        >
          <motion.div
            initial={{ y: '100%' }}
            animate={{ y: 0 }}
            exit={{ y: '100%' }}
            transition={{ type: 'spring', stiffness: 320, damping: 32 }}
            onClick={(e) => e.stopPropagation()}
            className="mx-auto flex max-h-[78dvh] w-full max-w-6xl flex-col overflow-hidden rounded-t-2xl border border-[#E2E8F0] bg-white shadow-2xl"
          >
            {/* Header */}
            <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] px-5 py-3.5">
              <div className="flex items-center gap-3">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white">
                  <FileKey2 className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    SHA-256 Hash-Chained Merkle Audit Ledger
                  </h3>
                  <p className="font-mono text-[11px] text-slate-500">
                    {entries.length} immutable cryptographic blocks · Web Crypto SubtleDigest
                  </p>
                </div>

                {chainValid ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-mono text-[11px] font-semibold text-emerald-700">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    CHAIN INTEGRITY VERIFIED
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-300 bg-rose-50 px-2.5 py-1 font-mono text-[11px] font-bold text-rose-700">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    TAMPER DETECTED AT BLOCK #{brokenAtIndex ?? 0}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={entries.length === 0}
                  onClick={() => void onSimulateTamper()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 transition hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Skull className="h-3.5 w-3.5" />
                  Simulate Tamper
                </button>
                <button
                  type="button"
                  disabled={entries.length === 0}
                  onClick={onExportProof}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E8F0] bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export JSON Proof
                </button>
                <button
                  type="button"
                  aria-label="Close audit drawer"
                  onClick={onClose}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Body */}
            <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden bg-[#F8FAFC] p-5">
              {entries.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-xs text-slate-500">
                  No audit blocks recorded yet. Dispatch a request in Sahayak AI to mint SHA-256 chain entries.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {entries.map((entry) => {
                    const isBroken = !chainValid && brokenAtIndex === entry.index;
                    return (
                      <div
                        key={`${entry.index}-${entry.hash}`}
                        className={`rounded-xl border bg-white p-3.5 transition ${
                          isBroken
                            ? 'border-rose-400 ring-2 ring-rose-500/20'
                            : 'border-[#E2E8F0]'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-bold text-white">
                              #{entry.index}
                            </span>
                            <span className="font-mono text-xs font-bold text-slate-900">
                              {entry.stage}
                            </span>
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                              {entry.actorRole}
                            </span>
                            <span className="font-mono text-[10px] text-slate-400">
                              v{entry.policyVersion}
                            </span>
                          </div>
                          <span className="font-mono text-[10px] text-slate-400">
                            {entry.timestamp}
                          </span>
                        </div>

                        <p className="mt-1.5 whitespace-pre-wrap break-all font-mono text-[11px] text-slate-700">
                          {entry.sanitizedSummary}
                        </p>

                        <div className="mt-2 grid grid-cols-1 gap-1.5 border-t border-slate-100 pt-2 font-mono text-[10px] text-slate-500 sm:grid-cols-2">
                          <div className="truncate">
                            <span className="font-semibold text-slate-400">prevHash: </span>
                            {entry.prevHash}
                          </div>
                          <div className="truncate">
                            <span className="font-semibold text-emerald-700">hash: </span>
                            {entry.hash}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
