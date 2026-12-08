import { CheckCircle2, Download, ShieldAlert, Trash2, X } from 'lucide-react';
import type { ConsentRecord, DpdpCertificate } from '../engines/dpdpManager';

interface DpdpComplianceModalProps {
  open: boolean;
  onClose: () => void;
  records: ConsentRecord[];
  lastCertificate: DpdpCertificate | null;
  onEraseSubject: (subjectId: string) => void;
  onDownloadCertificate: (cert: DpdpCertificate) => void;
}

export function DpdpComplianceModal({
  open,
  onClose,
  records,
  lastCertificate,
  onEraseSubject,
  onDownloadCertificate,
}: DpdpComplianceModalProps) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-900 px-5 py-3.5 text-white">
          <div>
            <div className="flex items-center gap-2 text-sm font-bold">
              <ShieldAlert className="h-4 w-4 text-sky-400" />
              India DPDP Act — Consent & Crypto-Shredding Vault
            </div>
            <p className="mt-0.5 text-[11px] text-slate-300">
              Verifiable purpose-limited consent receipts & Section 12 / Rule 8 cryptographic erasure
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {lastCertificate && (
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/80 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-bold text-emerald-900">
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                  Crypto-Erasure Proof Committed ({lastCertificate.certificateId})
                </div>
                <button
                  type="button"
                  onClick={() => onDownloadCertificate(lastCertificate)}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-800"
                >
                  <Download className="h-3 w-3" />
                  Download DPDP Receipt
                </button>
              </div>
              <p className="mt-1 font-mono text-[10.5px] text-emerald-800">
                Merkle Anchor: {lastCertificate.merkleAnchorHash.slice(0, 28)}…
              </p>
            </div>
          )}

          {records.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500">
              Dispatch any customer message containing PII to generate a purpose-bound DPDP Consent Receipt.
            </div>
          ) : (
            <div className="space-y-2.5">
              {records.map((rec) => (
                <div
                  key={rec.subjectId}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50/60 p-3.5 sm:flex-row sm:items-center"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-slate-900">{rec.label}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                          rec.status === 'ACTIVE'
                            ? 'bg-sky-100 text-sky-800'
                            : 'bg-rose-100 text-rose-800'
                        }`}
                      >
                        {rec.status}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600">
                      Purpose: <span className="font-semibold">{rec.purpose}</span> · Retention:{' '}
                      {rec.retentionHours}h
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">
                      {rec.status === 'ACTIVE'
                        ? `Sealed Tokens: ${rec.tokens.join(', ') || 'None'}`
                        : `Crypto-shredded at ${rec.erasedAt}`}
                    </div>
                  </div>

                  {rec.status === 'ACTIVE' && (
                    <button
                      type="button"
                      onClick={() => onEraseSubject(rec.subjectId)}
                      className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-rose-700"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Execute DPDP Erasure
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
