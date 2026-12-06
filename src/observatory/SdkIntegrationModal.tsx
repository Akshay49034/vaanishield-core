import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Check, Code2, Copy, ShieldCheck, X } from 'lucide-react';

interface SdkIntegrationModalProps {
  open: boolean;
  onClose: () => void;
  activePackId: string;
}

export function SdkIntegrationModal({
  open,
  onClose,
  activePackId,
}: SdkIntegrationModalProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const snippet = `import { installVaaniShieldWireProxy } from '@vaanishield/edge-sdk';

installVaaniShieldWireProxy({
  policyPack: '${activePackId}',
  mode: 'zero-trust',
});`;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/40 p-4 backdrop-blur-[1px]"
          onClick={onClose}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 8 }}
            transition={{ duration: 0.16 }}
            onClick={(e) => e.stopPropagation()}
            className="max-h-[90dvh] w-full max-w-xl overflow-y-auto rounded-2xl border border-[#E2E8F0] bg-white shadow-2xl"
          >
            {/* Header */}
            <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-4">
              <div className="flex items-center gap-3">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-sky-400">
                  <Code2 className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Drop-In Zero-Trust SDK Integration
                  </h3>
                  <p className="text-xs text-slate-500">
                    Protect any React or Node AI agent in 6 lines of code
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close SDK modal"
                onClick={onClose}
                className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Body */}
            <div className="space-y-4 p-5">
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-medium text-emerald-700">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Wraps window.fetch() &amp; globalThis.fetch()
                </span>
                <span className="rounded-full border border-[#E2E8F0] bg-slate-50 px-2.5 py-0.5 font-mono text-[10px] text-slate-600">
                  Zero Proxy Latency &lt; 10ms
                </span>
              </div>

              <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
                <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/70 px-3.5 py-2">
                  <span className="font-mono text-[11px] text-slate-400">
                    src/main.ts · 6 lines
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-200 transition hover:bg-slate-700"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all p-4 font-mono text-xs leading-relaxed text-sky-200">
                  {snippet}
                </pre>
              </div>

              <p className="text-xs leading-relaxed text-slate-500">
                Once installed, outbound requests to OpenAI, Gemini, or custom agent endpoints are automatically scrubbed for Indian PII, checked by the ONNX prompt-injection guard, and held at <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px] text-slate-800">HITL_GATE</code> or aborted with HTTP <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px] text-slate-800">403</code>.
              </p>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
