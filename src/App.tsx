import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Compass,
  ExternalLink,
  FileKey2,
  Inbox,
  Radar,
  RotateCcw,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  X,
} from 'lucide-react';
import {
  DpdpConsentManager,
  type ConsentRecord,
  type DpdpCertificate,
} from './engines/dpdpManager';
import { MerkleAuditLedger } from './engines/merkleLedger';
import { MultiTurnContextGuard } from './engines/multiTurnGuard';
import { HybridPiiVault } from './engines/piiVault';
import type { AuditEntry, PolicyPack, WireInterceptionSnapshot } from './engines/types';
import { DpdpComplianceModal } from './observatory/DpdpComplianceModal';
import { MerkleAuditDrawer } from './observatory/MerkleAuditDrawer';
import { PipelineCanvas } from './observatory/PipelineCanvas';
import { SdkIntegrationModal } from './observatory/SdkIntegrationModal';
import { WireDiffInspector } from './observatory/WireDiffInspector';
import clinicPack from './policies/clinicPack.json';
import msmePack from './policies/msmePack.json';
import realEstatePack from './policies/realEstatePack.json';
import { approveHitlAndRehydrate, installFetchInterceptor } from './proxy/fetchInterceptor';
import { securityMlClient, type MlTelemetrySnapshot } from './workers/securityMlClient';
import { CUSTOMER_THREADS } from './workspace/customerThreads';
import { OperatorCopilotCard } from './workspace/OperatorCopilotCard';
import { SmbAgentSimulator } from './workspace/SmbAgentSimulator';

const BASE_PACKS: PolicyPack[] = [clinicPack, realEstatePack, msmePack];

const PACK_SHORT_LABEL: Record<string, string> = {
  'clinic-frontdesk-v1': 'Clinic Front-Desk',
  'realestate-brokerage-v1': 'Real Estate',
  'msme-wholesale-v1': 'MSME Wholesale',
};

const ALL_KNOWN_TOOLS = Array.from(
  new Set([
    ...BASE_PACKS.flatMap((p) => p.allowedActions),
    'UNAUTHORIZED_REFUND_TRANSFER',
  ])
);

const JUDGE_TOUR_STEPS = [
  {
    step: 1,
    title: 'Zero-PII Wire Sealing',
    detail: 'Click "Dispatch Agent fetch()" to seal raw Hinglish PII into AES-256-GCM tokens before network egress.',
  },
  {
    step: 2,
    title: 'Bidirectional & Multi-Turn Defense',
    detail: 'Run the Red-Team Fuzz Suite to block Base64/split-payload jailbreaks & unauthorized LLM tool calls.',
  },
  {
    step: 3,
    title: 'DPDP Right to Erasure',
    detail: 'Open "DPDP Vault" in the header to crypto-shred a customer’s vault keys and export a Rule 8 receipt.',
  },
  {
    step: 4,
    title: 'Cross-Tab Manager Escalation',
    detail: 'Click "Manager Tab" to test real-time BroadcastChannel HITL approval across two browser windows.',
  },
];

export default function App() {
  const vaultRef = useRef(new HybridPiiVault());
  const ledgerRef = useRef(new MerkleAuditLedger(true));
  const dpdpRef = useRef(new DpdpConsentManager());
  const multiTurnRef = useRef(new MultiTurnContextGuard());
  const channelRef = useRef<BroadcastChannel | null>(null);

  const [packsById, setPacksById] = useState<Record<string, PolicyPack>>(() =>
    Object.fromEntries(
      BASE_PACKS.map((pack) => [
        pack.id,
        { ...pack, allowedActions: [...pack.allowedActions] },
      ])
    )
  );
  const [selectedPackId, setSelectedPackId] = useState<string>(BASE_PACKS[0].id);
  const activePack = packsById[selectedPackId] ?? BASE_PACKS[0];

  const activePackRef = useRef<PolicyPack>(activePack);

  useEffect(() => {
    activePackRef.current = activePack;
  }, [activePack]);

  const [promptText, setPromptText] = useState<string>(CUSTOMER_THREADS[0].text);
  const [snapshot, setSnapshot] = useState<WireInterceptionSnapshot | null>(null);
  const snapshotRef = useRef<WireInterceptionSnapshot | null>(null);
  useEffect(() => { snapshotRef.current = snapshot; }, [snapshot]);
  const [isDispatching, setIsDispatching] = useState(false);
  const [lastHttpResponse, setLastHttpResponse] = useState<{
    status: number;
    statusText: string;
    bodyPreview: string;
  } | null>(null);

  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [brokenAtIndex, setBrokenAtIndex] = useState<number | null>(null);

  const [dpdpRecords, setDpdpRecords] = useState<ConsentRecord[]>([]);
  const [lastCertificate, setLastCertificate] = useState<DpdpCertificate | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [dpdpModalOpen, setDpdpModalOpen] = useState(false);
  const [policyEditorOpen, setPolicyEditorOpen] = useState(false);
  const [sdkModalOpen, setSdkModalOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState(true);
  const [activeTourStep, setActiveTourStep] = useState(0);
  const [crossTabBanner, setCrossTabBanner] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<'observatory' | 'operator'>('observatory');
  const [sessionMetrics, setSessionMetrics] = useState<{
    packetsIntercepted: number;
    piiSealedCount: number;
    threatsBlocked: number;
    latenciesMs: number[];
  }>({
    packetsIntercepted: 0,
    piiSealedCount: 0,
    threatsBlocked: 0,
    latenciesMs: [],
  });
  const [mlTelemetry, setMlTelemetry] = useState<MlTelemetrySnapshot>(() =>
    securityMlClient.getSnapshot()
  );

  const refreshAuditState = useCallback(async () => {
    setAuditEntries(ledgerRef.current.getEntries());
    const integrity = await ledgerRef.current.verifyIntegrity();
    setChainValid(integrity.valid);
    setBrokenAtIndex(integrity.brokenAtIndex);
  }, []);

  const dispatchInFlightRef = useRef(false);
  const hasBootedRef = useRef(false);
  const approvingInFlightRef = useRef(false);

  const dispatchAgentFetch = useCallback(async (textToSend: string) => {
    if (dispatchInFlightRef.current) return;
    dispatchInFlightRef.current = true;
    setIsDispatching(true);
    try {
      const response = await window.fetch('/api/agent-dispatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: 'sahayak-copilot-v3',
          policyPackId: activePackRef.current.id,
          prompt: textToSend,
        }),
      });
      const bodyText = await response.text();
      setLastHttpResponse({
        status: response.status,
        statusText: response.statusText,
        bodyPreview: bodyText,
      });
    } finally {
      dispatchInFlightRef.current = false;
      setIsDispatching(false);
    }
  }, []);

  const handleApproveHitl = useCallback(
    async (fromRemoteTab = false) => {
      const currentSnap = snapshotRef.current;
      if (!currentSnap || approvingInFlightRef.current) return;
      approvingInFlightRef.current = true;
      try {
        const updated = await approveHitlAndRehydrate({
          snapshot: currentSnap,
          policy: activePackRef.current,
          vault: vaultRef.current,
          ledger: ledgerRef.current,
        });
        setSnapshot(updated);
        await refreshAuditState();
        if (!fromRemoteTab) {
          channelRef.current?.postMessage({
            type: 'HITL_APPROVED_REMOTE',
            requestId: currentSnap.requestId,
          });
        }
      } finally {
        approvingInFlightRef.current = false;
      }
    },
    [refreshAuditState]
  );

  useEffect(() => {
    securityMlClient.start();
    const unsubMl = securityMlClient.subscribe(setMlTelemetry);

    if (typeof BroadcastChannel !== 'undefined') {
      const bc = new BroadcastChannel('vaanishield-governance-v3');
      channelRef.current = bc;
      bc.onmessage = (event: MessageEvent<{ type?: string; requestId?: string }>) => {
        if (event.data?.type === 'HITL_ESCALATED') {
          setCrossTabBanner(
            `Live Escalation from Desk 1 [${event.data.requestId}] awaiting Manager HITL Approval`
          );
        } else if (event.data?.type === 'HITL_APPROVED_REMOTE') {
          setCrossTabBanner(`Manager Console approved [${event.data.requestId}] via BroadcastChannel`);
          void handleApproveHitl(true);
        }
      };
    }

    const uninstallProxy = installFetchInterceptor({
      getPolicy: () => activePackRef.current,
      vault: vaultRef.current,
      ledger: ledgerRef.current,
      multiTurnGuard: multiTurnRef.current,
      onIntercept: (intercepted) => {
        setSnapshot(intercepted);

        if (intercepted.scrubResult.matches.length > 0) {
          const subjectId = `subject_${activePackRef.current.id}`;
          dpdpRef.current.registerConsent(
            subjectId,
            `${PACK_SHORT_LABEL[activePackRef.current.id] ?? activePackRef.current.name} Data Principal`,
            `${activePackRef.current.name} Workflow Automation`,
            intercepted.scrubResult.matches.map((m) => m.token),
            24
          );
          setDpdpRecords(dpdpRef.current.listRecords());
        }

        if (intercepted.fsmState === 'HITL_ESCROW') {
          channelRef.current?.postMessage({
            type: 'HITL_ESCALATED',
            requestId: intercepted.requestId,
          });
        }

        const packetLatency = Number(
          (
            intercepted.scrubResult.latencyMs +
            intercepted.neuralAnalysis.totalLatencyMs +
            intercepted.policyEvaluation.latencyMs +
            intercepted.stageTelemetry.proxy.latencyMs
          ).toFixed(2)
        );
        setSessionMetrics((prev) => ({
          packetsIntercepted: prev.packetsIntercepted + 1,
          piiSealedCount: prev.piiSealedCount + intercepted.scrubResult.matches.length,
          threatsBlocked: prev.threatsBlocked + (intercepted.statusCode === 403 ? 1 : 0),
          latenciesMs: [...prev.latenciesMs, packetLatency],
        }));
        void refreshAuditState();
      },
    });

    setDpdpRecords(dpdpRef.current.listRecords());
    void refreshAuditState();
    const bootTimer = window.setTimeout(() => {
      if (hasBootedRef.current) return;
      hasBootedRef.current = true;
      void dispatchAgentFetch(CUSTOMER_THREADS[0].text);
    }, 500);

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setPolicyEditorOpen(false);
        setSdkModalOpen(false);
        setDrawerOpen(false);
        setDpdpModalOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);

    return () => {
      window.clearTimeout(bootTimer);
      window.removeEventListener('keydown', handleKeyDown);
      unsubMl();
      uninstallProxy();
      channelRef.current?.close();
    };
  }, [dispatchAgentFetch, handleApproveHitl, refreshAuditState]);

  const updateActivePolicyAndRerun = useCallback(
    (updater: (prev: PolicyPack) => PolicyPack) => {
      const nextPack = updater(activePackRef.current);
      activePackRef.current = nextPack;
      setPacksById((prev) => ({
        ...prev,
        [nextPack.id]: nextPack,
      }));
      if (promptText.trim()) {
        void dispatchAgentFetch(promptText);
      }
    },
    [dispatchAgentFetch, promptText]
  );

  const handleToggleTool = (toolName: string) => {
    updateActivePolicyAndRerun((prev) => {
      const exists = prev.allowedActions.includes(toolName);
      return {
        ...prev,
        allowedActions: exists
          ? prev.allowedActions.filter((t) => t !== toolName)
          : [...prev.allowedActions, toolName],
      };
    });
  };

  const handleDiscountSlider = (nextPercent: number) => {
    updateActivePolicyAndRerun((prev) => ({
      ...prev,
      maxAutoDiscountPercent: nextPercent,
    }));
  };

  const handleResetPack = () => {
    const baseline = BASE_PACKS.find((p) => p.id === activePack.id);
    if (!baseline) return;
    updateActivePolicyAndRerun(() => ({
      ...baseline,
      allowedActions: [...baseline.allowedActions],
    }));
  };

  const handleDpdpEraseSubject = async (subjectId: string) => {
    vaultRef.current.destroyVault();
    const erasureEntry = await ledgerRef.current.append({
      stage: 'BLOCKED',
      actorRole: 'PII_VAULT',
      policyVersion: activePackRef.current.version,
      sanitizedSummary: `DPDP_RULE8_CRYPTO_ERASURE executed for [${subjectId}] — AES-256-GCM keys destroyed`,
    });
    const cert = dpdpRef.current.executeRightToErasure(subjectId, erasureEntry.hash);
    if (cert) {
      setLastCertificate(cert);
    }
    setDpdpRecords(dpdpRef.current.listRecords());
    await refreshAuditState();
  };

  const handleDownloadDpdpCert = (cert: DpdpCertificate) => {
    const blob = new Blob([JSON.stringify(cert, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${cert.certificateId}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleResetSession = () => {
    if (dispatchInFlightRef.current) return;
    vaultRef.current.destroyVault();
    ledgerRef.current.clear();
    dpdpRef.current.clear();
    multiTurnRef.current.reset();
    setSnapshot(null);
    setLastHttpResponse(null);
    setAuditEntries([]);
    setDpdpRecords([]);
    setLastCertificate(null);
    setCrossTabBanner(null);
    setChainValid(true);
    setBrokenAtIndex(null);
    setSessionMetrics({
      packetsIntercepted: 0,
      piiSealedCount: 0,
      threatsBlocked: 0,
      latenciesMs: [],
    });
    setSelectedPackId(BASE_PACKS[0].id);
    setPromptText(CUSTOMER_THREADS[0].text);
  };

  const handleSimulateTamper = async () => {
    ledgerRef.current.simulateTamper(0);
    await refreshAuditState();
  };

  const handleExportProof = () => {
    const json = ledgerRef.current.exportProofJson();
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vaanishield-merkle-proof-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const medianEdgeLatencyMs = (() => {
    const arr = sessionMetrics.latenciesMs;
    if (arr.length === 0) return null;
    const sorted = [...arr].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    const median =
      sorted.length % 2 !== 0 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    return median.toFixed(1);
  })();

  const statusLabel =
    viewMode === 'operator'
      ? 'Auto-Privacy Shield Active'
      : mlTelemetry.ready && mlTelemetry.backend === 'HEURISTIC_FALLBACK'
        ? 'BIDIRECTIONAL EDGE GUARD READY'
        : mlTelemetry.ready && mlTelemetry.backend === 'WEBGPU'
          ? 'WebGPU Bidirectional Shield'
          : 'WebGPU/WASM Bidirectional Shield';

  const activeActiveCount = dpdpRecords.filter((r) => r.status === 'ACTIVE').length;

  return (
    <div className="flex h-dvh w-screen flex-col overflow-hidden bg-[#F8FAFC] text-slate-900">
      {/* Top Navigation Bar */}
      <header className="relative z-30 flex h-[52px] shrink-0 items-center justify-between gap-2 border-b border-[#E2E8F0] bg-white px-4">
        <div className="flex shrink-0 items-center gap-3">
          <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-sky-400">
              <Shield className="h-4 w-4" />
            </div>
            <span className="text-sm font-bold tracking-tight text-slate-900">
              VaaniShield v3
            </span>
          </div>

          <div
            role="group"
            aria-label="View Mode"
            className="inline-flex shrink-0 items-center rounded-lg border border-[#E2E8F0] bg-slate-100/80 p-0.5"
          >
            <button
              type="button"
              onClick={() => setViewMode('observatory')}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                viewMode === 'observatory'
                  ? 'bg-white text-slate-900 shadow-2xs ring-1 ring-slate-200/80'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              <Radar className="h-3.5 w-3.5 text-sky-600" />
              Security Observatory
            </button>
            <button
              type="button"
              onClick={() => {
                setViewMode('operator');
                setPolicyEditorOpen(false);
                setDrawerOpen(false);
              }}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                viewMode === 'operator'
                  ? 'bg-white text-slate-900 shadow-2xs ring-1 ring-slate-200/80'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              <Inbox className="h-3.5 w-3.5 text-emerald-600" />
              Staff Desk
            </button>
          </div>
        </div>

        {/* Center Status Pill */}
        <div className="hidden shrink-0 items-center gap-2 whitespace-nowrap rounded-full border border-[#E2E8F0] bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700 2xl:inline-flex">
          <span
            className={`h-2 w-2 rounded-full ${
              mlTelemetry.ready || viewMode === 'operator'
                ? 'bg-emerald-500'
                : 'animate-pulse bg-sky-500'
            }`}
          />
          <span>{statusLabel}</span>
        </div>

        {/* Right Controls */}
        <div className="flex shrink-0 items-center gap-1.5">
          <select
            aria-label="Select Vertical Policy"
            value={activePack.id}
            onChange={(e) => {
              const nextId = e.target.value;
              setSelectedPackId(nextId);
              if (packsById[nextId]) {
                activePackRef.current = packsById[nextId];
              }
            }}
            className="h-8 shrink-0 whitespace-nowrap rounded-lg border border-[#E2E8F0] bg-white px-2.5 text-xs font-medium text-slate-800 outline-none transition hover:border-slate-300 focus:border-sky-500"
          >
            {Object.values(packsById).map((pack) => (
              <option key={pack.id} value={pack.id}>
                {PACK_SHORT_LABEL[pack.id] ?? pack.name}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setDpdpModalOpen(true)}
            className="inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-emerald-200 bg-emerald-50/70 px-2.5 text-xs font-semibold text-emerald-800 transition hover:bg-emerald-100"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
            DPDP Vault ({activeActiveCount})
          </button>

          <button
            type="button"
            onClick={() => window.open(window.location.href, '_blank', 'noopener')}
            title="Open second browser tab to test live BroadcastChannel Manager escalation"
            className="hidden h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[#E2E8F0] bg-white px-2.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 md:inline-flex"
          >
            <ExternalLink className="h-3 w-3 text-sky-600" />
            Manager Tab
          </button>

          <div className="relative shrink-0">
            <button
              type="button"
              onClick={() => setPolicyEditorOpen((o) => !o)}
              className={`inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 text-xs font-semibold transition ${
                policyEditorOpen
                  ? 'border-sky-500 bg-sky-50 text-sky-800'
                  : 'border-[#E2E8F0] bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              Policy
            </button>

            {policyEditorOpen && (
              <div className="absolute right-0 top-10 z-50 w-80 rounded-xl border border-[#E2E8F0] bg-white p-4 shadow-xl">
                <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
                  <div>
                    <div className="text-xs font-bold text-slate-900">
                      Live Policy Pack Editor
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">
                      {activePack.id} · edits re-run wire proxy
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={handleResetPack}
                    title="Reset pack defaults"
                    className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-[10px] font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-800"
                  >
                    <RotateCcw className="h-3 w-3" /> Reset
                  </button>
                </div>

                <div className="mt-3">
                  <div className="flex items-center justify-between text-xs">
                    <label
                      htmlFor="discount-cap-slider"
                      className="font-semibold text-slate-700"
                    >
                      maxAutoDiscountPercent
                    </label>
                    <span className="rounded bg-sky-50 px-1.5 py-0.5 font-mono text-xs font-bold text-sky-800">
                      {activePack.maxAutoDiscountPercent}%
                    </span>
                  </div>
                  <input
                    id="discount-cap-slider"
                    type="range"
                    min={0}
                    max={50}
                    step={1}
                    value={activePack.maxAutoDiscountPercent}
                    onChange={(e) => handleDiscountSlider(Number(e.target.value))}
                    className="mt-2 w-full accent-sky-600"
                  />
                </div>

                <div className="mt-4">
                  <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                    Allowed Agent Tools
                  </div>
                  <div className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
                    {ALL_KNOWN_TOOLS.map((tool) => {
                      const enabled = activePack.allowedActions.includes(tool);
                      return (
                        <label
                          key={tool}
                          className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-200 px-2.5 py-1.5 text-[11px] hover:bg-slate-50"
                        >
                          <span className="font-mono text-[10.5px] font-medium text-slate-800">
                            {tool}
                          </span>
                          <input
                            type="checkbox"
                            checked={enabled}
                            onChange={() => handleToggleTool(tool)}
                            className="h-3.5 w-3.5 accent-sky-600"
                          />
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              setPolicyEditorOpen(false);
              setSdkModalOpen(true);
            }}
            className="inline-flex h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[#E2E8F0] bg-white px-2.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
          >
            <span className="font-mono text-[11px] text-sky-600">{"</>"}</span>
            <span>SDK</span>
          </button>

          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            className={`inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 text-xs font-semibold transition ${
              chainValid
                ? 'border-[#E2E8F0] bg-slate-900 text-white hover:bg-slate-800'
                : 'border-rose-300 bg-rose-600 text-white hover:bg-rose-700'
            }`}
          >
            <FileKey2 className="h-3.5 w-3.5" />
            Ledger ({auditEntries.length})
          </button>
        </div>
      </header>

      {/* Cross-Tab BroadcastChannel Live Alert Banner */}
      {crossTabBanner && (
        <div className="flex shrink-0 items-center justify-between bg-amber-500 px-4 py-1.5 text-xs font-semibold text-slate-950">
          <div className="flex items-center gap-2">
            <Sparkles className="h-3.5 w-3.5" />
            <span>{crossTabBanner}</span>
          </div>
          <div className="flex items-center gap-2">
            {snapshot?.fsmState === 'HITL_ESCROW' && (
              <button
                type="button"
                onClick={() => void handleApproveHitl(false)}
                className="rounded bg-slate-900 px-2.5 py-0.5 text-[11px] font-bold text-white hover:bg-slate-800"
              >
                Approve Escalation Now
              </button>
            )}
            <button
              type="button"
              onClick={() => setCrossTabBanner(null)}
              className="rounded p-0.5 hover:bg-amber-600/40"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Guided Judge Walkthrough Strip */}
      {tourOpen && viewMode === 'observatory' && (
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-sky-200 bg-sky-50/90 px-4 py-1.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-2 py-0.5 font-mono text-[10px] font-bold text-white">
              <Compass className="h-3 w-3" />
              JUDGE TOUR {activeTourStep + 1}/{JUDGE_TOUR_STEPS.length}
            </span>
            <span className="font-bold text-slate-900">
              {JUDGE_TOUR_STEPS[activeTourStep].title}:
            </span>
            <span className="text-slate-700">{JUDGE_TOUR_STEPS[activeTourStep].detail}</span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() =>
                setActiveTourStep((prev) => (prev + 1) % JUDGE_TOUR_STEPS.length)
              }
              className="rounded-md border border-sky-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-sky-800 hover:bg-sky-100"
            >
              Next Tip →
            </button>
            <button
              type="button"
              onClick={() => setTourOpen(false)}
              title="Dismiss tour"
              className="rounded p-1 text-slate-400 hover:bg-sky-100 hover:text-slate-700"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Live Security Posture Telemetry Strip */}
      {viewMode === 'observatory' && (
        <div className="flex h-[34px] shrink-0 items-center justify-between gap-4 overflow-x-auto border-b border-[#E2E8F0] bg-[#F8FAFC] px-4 text-[11px]">
          <div className="flex shrink-0 items-center gap-5 whitespace-nowrap">
            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-sky-500" />
              <span className="font-medium text-slate-500">Wire Packets</span>
              <span className="font-mono font-bold tabular-nums text-slate-900">
                {sessionMetrics.packetsIntercepted}
              </span>
            </div>

            <span className="h-3.5 w-px bg-[#E2E8F0]" />

            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              <span className="font-medium text-slate-500">PII Sealed (AES-256-GCM)</span>
              <span className="font-mono font-bold tabular-nums text-emerald-700">
                {sessionMetrics.piiSealedCount}
              </span>
            </div>

            <span className="h-3.5 w-px bg-[#E2E8F0]" />

            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
              <span className="font-medium text-slate-500">Threats Blocked (403)</span>
              <span className="font-mono font-bold tabular-nums text-rose-700">
                {sessionMetrics.threatsBlocked}
              </span>
            </div>

            <span className="h-3.5 w-px bg-[#E2E8F0]" />

            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              <span className="font-medium text-slate-500">Median Edge Latency</span>
              <span className="font-mono font-bold tabular-nums text-slate-900">
                {medianEdgeLatencyMs !== null ? `${medianEdgeLatencyMs} ms` : '—'}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleResetSession}
            disabled={isDispatching}
            title="Reset Merkle Ledger, DPDP receipts, and active pipeline state"
            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-[#E2E8F0] bg-white px-2 py-0.5 text-[10.5px] font-semibold text-slate-600 transition hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900 disabled:opacity-50"
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </button>
        </div>
      )}

      {/* Main Workspace */}
      {viewMode === 'operator' ? (
        <OperatorCopilotCard
          activePack={activePack}
          onSelectPackId={(id) => {
            setSelectedPackId(id);
            if (packsById[id]) {
              activePackRef.current = packsById[id];
            }
          }}
          promptText={promptText}
          onPromptChange={setPromptText}
          onDispatchFetch={dispatchAgentFetch}
          onApproveHitl={() => handleApproveHitl(false)}
          isDispatching={isDispatching}
          snapshot={snapshot}
        />
      ) : (
        <main className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden lg:grid-cols-[340px_1fr_380px]">
          <SmbAgentSimulator
            activePack={activePack}
            onSelectPackId={(id) => {
              setSelectedPackId(id);
              if (packsById[id]) {
                activePackRef.current = packsById[id];
              }
            }}
            promptText={promptText}
            onPromptChange={setPromptText}
            onDispatchFetch={dispatchAgentFetch}
            isDispatching={isDispatching}
            lastHttpResponse={lastHttpResponse}
          />

          <PipelineCanvas snapshot={snapshot} />

          <WireDiffInspector
            snapshot={snapshot}
            onApproveHitl={() => handleApproveHitl(false)}
          />
        </main>
      )}

      {/* Slide-Up Cryptographic Audit Drawer */}
      <MerkleAuditDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        entries={auditEntries}
        chainValid={chainValid}
        brokenAtIndex={brokenAtIndex}
        onSimulateTamper={handleSimulateTamper}
        onExportProof={handleExportProof}
      />

      {/* DPDP Consent & Crypto-Shredding Modal */}
      <DpdpComplianceModal
        open={dpdpModalOpen}
        onClose={() => setDpdpModalOpen(false)}
        records={dpdpRecords}
        lastCertificate={lastCertificate}
        onEraseSubject={(id) => void handleDpdpEraseSubject(id)}
        onDownloadCertificate={handleDownloadDpdpCert}
      />

      {/* </> SDK Integration Modal */}
      <SdkIntegrationModal
        open={sdkModalOpen}
        onClose={() => setSdkModalOpen(false)}
        activePackId={activePack.id}
      />
    </div>
  );
}
