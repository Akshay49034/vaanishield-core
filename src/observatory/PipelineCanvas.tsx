import { useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  useReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import { ArrowRight, X } from 'lucide-react';
import type { StageTelemetry, WireInterceptionSnapshot } from '../engines/types';
import {
  CustomFirewallNode,
  StatusBadge,
  type FirewallNodeData,
  type StageId,
} from './CustomFirewallNode';

const DEFAULT_STAGE_META: Array<{
  id: StageId;
  code: string;
  title: string;
  subtitle: string;
  defaultBadge: string;
  x: number;
  y: number;
}> = [
  {
    id: 'proxy',
    code: '01',
    title: 'Fetch Wire Proxy',
    subtitle: 'window.fetch() POST trap',
    defaultBadge: 'WIRE-TRAP',
    x: 160,
    y: 25,
  },
  {
    id: 'pii',
    code: '02',
    title: 'AES-GCM PII Vault',
    subtitle: 'Verhoeff + Regex + NER',
    defaultBadge: 'AES-256-GCM',
    x: 160,
    y: 175,
  },
  {
    id: 'neural',
    code: '03',
    title: 'ONNX Neural Guard',
    subtitle: 'Prompt-Injection Guard',
    defaultBadge: 'WASM',
    x: 160,
    y: 325,
  },
  {
    id: 'policy',
    code: '04',
    title: 'Policy Graph Engine',
    subtitle: 'Tools & Discount Cap',
    defaultBadge: 'FSM',
    x: 160,
    y: 475,
  },
  {
    id: 'hitl',
    code: '05',
    title: 'HITL Escrow Gate',
    subtitle: 'Human Gate + Decrypt',
    defaultBadge: 'FSM-ESCROW',
    x: 160,
    y: 625,
  },
  {
    id: 'ledger',
    code: '06',
    title: 'SHA-256 Merkle Ledger',
    subtitle: 'Tamper-Evident Proof',
    defaultBadge: 'SHA-256',
    x: 160,
    y: 775,
  },
];

const NODE_TYPES = {
  firewallNode: CustomFirewallNode,
};

function AutoFitOnDrawerToggle({ drawerOpen }: { drawerOpen: boolean }) {
  const { fitView } = useReactFlow();

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fitView({ padding: 0.16, duration: 200 });
    }, 45);
    return () => window.clearTimeout(timer);
  }, [drawerOpen, fitView]);

  return null;
}

interface PipelineCanvasProps {
  snapshot: WireInterceptionSnapshot | null;
}

export function PipelineCanvas({ snapshot }: PipelineCanvasProps) {
  const [selectedStageId, setSelectedStageId] = useState<StageId | null>(null);

  useEffect(() => {
    if (!selectedStageId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedStageId(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedStageId]);

  const maxLatencyMs = useMemo(() => {
    if (!snapshot) return 10;
    const values = Object.values(snapshot.stageTelemetry).map((s) => s.latencyMs);
    return Math.max(5, ...values);
  }, [snapshot]);

  const nodes = useMemo<Node<FirewallNodeData>[]>(() => {
    return DEFAULT_STAGE_META.map((meta) => {
      const telemetry = snapshot?.stageTelemetry[meta.id];
      return {
        id: meta.id,
        type: 'firewallNode',
        position: { x: meta.x, y: meta.y },
        data: {
          stageId: meta.id,
          code: meta.code,
          title: meta.title,
          subtitle: meta.subtitle,
          status: telemetry?.status ?? 'idle',
          latencyMs: telemetry ? telemetry.latencyMs : null,
          maxLatencyMs,
          cryptoState: telemetry?.cryptoState ?? 'awaiting_wire_traffic',
          cryptoBadge: telemetry?.cryptoBadge ?? meta.defaultBadge,
          fsmState: telemetry?.fsmState ?? 'IDLE',
          selected: selectedStageId === meta.id,
        },
      };
    });
  }, [snapshot, selectedStageId, maxLatencyMs]);

  const edges = useMemo<Edge[]>(() => {
    const isBlocked = snapshot?.policyEvaluation.status === 'BLOCKED';
    const hasSnapshot = Boolean(snapshot);

    const edgeColor = (targetId: StageId) => {
      if (!hasSnapshot) return '#CBD5E1';
      const st = snapshot?.stageTelemetry[targetId]?.status;
      if (st === 'blocked') return '#E11D48';
      if (st === 'pending_hitl') return '#D97706';
      if (st === 'executed') return '#0284C7';
      return '#10B981';
    };

    const pairs: Array<{ id: string; source: StageId; target: StageId }> = [
      { id: 'e-proxy-pii', source: 'proxy', target: 'pii' },
      { id: 'e-pii-neural', source: 'pii', target: 'neural' },
      { id: 'e-neural-policy', source: 'neural', target: 'policy' },
      { id: 'e-policy-hitl', source: 'policy', target: 'hitl' },
      { id: 'e-hitl-ledger', source: 'hitl', target: 'ledger' },
    ];

    return pairs.map((pair) => {
      const color = edgeColor(pair.target);
      return {
        id: pair.id,
        source: pair.source,
        target: pair.target,
        type: 'smoothstep',
        animated: hasSnapshot && !(isBlocked && pair.target === 'hitl'),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 15,
          height: 15,
          color,
        },
        style: {
          stroke: color,
          strokeWidth: hasSnapshot ? 2 : 1.5,
          strokeDasharray: '6 4',
        },
      };
    });
  }, [snapshot]);

  const selectedTelemetry: StageTelemetry | null = useMemo(() => {
    if (!selectedStageId) return null;
    if (snapshot?.stageTelemetry[selectedStageId]) {
      return snapshot.stageTelemetry[selectedStageId];
    }
    const meta = DEFAULT_STAGE_META.find((m) => m.id === selectedStageId);
    if (!meta) return null;
    return {
      stageId: meta.id,
      label: `${meta.code}. ${meta.title}`,
      status: 'idle',
      latencyMs: 0,
      inputTokens: ['awaiting dispatch'],
      outputTokens: ['none'],
      cryptoState: 'GENESIS (no blocks yet)',
      cryptoBadge: meta.defaultBadge,
      fsmState: 'IDLE',
      fsmTrace: [],
      summary: 'Click "Dispatch Agent fetch()" in Sahayak AI to inspect live wire telemetry.',
    };
  }, [selectedStageId, snapshot]);

  return (
    <section className="relative flex h-full min-h-0 flex-col overflow-hidden bg-[#F8FAFC]">
      {/* Canvas Header Strip */}
      <div className="flex shrink-0 items-center justify-between border-b border-[#E2E8F0] bg-white px-4 py-2.5">
        <div className="min-w-0">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
            Zero-Trust Interception Pipeline
          </h2>
          <p className="truncate text-[11px] text-slate-500">
            Click any hardware node to inspect tokens, AES-GCM/SHA-256 state &amp; FSM trace
          </p>
        </div>
        {snapshot ? (
          <span
            className={`shrink-0 whitespace-nowrap rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold ${
              snapshot.abortedBeforeNetwork
                ? 'border-rose-200 bg-rose-50 text-rose-700'
                : snapshot.finalRehydratedOutput
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                  : 'border-amber-200 bg-amber-50 text-amber-800'
            }`}
          >
            {snapshot.fsmState} ·{' '}
            {snapshot.abortedBeforeNetwork
              ? '403 ABORTED'
              : snapshot.finalRehydratedOutput
                ? '200 SENT'
                : '202 ESCROW'}
          </span>
        ) : (
          <span className="shrink-0 whitespace-nowrap rounded-md border border-[#E2E8F0] bg-slate-50 px-2.5 py-1 font-mono text-[11px] text-slate-500">
            INITIALIZING…
          </span>
        )}
      </div>

      {/* ReactFlow DAG (resizes cleanly when drawer opens) */}
      <div className="relative min-h-0 flex-1">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodeClick={(_event, node) =>
            setSelectedStageId((curr) => (curr === node.id ? null : (node.id as StageId)))
          }
          fitView
          fitViewOptions={{ padding: 0.16 }}
          nodesDraggable={false}
          proOptions={{ hideAttribution: true }}
        >
          <AutoFitOnDrawerToggle drawerOpen={Boolean(selectedTelemetry)} />
          <Background color="#CBD5E1" gap={18} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>

      {/* Docked Bottom Node Telemetry & FSM Trace Drawer */}
      {selectedTelemetry && (
        <div className="max-h-[44%] shrink-0 overflow-y-auto border-t border-[#CBD5E1] bg-white p-3.5 shadow-[0_-4px_16px_rgba(15,23,42,0.06)]">
          <div className="flex items-start justify-between gap-3 border-b border-slate-100 pb-2">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs font-bold text-slate-900">
                  {selectedTelemetry.label}
                </span>
                <StatusBadge status={selectedTelemetry.status} />
                <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300">
                  {selectedTelemetry.cryptoBadge}
                </span>
                <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-700">
                  FSM: {selectedTelemetry.fsmState}
                </span>
                <span className="font-mono text-[11px] font-semibold text-sky-700">
                  {selectedTelemetry.latencyMs} ms
                </span>
              </div>
              <p className="mt-1 break-words text-[11px] text-slate-600">
                {selectedTelemetry.summary}
              </p>
            </div>
            <button
              type="button"
              aria-label="Close stage telemetry card"
              onClick={() => setSelectedStageId(null)}
              className="shrink-0 rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-2.5 grid grid-cols-1 gap-2.5 text-[11px] sm:grid-cols-3">
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-2">
              <div className="mb-1 font-mono text-[10px] font-semibold uppercase text-slate-500">
                Input Tokens
              </div>
              <div className="flex flex-wrap gap-1">
                {selectedTelemetry.inputTokens.map((tok, idx) => (
                  <span
                    key={`${tok}-${idx}`}
                    className="break-all rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-700 ring-1 ring-slate-200"
                  >
                    {tok}
                  </span>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-2">
              <div className="mb-1 font-mono text-[10px] font-semibold uppercase text-slate-500">
                Output Tokens
              </div>
              <div className="flex flex-wrap gap-1">
                {selectedTelemetry.outputTokens.map((tok, idx) => (
                  <span
                    key={`${tok}-${idx}`}
                    className="break-all rounded bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800 ring-1 ring-sky-200"
                  >
                    {tok}
                  </span>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-2">
              <div className="mb-1 font-mono text-[10px] font-semibold uppercase text-slate-500">
                Cryptographic State
              </div>
              <div
                className="break-all font-mono text-[10px] font-semibold text-emerald-700"
                title={selectedTelemetry.cryptoState}
              >
                {selectedTelemetry.cryptoState}
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                Exec: {selectedTelemetry.latencyMs} ms
              </div>
            </div>
          </div>

          {/* Deterministic FSM Transition Trace */}
          {snapshot && snapshot.fsmTrace.length > 0 && (
            <div className="mt-2.5 rounded-lg border border-slate-200 bg-slate-50/80 p-2">
              <div className="mb-1 flex items-center justify-between font-mono text-[10px] font-semibold uppercase text-slate-500">
                <span>
                  Deterministic FSM Invariant Trace ({snapshot.fsmTrace.length} transitions)
                </span>
                <span className="text-emerald-700">INVARIANTS VERIFIED</span>
              </div>
              <div className="flex flex-wrap items-center gap-1 font-mono text-[10px]">
                {snapshot.fsmTrace.map((step, idx) => {
                  const isCurrent = step.to === selectedTelemetry.fsmState;
                  return (
                    <div key={step.step} className="flex items-center gap-1">
                      {idx > 0 && <ArrowRight className="h-3 w-3 text-slate-400" />}
                      <span
                        title={step.guardCondition}
                        className={`rounded px-1.5 py-0.5 font-semibold ${
                          step.to === 'QUARANTINED'
                            ? 'bg-rose-100 text-rose-800 ring-1 ring-rose-300'
                            : isCurrent
                              ? 'bg-slate-900 text-white'
                              : 'bg-white text-slate-700 ring-1 ring-slate-200'
                        }`}
                      >
                        {step.to}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
