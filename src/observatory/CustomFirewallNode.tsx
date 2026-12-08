import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import { motion } from 'framer-motion';
import {
  Activity,
  CheckCircle2,
  Cpu,
  FileKey2,
  GitBranch,
  Lock,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import type { SecurityFsmState, StageStatus, StageTelemetry } from '../engines/types';

export type StageId = StageTelemetry['stageId'];

export interface FirewallNodeData extends Record<string, unknown> {
  stageId: StageId;
  code: string;
  title: string;
  subtitle: string;
  status: StageStatus;
  latencyMs: number | null;
  maxLatencyMs: number;
  cryptoState: string;
  cryptoBadge: string;
  fsmState: SecurityFsmState | 'IDLE';
  selected: boolean;
}

function StageIcon({ stageId, status }: { stageId: StageId; status: StageStatus }) {
  const cls =
    status === 'blocked'
      ? 'text-rose-600'
      : status === 'pending_hitl'
        ? 'text-amber-600'
        : status === 'passed'
          ? 'text-emerald-600'
          : status === 'executed'
            ? 'text-sky-600'
            : 'text-slate-400';

  switch (stageId) {
    case 'proxy':
      return <Activity className={`h-3.5 w-3.5 ${cls}`} />;
    case 'pii':
      return <Lock className={`h-3.5 w-3.5 ${cls}`} />;
    case 'neural':
      return <Cpu className={`h-3.5 w-3.5 ${cls}`} />;
    case 'policy':
      return <GitBranch className={`h-3.5 w-3.5 ${cls}`} />;
    case 'hitl':
      return <UserCheck className={`h-3.5 w-3.5 ${cls}`} />;
    case 'ledger':
      return <FileKey2 className={`h-3.5 w-3.5 ${cls}`} />;
  }
}

export function StatusBadge({ status }: { status: StageStatus }) {
  switch (status) {
    case 'passed':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-emerald-100/80 px-1.5 py-0.5 font-mono text-[9px] font-bold text-emerald-800 ring-1 ring-emerald-300/70">
          <CheckCircle2 className="h-2.5 w-2.5" /> PASS
        </span>
      );
    case 'executed':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-sky-100/80 px-1.5 py-0.5 font-mono text-[9px] font-bold text-sky-800 ring-1 ring-sky-300/70">
          <ShieldCheck className="h-2.5 w-2.5" /> EXEC
        </span>
      );
    case 'pending_hitl':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-amber-100/90 px-1.5 py-0.5 font-mono text-[9px] font-bold text-amber-900 ring-1 ring-amber-300/80">
          ESCROW
        </span>
      );
    case 'blocked':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-rose-100/90 px-1.5 py-0.5 font-mono text-[9px] font-bold text-rose-800 ring-1 ring-rose-300/80">
          <ShieldAlert className="h-2.5 w-2.5" /> BLOCK
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] font-medium text-slate-500">
          IDLE
        </span>
      );
  }
}

export function CustomFirewallNode({ data }: NodeProps<Node<FirewallNodeData>>) {
  const isQuarantined = data.status === 'blocked' || data.fsmState === 'QUARANTINED';
  const isEscrow = data.status === 'pending_hitl' || data.fsmState === 'HITL_ESCROW';

  const borderTone = data.selected
    ? 'border-sky-600 ring-2 ring-sky-500/35 shadow-md'
    : isQuarantined
      ? 'border-rose-500 ring-2 ring-rose-500/25 shadow-md shadow-rose-500/15'
      : isEscrow
        ? 'border-amber-400 ring-2 ring-amber-400/30 shadow-md shadow-amber-500/15'
        : data.status === 'passed'
          ? 'border-emerald-400 shadow-sm shadow-emerald-500/10'
          : data.status === 'executed'
            ? 'border-sky-400 shadow-sm shadow-sky-500/10'
            : 'border-[#CBD5E1] shadow-2xs';

  const headerTone =
    data.status === 'blocked'
      ? 'border-rose-200/80 bg-rose-50/70'
      : data.status === 'pending_hitl'
        ? 'border-amber-200/80 bg-amber-50/70'
        : data.status === 'passed'
          ? 'border-emerald-200/80 bg-emerald-50/70'
          : data.status === 'executed'
            ? 'border-sky-200/80 bg-sky-50/70'
            : 'border-slate-200/80 bg-slate-50/90';

  const ledClass =
    data.status === 'blocked'
      ? 'bg-rose-500 shadow-[0_0_6px_rgba(244,63,94,0.8)]'
      : data.status === 'pending_hitl'
        ? 'bg-amber-500 animate-pulse shadow-[0_0_6px_rgba(245,158,11,0.75)]'
        : data.status === 'passed'
          ? 'bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.75)]'
          : data.status === 'executed'
            ? 'bg-sky-500 shadow-[0_0_6px_rgba(14,165,233,0.75)]'
            : 'bg-slate-300';

  const barTone =
    data.status === 'blocked'
      ? 'bg-rose-500'
      : data.status === 'pending_hitl'
        ? 'bg-amber-500'
        : data.status === 'executed'
          ? 'bg-sky-500'
          : 'bg-emerald-500';

  const latencyRatio =
    data.latencyMs !== null && data.maxLatencyMs > 0
      ? Math.min(100, Math.max(8, Math.round((data.latencyMs / data.maxLatencyMs) * 100)))
      : 0;

  return (
    <motion.div
      initial={{ opacity: 0.9, scale: 0.97 }}
      animate={
        isQuarantined
          ? {
              opacity: 1,
              scale: [1, 1.02, 1],
              transition: { duration: 0.45, ease: 'easeOut' },
            }
          : isEscrow
            ? {
                opacity: 1,
                scale: [1, 1.015, 1],
                transition: { duration: 0.55, ease: 'easeOut' },
              }
            : { opacity: 1, scale: 1, transition: { duration: 0.2 } }
      }
      className={`w-[254px] cursor-pointer overflow-hidden rounded-lg border bg-white transition hover:border-sky-500 ${borderTone}`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-white !bg-slate-500" />
      <Handle type="target" position={Position.Top} className="!h-2 !w-2 !border-white !bg-slate-500" />

      {/* Hardware Telemetry Header */}
      <div className={`flex items-center justify-between border-b px-2.5 py-1.5 ${headerTone}`}>
        <div className="flex items-center gap-1.5">
          <motion.span
            animate={
              isQuarantined || isEscrow
                ? { scale: [1, 1.35, 1], opacity: [1, 0.65, 1] }
                : { scale: 1, opacity: 1 }
            }
            transition={
              isQuarantined || isEscrow
                ? { repeat: Infinity, duration: 1.6, ease: 'easeInOut' }
                : undefined
            }
            className={`h-2 w-2 rounded-full ${ledClass}`}
          />
          <span className="font-mono text-[9.5px] font-bold tracking-wider text-slate-700">
            NODE {data.code}
          </span>
        </div>

        <div className="flex items-center gap-1">
          <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[8.5px] font-semibold text-sky-300">
            {data.cryptoBadge}
          </span>
          <StatusBadge status={data.status} />
        </div>
      </div>

      {/* Body */}
      <div className="p-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-slate-200 bg-slate-50">
              <StageIcon stageId={data.stageId} status={data.status} />
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-bold text-slate-900">{data.title}</div>
              <div className="truncate text-[10px] text-slate-500">{data.subtitle}</div>
            </div>
          </div>
          <span className="shrink-0 font-mono text-[10px] font-bold text-slate-800">
            {data.latencyMs !== null ? `${data.latencyMs}ms` : '—'}
          </span>
        </div>

        {/* Execution Latency Bar */}
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
          <div
            className={`h-full transition-all duration-300 ${barTone}`}
            style={{ width: `${latencyRatio}%` }}
          />
        </div>

        {/* FSM State + Cryptographic Digest */}
        <div className="mt-2 flex items-center justify-between gap-1.5 font-mono text-[9px]">
          <span className="shrink-0 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-semibold text-slate-700">
            {data.fsmState}
          </span>
          <span className="truncate text-slate-400" title={data.cryptoState}>
            {data.cryptoState}
          </span>
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-white !bg-slate-500" />
      <Handle type="source" position={Position.Bottom} className="!h-2 !w-2 !border-white !bg-slate-500" />
    </motion.div>
  );
}
