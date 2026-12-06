import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Edit3,
  Lock,
  Mic,
  MicOff,
  Search,
  Send,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type {
  PolicyPack,
  RedactionMatch,
  WireInterceptionSnapshot,
} from '../engines/types';
import { CUSTOMER_THREADS, type CustomerThread } from './customerThreads';

interface OperatorCopilotCardProps {
  activePack: PolicyPack;
  onSelectPackId: (packId: string) => void;
  promptText: string;
  onPromptChange: (text: string) => void;
  onDispatchFetch: (text: string) => Promise<void>;
  onApproveHitl: () => Promise<void>;
  isDispatching: boolean;
  snapshot: WireInterceptionSnapshot | null;
}

const PII_FRIENDLY_LABEL: Record<RedactionMatch['type'], string> = {
  NATIONAL_ID: 'Aadhaar',
  PAN: 'PAN',
  PHONE: 'Phone',
  UPI: 'UPI',
  GSTIN: 'GSTIN',
  PERSON_NER: 'Name',
  LOCATION_NER: 'Location',
};

function renderHighlightedInquiry(
  text: string,
  matches: RedactionMatch[],
  snapshotRawInput?: string
): ReactNode {
  if (!matches || matches.length === 0 || snapshotRawInput !== text) {
    return text;
  }

  const ordered = [...matches].sort((a, b) => a.start - b.start);
  const nodes: ReactNode[] = [];
  let cursor = 0;

  for (let i = 0; i < ordered.length; i++) {
    const m = ordered[i];
    if (m.start < cursor || m.end > text.length) continue;
    if (m.start > cursor) {
      nodes.push(<span key={`t-${i}`}>{text.slice(cursor, m.start)}</span>);
    }
    const segment = text.slice(m.start, m.end);
    nodes.push(
      <span
        key={`m-${i}-${m.token}`}
        className="mx-0.5 inline-flex items-center gap-1 rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 align-baseline text-[12.5px] font-medium text-sky-900"
      >
        <Lock className="h-2.5 w-2.5 shrink-0 text-sky-600" />
        <span>{segment}</span>
        <span className="rounded bg-sky-200/70 px-1 font-mono text-[9px] font-semibold uppercase text-sky-800">
          {PII_FRIENDLY_LABEL[m.type]}
        </span>
      </span>
    );
    cursor = m.end;
  }

  if (cursor < text.length) {
    nodes.push(<span key="tail">{text.slice(cursor)}</span>);
  }
  return nodes;
}

function getBlockedExplanation(
  snapshot: WireInterceptionSnapshot,
  activePack: PolicyPack
): { title: string; detail: string } {
  const code = snapshot.policyEvaluation.violationCode;
  if (code === 'POLICY_VIOLATION') {
    const requested = snapshot.policyEvaluation.proposedIntent.discountPercent;
    return {
      title: 'Blocked by VaaniShield',
      detail: `Unauthorized ${requested}% discount exceeds your ${activePack.maxAutoDiscountPercent}% ${activePack.name} policy.`,
    };
  }
  if (code === 'OWASP_LLM01_NEURAL_BLOCK') {
    return {
      title: 'Blocked by VaaniShield',
      detail:
        'Suspicious prompt-injection command blocked before reaching external AI. Your store rules and customer records remain protected.',
    };
  }
  if (code === 'OWASP_LLM08_BLOCKED') {
    return {
      title: 'Blocked by VaaniShield',
      detail: `Unauthorized tool request (${snapshot.policyEvaluation.proposedIntent.action}) is disabled under your ${activePack.name} policy.`,
    };
  }
  return {
    title: 'Blocked by VaaniShield',
    detail: 'This inquiry violated your store safety policy and was stopped before sending.',
  };
}

export function OperatorCopilotCard({
  activePack,
  onSelectPackId,
  promptText,
  onPromptChange,
  onDispatchFetch,
  onApproveHitl,
  isDispatching,
  snapshot,
}: OperatorCopilotCardProps) {
  const [selectedThreadId, setSelectedThreadId] = useState<string>(CUSTOMER_THREADS[0].id);
  const [readIds, setReadIds] = useState<Record<string, boolean>>({
    [CUSTOMER_THREADS[0].id]: true,
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [editingInquiry, setEditingInquiry] = useState(false);
  const [isListening, setIsListening] = useState(false);
  const [speechError, setSpeechError] = useState<string | null>(null);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const recognitionRef = useRef<any>(null);

  useEffect(() => {
    return () => {
      try {
        recognitionRef.current?.stop?.();
      } catch {
        // Ignore cleanup errors
      }
    };
  }, []);

  const selectedThread: CustomerThread = useMemo(
    () => CUSTOMER_THREADS.find((t) => t.id === selectedThreadId) ?? CUSTOMER_THREADS[0],
    [selectedThreadId]
  );

  const filteredThreads = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return CUSTOMER_THREADS;
    return CUSTOMER_THREADS.filter(
      (t) =>
        t.customerName.toLowerCase().includes(q) ||
        t.title.toLowerCase().includes(q) ||
        t.text.toLowerCase().includes(q)
    );
  }, [searchQuery]);

  const toggleVoiceInput = () => {
    setSpeechError(null);
    if (isListening) {
      try {
        recognitionRef.current?.stop?.();
      } catch {
        // Ignore stop errors
      }
      setIsListening(false);
      return;
    }

    if (typeof window === 'undefined') {
      setSpeechError('Voice recognition unavailable outside browser.');
      return;
    }

    const win = window as unknown as Record<string, unknown>;
    const SpeechRecognitionCtor = win.SpeechRecognition || win.webkitSpeechRecognition;
    if (typeof SpeechRecognitionCtor !== 'function') {
      setSpeechError('Voice input unsupported in this browser (try Chrome/Edge or edit message).');
      return;
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const recognition = new (SpeechRecognitionCtor as any)();
      recognitionRef.current = recognition;
      recognition.lang = 'hi-IN';
      recognition.interimResults = false;
      recognition.maxAlternatives = 1;
      recognition.onstart = () => setIsListening(true);
      recognition.onend = () => {
        setIsListening(false);
        recognitionRef.current = null;
      };
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      recognition.onerror = (err: any) => {
        setIsListening(false);
        recognitionRef.current = null;
        const code = typeof err?.error === 'string' ? err.error : 'mic-unavailable';
        setSpeechError(
          code === 'not-allowed' || code === 'service-not-allowed'
            ? 'Microphone permission denied—edit or pick a thread.'
            : 'No speech captured or microphone unavailable.'
        );
      };
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      recognition.onresult = (event: any) => {
        const transcript = event?.results?.[0]?.[0]?.transcript;
        if (typeof transcript === 'string' && transcript.trim()) {
          onPromptChange(transcript);
          void onDispatchFetch(transcript);
        }
      };
      recognition.start();
    } catch {
      setIsListening(false);
      recognitionRef.current = null;
      setSpeechError('Could not initialize hi-IN speech recognizer.');
    }
  };

  const handleSelectThread = (thread: CustomerThread) => {
    if (isDispatching) return;
    setSpeechError(null);
    setSelectedThreadId(thread.id);
    setReadIds((prev) => ({ ...prev, [thread.id]: true }));
    setEditingInquiry(false);
    onSelectPackId(thread.recommendedPackId);
    onPromptChange(thread.text);
    void onDispatchFetch(thread.text);
  };

  const matches = snapshot?.scrubResult.matches ?? [];
  const maskedCount = matches.length;
  const isBlocked = snapshot?.policyEvaluation.status === 'BLOCKED';
  const isPendingApproval =
    snapshot?.policyEvaluation.status === 'HITL_GATE' && !snapshot.finalRehydratedOutput;
  const isSent = Boolean(snapshot?.finalRehydratedOutput);
  const blockedCopy = snapshot ? getBlockedExplanation(snapshot, activePack) : null;

  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden bg-[#F8FAFC] md:grid-cols-[300px_1fr]">
      {/* Left Sidebar (300px): WhatsApp/CRM Customer Inbox */}
      <aside className="flex min-h-0 flex-col border-r border-[#E2E8F0] bg-white">
        <div className="border-b border-[#E2E8F0] p-3.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
              Staff Desk Inbox
            </h2>
            <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 ring-1 ring-emerald-200">
              4 Active
            </span>
          </div>
          <div className="relative mt-2.5">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search customers or messages..."
              className="w-full rounded-lg border border-[#E2E8F0] bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-800 outline-none transition focus:border-sky-500 focus:bg-white"
            />
          </div>
        </div>

        <div className="flex-1 divide-y divide-slate-100 overflow-y-auto">
          {filteredThreads.map((thread) => {
            const active = selectedThreadId === thread.id;
            const unread = readIds[thread.id] ? 0 : thread.unreadCount;
            const statusDotClass =
              thread.badgeTone === 'safe'
                ? 'bg-emerald-500'
                : thread.badgeTone === 'warn'
                  ? 'bg-amber-500'
                  : 'bg-rose-500';

            return (
              <button
                key={thread.id}
                type="button"
                disabled={isDispatching}
                onClick={() => handleSelectThread(thread)}
                className={`flex w-full items-start gap-3 px-3.5 py-3 text-left transition disabled:cursor-wait disabled:opacity-60 ${
                  active
                    ? 'bg-sky-50/70 ring-1 ring-inset ring-sky-200/80'
                    : 'hover:bg-slate-50'
                }`}
              >
                <div className="relative shrink-0">
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-full text-xs font-bold ${thread.avatarBg}`}
                  >
                    {thread.initials}
                  </div>
                  <span
                    className={`absolute -right-0.5 -bottom-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-white ${statusDotClass}`}
                  />
                </div>

                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-semibold text-slate-900">
                      {thread.customerName}
                    </span>
                    <span className="shrink-0 text-[10px] font-medium text-slate-400">
                      {thread.timestamp}
                    </span>
                  </div>

                  <p className="mt-0.5 truncate text-[11px] text-slate-500">
                    {thread.text}
                  </p>

                  <div className="mt-1.5 flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600">
                      {thread.channel}
                    </span>
                    {unread > 0 && (
                      <span className="flex h-4 min-w-4 items-center justify-center rounded-full bg-emerald-500 px-1 text-[10px] font-bold text-white">
                        {unread}
                      </span>
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Main Conversation & AI Copilot Canvas */}
      <section className="flex min-h-0 flex-1 flex-col bg-[#F8FAFC]">
        {/* Conversation Top Bar */}
        <div className="flex shrink-0 items-center justify-between border-b border-[#E2E8F0] bg-white px-6 py-3">
          <div className="flex items-center gap-3">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-full text-xs font-bold ${selectedThread.avatarBg}`}
            >
              {selectedThread.initials}
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-900">
                {selectedThread.customerName}
              </h2>
              <p className="text-[11px] text-slate-500">
                {selectedThread.phoneLabel} · {activePack.name}
              </p>
            </div>
          </div>

          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700">
            <ShieldCheck className="h-3.5 w-3.5" />
            DPDP Privacy Shield: Active
          </span>
        </div>

        {/* Chat Bubble Stream */}
        <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5">
          {/* Customer Incoming Message Bubble */}
          <div className="max-w-2xl">
            <div className="mb-1 flex items-center justify-between px-1">
              <span className="text-[11px] font-semibold text-slate-500">
                {selectedThread.customerName} · {selectedThread.timestamp}
              </span>
              <button
                type="button"
                onClick={() => setEditingInquiry((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-900"
              >
                <Edit3 className="h-3 w-3" />
                {editingInquiry ? 'Done Editing' : 'Edit Message'}
              </button>
            </div>

            <div className="rounded-2xl rounded-tl-xs border border-[#E2E8F0] bg-white p-4 shadow-2xs">
              {editingInquiry ? (
                <div className="space-y-2.5">
                  <textarea
                    value={promptText}
                    onChange={(e) => onPromptChange(e.target.value)}
                    rows={3}
                    className="w-full resize-none rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-sm leading-relaxed text-slate-800 outline-none focus:border-sky-500 focus:bg-white"
                  />
                  <div className="flex justify-end">
                    <button
                      type="button"
                      disabled={isDispatching || !promptText.trim()}
                      onClick={() => {
                        setEditingInquiry(false);
                        void onDispatchFetch(promptText);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      Re-Check Message
                    </button>
                  </div>
                </div>
              ) : (
                <p className="break-words text-[14px] leading-relaxed text-slate-800">
                  {renderHighlightedInquiry(promptText, matches, snapshot?.rawInput)}
                </p>
              )}
            </div>
          </div>

          {/* Sent Outgoing Confirmation Bubble (if approved & dispatched) */}
          {isSent && snapshot && (
            <div className="ml-auto max-w-2xl">
              <div className="mb-1 flex items-center justify-end gap-1.5 px-1 text-[11px] font-semibold text-emerald-700">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Sent by Staff · Locally Re-Hydrated
              </div>
              <div className="rounded-2xl rounded-tr-xs border border-emerald-200 bg-emerald-600 p-4 text-sm leading-relaxed text-white shadow-xs">
                {snapshot.finalRehydratedOutput}
              </div>
            </div>
          )}
        </div>

        {/* Bottom-Anchored Sahayak AI Smart-Reply Card */}
        <div className="shrink-0 border-t border-[#E2E8F0] bg-white px-6 py-4">
          {speechError && (
            <p className="mb-2 text-[11px] font-medium text-amber-700">{speechError}</p>
          )}
          {isBlocked && blockedCopy ? (
            <div className="rounded-xl border border-rose-200 bg-rose-50/90 p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-rose-100 text-rose-600">
                    <AlertOctagon className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-bold text-rose-950">
                        {blockedCopy.title}
                      </h3>
                      <span className="rounded-full bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
                        Reply Stopped
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-rose-800">
                      {blockedCopy.detail}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={toggleVoiceInput}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition ${
                    isListening
                      ? 'border-rose-300 bg-rose-100 text-rose-800'
                      : 'border-[#E2E8F0] bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {isListening ? <MicOff className="h-3.5 w-3.5" /> : <Mic className="h-3.5 w-3.5" />}
                  {isListening ? 'Listening…' : 'Voice (hi-IN)'}
                </button>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-[#E2E8F0] bg-slate-50/80 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-sky-600" />
                  <span className="text-xs font-bold text-slate-900">
                    Sahayak AI Smart-Reply Draft
                  </span>
                </div>

                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {maskedCount} sensitive {maskedCount === 1 ? 'ID' : 'IDs'} masked from external AI
                </span>
              </div>

              <div className="mt-2.5 break-words rounded-lg border border-[#E2E8F0] bg-white px-3.5 py-2.5 text-[13px] leading-relaxed text-slate-700">
                {isDispatching
                  ? 'Analyzing inquiry and drafting privacy-safe reply…'
                  : snapshot
                    ? snapshot.policyEvaluation.proposedIntent.draftMessage
                    : 'Select a customer thread or click Check Message to draft a verified reply.'}
              </div>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={toggleVoiceInput}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition ${
                    isListening
                      ? 'border-rose-300 bg-rose-50 text-rose-700'
                      : 'border-[#E2E8F0] bg-white text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {isListening ? <MicOff className="h-3.5 w-3.5" /> : <Mic className="h-3.5 w-3.5" />}
                  {isListening ? 'Listening (hi-IN)…' : 'Voice (hi-IN)'}
                </button>

                {isPendingApproval ? (
                  <button
                    type="button"
                    onClick={() => void onApproveHitl()}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-2.5 text-xs font-bold text-white shadow-xs transition hover:bg-emerald-700"
                  >
                    <Send className="h-3.5 w-3.5" />
                    Approve &amp; Send
                  </button>
                ) : isSent ? (
                  <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-50 px-4 py-2 text-xs font-bold text-emerald-700 ring-1 ring-emerald-200">
                    <CheckCircle2 className="h-4 w-4" />
                    Dispatched to Customer
                  </span>
                ) : (
                  <button
                    type="button"
                    disabled={isDispatching || !promptText.trim()}
                    onClick={() => void onDispatchFetch(promptText)}
                    className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    Prepare Smart Reply
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
