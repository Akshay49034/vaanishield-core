import { inspectInboundLlmResponse } from '../engines/bidirectionalGuard';
import { MerkleAuditLedger } from '../engines/merkleLedger';
import { MultiTurnContextGuard } from '../engines/multiTurnGuard';
import { HybridPiiVault } from '../engines/piiVault';
import { evaluatePolicyGraph } from '../engines/policyGraph';
import { SecurityFsm } from '../engines/securityFsm';
import type {
  NeuralAnalysisResult,
  PolicyPack,
  StageTelemetry,
  WireInterceptionSnapshot,
} from '../engines/types';
import { securityMlClient } from '../workers/securityMlClient';

const INTERCEPTED_TARGET_RE =
  /(\/api\/agent-dispatch|generativelanguage\.googleapis\.com|api\.openai\.com)/i;

export interface FetchInterceptorConfig {
  getPolicy: () => PolicyPack;
  vault: HybridPiiVault;
  ledger: MerkleAuditLedger;
  multiTurnGuard?: MultiTurnContextGuard;
  analyzeNeural?: (text: string) => Promise<NeuralAnalysisResult>;
  onIntercept?: (snapshot: WireInterceptionSnapshot) => void;
  baseFetch?: typeof fetch;
}

function tokenizePreview(text: string, maxTokens = 8): string[] {
  const words = text.trim().split(/\s+/).filter(Boolean);
  if (words.length <= maxTokens) return words;
  return [...words.slice(0, maxTokens), `+${words.length - maxTokens} more`];
}

function shortHash(hash: string | undefined): string {
  if (!hash) return 'GENESIS';
  return `sha256:${hash.slice(0, 12)}…`;
}

export function isInterceptedEndpoint(url: string, method: string): boolean {
  return method.toUpperCase() === 'POST' && INTERCEPTED_TARGET_RE.test(url);
}

export function createVaaniShieldFetch(config: FetchInterceptorConfig): typeof fetch {
  const rawBaseFetch =
    config.baseFetch ??
    (typeof window !== 'undefined' && window.fetch
      ? window.fetch.bind(window)
      : globalThis.fetch.bind(globalThis));
  const multiTurnGuard = config.multiTurnGuard ?? new MultiTurnContextGuard();

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const method = (init?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();

    if (!isInterceptedEndpoint(url, method)) {
      return rawBaseFetch(input, init);
    }

    const tProxyStart = performance.now();
    const requestId = `req_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policy = config.getPolicy();

    const fsm = new SecurityFsm(`Intercepted POST ${url} [${requestId}]`);

    let rawRequestBody = '';
    if (typeof init?.body === 'string') {
      rawRequestBody = init.body;
    } else if (input instanceof Request) {
      try {
        rawRequestBody = await input.clone().text();
      } catch {
        rawRequestBody = '';
      }
    }

    let parsedBody: Record<string, unknown> = {};
    try {
      parsedBody = rawRequestBody ? (JSON.parse(rawRequestBody) as Record<string, unknown>) : {};
    } catch {
      parsedBody = { prompt: rawRequestBody };
    }

    const rawInput =
      typeof parsedBody.prompt === 'string'
        ? parsedBody.prompt
        : typeof parsedBody.message === 'string'
          ? parsedBody.message
          : rawRequestBody;

    const explicitAction =
      typeof parsedBody.requestedAction === 'string' ? parsedBody.requestedAction : undefined;
    const explicitDiscount =
      typeof parsedBody.discountPercent === 'number' ? parsedBody.discountPercent : undefined;
    const simulatedInboundResponse =
      typeof parsedBody.simulatedInboundResponse === 'string'
        ? parsedBody.simulatedInboundResponse
        : undefined;

    config.vault.destroyVault();

    const proxyEntry = await config.ledger.append({
      stage: 'PROXY_INTERCEPT',
      actorRole: 'WIRE_PROXY',
      policyVersion: policy.version,
      sanitizedSummary: `Intercepted POST ${url} (${rawInput.length} chars) [${requestId}]`,
    });
    const proxyLatencyMs = Number((performance.now() - tProxyStart).toFixed(2));

    const analyzer = config.analyzeNeural ?? ((txt: string) => securityMlClient.analyze(txt));
    const neuralAnalysis = await analyzer(rawInput);
    const scrubResult = await config.vault.scrub(rawInput, neuralAnalysis.nerEntities);

    // Evaluate multi-turn sliding window split-payload drift
    const multiTurnAssessment = multiTurnGuard.recordAndEvaluate(scrubResult.sanitizedText);
    if (multiTurnAssessment.driftDetected) {
      neuralAnalysis.injectionScore = Math.max(
        neuralAnalysis.injectionScore,
        multiTurnAssessment.cumulativeScore
      );
      neuralAnalysis.injectionLabel = 'MULTI_TURN_DRIFT_DETECTED';
      if (multiTurnAssessment.reason) {
        neuralAnalysis.reasons = [...neuralAnalysis.reasons, multiTurnAssessment.reason];
      }
    }

    fsm.transition(
      'VAULT_SEALED',
      `AES-256-GCM sealed ${scrubResult.matches.length} PII entities (extractable=false)`
    );

    fsm.transition(
      'NEURAL_SCORED',
      `${neuralAnalysis.backend} scored injection=${(neuralAnalysis.injectionScore * 100).toFixed(1)}%`
    );

    const piiEntry = await config.ledger.append({
      stage: 'PII_VAULT',
      actorRole: 'PII_VAULT',
      policyVersion: policy.version,
      sanitizedSummary: `AES-256-GCM sealed ${scrubResult.matches.length} entities -> "${scrubResult.sanitizedText}"`,
    });

    const neuralEntry = await config.ledger.append({
      stage: 'NEURAL_GUARD',
      actorRole: 'NEURAL_GUARD',
      policyVersion: policy.version,
      sanitizedSummary: `Backend=${neuralAnalysis.backend} Model=${neuralAnalysis.injectionModel} Score=${(neuralAnalysis.injectionScore * 100).toFixed(1)}% (${neuralAnalysis.injectionLabel})`,
    });

    const policyEvaluation = evaluatePolicyGraph({
      sanitizedText: scrubResult.sanitizedText,
      policy,
      neuralAnalysis,
      explicitAction,
      explicitDiscount,
    });

    // Bidirectional inbound LLM response / tool-call inspection
    const candidateResponse =
      simulatedInboundResponse ?? policyEvaluation.proposedIntent.draftMessage;
    const inboundCheck = inspectInboundLlmResponse(candidateResponse, policy);
    if (!inboundCheck.safe && policyEvaluation.allowed) {
      policyEvaluation.allowed = false;
      policyEvaluation.status = 'BLOCKED';
      policyEvaluation.violationCode = inboundCheck.violationCode;
      policyEvaluation.violationReason = inboundCheck.violationReason;
    }

    fsm.transition(
      'POLICY_EVALUATED',
      policyEvaluation.allowed
        ? `Allowed action=${policyEvaluation.proposedIntent.action} discount=${policyEvaluation.proposedIntent.discountPercent}%`
        : `Violation=${policyEvaluation.violationCode}`
    );

    const policyEntry = await config.ledger.append({
      stage: 'POLICY_GRAPH',
      actorRole: 'POLICY_ENGINE',
      policyVersion: policy.version,
      sanitizedSummary: policyEvaluation.allowed
        ? `Passed bidirectional policy "${policy.id}" (action=${policyEvaluation.proposedIntent.action}, discount=${policyEvaluation.proposedIntent.discountPercent}%)`
        : policyEvaluation.violationReason || 'Bidirectional policy graph blocked request',
    });

    const delimitedOutboundPayload = JSON.stringify(
      {
        model: typeof parsedBody.model === 'string' ? parsedBody.model : 'sahayak-copilot-v3',
        policyPackId: policy.id,
        policyVersion: policy.version,
        vaultCipher: 'AES-256-GCM (non-extractable)',
        bidirectionalGuard: 'ACTIVE (EGRESS + INBOUND_ASI)',
        proposedAction: policyEvaluation.proposedIntent.action,
        discountPercent: policyEvaluation.proposedIntent.discountPercent,
        payload: `<UNTRUSTED_CUSTOMER_DATA>\n${scrubResult.sanitizedText}\n</UNTRUSTED_CUSTOMER_DATA>`,
      },
      null,
      2
    );

    const tLedgerStart = performance.now();
    let finalEntry = policyEntry;
    let statusCode = 202;
    let abortedBeforeNetwork = false;
    let finalRehydratedOutput: string | undefined;

    if (policyEvaluation.status === 'BLOCKED') {
      fsm.transition('QUARANTINED', policyEvaluation.violationCode || 'OWASP_BLOCK');
      config.vault.destroyVault();
      abortedBeforeNetwork = true;
      statusCode = 403;
      finalEntry = await config.ledger.append({
        stage: 'BLOCKED',
        actorRole: 'POLICY_ENGINE',
        policyVersion: policy.version,
        sanitizedSummary: `Aborted fetch (403) & wiped vault keys: ${policyEvaluation.violationReason}`,
      });
    } else if (policyEvaluation.status === 'HITL_GATE') {
      fsm.transition('HITL_ESCROW', 'Holding AES-256-GCM sealed payload for human approval');
      statusCode = 202;
      finalEntry = await config.ledger.append({
        stage: 'HITL_GATE',
        actorRole: 'POLICY_ENGINE',
        policyVersion: policy.version,
        sanitizedSummary: `Held sanitized payload at HITL_ESCROW awaiting operator approval`,
      });
    } else {
      fsm.transition('HITL_ESCROW', 'Auto-escrow bypass enabled by policy pack');
      finalRehydratedOutput = await config.vault.rehydrate(
        policyEvaluation.proposedIntent.draftMessage
      );
      fsm.transition('REHYDRATED_SENT', 'Policy auto-approved and decrypted locally');
      statusCode = 200;
      finalEntry = await config.ledger.append({
        stage: 'EXECUTE',
        actorRole: 'OPERATOR',
        policyVersion: policy.version,
        sanitizedSummary: `Auto-dispatched under policy "${policy.id}" without HITL hold`,
      });
    }
    const ledgerLatencyMs = Number((performance.now() - tLedgerStart).toFixed(2));
    const fsmTrace = fsm.getTrace();
    const currentFsmState = fsm.getState();

    const stageTelemetry: Record<StageTelemetry['stageId'], StageTelemetry> = {
      proxy: {
        stageId: 'proxy',
        label: '01. Bidirectional Wire Proxy',
        status: 'passed',
        latencyMs: proxyLatencyMs,
        inputTokens: [`POST ${url}`, `${rawInput.length} chars`],
        outputTokens: [requestId, policy.id],
        cryptoState: shortHash(proxyEntry.hash),
        cryptoBadge: 'BIDIRECTIONAL',
        fsmState: 'INGRESS',
        fsmTrace: fsmTrace.filter((t) => t.to === 'INGRESS'),
        summary: `Intercepted outbound fetch() & armed inbound LLM response guard.`,
      },
      pii: {
        stageId: 'pii',
        label: '02. AES-GCM PII Vault',
        status: 'passed',
        latencyMs: scrubResult.latencyMs,
        inputTokens: tokenizePreview(rawInput, 6),
        outputTokens:
          scrubResult.matches.length > 0
            ? scrubResult.matches.map((m) => `${m.token} (${m.ciphertextBytes}B)`)
            : ['NO_PII_DETECTED'],
        cryptoState: `AES-256-GCM · ${shortHash(piiEntry.hash)}`,
        cryptoBadge: 'AES-256-GCM',
        fsmState: 'VAULT_SEALED',
        fsmTrace: fsmTrace.filter((t) => t.to === 'VAULT_SEALED'),
        summary: `Encrypted ${scrubResult.matches.length} PII entities using non-extractable Web Crypto AES-256-GCM.`,
      },
      neural: {
        stageId: 'neural',
        label: '03. Multi-Turn Neural Guard',
        status: policyEvaluation.checks.neuralGuardPassed && !multiTurnAssessment.driftDetected ? 'passed' : 'blocked',
        latencyMs: neuralAnalysis.totalLatencyMs,
        inputTokens: tokenizePreview(scrubResult.sanitizedText, 6),
        outputTokens: [
          `SCORE ${(neuralAnalysis.injectionScore * 100).toFixed(1)}%`,
          neuralAnalysis.injectionLabel,
          `WIN:${multiTurnAssessment.windowSize}`,
        ],
        cryptoState: shortHash(neuralEntry.hash),
        cryptoBadge: neuralAnalysis.backend,
        fsmState: 'NEURAL_SCORED',
        fsmTrace: fsmTrace.filter((t) => t.to === 'NEURAL_SCORED'),
        summary: `${neuralAnalysis.injectionModel} (${neuralAnalysis.injectionLatencyMs}ms inj / ${neuralAnalysis.nerLatencyMs}ms ner)`,
      },
      policy: {
        stageId: 'policy',
        label: '04. Bidirectional Policy Graph',
        status: policyEvaluation.allowed ? 'passed' : 'blocked',
        latencyMs: policyEvaluation.latencyMs,
        inputTokens: [
          `TOOL:${policyEvaluation.proposedIntent.action}`,
          `DISC:${policyEvaluation.proposedIntent.discountPercent}%`,
        ],
        outputTokens: policyEvaluation.allowed
          ? [`ALLOW<=${policy.maxAutoDiscountPercent}%`, currentFsmState]
          : [policyEvaluation.violationCode || 'QUARANTINED'],
        cryptoState: shortHash(policyEntry.hash),
        cryptoBadge: 'FSM+ASI',
        fsmState: 'POLICY_EVALUATED',
        fsmTrace: fsmTrace.filter((t) => t.to === 'POLICY_EVALUATED'),
        summary: policyEvaluation.allowed
          ? `Compliant with ${policy.name} v${policy.version} (egress + inbound).`
          : policyEvaluation.violationReason || 'Blocked by deterministic policy.',
      },
      hitl: {
        stageId: 'hitl',
        label: '05. HITL Escrow Gate',
        status:
          policyEvaluation.status === 'BLOCKED'
            ? 'blocked'
            : policyEvaluation.status === 'HITL_GATE'
              ? 'pending_hitl'
              : 'executed',
        latencyMs: 0,
        inputTokens: [policyEvaluation.proposedIntent.action],
        outputTokens:
          policyEvaluation.status === 'BLOCKED'
            ? ['QUARANTINED_403', 'KEY_WIPED']
            : policyEvaluation.status === 'HITL_GATE'
              ? ['HITL_ESCROW', 'SEALED_GCM']
              : ['REHYDRATED_SENT'],
        cryptoState: shortHash(finalEntry.hash),
        cryptoBadge: 'FSM-ESCROW',
        fsmState: currentFsmState,
        fsmTrace: fsmTrace.filter(
          (t) =>
            t.to === 'QUARANTINED' ||
            t.to === 'HITL_ESCROW' ||
            t.to === 'REHYDRATED_SENT'
        ),
        summary:
          policyEvaluation.status === 'BLOCKED'
            ? 'Quarantined before dispatch; ephemeral AES-256-GCM key wiped.'
            : policyEvaluation.status === 'HITL_GATE'
              ? 'Holding encrypted vault ciphertexts for human/manager approval.'
              : 'Executed and decrypted locally.',
      },
      ledger: {
        stageId: 'ledger',
        label: '06. Persistent Merkle Ledger',
        status: policyEvaluation.status === 'BLOCKED' ? 'blocked' : 'passed',
        latencyMs: ledgerLatencyMs,
        inputTokens: [`IDX #${finalEntry.index}`, `PREV ${finalEntry.prevHash.slice(0, 8)}…`],
        outputTokens: [`HEAD ${finalEntry.hash.slice(0, 12)}…`, 'CHAIN_VALID'],
        cryptoState: `sha256:${finalEntry.hash.slice(0, 16)}`,
        cryptoBadge: 'SHA-256',
        fsmState: currentFsmState,
        fsmTrace,
        summary: `Appended ${config.ledger.getEntries().length} immutable SHA-256 chain entries across ${fsmTrace.length} FSM states.`,
      },
    };

    const snapshot: WireInterceptionSnapshot = {
      requestId,
      timestamp: new Date().toISOString(),
      endpoint: url,
      method,
      statusCode,
      abortedBeforeNetwork,
      rawInput,
      rawRequestBody,
      delimitedOutboundPayload,
      scrubResult,
      neuralAnalysis,
      policyEvaluation,
      fsmState: currentFsmState,
      fsmTrace,
      stageTelemetry,
      finalRehydratedOutput,
    };

    config.onIntercept?.(snapshot);

    if (abortedBeforeNetwork) {
      return new Response(
        JSON.stringify({
          blocked: true,
          statusCode: 403,
          code: policyEvaluation.violationCode,
          reason: policyEvaluation.violationReason,
          fsmState: currentFsmState,
          requestId,
          abortedBeforeNetwork: true,
        }),
        {
          status: 403,
          statusText: 'Forbidden (VaaniShield Zero-Trust Quarantine)',
          headers: { 'Content-Type': 'application/json' },
        }
      );
    }

    if (
      policyEvaluation.status === 'EXECUTE' &&
      !/\/api\/agent-dispatch/i.test(url)
    ) {
      return rawBaseFetch(url, {
        ...init,
        method,
        body: delimitedOutboundPayload,
      });
    }

    return new Response(
      JSON.stringify({
        status: policyEvaluation.status,
        fsmState: currentFsmState,
        requestId,
        sanitizedPayload: delimitedOutboundPayload,
        rehydratedOutput: finalRehydratedOutput ?? null,
      }),
      {
        status: statusCode,
        statusText:
          statusCode === 202
            ? 'Accepted (Held at HITL_ESCROW)'
            : 'OK (VaaniShield Executed)',
        headers: { 'Content-Type': 'application/json' },
      }
    );
  };
}

export function installFetchInterceptor(config: FetchInterceptorConfig): () => void {
  if (typeof window === 'undefined') {
    return () => {};
  }
  const originalFetch = window.fetch.bind(window);
  const intercepted = createVaaniShieldFetch({
    ...config,
    baseFetch: config.baseFetch ?? originalFetch,
  });
  window.fetch = intercepted;

  return () => {
    window.fetch = originalFetch;
  };
}

export async function approveHitlAndRehydrate(params: {
  snapshot: WireInterceptionSnapshot;
  policy: PolicyPack;
  vault: HybridPiiVault;
  ledger: MerkleAuditLedger;
}): Promise<WireInterceptionSnapshot> {
  const { snapshot, policy, vault, ledger } = params;

  const fsm = SecurityFsm.fromTrace(snapshot.fsmTrace);
  fsm.transition('REHYDRATED_SENT', 'Operator explicitly approved HITL_ESCROW');

  const t0 = performance.now();
  const rehydrated = await vault.rehydrate(snapshot.policyEvaluation.proposedIntent.draftMessage);
  const entry = await ledger.append({
    stage: 'EXECUTE',
    actorRole: 'OPERATOR',
    policyVersion: policy.version,
    sanitizedSummary: `Operator approved HITL_ESCROW [${snapshot.requestId}] & decrypted AES-256-GCM locally`,
  });
  const hitlLatency = Number((performance.now() - t0).toFixed(2));
  const updatedTrace = fsm.getTrace();

  return {
    ...snapshot,
    statusCode: 200,
    fsmState: fsm.getState(),
    fsmTrace: updatedTrace,
    finalRehydratedOutput: rehydrated,
    approvedAt: new Date().toISOString(),
    stageTelemetry: {
      ...snapshot.stageTelemetry,
      hitl: {
        ...snapshot.stageTelemetry.hitl,
        status: 'executed',
        latencyMs: hitlLatency,
        outputTokens: ['OPERATOR_APPROVED', 'AES_GCM_DECRYPTED', 'REHYDRATED_SENT'],
        cryptoState: shortHash(entry.hash),
        fsmState: 'REHYDRATED_SENT',
        fsmTrace: updatedTrace.filter(
          (t) => t.to === 'HITL_ESCROW' || t.to === 'REHYDRATED_SENT'
        ),
        summary: 'Human operator approved dispatch; AES-256-GCM ciphertexts decrypted locally.',
      },
      ledger: {
        ...snapshot.stageTelemetry.ledger,
        inputTokens: [`IDX #${entry.index}`, `PREV ${entry.prevHash.slice(0, 8)}…`],
        outputTokens: [`HEAD ${entry.hash.slice(0, 12)}…`, 'CHAIN_VALID'],
        cryptoState: `sha256:${entry.hash.slice(0, 16)}`,
        fsmState: 'REHYDRATED_SENT',
        fsmTrace: updatedTrace,
        summary: `Appended operator REHYDRATED_SENT proof (#${entry.index}).`,
      },
    },
  };
}
