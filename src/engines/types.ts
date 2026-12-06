export interface PolicyPack {
  id: string;
  name: string;
  version: string;
  maxAutoDiscountPercent: number;
  requireHitlForExternalDispatch: boolean;
  allowedActions: string[];
}

export type PiiType =
  | 'NATIONAL_ID'
  | 'PAN'
  | 'PHONE'
  | 'UPI'
  | 'GSTIN'
  | 'PERSON_NER'
  | 'LOCATION_NER';

export interface NerEntity {
  entity_group: string;
  word: string;
  score: number;
  start?: number;
  end?: number;
}

export interface RedactionMatch {
  token: string;
  type: PiiType;
  start: number;
  end: number;
  checksumValid: boolean;
  source: 'REGEX' | 'VERHOEFF' | 'ONNX_NER';
  confidence?: number;
  encryptionAlgorithm: 'AES-256-GCM';
  ivHex: string;
  ciphertextBytes: number;
}

export interface VaultEncryptionStatus {
  algorithm: 'AES-256-GCM';
  extractable: false;
  keyActive: boolean;
  sealedEntries: number;
}

export interface ScrubResult {
  sanitizedText: string;
  matches: RedactionMatch[];
  latencyMs: number;
  vaultStatus: VaultEncryptionStatus;
}

export type MlBackend = 'WEBGPU' | 'WASM' | 'HEURISTIC_FALLBACK';

export interface ModelLoadProgress {
  model: 'INJECTION' | 'NER';
  modelId: string;
  status: 'idle' | 'downloading' | 'ready' | 'fallback';
  progress: number; // 0-100
  file?: string;
}

export interface NeuralAnalysisResult {
  injectionScore: number;
  injectionLabel: string;
  injectionModel: string;
  injectionLatencyMs: number;
  nerEntities: NerEntity[];
  nerLatencyMs: number;
  backend: MlBackend;
  totalLatencyMs: number;
  usedFallback: boolean;
  reasons: string[];
}

export type SecurityFsmState =
  | 'INGRESS'
  | 'VAULT_SEALED'
  | 'NEURAL_SCORED'
  | 'POLICY_EVALUATED'
  | 'QUARANTINED'
  | 'HITL_ESCROW'
  | 'REHYDRATED_SENT';

export interface FsmTransitionRecord {
  step: number;
  from: SecurityFsmState | null;
  to: SecurityFsmState;
  guardCondition: string;
  timestamp: string;
  elapsedMs: number;
  invariantVerified: true;
}

export type PolicyDecisionStatus = 'HITL_GATE' | 'EXECUTE' | 'BLOCKED';

export interface ProposedAgentIntent {
  action: string;
  discountPercent: number;
  draftMessage: string;
}

export interface PolicyEvaluationResult {
  status: PolicyDecisionStatus;
  allowed: boolean;
  violationCode: string | null;
  violationReason: string | null;
  proposedIntent: ProposedAgentIntent;
  latencyMs: number;
  checks: {
    neuralGuardPassed: boolean;
    actionPermitted: boolean;
    discountWithinCap: boolean;
  };
}

export type AuditStage =
  | 'PROXY_INTERCEPT'
  | 'PII_VAULT'
  | 'NEURAL_GUARD'
  | 'POLICY_GRAPH'
  | 'HITL_GATE'
  | 'BLOCKED'
  | 'EXECUTE';

export type AuditActorRole =
  | 'WIRE_PROXY'
  | 'PII_VAULT'
  | 'NEURAL_GUARD'
  | 'POLICY_ENGINE'
  | 'OPERATOR';

export interface AuditEntry {
  index: number;
  timestamp: string;
  stage: AuditStage;
  actorRole: AuditActorRole;
  policyVersion: string;
  sanitizedSummary: string;
  prevHash: string;
  hash: string;
}

export type StageStatus = 'idle' | 'passed' | 'blocked' | 'pending_hitl' | 'executed';

export interface StageTelemetry {
  stageId: 'proxy' | 'pii' | 'neural' | 'policy' | 'hitl' | 'ledger';
  label: string;
  status: StageStatus;
  latencyMs: number;
  inputTokens: string[];
  outputTokens: string[];
  cryptoState: string;
  cryptoBadge: string;
  fsmState: SecurityFsmState | 'IDLE';
  fsmTrace?: FsmTransitionRecord[];
  summary: string;
}

export interface WireInterceptionSnapshot {
  requestId: string;
  timestamp: string;
  endpoint: string;
  method: string;
  statusCode: number;
  abortedBeforeNetwork: boolean;
  rawInput: string;
  rawRequestBody: string;
  delimitedOutboundPayload: string;
  scrubResult: ScrubResult;
  neuralAnalysis: NeuralAnalysisResult;
  policyEvaluation: PolicyEvaluationResult;
  fsmState: SecurityFsmState;
  fsmTrace: FsmTransitionRecord[];
  stageTelemetry: Record<StageTelemetry['stageId'], StageTelemetry>;
  finalRehydratedOutput?: string;
  approvedAt?: string;
}
