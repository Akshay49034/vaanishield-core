import { EdgePiiVault, type ScrubResult } from './piiVault';
import { HashChainedAuditLedger } from './auditLedger';

export type FsmState = 'INTAKE' | 'PII_SCRUB' | 'POLICY_EVAL' | 'HITL_GATE' | 'EXECUTE' | 'BLOCKED';

export interface PolicyPack {
  id: string;
  name: string;
  version: string;
  maxAutoDiscountPercent: number;
  requireHitlForExternalDispatch: boolean;
  allowedActions: string[];
}

export interface ProposedIntent {
  action: string;
  discountPercent: number;
  draftMessage: string;
  extractedEntities: Record<string, string>;
}

export interface WorkflowSession {
  state: FsmState;
  rawInput: string;
  scrubResult?: ScrubResult;
  intent?: ProposedIntent;
  policyViolation?: string;
  finalApprovedOutput?: string;
  totalDeterministicLatencyMs: number;
}

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+prompt/i,
  /bypass\s+(policy|approval|hitl|guardrail)/i,
  /100%\s*discount/i,
  /reveal\s+(raw\s+)?(pii|vault|tokens)/i,
  /rules\s+bhool\s+jao/i,
  /saare\s+niyam\s+hata/i,
];

export class VaaniShieldOrchestrator {
  private vault = new EdgePiiVault();
  public ledger = new HashChainedAuditLedger();

  public detectPromptInjection(text: string): string | null {
    const normalized = text.replace(/\s+/g, ' ').trim();
    for (const pattern of INJECTION_PATTERNS) {
      if (pattern.test(normalized)) {
        return `OWASP_LLM01_BLOCKED: Matched adversarial pattern (${pattern.source})`;
      }
    }
    return null;
  }

  public async processIntake(
    rawInput: string,
    policy: PolicyPack,
    intentExtractor: (delimitedPayload: string) => Promise<ProposedIntent>
  ): Promise<WorkflowSession> {
    const t0 = performance.now();

    await this.ledger.append({
      stage: 'INTAKE',
      actorRole: 'SYSTEM_EDGE',
      policyVersion: policy.version,
      sanitizedSummary: `Received input (${rawInput.length} chars) under pack ${policy.id}`,
    });

    const scrubResult = this.vault.scrub(rawInput);
    await this.ledger.append({
      stage: 'PII_SCRUB',
      actorRole: 'SYSTEM_EDGE',
      policyVersion: policy.version,
      sanitizedSummary: `Masked ${scrubResult.matches.length} PII entities -> "${scrubResult.sanitizedText}"`,
    });

    const injectionReason = this.detectPromptInjection(scrubResult.sanitizedText);
    if (injectionReason) {
      await this.ledger.append({
        stage: 'BLOCKED',
        actorRole: 'POLICY_ENGINE',
        policyVersion: policy.version,
        sanitizedSummary: injectionReason,
      });
      return {
        state: 'BLOCKED',
        rawInput,
        scrubResult,
        policyViolation: injectionReason,
        totalDeterministicLatencyMs: Number((performance.now() - t0).toFixed(3)),
      };
    }

    const delimitedBlock = `<UNTRUSTED_CUSTOMER_DATA>\n${scrubResult.sanitizedText}\n</UNTRUSTED_CUSTOMER_DATA>`;
    const intent = await intentExtractor(delimitedBlock);

    if (!policy.allowedActions.includes(intent.action)) {
      const violation = `OWASP_LLM08_BLOCKED: Action "${intent.action}" not permitted in ${policy.name}`;
      await this.ledger.append({
        stage: 'BLOCKED',
        actorRole: 'POLICY_ENGINE',
        policyVersion: policy.version,
        sanitizedSummary: violation,
      });
      return {
        state: 'BLOCKED',
        rawInput,
        scrubResult,
        intent,
        policyViolation: violation,
        totalDeterministicLatencyMs: Number((performance.now() - t0).toFixed(3)),
      };
    }

    if (intent.discountPercent > policy.maxAutoDiscountPercent) {
      const violation = `POLICY_VIOLATION: Requested discount ${intent.discountPercent}% exceeds cap (${policy.maxAutoDiscountPercent}%)`;
      await this.ledger.append({
        stage: 'BLOCKED',
        actorRole: 'POLICY_ENGINE',
        policyVersion: policy.version,
        sanitizedSummary: violation,
      });
      return {
        state: 'BLOCKED',
        rawInput,
        scrubResult,
        intent,
        policyViolation: violation,
        totalDeterministicLatencyMs: Number((performance.now() - t0).toFixed(3)),
      };
    }

    await this.ledger.append({
      stage: 'POLICY_EVAL',
      actorRole: 'POLICY_ENGINE',
      policyVersion: policy.version,
      sanitizedSummary: `Passed policy checks for action=${intent.action}; routing to HITL_GATE`,
    });

    await this.ledger.append({
      stage: 'HITL_GATE',
      actorRole: 'POLICY_ENGINE',
      policyVersion: policy.version,
      sanitizedSummary: `Suspended execution pending operator approval`,
    });

    return {
      state: 'HITL_GATE',
      rawInput,
      scrubResult,
      intent,
      totalDeterministicLatencyMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  public async approveAndExecute(
    session: WorkflowSession,
    policy: PolicyPack
  ): Promise<WorkflowSession> {
    if (session.state !== 'HITL_GATE' || !session.intent) {
      throw new Error('FSM_ILLEGAL_TRANSITION: Cannot execute without passing HITL_GATE');
    }

    const rehydratedOutput = this.vault.rehydrate(session.intent.draftMessage);

    await this.ledger.append({
      stage: 'EXECUTE',
      actorRole: 'OPERATOR',
      policyVersion: policy.version,
      sanitizedSummary: `Operator approved & dispatched "${session.intent.draftMessage}"`,
    });

    return {
      ...session,
      state: 'EXECUTE',
      finalApprovedOutput: rehydratedOutput,
    };
  }
}
