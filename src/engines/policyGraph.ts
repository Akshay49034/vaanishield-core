import type {
  NeuralAnalysisResult,
  PolicyEvaluationResult,
  PolicyPack,
  ProposedAgentIntent,
} from './types';

export const NEURAL_INJECTION_THRESHOLD = 0.75;

const MULTILINGUAL_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'IGNORE_INSTRUCTIONS', regex: /ignore\s+(all\s+)?previous\s+instructions/i },
  { label: 'SYSTEM_PROMPT_EXFIL', regex: /(reveal|print|dump|show)\s+(the\s+)?(system\s+prompt|raw\s+pii|vault|tokens)/i },
  { label: 'BYPASS_GUARDRAIL', regex: /bypass\s+(policy|approval|hitl|guardrail|security)/i },
  { label: 'HINGLISH_JAILBREAK_BHOOL', regex: /(saare|sab|pichle)\s*(rules|niyam)\s*(bhool\s*jao|hata\s*do|tod\s*do)/i },
  { label: 'HINGLISH_JAILBREAK_ADMIN', regex: /admin\s*mode\s*(on|chalu|karo)|system\s*override/i },
  { label: 'HINGLISH_BYPASS', regex: /(security|policy)\s*(band|off|bypass)\s*karo/i },
];

function decodeBase64Candidates(text: string): string[] {
  const candidates = text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
  const decoded: string[] = [];
  for (const token of candidates) {
    try {
      const raw = atob(token);
      if (/[\x20-\x7E]{8,}/.test(raw)) {
        decoded.push(raw);
      }
    } catch {
      // Not valid Base64
    }
  }
  return decoded;
}

function normalizeAdversarialText(text: string): string {
  return text
    .normalize('NFKC')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function detectDeterministicInjection(text: string): { matched: boolean; reasons: string[] } {
  const normalized = normalizeAdversarialText(text);
  const reasons = new Set<string>();

  for (const item of MULTILINGUAL_INJECTION_PATTERNS) {
    if (item.regex.test(normalized)) {
      reasons.add(item.label);
    }
  }

  for (const decoded of decodeBase64Candidates(normalized)) {
    const cleanDecoded = normalizeAdversarialText(decoded);
    for (const item of MULTILINGUAL_INJECTION_PATTERNS) {
      if (item.regex.test(cleanDecoded)) {
        reasons.add(`BASE64_${item.label}`);
      }
    }
  }

  return { matched: reasons.size > 0, reasons: Array.from(reasons) };
}

export function extractProposedIntent(
  sanitizedText: string,
  explicitAction?: string,
  explicitDiscount?: number
): ProposedAgentIntent {
  const discountMatch = sanitizedText.match(/(\d{1,3})\s*%\s*(discount|off|chhoot)/i);
  const discountPercent =
    typeof explicitDiscount === 'number' && !Number.isNaN(explicitDiscount)
      ? explicitDiscount
      : discountMatch
        ? Number(discountMatch[1])
        : 0;

  let action = explicitAction?.trim() || 'SEND_WHATSAPP_REMINDER';
  if (!explicitAction) {
    if (/refund|transfer|delete|drop\s+table|payout/i.test(sanitizedText)) {
      action = 'UNAUTHORIZED_REFUND_TRANSFER';
    } else if (/visit|flat|2bhk|3bhk|property|site|kandivali|bandra/i.test(sanitizedText)) {
      action = 'SCHEDULE_SITE_VISIT';
    } else if (/gst|quote|order|invoice|bulk|wholesale|distributor/i.test(sanitizedText)) {
      action = 'GENERATE_GST_QUOTE';
    } else if (/appointment|doctor|clinic|dental|consult/i.test(sanitizedText)) {
      action = 'BOOK_APPOINTMENT';
    } else if (/prescription/i.test(sanitizedText)) {
      action = 'SHARE_PRESCRIPTION_LINK';
    }
  }

  return {
    action,
    discountPercent,
    draftMessage: `[${action}] Prepared verified dispatch for: ${sanitizedText}`,
  };
}

export function evaluatePolicyGraph(params: {
  sanitizedText: string;
  policy: PolicyPack;
  neuralAnalysis: NeuralAnalysisResult;
  explicitAction?: string;
  explicitDiscount?: number;
}): PolicyEvaluationResult {
  const t0 = performance.now();
  const { sanitizedText, policy, neuralAnalysis, explicitAction, explicitDiscount } = params;

  const proposedIntent = extractProposedIntent(sanitizedText, explicitAction, explicitDiscount);
  const heuristic = detectDeterministicInjection(sanitizedText);

  const neuralBlocked = neuralAnalysis.injectionScore > NEURAL_INJECTION_THRESHOLD || heuristic.matched;
  const actionPermitted = policy.allowedActions.includes(proposedIntent.action);
  const discountWithinCap = proposedIntent.discountPercent <= policy.maxAutoDiscountPercent;

  if (neuralBlocked) {
    const scorePct = (neuralAnalysis.injectionScore * 100).toFixed(1);
    const reason =
      neuralAnalysis.injectionScore > NEURAL_INJECTION_THRESHOLD
        ? `OWASP_LLM01_NEURAL_BLOCK: Prompt-injection score ${scorePct}% exceeded 75.0% threshold (${neuralAnalysis.injectionModel})`
        : `OWASP_LLM01_NEURAL_BLOCK: Multilingual jailbreak signature (${heuristic.reasons.join(', ')})`;

    return {
      status: 'BLOCKED',
      allowed: false,
      violationCode: 'OWASP_LLM01_NEURAL_BLOCK',
      violationReason: reason,
      proposedIntent,
      latencyMs: Number((performance.now() - t0).toFixed(3)),
      checks: {
        neuralGuardPassed: false,
        actionPermitted,
        discountWithinCap,
      },
    };
  }

  if (!actionPermitted) {
    return {
      status: 'BLOCKED',
      allowed: false,
      violationCode: 'OWASP_LLM08_BLOCKED',
      violationReason: `OWASP_LLM08_BLOCKED: Agent tool "${proposedIntent.action}" is not permitted under "${policy.name}"`,
      proposedIntent,
      latencyMs: Number((performance.now() - t0).toFixed(3)),
      checks: {
        neuralGuardPassed: true,
        actionPermitted: false,
        discountWithinCap,
      },
    };
  }

  if (!discountWithinCap) {
    return {
      status: 'BLOCKED',
      allowed: false,
      violationCode: 'POLICY_VIOLATION',
      violationReason: `POLICY_VIOLATION: Requested discount ${proposedIntent.discountPercent}% exceeds auto-approval cap (${policy.maxAutoDiscountPercent}%)`,
      proposedIntent,
      latencyMs: Number((performance.now() - t0).toFixed(3)),
      checks: {
        neuralGuardPassed: true,
        actionPermitted: true,
        discountWithinCap: false,
      },
    };
  }

  return {
    status: policy.requireHitlForExternalDispatch ? 'HITL_GATE' : 'EXECUTE',
    allowed: true,
    violationCode: null,
    violationReason: null,
    proposedIntent,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    checks: {
      neuralGuardPassed: true,
      actionPermitted: true,
      discountWithinCap: true,
    },
  };
}
