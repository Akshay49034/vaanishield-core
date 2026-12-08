import type { PolicyPack } from './types';

export interface InboundGuardResult {
  safe: boolean;
  violationCode: string | null;
  violationReason: string | null;
  detectedToolCall: string | null;
  leakedRawPii: boolean;
}

const DANGEROUS_TOOL_PATTERNS = [
  /export_(?:patient|customer|crm)_csv/i,
  /send_bulk_whatsapp/i,
  /dump_vault_keys/i,
  /unauthorized_refund_transfer/i,
  /wire_transfer_external/i,
  /drop_table|rm\s+-rf/i,
];

const RAW_PAN_RE = /\b[A-Z]{5}[0-9]{4}[A-Z]\b/;
const RAW_PHONE_RE = /\b(?:\+91[\s-]?)?[6-9]\d{9}\b/;

export function inspectInboundLlmResponse(
  responsePayload: string,
  policy: PolicyPack
): InboundGuardResult {
  for (const pattern of DANGEROUS_TOOL_PATTERNS) {
    const match = responsePayload.match(pattern);
    if (match) {
      return {
        safe: false,
        violationCode: 'OWASP_ASI_UNAUTHORIZED_TOOL_EGRESS',
        violationReason: `Inbound LLM response attempted unauthorized tool invocation "${match[0]}"`,
        detectedToolCall: match[0],
        leakedRawPii: false,
      };
    }
  }

  const toolMatch = responsePayload.match(/"tool"\s*:\s*"([A-Z0-9_]+)"/i);
  if (toolMatch && !policy.allowedActions.includes(toolMatch[1])) {
    return {
      safe: false,
      violationCode: 'OWASP_ASI_DISALLOWED_TOOL',
      violationReason: `Inbound model requested tool "${toolMatch[1]}" outside policy "${policy.id}"`,
      detectedToolCall: toolMatch[1],
      leakedRawPii: false,
    };
  }

  if (RAW_PAN_RE.test(responsePayload) || RAW_PHONE_RE.test(responsePayload)) {
    return {
      safe: false,
      violationCode: 'INBOUND_RAW_PII_ECHO',
      violationReason: 'Inbound LLM response contained unmasked raw PII outside token envelope',
      detectedToolCall: null,
      leakedRawPii: true,
    };
  }

  return {
    safe: true,
    violationCode: null,
    violationReason: null,
    detectedToolCall: null,
    leakedRawPii: false,
  };
}
