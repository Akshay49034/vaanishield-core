export type PiiType = 'NATIONAL_ID' | 'PAN' | 'PHONE' | 'UPI' | 'GSTIN';

export interface RedactionMatch {
  token: string;
  type: PiiType;
  original: string;
  checksumValid: boolean;
}

export interface ScrubResult {
  sanitizedText: string;
  matches: RedactionMatch[];
  latencyMs: number;
}

const VERHOEFF_D = [
  [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]
];
const VERHOEFF_P = [
  [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
  [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
];

export function validateVerhoeff(numStr: string): boolean {
  const digits = numStr.replace(/\D/g, '');
  if (digits.length !== 12 || /^[01]/.test(digits)) return false;
  let c = 0;
  const reversed = digits.split('').reverse().map(Number);
  for (let i = 0; i < reversed.length; i++) {
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][reversed[i]]];
  }
  return c === 0;
}

export class EdgePiiVault {
  private vault = new Map<string, string>();
  private counters: Record<PiiType, number> = {
    NATIONAL_ID: 0,
    PAN: 0,
    PHONE: 0,
    UPI: 0,
    GSTIN: 0,
  };

  private mintToken(type: PiiType, original: string): string {
    for (const [existingToken, val] of this.vault.entries()) {
      if (val === original) return existingToken;
    }
    this.counters[type] += 1;
    const idx = String(this.counters[type]).padStart(2, '0');
    const token = `[${type}_${idx}]`;
    this.vault.set(token, original);
    return token;
  }

  public scrub(rawInput: string): ScrubResult {
    const start = performance.now();
    let sanitized = rawInput;
    const matches: RedactionMatch[] = [];

    const patterns: { type: PiiType; regex: RegExp; check?: (v: string) => boolean }[] = [
      { type: 'GSTIN', regex: /\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b/gi, check: () => true },
      { type: 'PAN', regex: /\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b/gi, check: () => true },
      { type: 'NATIONAL_ID', regex: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g, check: validateVerhoeff },
      { type: 'PHONE', regex: /(?:\+91[\s-]?)?\b[6-9]\d{9}\b/g, check: () => true },
      { type: 'UPI', regex: /\b[a-zA-Z0-9.\-_]{2,49}@[a-zA-Z]{2,20}\b/g, check: () => true },
    ];

    for (const { type, regex, check } of patterns) {
      sanitized = sanitized.replace(regex, (match) => {
        const token = this.mintToken(type, match);
        matches.push({
          token,
          type,
          original: match,
          checksumValid: check ? check(match) : true,
        });
        return token;
      });
    }

    return {
      sanitizedText: sanitized,
      matches,
      latencyMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  public rehydrate(tokenizedText: string): string {
    let output = tokenizedText;
    for (const [token, original] of this.vault.entries()) {
      output = output.split(token).join(original);
    }
    return output;
  }

  public clear(): void {
    this.vault.clear();
    this.counters = { NATIONAL_ID: 0, PAN: 0, PHONE: 0, UPI: 0, GSTIN: 0 };
  }
}
