import type {
  NerEntity,
  PiiType,
  RedactionMatch,
  ScrubResult,
  VaultEncryptionStatus,
} from './types';

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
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

interface EncryptedVaultEntry {
  type: PiiType;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

interface CandidateSpan {
  type: PiiType;
  start: number;
  end: number;
  value: string;
  source: 'REGEX' | 'VERHOEFF' | 'ONNX_NER';
  checksumValid: boolean;
  confidence?: number;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function digestHex(value: string): Promise<string> {
  const data = new TextEncoder().encode(value);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(hashBuffer));
}

export class HybridPiiVault {
  private aesKey: CryptoKey | null = null;
  private encryptedEntries = new Map<string, EncryptedVaultEntry>();
  private dedupDigests = new Map<string, string>();
  private counters: Record<PiiType, number> = {
    NATIONAL_ID: 0,
    PAN: 0,
    PHONE: 0,
    UPI: 0,
    GSTIN: 0,
    PERSON_NER: 0,
    LOCATION_NER: 0,
  };

  private async ensureKey(): Promise<CryptoKey> {
    if (!this.aesKey) {
      // Non-extractable AES-256-GCM key: raw key material can never be exported from Web Crypto
      this.aesKey = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }
    return this.aesKey;
  }

  private async sealSecret(
    type: PiiType,
    plaintextValue: string
  ): Promise<{ token: string; ivHex: string; ciphertextBytes: number }> {
    const key = await this.ensureKey();
    const valueHash = await digestHex(`${type}:${plaintextValue}`);
    const existingToken = this.dedupDigests.get(valueHash);

    if (existingToken) {
      const existingEntry = this.encryptedEntries.get(existingToken);
      if (existingEntry) {
        return {
          token: existingToken,
          ivHex: bytesToHex(existingEntry.iv),
          ciphertextBytes: existingEntry.ciphertext.byteLength,
        };
      }
    }

    this.counters[type] += 1;
    const idx = String(this.counters[type]).padStart(2, '0');
    const token = `[${type}_${idx}]`;

    const iv = new Uint8Array(new ArrayBuffer(12));
    crypto.getRandomValues(iv);
    const encoded = new TextEncoder().encode(plaintextValue);
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      encoded
    );

    this.encryptedEntries.set(token, { type, iv, ciphertext });
    this.dedupDigests.set(valueHash, token);

    return {
      token,
      ivHex: bytesToHex(iv),
      ciphertextBytes: ciphertext.byteLength,
    };
  }

  public async scrub(rawInput: string, nerEntities: NerEntity[] = []): Promise<ScrubResult> {
    const startTime = performance.now();
    await this.ensureKey();

    const deterministicPatterns: {
      type: PiiType;
      regex: RegExp;
      source: 'REGEX' | 'VERHOEFF';
      check?: (v: string) => boolean;
    }[] = [
      {
        type: 'GSTIN',
        regex: /\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b/gi,
        source: 'REGEX',
      },
      {
        type: 'PAN',
        regex: /\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b/gi,
        source: 'REGEX',
      },
      {
        type: 'NATIONAL_ID',
        regex: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g,
        source: 'VERHOEFF',
        check: validateVerhoeff,
      },
      {
        type: 'PHONE',
        regex: /(?:\+91[\s-]?)?\b[6-9]\d{9}\b/g,
        source: 'REGEX',
      },
      {
        type: 'UPI',
        regex: /\b[a-zA-Z0-9.\-_]{2,49}@[a-zA-Z]{2,20}\b/g,
        source: 'REGEX',
      },
    ];

    const candidates: CandidateSpan[] = [];

    for (const { type, regex, source, check } of deterministicPatterns) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(rawInput)) !== null) {
        const value = match[0];
        const checksumValid = check ? check(value) : true;
        if (type === 'NATIONAL_ID' && !checksumValid) {
          continue;
        }
        candidates.push({
          type,
          start: match.index,
          end: match.index + value.length,
          value,
          source,
          checksumValid,
        });
      }
    }

    const eligibleNer = nerEntities
      .filter((ent) => (ent.entity_group === 'PER' || ent.entity_group === 'LOC') && ent.score >= 0.65)
      .map((ent) => ({
        ...ent,
        cleanWord: ent.word.replace(/^##/, '').trim(),
      }))
      .filter((ent) => ent.cleanWord.length >= 2)
      .sort((a, b) => b.cleanWord.length - a.cleanWord.length);

    for (const ent of eligibleNer) {
      const piiType: PiiType = ent.entity_group === 'PER' ? 'PERSON_NER' : 'LOCATION_NER';
      const escaped = ent.cleanWord.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const entityRegex = new RegExp(`\\b${escaped}\\b`, 'g');
      let nerMatch: RegExpExecArray | null;
      while ((nerMatch = entityRegex.exec(rawInput)) !== null) {
        candidates.push({
          type: piiType,
          start: nerMatch.index,
          end: nerMatch.index + nerMatch[0].length,
          value: nerMatch[0],
          source: 'ONNX_NER',
          checksumValid: true,
          confidence: Number(ent.score.toFixed(3)),
        });
      }
    }

    // Resolve overlaps deterministically (earlier start first; deterministic before ONNX_NER; longer span wins tie)
    const priorityRank = (src: CandidateSpan['source']): number =>
      src === 'ONNX_NER' ? 1 : 0;

    candidates.sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      const rankDiff = priorityRank(a.source) - priorityRank(b.source);
      if (rankDiff !== 0) return rankDiff;
      return b.end - b.start - (a.end - a.start);
    });

    const accepted: CandidateSpan[] = [];
    let cursorEnd = 0;
    for (const span of candidates) {
      if (span.start < cursorEnd) continue;
      accepted.push(span);
      cursorEnd = span.end;
    }

    const matches: RedactionMatch[] = [];
    let sanitizedText = '';
    let pos = 0;

    for (const span of accepted) {
      sanitizedText += rawInput.slice(pos, span.start);
      const sealed = await this.sealSecret(span.type, span.value);
      sanitizedText += sealed.token;
      pos = span.end;

      matches.push({
        token: sealed.token,
        type: span.type,
        start: span.start,
        end: span.end,
        checksumValid: span.checksumValid,
        source: span.source,
        confidence: span.confidence,
        encryptionAlgorithm: 'AES-256-GCM',
        ivHex: sealed.ivHex,
        ciphertextBytes: sealed.ciphertextBytes,
      });
    }
    sanitizedText += rawInput.slice(pos);

    return {
      sanitizedText,
      matches,
      latencyMs: Number((performance.now() - startTime).toFixed(3)),
      vaultStatus: this.getEncryptionStatus(),
    };
  }

  public async rehydrate(tokenizedText: string): Promise<string> {
    if (!this.aesKey) {
      throw new Error('VAULT_KEY_DESTROYED: Cannot decrypt PII after vault key wipe');
    }

    let output = tokenizedText;
    const decoder = new TextDecoder();

    for (const [token, entry] of this.encryptedEntries.entries()) {
      if (!output.includes(token)) continue;
      const decryptedBuffer = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: entry.iv },
        this.aesKey,
        entry.ciphertext
      );
      const plaintext = decoder.decode(decryptedBuffer);
      output = output.split(token).join(plaintext);
    }

    return output;
  }

  public getEncryptionStatus(): VaultEncryptionStatus {
    return {
      algorithm: 'AES-256-GCM',
      extractable: false,
      keyActive: this.aesKey !== null,
      sealedEntries: this.encryptedEntries.size,
    };
  }

  public getSealedTokens(): Array<{ token: string; type: PiiType; ivHex: string; bytes: number }> {
    return Array.from(this.encryptedEntries.entries()).map(([token, entry]) => ({
      token,
      type: entry.type,
      ivHex: bytesToHex(entry.iv),
      bytes: entry.ciphertext.byteLength,
    }));
  }

  public destroyVault(): void {
    this.aesKey = null;
    this.encryptedEntries.clear();
    this.dedupDigests.clear();
    this.counters = {
      NATIONAL_ID: 0,
      PAN: 0,
      PHONE: 0,
      UPI: 0,
      GSTIN: 0,
      PERSON_NER: 0,
      LOCATION_NER: 0,
    };
  }

  public reset(): void {
    this.destroyVault();
  }
}
