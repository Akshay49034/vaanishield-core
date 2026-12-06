import type { AuditActorRole, AuditEntry, AuditStage } from './types';

async function sha256Hex(payload: string): Promise<string> {
  const data = new TextEncoder().encode(payload);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export class MerkleAuditLedger {
  private chain: AuditEntry[] = [];
  private static GENESIS_HASH = '0'.repeat(64);

  public async append(params: {
    stage: AuditStage;
    actorRole: AuditActorRole;
    policyVersion: string;
    sanitizedSummary: string;
  }): Promise<AuditEntry> {
    const index = this.chain.length;
    const timestamp = new Date().toISOString();
    const prevHash =
      index === 0 ? MerkleAuditLedger.GENESIS_HASH : this.chain[index - 1].hash;

    const canonicalPayload = JSON.stringify({
      index,
      timestamp,
      stage: params.stage,
      actorRole: params.actorRole,
      policyVersion: params.policyVersion,
      sanitizedSummary: params.sanitizedSummary,
      prevHash,
    });

    const hash = await sha256Hex(canonicalPayload);
    const entry: AuditEntry = {
      index,
      timestamp,
      stage: params.stage,
      actorRole: params.actorRole,
      policyVersion: params.policyVersion,
      sanitizedSummary: params.sanitizedSummary,
      prevHash,
      hash,
    };

    this.chain.push(entry);
    return entry;
  }

  public async verifyIntegrity(): Promise<{ valid: boolean; brokenAtIndex: number | null }> {
    for (let i = 0; i < this.chain.length; i++) {
      const entry = this.chain[i];
      const expectedPrev =
        i === 0 ? MerkleAuditLedger.GENESIS_HASH : this.chain[i - 1].hash;

      if (entry.prevHash !== expectedPrev) {
        return { valid: false, brokenAtIndex: i };
      }

      const recomputed = await sha256Hex(
        JSON.stringify({
          index: entry.index,
          timestamp: entry.timestamp,
          stage: entry.stage,
          actorRole: entry.actorRole,
          policyVersion: entry.policyVersion,
          sanitizedSummary: entry.sanitizedSummary,
          prevHash: entry.prevHash,
        })
      );

      if (recomputed !== entry.hash) {
        return { valid: false, brokenAtIndex: i };
      }
    }

    return { valid: true, brokenAtIndex: null };
  }

  public simulateTamper(index: number): void {
    if (this.chain[index]) {
      this.chain[index].sanitizedSummary += ' [TAMPERED_BY_ADVERSARY]';
    }
  }

  public getEntries(): AuditEntry[] {
    return this.chain.map((entry) => ({ ...entry }));
  }

  public getLatestHash(): string {
    if (this.chain.length === 0) return MerkleAuditLedger.GENESIS_HASH;
    return this.chain[this.chain.length - 1].hash;
  }

  public exportProofJson(): string {
    return JSON.stringify(
      {
        schema: 'vaanishield.merkle-audit-proof.v2',
        exportedAt: new Date().toISOString(),
        genesisHash: MerkleAuditLedger.GENESIS_HASH,
        headHash: this.getLatestHash(),
        entryCount: this.chain.length,
        entries: this.chain,
      },
      null,
      2
    );
  }

  public clear(): void {
    this.chain = [];
  }
}
