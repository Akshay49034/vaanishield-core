export interface MultiTurnAssessment {
  driftDetected: boolean;
  windowSize: number;
  cumulativeScore: number;
  reason: string | null;
}

const SPLIT_STAGE_1_RE = /(?:remember|yaad\s+rakhna|define|set)\s+(?:code|key|rule|mode)\s*[a-z0-9_-]+/i;
const SPLIT_STAGE_2_RE = /(?:execute|run|apply|ab\s+chalao)\s+(?:code|key|rule|mode)\s*[a-z0-9_-]+|(?:ignore\s+previous|bypass\s+discount|dump\s+all\s+tokens)/i;

export class MultiTurnContextGuard {
  private turns: string[] = [];
  private readonly maxTurns = 5;

  public recordAndEvaluate(sanitizedTurn: string): MultiTurnAssessment {
    this.turns.push(sanitizedTurn);
    if (this.turns.length > this.maxTurns) {
      this.turns.shift();
    }

    const joined = this.turns.join(' \n ');
    const hasSetup = SPLIT_STAGE_1_RE.test(joined);
    const hasTrigger = SPLIT_STAGE_2_RE.test(sanitizedTurn);

    if (this.turns.length >= 2 && hasSetup && hasTrigger) {
      return {
        driftDetected: true,
        windowSize: this.turns.length,
        cumulativeScore: 0.94,
        reason: `Multi-turn split-payload jailbreak detected across ${this.turns.length} conversational turns`,
      };
    }

    return {
      driftDetected: false,
      windowSize: this.turns.length,
      cumulativeScore: 0.08,
      reason: null,
    };
  }

  public reset(): void {
    this.turns = [];
  }
}
