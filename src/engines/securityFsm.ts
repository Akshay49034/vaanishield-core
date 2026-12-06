import type { FsmTransitionRecord, SecurityFsmState } from './types';

export const ALLOWED_FSM_TRANSITIONS: Record<
  SecurityFsmState,
  readonly SecurityFsmState[]
> = {
  INGRESS: ['VAULT_SEALED'],
  VAULT_SEALED: ['NEURAL_SCORED'],
  NEURAL_SCORED: ['POLICY_EVALUATED'],
  POLICY_EVALUATED: ['QUARANTINED', 'HITL_ESCROW'],
  HITL_ESCROW: ['REHYDRATED_SENT'],
  QUARANTINED: [],
  REHYDRATED_SENT: [],
};

export class FsmInvariantError extends Error {
  public readonly from: SecurityFsmState;
  public readonly to: SecurityFsmState;

  constructor(from: SecurityFsmState, to: SecurityFsmState) {
    super(`FSM_INVARIANT_VIOLATION: Illegal transition ${from} -> ${to}`);
    this.name = 'FsmInvariantError';
    this.from = from;
    this.to = to;
  }
}

export class SecurityFsm {
  private state: SecurityFsmState = 'INGRESS';
  private trace: FsmTransitionRecord[];
  private lastStepTime: number;

  constructor(initialGuard = 'HTTP POST trapped by wire interceptor') {
    const now = performance.now();
    this.lastStepTime = now;
    this.trace = [
      {
        step: 0,
        from: null,
        to: 'INGRESS',
        guardCondition: initialGuard,
        timestamp: new Date().toISOString(),
        elapsedMs: 0,
        invariantVerified: true,
      },
    ];
  }

  public getState(): SecurityFsmState {
    return this.state;
  }

  public canTransition(nextState: SecurityFsmState): boolean {
    return ALLOWED_FSM_TRANSITIONS[this.state].includes(nextState);
  }

  public transition(nextState: SecurityFsmState, guardCondition: string): FsmTransitionRecord {
    if (!this.canTransition(nextState)) {
      throw new FsmInvariantError(this.state, nextState);
    }

    const now = performance.now();
    const elapsedMs = Number((now - this.lastStepTime).toFixed(3));
    this.lastStepTime = now;

    const record: FsmTransitionRecord = {
      step: this.trace.length,
      from: this.state,
      to: nextState,
      guardCondition,
      timestamp: new Date().toISOString(),
      elapsedMs,
      invariantVerified: true,
    };

    this.state = nextState;
    this.trace.push(record);
    return record;
  }

  public getTrace(): FsmTransitionRecord[] {
    return this.trace.map((item) => ({ ...item }));
  }

  public static fromTrace(trace: FsmTransitionRecord[]): SecurityFsm {
    const fsm = new SecurityFsm();
    if (trace.length === 0) return fsm;
    fsm.trace = trace.map((item) => ({ ...item }));
    fsm.state = trace[trace.length - 1].to;
    return fsm;
  }
}
