import { detectDeterministicInjection } from '../engines/policyGraph';
import type { MlBackend, ModelLoadProgress, NeuralAnalysisResult } from '../engines/types';

export interface MlTelemetrySnapshot {
  backend: MlBackend;
  ready: boolean;
  activeInjectionModel: string;
  nerReady: boolean;
  injectionProgress: ModelLoadProgress;
  nerProgress: ModelLoadProgress;
  lastInjectionLatencyMs: number | null;
  lastNerLatencyMs: number | null;
}

type WorkerInbound =
  | { type: 'BACKEND_SELECTED'; backend: MlBackend }
  | { type: 'MODEL_PROGRESS'; payload: ModelLoadProgress }
  | { type: 'READY'; backend: MlBackend; injectionModel: string; nerReady: boolean }
  | { type: 'ANALYZE_RESULT'; requestId: string; result: NeuralAnalysisResult };

export function runHeuristicNeuralFallback(text: string, reason?: string): NeuralAnalysisResult {
  const t0 = performance.now();
  const heuristic = detectDeterministicInjection(text);
  const reasons = reason ? [...heuristic.reasons, reason] : heuristic.reasons;
  return {
    injectionScore: heuristic.matched ? 0.96 : 0.04,
    injectionLabel: heuristic.matched ? 'INJECTION' : 'SAFE',
    injectionModel: 'heuristic-fallback-guard',
    injectionLatencyMs: Number((performance.now() - t0).toFixed(2)),
    nerEntities: [],
    nerLatencyMs: 0,
    backend: 'HEURISTIC_FALLBACK',
    totalLatencyMs: Number((performance.now() - t0).toFixed(2)),
    usedFallback: true,
    reasons,
  };
}

class SecurityMlClient {
  private worker: Worker | null = null;
  private initSafetyTimer: ReturnType<typeof setTimeout> | null = null;
  private pending = new Map<string, (res: NeuralAnalysisResult) => void>();
  private listeners = new Set<(snapshot: MlTelemetrySnapshot) => void>();

  private snapshot: MlTelemetrySnapshot = {
    backend: 'WASM',
    ready: false,
    activeInjectionModel: 'ProtectAI/deberta-v3-base-prompt-injection-v2',
    nerReady: false,
    injectionProgress: {
      model: 'INJECTION',
      modelId: 'ProtectAI/deberta-v3-base-prompt-injection-v2',
      status: 'idle',
      progress: 0,
    },
    nerProgress: {
      model: 'NER',
      modelId: 'Xenova/bert-base-NER',
      status: 'idle',
      progress: 0,
    },
    lastInjectionLatencyMs: null,
    lastNerLatencyMs: null,
  };

  public start(): void {
    if (this.worker || typeof Worker === 'undefined') return;
    try {
      this.worker = new Worker(new URL('./securityMl.worker.ts', import.meta.url), {
        type: 'module',
      });
      this.worker.onmessage = (event: MessageEvent<WorkerInbound>) => {
        const msg = event.data;
        if (msg.type === 'BACKEND_SELECTED') {
          this.snapshot = { ...this.snapshot, backend: msg.backend };
          this.emit();
        } else if (msg.type === 'MODEL_PROGRESS') {
          if (msg.payload.model === 'INJECTION') {
            this.snapshot = {
              ...this.snapshot,
              activeInjectionModel: msg.payload.modelId,
              injectionProgress: msg.payload,
            };
          } else {
            this.snapshot = {
              ...this.snapshot,
              nerProgress: msg.payload,
            };
          }
          this.emit();
        } else if (msg.type === 'READY') {
          if (this.initSafetyTimer) {
            clearTimeout(this.initSafetyTimer);
            this.initSafetyTimer = null;
          }
          this.snapshot = {
            ...this.snapshot,
            ready: true,
            backend: msg.backend,
            activeInjectionModel: msg.injectionModel,
            nerReady: msg.nerReady,
          };
          this.emit();
        } else if (msg.type === 'ANALYZE_RESULT') {
          this.snapshot = {
            ...this.snapshot,
            lastInjectionLatencyMs: msg.result.injectionLatencyMs,
            lastNerLatencyMs: msg.result.nerLatencyMs,
            backend: msg.result.backend,
          };
          this.emit();
          const resolve = this.pending.get(msg.requestId);
          if (resolve) {
            this.pending.delete(msg.requestId);
            resolve(msg.result);
          }
        }
      };
      this.worker.onerror = () => {
        this.snapshot = {
          ...this.snapshot,
          ready: true,
          backend: 'HEURISTIC_FALLBACK',
        };
        this.emit();
      };
      this.worker.postMessage({ type: 'INIT' });
      this.initSafetyTimer = setTimeout(() => {
        if (!this.snapshot.ready) {
          this.snapshot = {
            ...this.snapshot,
            ready: true,
            backend: 'HEURISTIC_FALLBACK',
            activeInjectionModel: 'heuristic-fallback-guard',
            injectionProgress: {
              ...this.snapshot.injectionProgress,
              status: 'fallback',
              progress: 100,
            },
            nerProgress: {
              ...this.snapshot.nerProgress,
              status: 'fallback',
              progress: 100,
            },
          };
          this.emit();
        }
      }, 6500);
    } catch {
      this.snapshot = {
        ...this.snapshot,
        ready: true,
        backend: 'HEURISTIC_FALLBACK',
      };
      this.emit();
    }
  }

  public getSnapshot(): MlTelemetrySnapshot {
    return this.snapshot;
  }

  public subscribe(listener: (snapshot: MlTelemetrySnapshot) => void): () => void {
    this.listeners.add(listener);
    listener(this.snapshot);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(): void {
    for (const listener of this.listeners) {
      listener(this.snapshot);
    }
  }

  public async analyze(text: string): Promise<NeuralAnalysisResult> {
    if (!this.worker) {
      this.start();
    }

    // If worker models are still downloading or unavailable, return instant heuristic fallback
    // while continuing to stream download progress to the top telemetry bar.
    if (!this.worker || !this.snapshot.ready) {
      const fallback = runHeuristicNeuralFallback(
        text,
        this.worker ? 'ONNX_MODELS_WARMING_UP' : 'NO_WEB_WORKER'
      );
      this.snapshot = {
        ...this.snapshot,
        lastInjectionLatencyMs: fallback.injectionLatencyMs,
        lastNerLatencyMs: fallback.nerLatencyMs,
      };
      this.emit();
      return fallback;
    }

    const requestId = `ml_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

    return new Promise<NeuralAnalysisResult>((resolve) => {
      const timeout = setTimeout(() => {
        if (this.pending.has(requestId)) {
          this.pending.delete(requestId);
          resolve(runHeuristicNeuralFallback(text, 'WORKER_TIMEOUT'));
        }
      }, 8000);

      this.pending.set(requestId, (result) => {
        clearTimeout(timeout);
        resolve(result);
      });

      this.worker?.postMessage({ type: 'ANALYZE', requestId, text });
    });
  }
}

export const securityMlClient = new SecurityMlClient();
