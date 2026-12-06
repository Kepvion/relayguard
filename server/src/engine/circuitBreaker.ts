import type { CircuitState, Endpoint } from '../types.js';

export const DEFAULT_RETRY_DELAYS_MS = [1000, 3000, 8000, 20000] as const;

export interface CircuitDecision {
  allow: boolean;
  nextState: CircuitState;
  reason?: string;
}

export function evaluateCircuitForDelivery(endpoint: Endpoint, nowMs: number = Date.now()): CircuitDecision {
  if (endpoint.circuitState === 'CLOSED') {
    return { allow: true, nextState: 'CLOSED' };
  }

  if (endpoint.circuitState === 'HALF_OPEN') {
    return { allow: true, nextState: 'HALF_OPEN' };
  }

  // State is OPEN — only transition to HALF_OPEN probe once cooldown expires
  const nextAttemptMs = endpoint.nextAttemptAt ? Date.parse(endpoint.nextAttemptAt) : 0;
  if (nextAttemptMs > 0 && nowMs < nextAttemptMs) {
    const remainingSec = Math.max(1, Math.ceil((nextAttemptMs - nowMs) / 1000));
    return {
      allow: false,
      nextState: 'OPEN',
      reason: `Circuit breaker OPEN (${remainingSec}s cooldown remaining)`,
    };
  }

  return { allow: true, nextState: 'HALF_OPEN' };
}

export interface CircuitUpdate {
  circuitState: CircuitState;
  consecutiveFailures: number;
  openedAt: string | null;
  nextAttemptAt: string | null;
}

export function computeCircuitOnSuccess(): CircuitUpdate {
  return {
    circuitState: 'CLOSED',
    consecutiveFailures: 0,
    openedAt: null,
    nextAttemptAt: null,
  };
}

export function computeCircuitOnFailure(
  currentState: CircuitState,
  currentFailures: number,
  threshold: number,
  cooldownMs: number,
  nowMs: number = Date.now()
): CircuitUpdate {
  const nextFailures = currentFailures + 1;
  const shouldOpen = currentState === 'HALF_OPEN' || nextFailures >= threshold;

  if (shouldOpen) {
    return {
      circuitState: 'OPEN',
      consecutiveFailures: nextFailures,
      openedAt: new Date(nowMs).toISOString(),
      nextAttemptAt: new Date(nowMs + cooldownMs).toISOString(),
    };
  }

  return {
    circuitState: 'CLOSED',
    consecutiveFailures: nextFailures,
    openedAt: null,
    nextAttemptAt: null,
  };
}

/**
 * Full-jitter exponential backoff over the configured retry schedule.
 */
export function computeRetryDelayMs(
  completedAttempts: number,
  schedule: readonly number[] = DEFAULT_RETRY_DELAYS_MS,
  randomFn: () => number = Math.random
): number {
  const index = Math.min(Math.max(0, completedAttempts - 1), schedule.length - 1);
  const baseMs = schedule[index] ?? 5000;
  const jitterFactor = 0.8 + randomFn() * 0.4; // +/- 20%
  return Math.max(250, Math.round(baseMs * jitterFactor));
}
