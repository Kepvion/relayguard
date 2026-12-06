import { describe, expect, it } from 'vitest';
import {
  computeCircuitOnFailure,
  computeCircuitOnSuccess,
  computeRetryDelayMs,
  evaluateCircuitForDelivery,
} from '../src/engine/circuitBreaker.js';
import type { Endpoint } from '../src/types.js';

function makeEndpoint(overrides: Partial<Endpoint> = {}): Endpoint {
  const now = new Date().toISOString();
  return {
    id: 'ep_test',
    name: 'Test Endpoint',
    targetUrl: 'https://example.com/hook',
    description: '',
    signingSecret: 'whsec_test',
    secondarySecret: null,
    secretRotatedAt: null,
    isActive: true,
    subscribedEvents: ['*'],
    circuitState: 'CLOSED',
    consecutiveFailures: 0,
    openedAt: null,
    nextAttemptAt: null,
    totalDeliveries: 0,
    totalFailures: 0,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

describe('Circuit Breaker & Backoff State Machine', () => {
  it('opens circuit after reaching consecutive failure threshold and allows probe after cooldown', () => {
    const t0 = 1_760_000_000_000;
    const step1 = computeCircuitOnFailure('CLOSED', 2, 3, 15000, t0);
    expect(step1.circuitState).toBe('OPEN');
    expect(step1.nextAttemptAt).toBe(new Date(t0 + 15000).toISOString());

    const blockedEp = makeEndpoint({
      circuitState: step1.circuitState,
      consecutiveFailures: step1.consecutiveFailures,
      nextAttemptAt: step1.nextAttemptAt,
    });

    const duringCooldown = evaluateCircuitForDelivery(blockedEp, t0 + 5000);
    expect(duringCooldown.allow).toBe(false);
    expect(duringCooldown.nextState).toBe('OPEN');

    const afterCooldown = evaluateCircuitForDelivery(blockedEp, t0 + 15001);
    expect(afterCooldown.allow).toBe(true);
    expect(afterCooldown.nextState).toBe('HALF_OPEN');

    const recovered = computeCircuitOnSuccess();
    expect(recovered.circuitState).toBe('CLOSED');
    expect(recovered.consecutiveFailures).toBe(0);
  });

  it('bounds exponential backoff delays with jitter', () => {
    const schedule = [1000, 3000, 8000] as const;
    expect(computeRetryDelayMs(1, schedule, () => 0)).toBe(800);
    expect(computeRetryDelayMs(1, schedule, () => 1)).toBe(1200);
    expect(computeRetryDelayMs(5, schedule, () => 0.5)).toBe(8000);
  });
});
