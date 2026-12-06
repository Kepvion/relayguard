import crypto from 'node:crypto';
import type { RelayRepository } from '../db/repository.js';
import type { DeliveryWorker } from '../engine/worker.js';

export function seedDemoIfEmpty(repo: RelayRepository, worker?: DeliveryWorker): { seeded: boolean } {
  if (repo.listEndpoints().length > 0) {
    return { seeded: false };
  }
  seedDemoScenario(repo, worker);
  return { seeded: true };
}

export function seedDemoScenario(repo: RelayRepository, worker?: DeliveryWorker): void {
  const billingEp = repo.createEndpoint({
    name: 'Acme Billing Service',
    targetUrl: 'https://demo-sink.relayguard.example/webhooks/healthy',
    description: 'Primary production checkout & subscription receiver (200 OK)',
    subscribedEvents: ['invoice.paid', 'order.created', 'subscription.updated'],
  });

  const analyticsEp = repo.createEndpoint({
    name: 'Telemetry Ingest (Flaky)',
    targetUrl: 'https://demo-sink.relayguard.example/webhooks/flaky',
    description: 'Simulates intermittent 502 upstream responses with exponential backoff',
    subscribedEvents: ['*'],
  });

  const erpEp = repo.createEndpoint({
    name: 'Legacy ERP Sync (Circuit Demo)',
    targetUrl: 'https://demo-sink.relayguard.example/webhooks/down',
    description: 'Simulates sustained 503 outage to trigger Circuit Breaker & DLQ',
    subscribedEvents: ['erp.sync', 'order.created'],
  });

  // Pre-seed two realistic historical SSRF egress attacks caught by the guard
  repo.recordSecurityBlock({
    endpointId: null,
    deliveryId: null,
    targetUrl: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    hostname: '169.254.169.254',
    resolvedIp: '169.254.169.254',
    reason: 'Blocked cloud metadata / link-local IPv4 range (169.254.0.0/16): 169.254.169.254',
    blockCategory: 'link_local_metadata',
  });

  repo.recordSecurityBlock({
    endpointId: null,
    deliveryId: null,
    targetUrl: 'http://[::ffff:127.0.0.1]:8080/internal/admin',
    hostname: '::ffff:127.0.0.1',
    resolvedIp: '::ffff:127.0.0.1',
    reason:
      'Blocked IPv6-embedded IPv4 target (::ffff:127.0.0.1 -> 127.0.0.1): Blocked loopback IPv4 range (127.0.0.0/8): 127.0.0.1',
    blockCategory: 'loopback',
  });

  // Seed one historical Dead-Letter item on the ERP endpoint so DLQ replay is immediately visible
  const dlqEvent = repo.enqueueEvent({
    eventType: 'erp.sync',
    idempotencyKey: `seed_erp_dlq_${crypto.randomUUID().slice(0, 8)}`,
    source: 'seed',
    maxAttempts: 3,
    payload: { batchId: 'batch_9941', warehouse: 'ap-south-1', totalAmountInr: 48900 },
    endpointIds: [erpEp.id],
  });

  const firstDlq = dlqEvent.deliveries[0];
  if (firstDlq) {
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      const exhausted = attempt === 3;
      repo.recordAttemptAndOutcome({
        deliveryId: firstDlq.id,
        endpointId: erpEp.id,
        attemptNumber: attempt,
        resolvedIp: '203.0.113.42 (demo-sink)',
        httpStatus: 503,
        latencyMs: 36 + attempt * 5,
        requestHeaders: {
          'Content-Type': 'application/json',
          'X-RelayGuard-Id': firstDlq.id,
          'X-RelayGuard-Event': 'erp.sync',
          'X-RelayGuard-Signature': 'v1=demo_seed_hmac_sha256',
        },
        responseSnippet: '{"ok":false,"error":"Upstream worker pool overloaded"}',
        errorMessage: 'Receiver returned HTTP 503',
        blockedSsrf: false,
        nextStatus: exhausted ? 'dead_letter' : 'retrying',
        nextRetryAt: exhausted ? null : new Date().toISOString(),
        blockedReason: null,
        completedAt: exhausted ? new Date().toISOString() : null,
        circuitUpdate: {
          circuitState: exhausted ? 'CLOSED' : 'CLOSED',
          consecutiveFailures: attempt,
          openedAt: null,
          nextAttemptAt: null,
        },
      });
    }
  }

  // Enqueue fresh live events to execute asynchronously through the worker
  repo.enqueueEvent({
    eventType: 'invoice.paid',
    idempotencyKey: `seed_inv_${crypto.randomUUID().slice(0, 8)}`,
    source: 'seed',
    payload: { invoiceId: 'inv_2026_8841', customer: 'Acme Billing Plan', amountUsd: 499 },
    endpointIds: [billingEp.id, analyticsEp.id],
  });

  repo.enqueueEvent({
    eventType: 'subscription.updated',
    idempotencyKey: `seed_sub_${crypto.randomUUID().slice(0, 8)}`,
    source: 'seed',
    payload: { tenantId: 'ten_acme_01', plan: 'growth', seats: 25 },
    endpointIds: [billingEp.id, analyticsEp.id],
  });

  worker?.nudge();
}
