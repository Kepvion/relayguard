import http from 'node:http';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { openDatabase } from '../src/db/database.js';
import { RelayRepository } from '../src/db/repository.js';
import { DeliveryWorker } from '../src/engine/worker.js';
import { verifyWebhookSignature } from '../src/security/signer.js';

describe('RelayGuard API Integration', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it('blocks SSRF endpoint registration with 422 and logs audit record', async () => {
    const config = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:', ENABLE_DEMO_SINKS: 'false' });
    const db = openDatabase(':memory:');
    cleanups.push(() => db.close());

    const repo = new RelayRepository(db);
    const app = createApp({ config, repo });

    const res = await request(app)
      .post('/api/endpoints')
      .send({
        name: 'Metadata Stealer',
        targetUrl: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      });

    expect(res.status).toBe(422);
    expect(res.body.category).toBe('link_local_metadata');

    const blocks = await request(app).get('/api/security/blocks');
    expect(blocks.status).toBe(200);
    expect(blocks.body.blocks).toHaveLength(1);
    expect(blocks.body.blocks[0].blockCategory).toBe('link_local_metadata');
  });

  it('delivers signed webhook payloads, deduplicates idempotency keys, and supports DLQ replay', async () => {
    let returnStatus = 200;
    const received: Array<{
      id: string;
      timestamp: number;
      signature: string;
      rawBody: string;
    }> = [];

    const receiver = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        received.push({
          id: String(req.headers['x-relayguard-id'] ?? ''),
          timestamp: Number(req.headers['x-relayguard-timestamp'] ?? 0),
          signature: String(req.headers['x-relayguard-signature'] ?? ''),
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(returnStatus, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: returnStatus < 400 }));
      });
    });

    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    cleanups.push(() => new Promise<void>((resolve) => receiver.close(() => resolve())));
    const addr = receiver.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    const config = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      MAX_ATTEMPTS: 2,
      WORKER_POLL_MS: 50,
    });
    const db = openDatabase(':memory:');
    cleanups.push(() => db.close());

    const repo = new RelayRepository(db);
    const inspectOptions = {
      allowLoopbackForTest: true,
      lookupFn: async () => [{ address: '127.0.0.1', family: 4 as const }],
    };
    const worker = new DeliveryWorker(repo, config, inspectOptions, [25, 25]);
    const app = createApp({ config, repo, worker, inspectOptions });

    const created = await request(app).post('/api/endpoints').send({
      name: 'Customer Receiver',
      targetUrl: `http://receiver.test.example:${port}/webhook`,
      subscribedEvents: ['invoice.paid'],
    });
    expect(created.status).toBe(201);
    const signingSecret = created.body.signingSecret as string;

    // 1. Idempotent event dispatch
    const ev1 = await request(app)
      .post('/api/events')
      .set('Idempotency-Key', 'idem-order-99')
      .send({ eventType: 'invoice.paid', payload: { amount: 500 } });
    expect(ev1.status).toBe(202);
    expect(ev1.body.deduplicated).toBe(false);

    const evDup = await request(app)
      .post('/api/events')
      .set('Idempotency-Key', 'idem-order-99')
      .send({ eventType: 'invoice.paid', payload: { amount: 500 } });
    expect(evDup.status).toBe(200);
    expect(evDup.body.deduplicated).toBe(true);

    await worker.processBatch(10);
    expect(received).toHaveLength(1);

    const sigCheck = verifyWebhookSignature({
      deliveryId: received[0]!.id,
      timestampSec: received[0]!.timestamp,
      signatureHeader: received[0]!.signature,
      rawBody: received[0]!.rawBody,
      secrets: [signingSecret],
    });
    expect(sigCheck.valid).toBe(true);

    // 2. Simulate outage -> DLQ -> Replay
    returnStatus = 500;
    const evFail = await request(app).post('/api/events').send({
      eventType: 'invoice.paid',
      payload: { amount: 999 },
    });
    const failDeliveryId = evFail.body.deliveries[0].id as string;

    await worker.processBatch(10);
    await new Promise((r) => setTimeout(r, 40));
    await worker.processBatch(10);

    const deadDetail = await request(app).get(`/api/deliveries/${failDeliveryId}`);
    expect(deadDetail.body.delivery.status).toBe('dead_letter');

    returnStatus = 200;
    const replayed = await request(app).post(`/api/deliveries/${failDeliveryId}/replay`).send({});
    expect(replayed.status).toBe(200);
    await worker.processBatch(10);

    const recoveredDetail = await request(app).get(`/api/deliveries/${failDeliveryId}`);
    expect(recoveredDetail.body.delivery.status).toBe('succeeded');

    const metricsRes = await request(app).get('/metrics');
    expect(metricsRes.status).toBe(200);
    expect(metricsRes.text).toContain('relayguard_deliveries_total{status="succeeded"}');
  });
});
