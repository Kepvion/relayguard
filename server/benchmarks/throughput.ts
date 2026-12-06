import http from 'node:http';
import { loadConfig } from '../src/config.js';
import { openDatabase } from '../src/db/database.js';
import { RelayRepository } from '../src/db/repository.js';
import { DeliveryWorker } from '../src/engine/worker.js';

async function runBenchmark(): Promise<void> {
  const receiver = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });

  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
  const addr = receiver.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  const config = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:', WORKER_POLL_MS: 20 });
  const db = openDatabase(':memory:');
  const repo = new RelayRepository(db);

  repo.createEndpoint({
    name: 'Bench Sink',
    targetUrl: `http://bench.test.example:${port}/webhook`,
    subscribedEvents: ['*'],
  });

  const totalEvents = 100;
  for (let i = 0; i < totalEvents; i += 1) {
    repo.enqueueEvent({
      eventType: 'bench.event',
      idempotencyKey: `bench_${i}`,
      payload: { seq: i },
    });
  }

  const worker = new DeliveryWorker(repo, config, {
    allowLoopbackForTest: true,
    lookupFn: async () => [{ address: '127.0.0.1', family: 4 as const }],
  });

  const startMs = performance.now();
  while (true) {
    const processed = await worker.processBatch(20);
    if (processed === 0) break;
  }
  const elapsedMs = performance.now() - startMs;

  const overview = repo.getOverviewMetrics();
  const throughput = Math.round((totalEvents / elapsedMs) * 1000);

  console.log('=== RelayGuard Delivery Engine Benchmark ===');
  console.log(`Events delivered : ${overview.totals.succeeded}/${totalEvents}`);
  console.log(`Total duration   : ${elapsedMs.toFixed(1)} ms`);
  console.log(`Throughput       : ${throughput} webhooks/sec`);
  console.log(`Latency p50 / p95: ${overview.totals.p50LatencyMs} ms / ${overview.totals.p95LatencyMs} ms`);

  await new Promise<void>((resolve) => receiver.close(() => resolve()));
  db.close();
}

void runBenchmark();
