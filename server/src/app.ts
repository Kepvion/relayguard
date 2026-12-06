import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import type { AppConfig } from './config.js';
import type { RelayRepository } from './db/repository.js';
import { seedDemoScenario } from './demo/seed.js';
import { isDemoSinkUrl } from './engine/demoSink.js';
import type { DeliveryWorker } from './engine/worker.js';
import { maskSecret, signWebhookPayload, verifyWebhookSignature } from './security/signer.js';
import {
  resolveAndInspectTarget,
  validateTargetUrlStructure,
  type InspectOptions,
} from './security/ssrfGuard.js';
import type { DeliveryStatus } from './types.js';

const createEndpointSchema = z.object({
  name: z.string().trim().min(2).max(80),
  targetUrl: z.string().trim().min(8).max(2048),
  description: z.string().trim().max(300).optional().default(''),
  subscribedEvents: z.array(z.string().trim().min(1).max(80)).min(1).max(25).optional(),
  allowUnsafeUrlRegistration: z.boolean().optional().default(false),
});

const updateEndpointSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  targetUrl: z.string().trim().min(8).max(2048).optional(),
  description: z.string().trim().max(300).optional(),
  isActive: z.boolean().optional(),
  subscribedEvents: z.array(z.string().trim().min(1).max(80)).min(1).max(25).optional(),
});

const ingestEventSchema = z.object({
  eventType: z.string().trim().min(2).max(100),
  payload: z.record(z.unknown()),
  idempotencyKey: z.string().trim().min(1).max(128).optional(),
  maxAttempts: z.coerce.number().int().min(1).max(10).optional(),
  endpointIds: z.array(z.string().trim().min(1)).optional(),
});

const inspectUrlSchema = z.object({
  url: z.string().trim().min(1).max(2048),
});

const verifySignatureSchema = z.object({
  deliveryId: z.string().trim().min(1),
  timestampSec: z.coerce.number().int(),
  signatureHeader: z.string().trim().min(1),
  rawBody: z.string(),
  secrets: z.array(z.string().min(1)).min(1),
  toleranceSec: z.coerce.number().int().min(1).max(86400).optional(),
});

function sanitizeEndpointForApi(ep: ReturnType<RelayRepository['listEndpoints']>[number]) {
  return {
    ...ep,
    signingSecretMasked: maskSecret(ep.signingSecret),
    hasSecondarySecret: Boolean(ep.secondarySecret),
  };
}

export interface CreateAppDeps {
  config: AppConfig;
  repo: RelayRepository;
  worker?: DeliveryWorker;
  inspectOptions?: InspectOptions;
}

export function createApp(deps: CreateAppDeps): express.Express {
  const { config, repo, worker } = deps;
  const app = express();
  const startedAtMs = Date.now();

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(cors({ origin: config.CORS_ORIGIN }));
  app.use(express.json({ limit: '512kb' }));

  app.get('/health', (_req, res) => {
    const overview = repo.getOverviewMetrics();
    res.json({
      status: 'ok',
      service: 'relayguard',
      uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
      totals: overview.totals,
    });
  });

  // Prometheus text exposition endpoint
  app.get('/metrics', (_req, res) => {
    const { totals } = repo.getOverviewMetrics();
    const lines = [
      '# HELP relayguard_endpoints_total Total configured webhook endpoints',
      '# TYPE relayguard_endpoints_total gauge',
      `relayguard_endpoints_total ${totals.endpoints}`,
      '# HELP relayguard_circuit_open_endpoints Endpoints with an OPEN circuit breaker',
      '# TYPE relayguard_circuit_open_endpoints gauge',
      `relayguard_circuit_open_endpoints ${totals.openCircuits}`,
      '# HELP relayguard_deliveries_total Total webhook deliveries grouped by status',
      '# TYPE relayguard_deliveries_total gauge',
      `relayguard_deliveries_total{status="succeeded"} ${totals.succeeded}`,
      `relayguard_deliveries_total{status="in_flight"} ${totals.retryingOrPending}`,
      `relayguard_deliveries_total{status="dead_letter"} ${totals.deadLetter}`,
      `relayguard_deliveries_total{status="blocked_ssrf"} ${totals.blockedSsrf}`,
      '# HELP relayguard_ssrf_blocks_total Total egress attempts blocked by the SSRF firewall',
      '# TYPE relayguard_ssrf_blocks_total counter',
      `relayguard_ssrf_blocks_total ${totals.blockedSsrf}`,
      '# HELP relayguard_delivery_latency_ms Delivery attempt latency quantiles in ms',
      '# TYPE relayguard_delivery_latency_ms gauge',
      `relayguard_delivery_latency_ms{quantile="0.5"} ${totals.p50LatencyMs}`,
      `relayguard_delivery_latency_ms{quantile="0.95"} ${totals.p95LatencyMs}`,
    ];
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(`${lines.join('\n')}\n`);
  });

  app.get('/api/overview', (_req, res) => {
    res.json(repo.getOverviewMetrics());
  });

  app.get('/api/endpoints', (_req, res) => {
    res.json({
      endpoints: repo.listEndpoints().map(sanitizeEndpointForApi),
    });
  });

  app.post('/api/endpoints', async (req, res, next) => {
    try {
      const parsed = createEndpointSchema.parse(req.body);
      const structural = validateTargetUrlStructure(parsed.targetUrl);
      if (!structural.ok) {
        repo.recordSecurityBlock({
          targetUrl: parsed.targetUrl,
          hostname: structural.url?.hostname ?? '',
          reason: structural.reason ?? 'Invalid target URL',
          blockCategory: structural.category ?? 'invalid_url',
        });
        res.status(400).json({ error: structural.reason, category: structural.category });
        return;
      }

      if (!(config.ENABLE_DEMO_SINKS && isDemoSinkUrl(parsed.targetUrl)) && !parsed.allowUnsafeUrlRegistration) {
        const check = await resolveAndInspectTarget(parsed.targetUrl, {
          dnsTimeoutMs: config.DNS_LOOKUP_TIMEOUT_MS,
          ...deps.inspectOptions,
        });
        if (!check.ok) {
          repo.recordSecurityBlock({
            targetUrl: parsed.targetUrl,
            hostname: check.hostname,
            resolvedIp: check.allResolvedIps[0] ?? null,
            reason: check.reason ?? 'Target rejected by SSRF guard',
            blockCategory: check.category ?? 'private_ip',
          });
          res.status(422).json({
            error: check.reason,
            category: check.category,
            resolvedIps: check.allResolvedIps,
          });
          return;
        }
      }

      const endpoint = repo.createEndpoint(parsed);
      res.status(201).json({
        endpoint: sanitizeEndpointForApi(endpoint),
        signingSecret: endpoint.signingSecret,
      });
    } catch (err) {
      next(err);
    }
  });

  app.patch('/api/endpoints/:id', async (req, res, next) => {
    try {
      const patch = updateEndpointSchema.parse(req.body);
      if (patch.targetUrl) {
        const structural = validateTargetUrlStructure(patch.targetUrl);
        if (!structural.ok) {
          res.status(400).json({ error: structural.reason, category: structural.category });
          return;
        }
        if (!(config.ENABLE_DEMO_SINKS && isDemoSinkUrl(patch.targetUrl))) {
          const check = await resolveAndInspectTarget(patch.targetUrl, {
            dnsTimeoutMs: config.DNS_LOOKUP_TIMEOUT_MS,
            ...deps.inspectOptions,
          });
          if (!check.ok) {
            repo.recordSecurityBlock({
              endpointId: req.params.id,
              targetUrl: patch.targetUrl,
              hostname: check.hostname,
              resolvedIp: check.allResolvedIps[0] ?? null,
              reason: check.reason ?? 'Target rejected by SSRF guard',
              blockCategory: check.category ?? 'private_ip',
            });
            res.status(422).json({ error: check.reason, category: check.category });
            return;
          }
        }
      }

      const updated = repo.updateEndpoint(req.params.id, patch);
      if (!updated) {
        res.status(404).json({ error: 'Endpoint not found' });
        return;
      }
      res.json({ endpoint: sanitizeEndpointForApi(updated) });
    } catch (err) {
      next(err);
    }
  });

  app.delete('/api/endpoints/:id', (req, res) => {
    const deleted = repo.deleteEndpoint(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Endpoint not found' });
      return;
    }
    res.status(204).send();
  });

  app.post('/api/endpoints/:id/rotate-secret', (req, res) => {
    const updated = repo.rotateEndpointSecret(req.params.id);
    if (!updated) {
      res.status(404).json({ error: 'Endpoint not found' });
      return;
    }
    res.json({
      endpoint: sanitizeEndpointForApi(updated),
      signingSecret: updated.signingSecret,
      rotationGraceSeconds: config.ROTATION_GRACE_SEC,
    });
  });

  app.post('/api/endpoints/:id/circuit', (req, res, next) => {
    try {
      const schema = z.object({ state: z.enum(['CLOSED', 'OPEN', 'HALF_OPEN']) });
      const { state } = schema.parse(req.body);
      const updated = repo.setEndpointCircuitState(req.params.id, state, config.CIRCUIT_COOLDOWN_MS);
      if (!updated) {
        res.status(404).json({ error: 'Endpoint not found' });
        return;
      }
      res.json({ endpoint: sanitizeEndpointForApi(updated) });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/events', (_req, res) => {
    res.json({ events: repo.listEvents(30) });
  });

  app.post('/api/events', (req, res, next) => {
    try {
      const parsed = ingestEventSchema.parse(req.body);
      const headerIdempotency = req.header('Idempotency-Key')?.trim();
      const idempotencyKey = headerIdempotency || parsed.idempotencyKey || null;

      const result = repo.enqueueEvent({
        eventType: parsed.eventType,
        payload: parsed.payload,
        idempotencyKey,
        source: 'api',
        maxAttempts: parsed.maxAttempts ?? config.MAX_ATTEMPTS,
        endpointIds: parsed.endpointIds,
      });

      if (!result.deduplicated) {
        worker?.nudge();
      }

      res.status(result.deduplicated ? 200 : 202).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/deliveries', (req, res) => {
    const statusParam = typeof req.query.status === 'string' ? req.query.status : undefined;
    const allowed: DeliveryStatus[] = [
      'pending',
      'delivering',
      'succeeded',
      'retrying',
      'dead_letter',
      'blocked_ssrf',
    ];
    const status = statusParam && allowed.includes(statusParam as DeliveryStatus)
      ? (statusParam as DeliveryStatus)
      : undefined;
    const endpointId = typeof req.query.endpointId === 'string' ? req.query.endpointId : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 50;

    res.json({
      deliveries: repo.listDeliveries({
        status,
        endpointId,
        limit: Number.isFinite(limit) ? limit : 50,
      }),
    });
  });

  app.get('/api/deliveries/:id', (req, res) => {
    const detail = repo.getDeliveryDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Delivery not found' });
      return;
    }
    res.json(detail);
  });

  app.post('/api/deliveries/replay-dlq', (req, res) => {
    const endpointId = typeof req.body?.endpointId === 'string' ? req.body.endpointId : undefined;
    const requeuedCount = repo.replayDeadLetterQueue(endpointId);
    if (requeuedCount > 0) {
      worker?.nudge();
    }
    res.json({ requeuedCount });
  });

  app.post('/api/deliveries/:id/replay', (req, res) => {
    const replayed = repo.replayDelivery(req.params.id);
    if (!replayed) {
      res.status(404).json({ error: 'Delivery not found' });
      return;
    }
    worker?.nudge();
    res.json({ delivery: replayed });
  });

  app.get('/api/security/blocks', (_req, res) => {
    res.json({ blocks: repo.listSecurityBlocks(100) });
  });

  // Live SSRF egress analyzer — inspects scheme, userinfo, DNS A/AAAA, and IPv4/IPv6 CIDRs
  app.post('/api/security/inspect-url', async (req, res, next) => {
    try {
      const { url } = inspectUrlSchema.parse(req.body);
      const isDemo = config.ENABLE_DEMO_SINKS && isDemoSinkUrl(url);
      if (isDemo) {
        res.json({
          allowed: true,
          demoSink: true,
          hostname: 'demo-sink.relayguard.example',
          pinnedIp: '203.0.113.41',
          allResolvedIps: ['203.0.113.41'],
          reason: 'Demo Sink Simulator URL permitted in local demo mode',
        });
        return;
      }

      const result = await resolveAndInspectTarget(url, {
        dnsTimeoutMs: config.DNS_LOOKUP_TIMEOUT_MS,
        ...deps.inspectOptions,
      });

      if (!result.ok) {
        repo.recordSecurityBlock({
          targetUrl: url,
          hostname: result.hostname,
          resolvedIp: result.allResolvedIps[0] ?? null,
          reason: result.reason ?? 'Blocked by SSRF firewall',
          blockCategory: result.category ?? 'private_ip',
        });
      }

      res.json({
        allowed: result.ok,
        hostname: result.hostname,
        pinnedIp: result.pinnedIp ?? null,
        allResolvedIps: result.allResolvedIps,
        category: result.category ?? null,
        reason: result.reason ?? 'Public IP verified and safe to pin',
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/security/verify-signature', (req, res, next) => {
    try {
      const parsed = verifySignatureSchema.parse(req.body);
      const result = verifyWebhookSignature({
        deliveryId: parsed.deliveryId,
        timestampSec: parsed.timestampSec,
        signatureHeader: parsed.signatureHeader,
        rawBody: parsed.rawBody,
        secrets: parsed.secrets,
        toleranceSec: parsed.toleranceSec ?? config.SIGNATURE_TOLERANCE_SEC,
      });
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/security/generate-sample-signature', (req, res, next) => {
    try {
      const schema = z.object({
        deliveryId: z.string().default('dlv_sample_001'),
        secret: z.string().min(1),
        rawBody: z.string().min(1),
        timestampSec: z.coerce.number().int().optional(),
      });
      const parsed = schema.parse(req.body);
      const timestampSec = parsed.timestampSec ?? Math.floor(Date.now() / 1000);
      const signed = signWebhookPayload({
        deliveryId: parsed.deliveryId,
        timestampSec,
        rawBody: parsed.rawBody,
        primarySecret: parsed.secret,
      });
      res.json({
        deliveryId: parsed.deliveryId,
        timestampSec,
        signatureHeader: signed.headerValue,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/demo/seed', (_req, res) => {
    seedDemoScenario(repo, worker);
    res.json({ ok: true, overview: repo.getOverviewMetrics() });
  });

  // Serve compiled Vite SPA when present
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const clientDistDir = resolve(currentDir, '..', '..', 'client', 'dist');
  if (existsSync(clientDistDir)) {
    app.use(express.static(clientDistDir));
    app.get(/^(?!\/api\/|\/health|\/metrics).*/, (_req, res) => {
      res.sendFile(resolve(clientDistDir, 'index.html'));
    });
  }

  // Centralized Zod & API error handler
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof z.ZodError) {
      res.status(400).json({
        error: 'Validation error',
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
      return;
    }

    const message = err instanceof Error ? err.message : 'Internal server error';
    res.status(500).json({
      error: config.NODE_ENV === 'production' ? 'Internal server error' : message,
    });
  });

  return app;
}
