import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { CircuitUpdate } from '../engine/circuitBreaker.js';
import { generateWebhookSecret } from '../security/signer.js';
import type {
  BlockCategory,
  CircuitState,
  Delivery,
  DeliveryAttempt,
  DeliveryStatus,
  Endpoint,
  SecurityBlock,
  WebhookEvent,
} from '../types.js';

type SqlRow = Record<string, unknown>;

function mapEndpoint(row: SqlRow): Endpoint {
  return {
    id: String(row.id),
    name: String(row.name),
    targetUrl: String(row.target_url),
    description: String(row.description ?? ''),
    signingSecret: String(row.signing_secret),
    secondarySecret: row.secondary_secret ? String(row.secondary_secret) : null,
    secretRotatedAt: row.secret_rotated_at ? String(row.secret_rotated_at) : null,
    isActive: Number(row.is_active) === 1,
    subscribedEvents: safeJsonParse<string[]>(String(row.subscribed_events ?? '["*"]'), ['*']),
    circuitState: String(row.circuit_state) as CircuitState,
    consecutiveFailures: Number(row.consecutive_failures ?? 0),
    openedAt: row.opened_at ? String(row.opened_at) : null,
    nextAttemptAt: row.next_attempt_at ? String(row.next_attempt_at) : null,
    totalDeliveries: Number(row.total_deliveries ?? 0),
    totalFailures: Number(row.total_failures ?? 0),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapEvent(row: SqlRow): WebhookEvent {
  return {
    id: String(row.id),
    idempotencyKey: row.idempotency_key ? String(row.idempotency_key) : null,
    eventType: String(row.event_type),
    payload: safeJsonParse<Record<string, unknown>>(String(row.payload ?? '{}'), {}),
    source: String(row.source ?? 'api'),
    createdAt: String(row.created_at),
  };
}

function mapDelivery(row: SqlRow): Delivery {
  return {
    id: String(row.id),
    eventId: String(row.event_id),
    endpointId: String(row.endpoint_id),
    eventType: String(row.event_type ?? ''),
    endpointName: String(row.endpoint_name ?? ''),
    targetUrl: String(row.target_url ?? ''),
    status: String(row.status) as DeliveryStatus,
    attemptCount: Number(row.attempt_count ?? 0),
    maxAttempts: Number(row.max_attempts ?? 5),
    nextRetryAt: row.next_retry_at ? String(row.next_retry_at) : null,
    lockedUntil: row.locked_until ? String(row.locked_until) : null,
    lastHttpStatus: row.last_http_status !== null && row.last_http_status !== undefined ? Number(row.last_http_status) : null,
    lastError: row.last_error ? String(row.last_error) : null,
    lastLatencyMs: row.last_latency_ms !== null && row.last_latency_ms !== undefined ? Number(row.last_latency_ms) : null,
    blockedReason: row.blocked_reason ? String(row.blocked_reason) : null,
    completedAt: row.completed_at ? String(row.completed_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapAttempt(row: SqlRow): DeliveryAttempt {
  return {
    id: String(row.id),
    deliveryId: String(row.delivery_id),
    attemptNumber: Number(row.attempt_number),
    resolvedIp: row.resolved_ip ? String(row.resolved_ip) : null,
    httpStatus: row.http_status !== null && row.http_status !== undefined ? Number(row.http_status) : null,
    latencyMs: Number(row.latency_ms ?? 0),
    requestHeaders: safeJsonParse<Record<string, string>>(String(row.request_headers ?? '{}'), {}),
    responseSnippet: row.response_snippet ? String(row.response_snippet) : null,
    errorMessage: row.error_message ? String(row.error_message) : null,
    blockedSsrf: Number(row.blocked_ssrf) === 1,
    createdAt: String(row.created_at),
  };
}

function mapSecurityBlock(row: SqlRow): SecurityBlock {
  return {
    id: String(row.id),
    endpointId: row.endpoint_id ? String(row.endpoint_id) : null,
    deliveryId: row.delivery_id ? String(row.delivery_id) : null,
    targetUrl: String(row.target_url),
    hostname: String(row.hostname ?? ''),
    resolvedIp: row.resolved_ip ? String(row.resolved_ip) : null,
    reason: String(row.reason),
    blockCategory: String(row.block_category) as BlockCategory,
    createdAt: String(row.created_at),
  };
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class RelayRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  createEndpoint(input: {
    name: string;
    targetUrl: string;
    description?: string;
    subscribedEvents?: string[];
    signingSecret?: string;
  }): Endpoint {
    const id = `ep_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const now = new Date().toISOString();
    const secret = input.signingSecret ?? generateWebhookSecret();
    const eventsJson = JSON.stringify(
      input.subscribedEvents && input.subscribedEvents.length > 0 ? input.subscribedEvents : ['*']
    );

    this.db
      .prepare(
        `INSERT INTO endpoints (
          id, name, target_url, description, signing_secret, is_active,
          subscribed_events, circuit_state, consecutive_failures,
          total_deliveries, total_failures, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 1, ?, 'CLOSED', 0, 0, 0, ?, ?)`
      )
      .run(id, input.name, input.targetUrl, input.description ?? '', secret, eventsJson, now, now);

    return this.getEndpointById(id)!;
  }

  listEndpoints(): Endpoint[] {
    const rows = this.db
      .prepare('SELECT * FROM endpoints ORDER BY created_at DESC')
      .all() as SqlRow[];
    return rows.map(mapEndpoint);
  }

  getEndpointById(id: string): Endpoint | null {
    const row = this.db.prepare('SELECT * FROM endpoints WHERE id = ?').get(id) as SqlRow | undefined;
    return row ? mapEndpoint(row) : null;
  }

  updateEndpoint(
    id: string,
    patch: {
      name?: string;
      targetUrl?: string;
      description?: string;
      isActive?: boolean;
      subscribedEvents?: string[];
    }
  ): Endpoint | null {
    const existing = this.getEndpointById(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE endpoints
         SET name = ?, target_url = ?, description = ?, is_active = ?, subscribed_events = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        patch.name ?? existing.name,
        patch.targetUrl ?? existing.targetUrl,
        patch.description ?? existing.description,
        patch.isActive === undefined ? (existing.isActive ? 1 : 0) : patch.isActive ? 1 : 0,
        JSON.stringify(patch.subscribedEvents ?? existing.subscribedEvents),
        now,
        id
      );

    return this.getEndpointById(id);
  }

  deleteEndpoint(id: string): boolean {
    const res = this.db.prepare('DELETE FROM endpoints WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  rotateEndpointSecret(id: string): Endpoint | null {
    const existing = this.getEndpointById(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    const newSecret = generateWebhookSecret();
    this.db
      .prepare(
        `UPDATE endpoints
         SET signing_secret = ?, secondary_secret = ?, secret_rotated_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(newSecret, existing.signingSecret, now, now, id);

    return this.getEndpointById(id);
  }

  setEndpointCircuitState(id: string, state: CircuitState, cooldownMs: number = 30000): Endpoint | null {
    const existing = this.getEndpointById(id);
    if (!existing) return null;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const nextAttemptIso = state === 'OPEN' ? new Date(nowMs + cooldownMs).toISOString() : null;
    const openedIso = state === 'OPEN' ? nowIso : null;
    const failures = state === 'CLOSED' ? 0 : existing.consecutiveFailures;

    this.db
      .prepare(
        `UPDATE endpoints
         SET circuit_state = ?, consecutive_failures = ?, opened_at = ?, next_attempt_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(state, failures, openedIso, nextAttemptIso, nowIso, id);

    return this.getEndpointById(id);
  }

  /**
   * Inserts an event and atomically fans out pending delivery jobs to matching active endpoints.
   * When an idempotencyKey matches an existing event, returns the existing deliveries unchanged.
   */
  enqueueEvent(input: {
    eventType: string;
    payload: Record<string, unknown>;
    idempotencyKey?: string | null;
    source?: string;
    maxAttempts?: number;
    endpointIds?: string[];
  }): { deduplicated: boolean; event: WebhookEvent; deliveries: Delivery[] } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (input.idempotencyKey) {
        const existingEventRow = this.db
          .prepare('SELECT * FROM events WHERE idempotency_key = ?')
          .get(input.idempotencyKey) as SqlRow | undefined;

        if (existingEventRow) {
          const event = mapEvent(existingEventRow);
          const deliveries = this.listDeliveries({ eventId: event.id, limit: 200 });
          this.db.exec('COMMIT');
          return { deduplicated: true, event, deliveries };
        }
      }

      const now = new Date().toISOString();
      const eventId = `evt_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
      this.db
        .prepare(
          `INSERT INTO events (id, idempotency_key, event_type, payload, source, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(
          eventId,
          input.idempotencyKey ?? null,
          input.eventType,
          JSON.stringify(input.payload),
          input.source ?? 'api',
          now
        );

      const allActive = this.listEndpoints().filter((ep) => ep.isActive);
      const targets = allActive.filter((ep) => {
        if (input.endpointIds && input.endpointIds.length > 0 && !input.endpointIds.includes(ep.id)) {
          return false;
        }
        return (
          ep.subscribedEvents.includes('*') ||
          ep.subscribedEvents.includes(input.eventType) ||
          ep.subscribedEvents.some(
            (pattern) => pattern.endsWith('.*') && input.eventType.startsWith(pattern.slice(0, -1))
          )
        );
      });

      const insertDelivery = this.db.prepare(
        `INSERT INTO deliveries (
          id, event_id, endpoint_id, status, attempt_count, max_attempts,
          next_retry_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'pending', 0, ?, ?, ?, ?)`
      );

      for (const ep of targets) {
        const deliveryId = `dlv_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
        insertDelivery.run(deliveryId, eventId, ep.id, input.maxAttempts ?? 5, now, now, now);
      }

      this.db.exec('COMMIT');

      const eventRow = this.db.prepare('SELECT * FROM events WHERE id = ?').get(eventId) as SqlRow;
      return {
        deduplicated: false,
        event: mapEvent(eventRow),
        deliveries: this.listDeliveries({ eventId, limit: 200 }),
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  reclaimExpiredLeases(nowIso: string = new Date().toISOString()): number {
    const res = this.db
      .prepare(
        `UPDATE deliveries
         SET status = 'retrying', locked_until = NULL, updated_at = ?
         WHERE status = 'delivering' AND locked_until IS NOT NULL AND locked_until < ?`
      )
      .run(nowIso, nowIso);
    return Number(res.changes);
  }

  /**
   * Atomically claims due deliveries with a lease timestamp so concurrent worker ticks
   * cannot dispatch the same job twice.
   */
  leaseDueDeliveries(limit: number, leaseDurationMs: number): Array<{
    delivery: Delivery;
    event: WebhookEvent;
    endpoint: Endpoint;
  }> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const lockUntilIso = new Date(nowMs + leaseDurationMs).toISOString();

    const candidates = this.db
      .prepare(
        `SELECT id FROM deliveries
         WHERE status IN ('pending', 'retrying')
           AND (next_retry_at IS NULL OR next_retry_at <= ?)
           AND (locked_until IS NULL OR locked_until <= ?)
         ORDER BY created_at ASC
         LIMIT ?`
      )
      .all(nowIso, nowIso, limit) as Array<{ id: string }>;

    const claimedIds: string[] = [];
    const claimStmt = this.db.prepare(
      `UPDATE deliveries
       SET status = 'delivering', locked_until = ?, updated_at = ?
       WHERE id = ?
         AND status IN ('pending', 'retrying')
         AND (locked_until IS NULL OR locked_until <= ?)`
    );

    for (const candidate of candidates) {
      const res = claimStmt.run(lockUntilIso, nowIso, candidate.id, nowIso);
      if (Number(res.changes) === 1) {
        claimedIds.push(candidate.id);
      }
    }

    const hydrated: Array<{ delivery: Delivery; event: WebhookEvent; endpoint: Endpoint }> = [];
    for (const id of claimedIds) {
      const dlvRow = this.db
        .prepare(
          `SELECT d.*, e.event_type, ep.name AS endpoint_name, ep.target_url
           FROM deliveries d
           JOIN events e ON e.id = d.event_id
           JOIN endpoints ep ON ep.id = d.endpoint_id
           WHERE d.id = ?`
        )
        .get(id) as SqlRow | undefined;

      if (!dlvRow) continue;
      const evtRow = this.db
        .prepare('SELECT * FROM events WHERE id = ?')
        .get(String(dlvRow.event_id)) as SqlRow | undefined;
      const epRow = this.db
        .prepare('SELECT * FROM endpoints WHERE id = ?')
        .get(String(dlvRow.endpoint_id)) as SqlRow | undefined;

      if (evtRow && epRow) {
        hydrated.push({
          delivery: mapDelivery(dlvRow),
          event: mapEvent(evtRow),
          endpoint: mapEndpoint(epRow),
        });
      }
    }

    return hydrated;
  }

  recordAttemptAndOutcome(input: {
    deliveryId: string;
    endpointId: string;
    attemptNumber: number;
    resolvedIp: string | null;
    httpStatus: number | null;
    latencyMs: number;
    requestHeaders: Record<string, string>;
    responseSnippet: string | null;
    errorMessage: string | null;
    blockedSsrf: boolean;
    nextStatus: DeliveryStatus;
    nextRetryAt: string | null;
    blockedReason: string | null;
    completedAt: string | null;
    circuitUpdate?: CircuitUpdate;
    countDeliveryAttempt?: boolean;
  }): void {
    const now = new Date().toISOString();
    const attemptId = `att_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT INTO delivery_attempts (
            id, delivery_id, attempt_number, resolved_ip, http_status,
            latency_ms, request_headers, response_snippet, error_message,
            blocked_ssrf, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          attemptId,
          input.deliveryId,
          input.attemptNumber,
          input.resolvedIp,
          input.httpStatus,
          input.latencyMs,
          JSON.stringify(input.requestHeaders),
          input.responseSnippet,
          input.errorMessage,
          input.blockedSsrf ? 1 : 0,
          now
        );

      this.db
        .prepare(
          `UPDATE deliveries
           SET status = ?, attempt_count = ?, next_retry_at = ?, locked_until = NULL,
               last_http_status = ?, last_error = ?, last_latency_ms = ?,
               blocked_reason = ?, completed_at = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(
          input.nextStatus,
          input.attemptNumber,
          input.nextRetryAt,
          input.httpStatus,
          input.errorMessage,
          input.latencyMs,
          input.blockedReason,
          input.completedAt,
          now,
          input.deliveryId
        );

      const incTotal = input.countDeliveryAttempt === false ? 0 : 1;
      const incFailure =
        input.countDeliveryAttempt === false || input.nextStatus === 'succeeded' ? 0 : 1;

      if (input.circuitUpdate) {
        this.db
          .prepare(
            `UPDATE endpoints
             SET circuit_state = ?, consecutive_failures = ?, opened_at = ?, next_attempt_at = ?,
                 total_deliveries = total_deliveries + ?, total_failures = total_failures + ?, updated_at = ?
             WHERE id = ?`
          )
          .run(
            input.circuitUpdate.circuitState,
            input.circuitUpdate.consecutiveFailures,
            input.circuitUpdate.openedAt,
            input.circuitUpdate.nextAttemptAt,
            incTotal,
            incFailure,
            now,
            input.endpointId
          );
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  recordSecurityBlock(input: {
    endpointId?: string | null;
    deliveryId?: string | null;
    targetUrl: string;
    hostname: string;
    resolvedIp?: string | null;
    reason: string;
    blockCategory: BlockCategory;
  }): SecurityBlock {
    const id = `blk_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO security_blocks (
          id, endpoint_id, delivery_id, target_url, hostname, resolved_ip, reason, block_category, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.endpointId ?? null,
        input.deliveryId ?? null,
        input.targetUrl,
        input.hostname,
        input.resolvedIp ?? null,
        input.reason,
        input.blockCategory,
        now
      );

    const row = this.db.prepare('SELECT * FROM security_blocks WHERE id = ?').get(id) as SqlRow;
    return mapSecurityBlock(row);
  }

  listDeliveries(filters: {
    status?: DeliveryStatus;
    endpointId?: string;
    eventId?: string;
    limit?: number;
  } = {}): Delivery[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters.status) {
      clauses.push('d.status = ?');
      params.push(filters.status);
    }
    if (filters.endpointId) {
      clauses.push('d.endpoint_id = ?');
      params.push(filters.endpointId);
    }
    if (filters.eventId) {
      clauses.push('d.event_id = ?');
      params.push(filters.eventId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(200, Math.max(1, filters.limit ?? 50));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT d.*, e.event_type, ep.name AS endpoint_name, ep.target_url
         FROM deliveries d
         JOIN events e ON e.id = d.event_id
         JOIN endpoints ep ON ep.id = d.endpoint_id
         ${where}
         ORDER BY d.created_at DESC
         LIMIT ?`
      )
      .all(...params) as SqlRow[];

    return rows.map(mapDelivery);
  }

  getDeliveryDetail(id: string): {
    delivery: Delivery;
    event: WebhookEvent;
    attempts: DeliveryAttempt[];
  } | null {
    const dlvRow = this.db
      .prepare(
        `SELECT d.*, e.event_type, ep.name AS endpoint_name, ep.target_url
         FROM deliveries d
         JOIN events e ON e.id = d.event_id
         JOIN endpoints ep ON ep.id = d.endpoint_id
         WHERE d.id = ?`
      )
      .get(id) as SqlRow | undefined;

    if (!dlvRow) return null;

    const eventRow = this.db
      .prepare('SELECT * FROM events WHERE id = ?')
      .get(String(dlvRow.event_id)) as SqlRow | undefined;
    if (!eventRow) return null;

    const attemptRows = this.db
      .prepare('SELECT * FROM delivery_attempts WHERE delivery_id = ? ORDER BY attempt_number ASC')
      .all(id) as SqlRow[];

    return {
      delivery: mapDelivery(dlvRow),
      event: mapEvent(eventRow),
      attempts: attemptRows.map(mapAttempt),
    };
  }

  replayDelivery(id: string): Delivery | null {
    const existing = this.getDeliveryDetail(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    const newMax = existing.delivery.attemptCount + 3;
    this.db
      .prepare(
        `UPDATE deliveries
         SET status = 'pending', max_attempts = ?, next_retry_at = ?, locked_until = NULL,
             blocked_reason = NULL, completed_at = NULL, updated_at = ?
         WHERE id = ?`
      )
      .run(newMax, now, now, id);

    return this.getDeliveryDetail(id)?.delivery ?? null;
  }

  replayDeadLetterQueue(endpointId?: string): number {
    const now = new Date().toISOString();
    if (endpointId) {
      const res = this.db
        .prepare(
          `UPDATE deliveries
           SET status = 'pending', max_attempts = attempt_count + 3, next_retry_at = ?,
               locked_until = NULL, blocked_reason = NULL, completed_at = NULL, updated_at = ?
           WHERE status = 'dead_letter' AND endpoint_id = ?`
        )
        .run(now, now, endpointId);
      return Number(res.changes);
    }

    const res = this.db
      .prepare(
        `UPDATE deliveries
         SET status = 'pending', max_attempts = attempt_count + 3, next_retry_at = ?,
             locked_until = NULL, blocked_reason = NULL, completed_at = NULL, updated_at = ?
         WHERE status = 'dead_letter'`
      )
      .run(now, now);
    return Number(res.changes);
  }

  listSecurityBlocks(limit: number = 50): SecurityBlock[] {
    const rows = this.db
      .prepare('SELECT * FROM security_blocks ORDER BY created_at DESC LIMIT ?')
      .all(Math.min(200, Math.max(1, limit))) as SqlRow[];
    return rows.map(mapSecurityBlock);
  }

  listEvents(limit: number = 30): WebhookEvent[] {
    const rows = this.db
      .prepare('SELECT * FROM events ORDER BY created_at DESC LIMIT ?')
      .all(Math.min(100, Math.max(1, limit))) as SqlRow[];
    return rows.map(mapEvent);
  }

  getOverviewMetrics(): {
    totals: {
      endpoints: number;
      activeEndpoints: number;
      openCircuits: number;
      events: number;
      deliveries: number;
      succeeded: number;
      retryingOrPending: number;
      deadLetter: number;
      blockedSsrf: number;
      successRatePct: number;
      p50LatencyMs: number;
      p95LatencyMs: number;
    };
    recentDeliveries: Delivery[];
    recentBlocks: SecurityBlock[];
    latencySeries: Array<{ label: string; latencyMs: number; status: DeliveryStatus }>;
  } {
    const epStats = this.db
      .prepare(
        `SELECT
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active,
          COALESCE(SUM(CASE WHEN circuit_state = 'OPEN' THEN 1 ELSE 0 END), 0) AS open_circuits
         FROM endpoints`
      )
      .get() as SqlRow;

    const dlvStats = this.db
      .prepare(
        `SELECT
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END), 0) AS succeeded,
          COALESCE(SUM(CASE WHEN status IN ('pending', 'delivering', 'retrying') THEN 1 ELSE 0 END), 0) AS in_flight,
          COALESCE(SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END), 0) AS dead_letter,
          COALESCE(SUM(CASE WHEN status = 'blocked_ssrf' THEN 1 ELSE 0 END), 0) AS blocked_ssrf
         FROM deliveries`
      )
      .get() as SqlRow;

    const eventCount = Number((this.db.prepare('SELECT COUNT(*) AS cnt FROM events').get() as SqlRow).cnt ?? 0);
    const blockCount = Number(
      (this.db.prepare('SELECT COUNT(*) AS cnt FROM security_blocks').get() as SqlRow).cnt ?? 0
    );

    const latencyRows = this.db
      .prepare(
        `SELECT latency_ms FROM delivery_attempts
         WHERE blocked_ssrf = 0 AND latency_ms > 0
         ORDER BY latency_ms ASC`
      )
      .all() as Array<{ latency_ms: number }>;

    const latencies = latencyRows.map((r) => Number(r.latency_ms));
    const p50 = latencies.length > 0 ? latencies[Math.floor(latencies.length * 0.5)] ?? 0 : 0;
    const p95 = latencies.length > 0 ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] ?? 0 : 0;

    const succeeded = Number(dlvStats.succeeded ?? 0);
    const totalDeliveries = Number(dlvStats.total ?? 0);
    const terminalCount =
      succeeded + Number(dlvStats.dead_letter ?? 0) + Number(dlvStats.blocked_ssrf ?? 0);
    const successRatePct =
      terminalCount > 0 ? Math.round((succeeded / terminalCount) * 1000) / 10 : 100;

    const recentDeliveries = this.listDeliveries({ limit: 15 });
    const latencySeries = [...recentDeliveries]
      .reverse()
      .map((d, idx) => ({
        label: `#${idx + 1}`,
        latencyMs: d.lastLatencyMs ?? 0,
        status: d.status,
      }));

    return {
      totals: {
        endpoints: Number(epStats.total ?? 0),
        activeEndpoints: Number(epStats.active ?? 0),
        openCircuits: Number(epStats.open_circuits ?? 0),
        events: eventCount,
        deliveries: totalDeliveries,
        succeeded,
        retryingOrPending: Number(dlvStats.in_flight ?? 0),
        deadLetter: Number(dlvStats.dead_letter ?? 0),
        blockedSsrf: blockCount,
        successRatePct,
        p50LatencyMs: p50,
        p95LatencyMs: p95,
      },
      recentDeliveries,
      recentBlocks: this.listSecurityBlocks(10),
      latencySeries,
    };
  }
}
