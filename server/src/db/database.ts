import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function openDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
  `);

  migrateSchema(db);
  return db;
}

export function migrateSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS endpoints (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target_url TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      signing_secret TEXT NOT NULL,
      secondary_secret TEXT,
      secret_rotated_at TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      subscribed_events TEXT NOT NULL DEFAULT '["*"]',
      circuit_state TEXT NOT NULL DEFAULT 'CLOSED',
      consecutive_failures INTEGER NOT NULL DEFAULT 0,
      opened_at TEXT,
      next_attempt_at TEXT,
      total_deliveries INTEGER NOT NULL DEFAULT 0,
      total_failures INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY,
      idempotency_key TEXT UNIQUE,
      event_type TEXT NOT NULL,
      payload TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'api',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS deliveries (
      id TEXT PRIMARY KEY,
      event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
      endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'pending',
      attempt_count INTEGER NOT NULL DEFAULT 0,
      max_attempts INTEGER NOT NULL DEFAULT 5,
      next_retry_at TEXT,
      locked_until TEXT,
      last_http_status INTEGER,
      last_error TEXT,
      last_latency_ms INTEGER,
      blocked_reason TEXT,
      completed_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_deliveries_queue
      ON deliveries(status, next_retry_at, locked_until);
    CREATE INDEX IF NOT EXISTS idx_deliveries_endpoint
      ON deliveries(endpoint_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_deliveries_event
      ON deliveries(event_id);

    CREATE TABLE IF NOT EXISTS delivery_attempts (
      id TEXT PRIMARY KEY,
      delivery_id TEXT NOT NULL REFERENCES deliveries(id) ON DELETE CASCADE,
      attempt_number INTEGER NOT NULL,
      resolved_ip TEXT,
      http_status INTEGER,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      request_headers TEXT NOT NULL DEFAULT '{}',
      response_snippet TEXT,
      error_message TEXT,
      blocked_ssrf INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_attempts_delivery
      ON delivery_attempts(delivery_id, attempt_number ASC);

    CREATE TABLE IF NOT EXISTS security_blocks (
      id TEXT PRIMARY KEY,
      endpoint_id TEXT REFERENCES endpoints(id) ON DELETE SET NULL,
      delivery_id TEXT REFERENCES deliveries(id) ON DELETE SET NULL,
      target_url TEXT NOT NULL,
      hostname TEXT NOT NULL DEFAULT '',
      resolved_ip TEXT,
      reason TEXT NOT NULL,
      block_category TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_security_blocks_created
      ON security_blocks(created_at DESC);
  `);
}
