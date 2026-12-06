import crypto from 'node:crypto';
import type { PinnedHttpResponse } from '../security/ssrfGuard.js';

export const DEMO_SINK_HOST = 'demo-sink.relayguard.example';

export function isDemoSinkUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname.toLowerCase() === DEMO_SINK_HOST;
  } catch {
    return false;
  }
}

/**
 * In-process webhook receiver scoped to demo-sink.relayguard.example for local testing
 * of HMAC signing, retry schedules, circuit breakers, and DLQ replay without bypassing real SSRF checks.
 */
export async function executeDemoSinkDelivery(
  targetUrl: string,
  headers: Record<string, string>,
  rawBody: string
): Promise<PinnedHttpResponse> {
  const parsed = new URL(targetUrl);
  const path = parsed.pathname.toLowerCase();
  const digest = crypto.createHash('sha256').update(rawBody).digest('hex').slice(0, 10);

  if (path.includes('down')) {
    return {
      resolvedIp: '203.0.113.42 (demo-sink)',
      httpStatus: 503,
      responseSnippet: JSON.stringify({ ok: false, error: 'Upstream worker pool overloaded', digest }),
      latencyMs: 38,
    };
  }

  if (path.includes('flaky')) {
    const failThisAttempt = Math.random() < 0.65;
    if (failThisAttempt) {
      return {
        resolvedIp: '203.0.113.43 (demo-sink)',
        httpStatus: 502,
        responseSnippet: JSON.stringify({ ok: false, error: 'Transient bad gateway from flaky receiver' }),
        latencyMs: 64,
      };
    }
  }

  if (path.includes('timeout')) {
    throw new Error('Simulated upstream read timeout after 5000ms');
  }

  return {
    resolvedIp: '203.0.113.41 (demo-sink)',
    httpStatus: 200,
    responseSnippet: JSON.stringify({
      received: true,
      deliveryId: headers['X-RelayGuard-Id'] ?? null,
      digest,
    }),
    latencyMs: 14,
  };
}
