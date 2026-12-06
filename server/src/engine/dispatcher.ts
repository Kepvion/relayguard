import type { AppConfig } from '../config.js';
import type { RelayRepository } from '../db/repository.js';
import { maskSecret, signWebhookPayload } from '../security/signer.js';
import {
  executePinnedPost,
  resolveAndInspectTarget,
  type InspectOptions,
  type PinnedHttpResponse,
} from '../security/ssrfGuard.js';
import type { Delivery, Endpoint, WebhookEvent } from '../types.js';
import {
  DEFAULT_RETRY_DELAYS_MS,
  computeCircuitOnFailure,
  computeCircuitOnSuccess,
  computeRetryDelayMs,
  evaluateCircuitForDelivery,
} from './circuitBreaker.js';
import { executeDemoSinkDelivery, isDemoSinkUrl } from './demoSink.js';

export interface DispatcherDeps {
  repo: RelayRepository;
  config: AppConfig;
  inspectOptions?: InspectOptions;
  retryScheduleMs?: readonly number[];
}

function getGraceSecondarySecret(endpoint: Endpoint, rotationGraceSec: number): string | null {
  if (!endpoint.secondarySecret || !endpoint.secretRotatedAt) {
    return null;
  }
  const rotatedMs = Date.parse(endpoint.secretRotatedAt);
  if (!Number.isFinite(rotatedMs)) return null;
  return Date.now() - rotatedMs <= rotationGraceSec * 1000 ? endpoint.secondarySecret : null;
}

export async function dispatchSingleDelivery(
  deps: DispatcherDeps,
  job: { delivery: Delivery; event: WebhookEvent; endpoint: Endpoint }
): Promise<void> {
  const { repo, config } = deps;
  const { delivery, event, endpoint } = job;
  const nextAttemptNumber = delivery.attemptCount + 1;
  const retrySchedule = deps.retryScheduleMs ?? DEFAULT_RETRY_DELAYS_MS;

  // 1. Check circuit breaker before attempting egress
  const circuitDecision = evaluateCircuitForDelivery(endpoint);
  if (!circuitDecision.allow) {
    const retryMs = computeRetryDelayMs(nextAttemptNumber, retrySchedule);
    const exhausted = nextAttemptNumber >= delivery.maxAttempts;
    repo.recordAttemptAndOutcome({
      deliveryId: delivery.id,
      endpointId: endpoint.id,
      attemptNumber: nextAttemptNumber,
      resolvedIp: null,
      httpStatus: null,
      latencyMs: 0,
      requestHeaders: {},
      responseSnippet: null,
      errorMessage: circuitDecision.reason ?? 'Circuit breaker OPEN',
      blockedSsrf: false,
      nextStatus: exhausted ? 'dead_letter' : 'retrying',
      nextRetryAt: exhausted ? null : new Date(Date.now() + retryMs).toISOString(),
      blockedReason: null,
      completedAt: exhausted ? new Date().toISOString() : null,
      countDeliveryAttempt: false,
    });
    return;
  }

  // 2. Serialize payload and emit HMAC-SHA256 signature headers
  const timestampSec = Math.floor(Date.now() / 1000);
  const rawBody = JSON.stringify({
    id: event.id,
    type: event.eventType,
    createdAt: event.createdAt,
    data: event.payload,
  });

  const secondarySecret = getGraceSecondarySecret(endpoint, config.ROTATION_GRACE_SEC);
  const signed = signWebhookPayload({
    deliveryId: delivery.id,
    timestampSec,
    rawBody,
    primarySecret: endpoint.signingSecret,
    secondarySecret,
  });

  const wireHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'RelayGuard-Webhook-Engine/1.0',
    'X-RelayGuard-Id': delivery.id,
    'X-RelayGuard-Event': event.eventType,
    'X-RelayGuard-Timestamp': String(timestampSec),
    'X-RelayGuard-Signature': signed.headerValue,
    'X-RelayGuard-Attempt': String(nextAttemptNumber),
  };

  const loggedHeaders: Record<string, string> = {
    ...wireHeaders,
    'X-RelayGuard-Secret-Hint': maskSecret(endpoint.signingSecret),
  };

  // 3. Deliver via Demo Sink (only if enabled AND exact demo host) or SSRF-pinned HTTP client
  let response: PinnedHttpResponse;
  try {
    if (config.ENABLE_DEMO_SINKS && isDemoSinkUrl(endpoint.targetUrl)) {
      response = await executeDemoSinkDelivery(endpoint.targetUrl, wireHeaders, rawBody);
    } else {
      response = await executePinnedPost({
        targetUrl: endpoint.targetUrl,
        headers: wireHeaders,
        body: rawBody,
        timeoutMs: config.DELIVERY_TIMEOUT_MS,
        maxResponseBytes: config.MAX_RESPONSE_BYTES,
        inspectOptions: {
          dnsTimeoutMs: config.DNS_LOOKUP_TIMEOUT_MS,
          ...deps.inspectOptions,
        },
      });
    }
  } catch (err) {
    const typedErr = err as Error & {
      ssrfInspection?: Awaited<ReturnType<typeof resolveAndInspectTarget>>;
    };

    if (typedErr.ssrfInspection && !typedErr.ssrfInspection.ok) {
      const insp = typedErr.ssrfInspection;
      const reason = insp.reason ?? 'Blocked by SSRF egress firewall';
      const nowIso = new Date().toISOString();

      repo.recordSecurityBlock({
        endpointId: endpoint.id,
        deliveryId: delivery.id,
        targetUrl: endpoint.targetUrl,
        hostname: insp.hostname,
        resolvedIp: insp.allResolvedIps[0] ?? null,
        reason,
        blockCategory: insp.category ?? 'private_ip',
      });

      // SSRF violations fail immediately (never retry attacking internal services)
      repo.recordAttemptAndOutcome({
        deliveryId: delivery.id,
        endpointId: endpoint.id,
        attemptNumber: nextAttemptNumber,
        resolvedIp: insp.allResolvedIps[0] ?? null,
        httpStatus: null,
        latencyMs: 0,
        requestHeaders: loggedHeaders,
        responseSnippet: null,
        errorMessage: reason,
        blockedSsrf: true,
        nextStatus: 'blocked_ssrf',
        nextRetryAt: null,
        blockedReason: reason,
        completedAt: nowIso,
        circuitUpdate: computeCircuitOnFailure(
          circuitDecision.nextState,
          endpoint.consecutiveFailures,
          config.CIRCUIT_FAILURE_THRESHOLD,
          config.CIRCUIT_COOLDOWN_MS
        ),
      });
      return;
    }

    const message = err instanceof Error ? err.message : 'Network error during delivery';
    const exhausted = nextAttemptNumber >= delivery.maxAttempts;
    const retryMs = computeRetryDelayMs(nextAttemptNumber, retrySchedule);

    repo.recordAttemptAndOutcome({
      deliveryId: delivery.id,
      endpointId: endpoint.id,
      attemptNumber: nextAttemptNumber,
      resolvedIp: null,
      httpStatus: null,
      latencyMs: config.DELIVERY_TIMEOUT_MS,
      requestHeaders: loggedHeaders,
      responseSnippet: null,
      errorMessage: message,
      blockedSsrf: false,
      nextStatus: exhausted ? 'dead_letter' : 'retrying',
      nextRetryAt: exhausted ? null : new Date(Date.now() + retryMs).toISOString(),
      blockedReason: null,
      completedAt: exhausted ? new Date().toISOString() : null,
      circuitUpdate: computeCircuitOnFailure(
        circuitDecision.nextState,
        endpoint.consecutiveFailures,
        config.CIRCUIT_FAILURE_THRESHOLD,
        config.CIRCUIT_COOLDOWN_MS
      ),
    });
    return;
  }

  // 4. Inspect HTTP 3xx redirects for SSRF redirect bypasses
  if (response.unsafeRedirectLocation) {
    let resolvedRedirectUrl = response.unsafeRedirectLocation;
    try {
      resolvedRedirectUrl = new URL(response.unsafeRedirectLocation, endpoint.targetUrl).toString();
    } catch {
      // Keep original malformed Location string
    }

    const redirectCheck = await resolveAndInspectTarget(resolvedRedirectUrl, {
      dnsTimeoutMs: config.DNS_LOOKUP_TIMEOUT_MS,
      ...deps.inspectOptions,
    });

    const isUnsafeTarget = !redirectCheck.ok;
    const reason = isUnsafeTarget
      ? `Blocked unsafe 3xx redirect to internal/invalid target (${resolvedRedirectUrl}): ${redirectCheck.reason}`
      : `Blocked 3xx redirect (${response.httpStatus}) -> ${resolvedRedirectUrl} (auto-redirects disabled)`;

    repo.recordSecurityBlock({
      endpointId: endpoint.id,
      deliveryId: delivery.id,
      targetUrl: resolvedRedirectUrl,
      hostname: redirectCheck.hostname,
      resolvedIp: redirectCheck.allResolvedIps[0] ?? null,
      reason,
      blockCategory: 'unsafe_redirect',
    });

    repo.recordAttemptAndOutcome({
      deliveryId: delivery.id,
      endpointId: endpoint.id,
      attemptNumber: nextAttemptNumber,
      resolvedIp: response.resolvedIp,
      httpStatus: response.httpStatus,
      latencyMs: response.latencyMs,
      requestHeaders: loggedHeaders,
      responseSnippet: response.responseSnippet,
      errorMessage: reason,
      blockedSsrf: isUnsafeTarget,
      nextStatus: isUnsafeTarget ? 'blocked_ssrf' : 'dead_letter',
      nextRetryAt: null,
      blockedReason: reason,
      completedAt: new Date().toISOString(),
      circuitUpdate: computeCircuitOnFailure(
        circuitDecision.nextState,
        endpoint.consecutiveFailures,
        config.CIRCUIT_FAILURE_THRESHOLD,
        config.CIRCUIT_COOLDOWN_MS
      ),
    });
    return;
  }

  // 5. Evaluate HTTP status code (2xx = success, 4xx/5xx = retry unless exhausted -> dead_letter)
  if (response.httpStatus >= 200 && response.httpStatus < 300) {
    repo.recordAttemptAndOutcome({
      deliveryId: delivery.id,
      endpointId: endpoint.id,
      attemptNumber: nextAttemptNumber,
      resolvedIp: response.resolvedIp,
      httpStatus: response.httpStatus,
      latencyMs: response.latencyMs,
      requestHeaders: loggedHeaders,
      responseSnippet: response.responseSnippet,
      errorMessage: null,
      blockedSsrf: false,
      nextStatus: 'succeeded',
      nextRetryAt: null,
      blockedReason: null,
      completedAt: new Date().toISOString(),
      circuitUpdate: computeCircuitOnSuccess(),
    });
    return;
  }

  const exhausted = nextAttemptNumber >= delivery.maxAttempts;
  const retryMs = computeRetryDelayMs(nextAttemptNumber, retrySchedule);
  repo.recordAttemptAndOutcome({
    deliveryId: delivery.id,
    endpointId: endpoint.id,
    attemptNumber: nextAttemptNumber,
    resolvedIp: response.resolvedIp,
    httpStatus: response.httpStatus,
    latencyMs: response.latencyMs,
    requestHeaders: loggedHeaders,
    responseSnippet: response.responseSnippet,
    errorMessage: `Receiver returned HTTP ${response.httpStatus}`,
    blockedSsrf: false,
    nextStatus: exhausted ? 'dead_letter' : 'retrying',
    nextRetryAt: exhausted ? null : new Date(Date.now() + retryMs).toISOString(),
    blockedReason: null,
    completedAt: exhausted ? new Date().toISOString() : null,
    circuitUpdate: computeCircuitOnFailure(
      circuitDecision.nextState,
      endpoint.consecutiveFailures,
      config.CIRCUIT_FAILURE_THRESHOLD,
      config.CIRCUIT_COOLDOWN_MS
    ),
  });
}
