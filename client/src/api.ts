import type {
  CircuitState,
  DeliveryAttemptDto,
  DeliveryDto,
  DeliveryStatus,
  EndpointDto,
  OverviewResponse,
  SecurityBlockDto,
} from './types';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const data = (await res.json()) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  return data;
}

export const api = {
  getOverview: () => request<OverviewResponse>('/api/overview'),

  listEndpoints: () => request<{ endpoints: EndpointDto[] }>('/api/endpoints'),

  createEndpoint: (payload: {
    name: string;
    targetUrl: string;
    description?: string;
    subscribedEvents?: string[];
  }) =>
    request<{ endpoint: EndpointDto; signingSecret: string }>('/api/endpoints', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateEndpoint: (
    id: string,
    payload: { isActive?: boolean; name?: string; targetUrl?: string; description?: string }
  ) =>
    request<{ endpoint: EndpointDto }>(`/api/endpoints/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteEndpoint: (id: string) =>
    request<void>(`/api/endpoints/${id}`, { method: 'DELETE' }),

  rotateSecret: (id: string) =>
    request<{ endpoint: EndpointDto; signingSecret: string; rotationGraceSeconds: number }>(
      `/api/endpoints/${id}/rotate-secret`,
      { method: 'POST', body: '{}' }
    ),

  setCircuitState: (id: string, state: CircuitState) =>
    request<{ endpoint: EndpointDto }>(`/api/endpoints/${id}/circuit`, {
      method: 'POST',
      body: JSON.stringify({ state }),
    }),

  dispatchEvent: (payload: {
    eventType: string;
    payload: Record<string, unknown>;
    idempotencyKey?: string;
    endpointIds?: string[];
  }) =>
    request<{ deduplicated: boolean; event: { id: string }; deliveries: DeliveryDto[] }>('/api/events', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listDeliveries: (status?: DeliveryStatus) =>
    request<{ deliveries: DeliveryDto[] }>(
      `/api/deliveries${status ? `?status=${encodeURIComponent(status)}` : ''}`
    ),

  getDeliveryDetail: (id: string) =>
    request<{
      delivery: DeliveryDto;
      event: { id: string; eventType: string; idempotencyKey: string | null; payload: Record<string, unknown> };
      attempts: DeliveryAttemptDto[];
    }>(`/api/deliveries/${id}`),

  replayDelivery: (id: string) =>
    request<{ delivery: DeliveryDto }>(`/api/deliveries/${id}/replay`, {
      method: 'POST',
      body: '{}',
    }),

  replayDlq: () =>
    request<{ requeuedCount: number }>('/api/deliveries/replay-dlq', {
      method: 'POST',
      body: '{}',
    }),

  listSecurityBlocks: () => request<{ blocks: SecurityBlockDto[] }>('/api/security/blocks'),

  inspectUrl: (url: string) =>
    request<{
      allowed: boolean;
      demoSink?: boolean;
      hostname: string;
      pinnedIp: string | null;
      allResolvedIps: string[];
      category: string | null;
      reason: string;
    }>('/api/security/inspect-url', {
      method: 'POST',
      body: JSON.stringify({ url }),
    }),

  verifySignature: (payload: {
    deliveryId: string;
    timestampSec: number;
    signatureHeader: string;
    rawBody: string;
    secrets: string[];
  }) =>
    request<{ valid: boolean; reason?: string; matchedSecretIndex?: number; skewSeconds?: number }>(
      '/api/security/verify-signature',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  generateSampleSignature: (payload: {
    deliveryId: string;
    secret: string;
    rawBody: string;
    timestampSec?: number;
  }) =>
    request<{ deliveryId: string; timestampSec: number; signatureHeader: string }>(
      '/api/security/generate-sample-signature',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  seedDemo: () => request<{ ok: boolean; overview: OverviewResponse }>('/api/demo/seed', { method: 'POST', body: '{}' }),
};
