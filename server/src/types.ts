export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export type DeliveryStatus =
  | 'pending'
  | 'delivering'
  | 'succeeded'
  | 'retrying'
  | 'dead_letter'
  | 'blocked_ssrf';

export type BlockCategory =
  | 'private_ip'
  | 'loopback'
  | 'link_local_metadata'
  | 'cgnat_or_reserved'
  | 'ipv6_internal'
  | 'invalid_scheme'
  | 'embedded_credentials'
  | 'dns_failure'
  | 'unsafe_redirect'
  | 'invalid_url';

export interface Endpoint {
  id: string;
  name: string;
  targetUrl: string;
  description: string;
  signingSecret: string;
  secondarySecret: string | null;
  secretRotatedAt: string | null;
  isActive: boolean;
  subscribedEvents: string[];
  circuitState: CircuitState;
  consecutiveFailures: number;
  openedAt: string | null;
  nextAttemptAt: string | null;
  totalDeliveries: number;
  totalFailures: number;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookEvent {
  id: string;
  idempotencyKey: string | null;
  eventType: string;
  payload: Record<string, unknown>;
  source: string;
  createdAt: string;
}

export interface Delivery {
  id: string;
  eventId: string;
  endpointId: string;
  eventType: string;
  endpointName: string;
  targetUrl: string;
  status: DeliveryStatus;
  attemptCount: number;
  maxAttempts: number;
  nextRetryAt: string | null;
  lockedUntil: string | null;
  lastHttpStatus: number | null;
  lastError: string | null;
  lastLatencyMs: number | null;
  blockedReason: string | null;
  completedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DeliveryAttempt {
  id: string;
  deliveryId: string;
  attemptNumber: number;
  resolvedIp: string | null;
  httpStatus: number | null;
  latencyMs: number;
  requestHeaders: Record<string, string>;
  responseSnippet: string | null;
  errorMessage: string | null;
  blockedSsrf: boolean;
  createdAt: string;
}

export interface SecurityBlock {
  id: string;
  endpointId: string | null;
  deliveryId: string | null;
  targetUrl: string;
  hostname: string;
  resolvedIp: string | null;
  reason: string;
  blockCategory: BlockCategory;
  createdAt: string;
}
