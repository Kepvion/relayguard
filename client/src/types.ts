export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export type DeliveryStatus =
  | 'pending'
  | 'delivering'
  | 'succeeded'
  | 'retrying'
  | 'dead_letter'
  | 'blocked_ssrf';

export interface EndpointDto {
  id: string;
  name: string;
  targetUrl: string;
  description: string;
  signingSecretMasked: string;
  hasSecondarySecret: boolean;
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

export interface DeliveryDto {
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
  lastHttpStatus: number | null;
  lastError: string | null;
  lastLatencyMs: number | null;
  blockedReason: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface DeliveryAttemptDto {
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

export interface SecurityBlockDto {
  id: string;
  endpointId: string | null;
  deliveryId: string | null;
  targetUrl: string;
  hostname: string;
  resolvedIp: string | null;
  reason: string;
  blockCategory: string;
  createdAt: string;
}

export interface OverviewResponse {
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
  recentDeliveries: DeliveryDto[];
  recentBlocks: SecurityBlockDto[];
  latencySeries: Array<{ label: string; latencyMs: number; status: DeliveryStatus }>;
}
