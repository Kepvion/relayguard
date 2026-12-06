import crypto from 'node:crypto';

export const SECRET_PREFIX = 'whsec_';

export function generateWebhookSecret(): string {
  return `${SECRET_PREFIX}${crypto.randomBytes(24).toString('base64url')}`;
}

export interface SignInput {
  deliveryId: string;
  timestampSec: number;
  rawBody: string;
  primarySecret: string;
  secondarySecret?: string | null;
}

export function computeHmacHex(secret: string, signedContent: string): string {
  return crypto.createHmac('sha256', secret).update(signedContent, 'utf8').digest('hex');
}

export function buildSignedContent(deliveryId: string, timestampSec: number, rawBody: string): string {
  return `${timestampSec}.${deliveryId}.${rawBody}`;
}

/**
 * Generates Stripe/Svix-style v1 signatures. When a secondary secret is still within
 * its rotation grace window, both signatures are emitted space-delimited so receivers
 * migrating keys verify seamlessly without downtime.
 */
export function signWebhookPayload(input: SignInput): {
  headerValue: string;
  signatures: string[];
} {
  const signedContent = buildSignedContent(input.deliveryId, input.timestampSec, input.rawBody);
  const signatures = [`v1=${computeHmacHex(input.primarySecret, signedContent)}`];

  if (input.secondarySecret && input.secondarySecret !== input.primarySecret) {
    signatures.push(`v1=${computeHmacHex(input.secondarySecret, signedContent)}`);
  }

  return {
    headerValue: signatures.join(' '),
    signatures,
  };
}

export interface VerifyInput {
  deliveryId: string;
  timestampSec: number;
  signatureHeader: string;
  rawBody: string;
  secrets: string[];
  nowSec?: number;
  toleranceSec?: number;
}

export interface VerifyResult {
  valid: boolean;
  reason?: string;
  matchedSecretIndex?: number;
  skewSeconds?: number;
}

function timingSafeHexEqual(expectedHex: string, candidateHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(candidateHex)) {
    return false;
  }
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const candidateBuf = Buffer.from(candidateHex.toLowerCase(), 'hex');
  if (expectedBuf.length !== candidateBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, candidateBuf);
}

/**
 * Verifies webhook authenticity using constant-time comparison and enforces
 * timestamp tolerance to mitigate replay attacks.
 */
export function verifyWebhookSignature(input: VerifyInput): VerifyResult {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = input.toleranceSec ?? 300;

  if (!Number.isFinite(input.timestampSec) || input.timestampSec <= 0) {
    return { valid: false, reason: 'Invalid or missing webhook timestamp' };
  }

  const skewSeconds = Math.abs(nowSec - input.timestampSec);
  if (skewSeconds > toleranceSec) {
    return {
      valid: false,
      reason: `Timestamp outside replay tolerance window (${skewSeconds}s > ${toleranceSec}s)`,
      skewSeconds,
    };
  }

  const candidates = input.signatureHeader
    .split(/[\s,]+/)
    .map((token) => token.trim())
    .filter((token) => token.startsWith('v1='))
    .map((token) => token.slice(3));

  if (candidates.length === 0) {
    return { valid: false, reason: 'No v1= signature found in header', skewSeconds };
  }

  const signedContent = buildSignedContent(input.deliveryId, input.timestampSec, input.rawBody);

  for (let i = 0; i < input.secrets.length; i += 1) {
    const secret = input.secrets[i];
    if (!secret) continue;
    const expectedHex = computeHmacHex(secret, signedContent);
    for (const candidate of candidates) {
      if (timingSafeHexEqual(expectedHex, candidate)) {
        return {
          valid: true,
          matchedSecretIndex: i,
          skewSeconds,
        };
      }
    }
  }

  return { valid: false, reason: 'Signature mismatch for provided secret(s)', skewSeconds };
}

export function maskSecret(secret: string): string {
  if (secret.length <= 12) return 'whsec_••••••••';
  return `${secret.slice(0, 10)}••••••••${secret.slice(-4)}`;
}
