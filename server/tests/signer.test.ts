import { describe, expect, it } from 'vitest';
import {
  generateWebhookSecret,
  maskSecret,
  signWebhookPayload,
  verifyWebhookSignature,
} from '../src/security/signer.js';

describe('HMAC Webhook Signer & Zero-Downtime Rotation', () => {
  it('signs and verifies payloads in constant time', () => {
    const secret = generateWebhookSecret();
    expect(secret.startsWith('whsec_')).toBe(true);
    expect(maskSecret(secret)).toContain('••••');

    const rawBody = JSON.stringify({ id: 'evt_1', type: 'invoice.paid', amount: 499 });
    const nowSec = 1_760_000_000;

    const { headerValue } = signWebhookPayload({
      deliveryId: 'dlv_123',
      timestampSec: nowSec,
      rawBody,
      primarySecret: secret,
    });

    const verified = verifyWebhookSignature({
      deliveryId: 'dlv_123',
      timestampSec: nowSec,
      signatureHeader: headerValue,
      rawBody,
      secrets: [secret],
      nowSec: nowSec + 20,
      toleranceSec: 300,
    });

    expect(verified.valid).toBe(true);
    expect(verified.matchedSecretIndex).toBe(0);
  });

  it('supports dual-key verification during active secret rotation', () => {
    const oldSecret = generateWebhookSecret();
    const newSecret = generateWebhookSecret();
    const rawBody = '{"ok":true}';
    const ts = 1_760_000_000;

    const { headerValue, signatures } = signWebhookPayload({
      deliveryId: 'dlv_rot',
      timestampSec: ts,
      rawBody,
      primarySecret: newSecret,
      secondarySecret: oldSecret,
    });

    expect(signatures).toHaveLength(2);

    expect(
      verifyWebhookSignature({
        deliveryId: 'dlv_rot',
        timestampSec: ts,
        signatureHeader: headerValue,
        rawBody,
        secrets: [oldSecret],
        nowSec: ts,
      }).valid
    ).toBe(true);

    expect(
      verifyWebhookSignature({
        deliveryId: 'dlv_rot',
        timestampSec: ts,
        signatureHeader: headerValue,
        rawBody,
        secrets: [newSecret],
        nowSec: ts,
      }).valid
    ).toBe(true);
  });

  it('rejects tampered payloads and stale replay timestamps', () => {
    const secret = generateWebhookSecret();
    const rawBody = '{"amount":100}';
    const ts = 1_760_000_000;

    const { headerValue } = signWebhookPayload({
      deliveryId: 'dlv_replay',
      timestampSec: ts,
      rawBody,
      primarySecret: secret,
    });

    // Tampered body
    expect(
      verifyWebhookSignature({
        deliveryId: 'dlv_replay',
        timestampSec: ts,
        signatureHeader: headerValue,
        rawBody: '{"amount":999}',
        secrets: [secret],
        nowSec: ts,
      }).valid
    ).toBe(false);

    // Expired timestamp > 300s
    const replayed = verifyWebhookSignature({
      deliveryId: 'dlv_replay',
      timestampSec: ts,
      signatureHeader: headerValue,
      rawBody,
      secrets: [secret],
      nowSec: ts + 305,
      toleranceSec: 300,
    });
    expect(replayed.valid).toBe(false);
    expect(replayed.reason).toContain('replay tolerance');
  });
});
