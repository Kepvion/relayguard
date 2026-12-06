import { useState } from 'react';
import { CheckCircle2, KeyRound, ShieldAlert, Wand2 } from 'lucide-react';
import { api } from '../api';

const RECEIVER_SNIPPET = `import crypto from 'node:crypto';
import express from 'express';

const app = express();

// Capture exact rawBody so HMAC matches byte-for-byte
app.post('/webhooks', express.raw({ type: 'application/json' }), (req, res) => {
  const deliveryId = req.header('X-RelayGuard-Id') ?? '';
  const timestamp = Number(req.header('X-RelayGuard-Timestamp') ?? 0);
  const sigHeader = req.header('X-RelayGuard-Signature') ?? '';

  // Reject replayed requests older than 5 minutes
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 300) {
    return res.status(401).json({ error: 'Expired webhook timestamp' });
  }

  const signedContent = \`\${timestamp}.\${deliveryId}.\${req.body.toString('utf8')}\`;
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET!)
    .update(signedContent)
    .digest('hex');

  const candidates = sigHeader.split(/\\s+/).map((v) => v.replace(/^v1=/, ''));
  const verified = candidates.some((hex) =>
    /^[0-9a-f]{64}$/i.test(hex) &&
    crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(hex, 'hex'))
  );

  if (!verified) return res.status(401).json({ error: 'Invalid signature' });
  return res.status(200).json({ received: true });
});`;

export function PlaygroundTab({ onNotify }: { onNotify: (msg: string, tone?: 'ok' | 'err') => void }) {
  const [deliveryId, setDeliveryId] = useState('dlv_playground_001');
  const [secret, setSecret] = useState('whsec_demo_relayguard_signing_key');
  const [timestampSec, setTimestampSec] = useState(() => Math.floor(Date.now() / 1000));
  const [rawBody, setRawBody] = useState('{"id":"evt_1","type":"invoice.paid","amount":499}');
  const [signatureHeader, setSignatureHeader] = useState('');
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    reason?: string;
    skewSeconds?: number;
  } | null>(null);

  async function handleGenerateSample() {
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const res = await api.generateSampleSignature({
        deliveryId,
        secret,
        rawBody,
        timestampSec: nowSec,
      });
      setTimestampSec(res.timestampSec);
      setSignatureHeader(res.signatureHeader);
      setVerifyResult(null);
      onNotify('Generated fresh v1= HMAC-SHA256 signature');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Generation failed', 'err');
    }
  }

  async function handleVerify(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await api.verifySignature({
        deliveryId,
        timestampSec,
        signatureHeader,
        rawBody,
        secrets: [secret],
      });
      setVerifyResult(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Verification failed', 'err');
    }
  }

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <form
        onSubmit={handleVerify}
        className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">HMAC & Anti-Replay Verifier</h2>
            <p className="text-xs text-slate-400">
              Generate a valid signature, then tamper with body bytes or timestamp (+400s) to test rejection.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleGenerateSample()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <Wand2 className="h-3.5 w-3.5" /> Sign Current Payload
          </button>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-slate-400">X-RelayGuard-Id</label>
            <input
              value={deliveryId}
              onChange={(e) => setDeliveryId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-slate-400">X-RelayGuard-Timestamp (Unix s)</label>
            <input
              type="number"
              value={timestampSec}
              onChange={(e) => setTimestampSec(Number(e.target.value))}
              className="w-full rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-slate-400">Signing Secret (`whsec_...`)</label>
          <input
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100"
          />
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-slate-400">X-RelayGuard-Signature</label>
          <input
            value={signatureHeader}
            onChange={(e) => setSignatureHeader(e.target.value)}
            placeholder="Click 'Sign Current Payload' above or paste v1=..."
            className="w-full rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-emerald-300"
          />
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-slate-400">Raw HTTP Request Body</label>
          <textarea
            rows={3}
            value={rawBody}
            onChange={(e) => setRawBody(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-[#090b10] p-3 font-mono text-xs text-slate-200"
          />
        </div>

        <button
          type="submit"
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
        >
          <KeyRound className="h-3.5 w-3.5" /> Verify Signature (Constant-Time)
        </button>

        {verifyResult && (
          <div
            className={`rounded-lg border p-3 text-xs ${
              verifyResult.valid
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            }`}
          >
            <div className="flex items-center gap-2 font-semibold">
              {verifyResult.valid ? (
                <>
                  <CheckCircle2 className="h-4 w-4" /> VALID SIGNATURE (skew: {verifyResult.skewSeconds ?? 0}s)
                </>
              ) : (
                <>
                  <ShieldAlert className="h-4 w-4" /> REJECTED — {verifyResult.reason}
                </>
              )}
            </div>
          </div>
        )}
      </form>

      <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Express Receiver Verification SDK Snippet</h2>
          <p className="text-xs text-slate-400">
            Production receiver middleware supporting key-rotation headers and constant-time equality.
          </p>
        </div>
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#090b10] p-3 font-mono text-[11px] leading-relaxed text-slate-300">
          {RECEIVER_SNIPPET}
        </pre>
      </div>
    </div>
  );
}
