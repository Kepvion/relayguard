import { useState } from 'react';
import { Copy, KeyRound, Pause, Play, Plus, RotateCw, Trash2, ZapOff } from 'lucide-react';
import { api } from '../api';
import type { CircuitState, EndpointDto } from '../types';
import { CircuitBadge } from './StatusBadges';

interface EndpointsTabProps {
  endpoints: EndpointDto[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'ok' | 'err') => void;
}

export function EndpointsTab({ endpoints, onRefresh, onNotify }: EndpointsTabProps) {
  const [name, setName] = useState('');
  const [targetUrl, setTargetUrl] = useState('https://demo-sink.relayguard.example/webhooks/healthy');
  const [description, setDescription] = useState('');
  const [eventsCsv, setEventsCsv] = useState('order.created, invoice.paid');
  const [submitting, setSubmitting] = useState(false);
  const [revealedSecret, setRevealedSecret] = useState<{ endpointName: string; secret: string; note: string } | null>(
    null
  );

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const subscribedEvents = eventsCsv
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.createEndpoint({
        name,
        targetUrl,
        description,
        subscribedEvents: subscribedEvents.length > 0 ? subscribedEvents : ['*'],
      });
      setRevealedSecret({
        endpointName: res.endpoint.name,
        secret: res.signingSecret,
        note: 'Store this HMAC signing secret securely — it is only shown in full at creation/rotation.',
      });
      setName('');
      setDescription('');
      await onRefresh();
      onNotify(`Registered endpoint "${res.endpoint.name}"`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to create endpoint', 'err');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRotate(ep: EndpointDto) {
    try {
      const res = await api.rotateSecret(ep.id);
      setRevealedSecret({
        endpointName: ep.name,
        secret: res.signingSecret,
        note: `Dual-secret grace window active (${Math.round(
          res.rotationGraceSeconds / 3600
        )}h): deliveries emit both new & prior v1= signatures so receivers migrate with zero downtime.`,
      });
      await onRefresh();
      onNotify(`Rotated HMAC secret for "${ep.name}"`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Secret rotation failed', 'err');
    }
  }

  async function handleToggleActive(ep: EndpointDto) {
    try {
      await api.updateEndpoint(ep.id, { isActive: !ep.isActive });
      await onRefresh();
      onNotify(`${ep.isActive ? 'Paused' : 'Resumed'} "${ep.name}"`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Update failed', 'err');
    }
  }

  async function handleCircuit(ep: EndpointDto, state: CircuitState) {
    try {
      await api.setCircuitState(ep.id, state);
      await onRefresh();
      onNotify(`Set circuit state for "${ep.name}" to ${state}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to update circuit', 'err');
    }
  }

  async function handleDelete(ep: EndpointDto) {
    try {
      await api.deleteEndpoint(ep.id);
      await onRefresh();
      onNotify(`Deleted endpoint "${ep.name}"`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Delete failed', 'err');
    }
  }

  return (
    <div className="space-y-6">
      {revealedSecret && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                <KeyRound className="h-4 w-4" /> Signing Secret — {revealedSecret.endpointName}
              </div>
              <p className="mt-1 text-xs text-slate-300">{revealedSecret.note}</p>
              <div className="mt-2 inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#090b10] px-3 py-1.5 font-mono text-xs text-emerald-300">
                <span>{revealedSecret.secret}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(revealedSecret.secret);
                    onNotify('Copied signing secret to clipboard');
                  }}
                  className="text-slate-400 hover:text-white"
                  title="Copy secret"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setRevealedSecret(null)}
              className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      <form
        onSubmit={handleCreate}
        className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Register Webhook Endpoint</h2>
            <p className="text-xs text-slate-400">
              URLs are pre-inspected against RFC1918, loopback, link-local metadata, and IPv6 SSRF ranges.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            <button
              type="button"
              onClick={() => setTargetUrl('https://demo-sink.relayguard.example/webhooks/healthy')}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-300 hover:border-emerald-500/50"
            >
              Preset: Healthy Sink
            </button>
            <button
              type="button"
              onClick={() => setTargetUrl('https://demo-sink.relayguard.example/webhooks/down')}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-300 hover:border-amber-500/50"
            >
              Preset: 503 Outage
            </button>
            <button
              type="button"
              onClick={() => setTargetUrl('http://169.254.169.254/latest/meta-data/')}
              className="rounded border border-fuchsia-500/30 bg-fuchsia-500/10 px-2 py-1 text-fuchsia-300 hover:bg-fuchsia-500/20"
            >
              Test SSRF Reject
            </button>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Endpoint name (e.g. Stripe Billing Mirror)"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 text-xs text-slate-100 outline-none focus:border-emerald-500"
          />
          <input
            required
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://api.customer.com/webhooks"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-emerald-500 md:col-span-2"
          />
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <input
            value={eventsCsv}
            onChange={(e) => setEventsCsv(e.target.value)}
            placeholder="Subscribed events (e.g. * or order.*)"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-emerald-500"
          />
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional description"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 text-xs text-slate-100 outline-none focus:border-emerald-500 md:col-span-2"
          />
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> {submitting ? 'Validating Egress...' : 'Add Endpoint'}
          </button>
        </div>
      </form>

      <div className="grid gap-4">
        {endpoints.map((ep) => (
          <div
            key={ep.id}
            className="rounded-xl border border-slate-800 bg-[#0f1420] p-4 transition hover:border-slate-700"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-100">{ep.name}</h3>
                  <CircuitBadge state={ep.circuitState} />
                  {!ep.isActive && (
                    <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                      PAUSED
                    </span>
                  )}
                  {ep.hasSecondarySecret && (
                    <span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-300">
                      DUAL-KEY ROTATING
                    </span>
                  )}
                </div>
                <div className="font-mono text-xs text-slate-300">{ep.targetUrl}</div>
                {ep.description && <p className="text-xs text-slate-400">{ep.description}</p>}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleRotate(ep)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-500/50"
                >
                  <RotateCw className="h-3.5 w-3.5" /> Rotate Secret
                </button>
                {ep.circuitState !== 'CLOSED' ? (
                  <button
                    type="button"
                    onClick={() => void handleCircuit(ep, 'CLOSED')}
                    className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Reset Circuit
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => void handleCircuit(ep, 'OPEN')}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-300 hover:bg-amber-500/20"
                  >
                    <ZapOff className="h-3.5 w-3.5" /> Trip OPEN
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleToggleActive(ep)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  {ep.isActive ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  {ep.isActive ? 'Pause' : 'Resume'}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDelete(ep)}
                  className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                  title="Delete endpoint"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-4 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
              <span className="font-mono">Secret: {ep.signingSecretMasked}</span>
              <span>Events: {ep.subscribedEvents.join(', ')}</span>
              <span>
                Attempts: <strong className="text-slate-200">{ep.totalDeliveries}</strong> (
                <strong className="text-rose-300">{ep.totalFailures}</strong> failed)
              </span>
              <span>Consecutive failures: {ep.consecutiveFailures}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
