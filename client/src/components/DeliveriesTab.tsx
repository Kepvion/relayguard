import { useEffect, useState } from 'react';
import { RefreshCcw, RotateCcw, Send, X } from 'lucide-react';
import { api } from '../api';
import type { DeliveryAttemptDto, DeliveryDto, DeliveryStatus } from '../types';
import { DeliveryStatusBadge, formatRelativeTime } from './StatusBadges';

interface DeliveriesTabProps {
  selectedDeliveryId: string | null;
  onSelectDelivery: (id: string | null) => void;
  onRefreshOverview: () => Promise<void>;
  onNotify: (msg: string, tone?: 'ok' | 'err') => void;
}

const STATUS_FILTERS: Array<{ label: string; value?: DeliveryStatus }> = [
  { label: 'All' },
  { label: 'Succeeded', value: 'succeeded' },
  { label: 'Retrying', value: 'retrying' },
  { label: 'Dead Letter', value: 'dead_letter' },
  { label: 'Blocked SSRF', value: 'blocked_ssrf' },
];

export function DeliveriesTab({
  selectedDeliveryId,
  onSelectDelivery,
  onRefreshOverview,
  onNotify,
}: DeliveriesTabProps) {
  const [filter, setFilter] = useState<DeliveryStatus | undefined>(undefined);
  const [deliveries, setDeliveries] = useState<DeliveryDto[]>([]);
  const [detail, setDetail] = useState<{
    delivery: DeliveryDto;
    event: { id: string; eventType: string; idempotencyKey: string | null; payload: Record<string, unknown> };
    attempts: DeliveryAttemptDto[];
  } | null>(null);

  const [eventType, setEventType] = useState('invoice.paid');
  const [idempotencyKey, setIdempotencyKey] = useState(`idem_${Date.now().toString(36)}`);
  const [payloadText, setPayloadText] = useState(
    JSON.stringify({ invoiceId: 'inv_4821', amountUsd: 299, customer: 'billing@acme.dev' }, null, 2)
  );
  const [dispatching, setDispatching] = useState(false);

  async function loadList() {
    const res = await api.listDeliveries(filter);
    setDeliveries(res.deliveries);
  }

  useEffect(() => {
    void loadList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  useEffect(() => {
    if (!selectedDeliveryId) {
      setDetail(null);
      return;
    }
    void api.getDeliveryDetail(selectedDeliveryId).then(setDetail).catch(() => setDetail(null));
  }, [selectedDeliveryId, deliveries]);

  async function handleDispatch(e: React.FormEvent) {
    e.preventDefault();
    setDispatching(true);
    try {
      const parsedPayload = JSON.parse(payloadText) as Record<string, unknown>;
      const res = await api.dispatchEvent({
        eventType,
        payload: parsedPayload,
        idempotencyKey: idempotencyKey.trim() || undefined,
      });
      await loadList();
      await onRefreshOverview();
      onNotify(
        res.deduplicated
          ? `Idempotency hit (${idempotencyKey}) — skipped duplicate fan-out!`
          : `Queued ${res.deliveries.length} webhook delivery job(s)`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to dispatch event', 'err');
    } finally {
      setDispatching(false);
    }
  }

  async function handleReplayOne(id: string) {
    try {
      await api.replayDelivery(id);
      await loadList();
      await onRefreshOverview();
      onNotify(`Re-queued delivery ${id}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Replay failed', 'err');
    }
  }

  async function handleReplayDlq() {
    try {
      const res = await api.replayDlq();
      await loadList();
      await onRefreshOverview();
      onNotify(`Re-queued ${res.requeuedCount} Dead-Letter deliveries`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'DLQ replay failed', 'err');
    }
  }

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleDispatch}
        className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Dispatch Signed Webhook Event</h2>
            <p className="text-xs text-slate-400">
              Submit the same Idempotency-Key twice to verify atomic deduplication across all endpoints.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setIdempotencyKey(`idem_${Math.random().toString(36).slice(2, 10)}`)}
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-500"
          >
            <RefreshCcw className="h-3 w-3" /> New Idempotency Key
          </button>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <input
            required
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            placeholder="Event type (e.g. invoice.paid, order.created)"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-emerald-500"
          />
          <input
            value={idempotencyKey}
            onChange={(e) => setIdempotencyKey(e.target.value)}
            placeholder="Optional Idempotency-Key"
            className="rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-emerald-500"
          />
        </div>

        <textarea
          rows={3}
          value={payloadText}
          onChange={(e) => setPayloadText(e.target.value)}
          className="w-full rounded-lg border border-slate-700 bg-[#090b10] p-3 font-mono text-xs text-slate-200 outline-none focus:border-emerald-500"
        />

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={dispatching}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" /> {dispatching ? 'Dispatching...' : 'Dispatch Event'}
          </button>
        </div>
      </form>

      <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {STATUS_FILTERS.map((f) => {
              const active = filter === f.value;
              return (
                <button
                  key={f.label}
                  type="button"
                  onClick={() => setFilter(f.value)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'border border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {f.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => void handleReplayDlq()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
          >
            <RotateCcw className="h-3.5 w-3.5" /> Replay All Dead-Letter Queue
          </button>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Delivery ID</th>
                <th className="py-2 pr-3 font-medium">Event</th>
                <th className="py-2 pr-3 font-medium">Endpoint</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium">Attempts</th>
                <th className="py-2 pr-3 font-medium">HTTP / Error</th>
                <th className="py-2 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {deliveries.map((dlv) => (
                <tr
                  key={dlv.id}
                  onClick={() => onSelectDelivery(dlv.id)}
                  className={`cursor-pointer transition hover:bg-slate-900/70 ${
                    selectedDeliveryId === dlv.id ? 'bg-slate-900/90' : ''
                  }`}
                >
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{dlv.id}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-100">{dlv.eventType}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{dlv.endpointName}</td>
                  <td className="py-2.5 pr-3">
                    <DeliveryStatusBadge status={dlv.status} />
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">
                    {dlv.attemptCount}/{dlv.maxAttempts}
                  </td>
                  <td className="max-w-[260px] truncate py-2.5 pr-3 font-mono text-slate-400">
                    {dlv.lastHttpStatus ? `HTTP ${dlv.lastHttpStatus}` : dlv.lastError ?? 'Queued'}
                  </td>
                  <td className="py-2.5 text-right">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleReplayOne(dlv.id);
                      }}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:border-emerald-500/50"
                    >
                      Replay
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {detail && (
        <div className="rounded-xl border border-emerald-500/30 bg-[#0f1420] p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-mono text-sm font-semibold text-slate-100">{detail.delivery.id}</h3>
                <DeliveryStatusBadge status={detail.delivery.status} />
              </div>
              <p className="mt-1 font-mono text-xs text-slate-400">
                Target: {detail.delivery.targetUrl} · Idempotency: {detail.event.idempotencyKey ?? 'none'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectDelivery(null)}
              className="rounded border border-slate-700 p-1 text-slate-400 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Attempt Timeline ({detail.attempts.length})
            </h4>
            {detail.attempts.map((att) => (
              <div
                key={att.id}
                className="rounded-lg border border-slate-800 bg-[#090b10] p-3 text-xs space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-slate-200">
                    Attempt #{att.attemptNumber} · {att.httpStatus ? `HTTP ${att.httpStatus}` : 'Error / Blocked'}
                  </span>
                  <span className="font-mono text-slate-400">
                    Pinned IP: {att.resolvedIp ?? 'N/A'} · {att.latencyMs}ms · {formatRelativeTime(att.createdAt)}
                  </span>
                </div>
                {att.errorMessage && (
                  <div className="rounded bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-300">
                    {att.errorMessage}
                  </div>
                )}
                {att.responseSnippet && (
                  <pre className="overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                    {att.responseSnippet}
                  </pre>
                )}
                <details className="text-[11px] text-slate-400">
                  <summary className="cursor-pointer hover:text-slate-200">Signed Outbound Headers</summary>
                  <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-emerald-300">
                    {JSON.stringify(att.requestHeaders, null, 2)}
                  </pre>
                </details>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
