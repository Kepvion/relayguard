import { Activity, AlertTriangle, CheckCircle2, Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import type { OverviewResponse } from '../types';
import { DeliveryStatusBadge, formatRelativeTime } from './StatusBadges';

interface OverviewTabProps {
  overview: OverviewResponse | null;
  onNavigateTab: (tab: 'endpoints' | 'deliveries' | 'security') => void;
  onInspectDelivery: (id: string) => void;
}

export function OverviewTab({ overview, onNavigateTab, onInspectDelivery }: OverviewTabProps) {
  if (!overview) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading telemetry...</div>;
  }

  const { totals, recentDeliveries, recentBlocks, latencySeries } = overview;
  const maxLatency = Math.max(50, ...latencySeries.map((pt) => pt.latencyMs));

  const cards = [
    {
      label: 'Delivery Success Rate',
      value: `${totals.successRatePct}%`,
      sub: `${totals.succeeded} succeeded / ${totals.deliveries} total`,
      icon: CheckCircle2,
      accent: 'text-emerald-400',
    },
    {
      label: 'Latency (p50 / p95)',
      value: `${totals.p50LatencyMs}ms / ${totals.p95LatencyMs}ms`,
      sub: `${totals.retryingOrPending} in-flight / retrying`,
      icon: Activity,
      accent: 'text-sky-400',
    },
    {
      label: 'SSRF Attacks Blocked',
      value: String(totals.blockedSsrf),
      sub: 'DNS-pinned CIDR & redirect guard',
      icon: ShieldAlert,
      accent: 'text-fuchsia-400',
    },
    {
      label: 'Dead-Letter Queue',
      value: String(totals.deadLetter),
      sub: `${totals.openCircuits} open circuit breaker(s)`,
      icon: AlertTriangle,
      accent: totals.deadLetter > 0 ? 'text-rose-400' : 'text-slate-300',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="rounded-xl border border-slate-800 bg-[#0f1420] p-4 shadow-sm"
            >
              <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
                <span>{card.label}</span>
                <Icon className={`h-4 w-4 ${card.accent}`} />
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold text-slate-100">{card.value}</div>
              <div className="mt-1 text-xs text-slate-400">{card.sub}</div>
            </div>
          );
        })}
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 lg:col-span-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Recent Delivery Latency Profile</h2>
              <p className="text-xs text-slate-400">
                Last {latencySeries.length} dispatched deliveries colored by terminal state
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('deliveries')}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-slate-600"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Inspect Deliveries
            </button>
          </div>

          {latencySeries.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-slate-500">
              No delivery latency samples recorded yet.
            </div>
          ) : (
            <div className="mt-5 flex h-44 items-end gap-2 border-b border-slate-800 pb-2">
              {latencySeries.map((bar, idx) => {
                const heightPct = Math.max(8, Math.round((bar.latencyMs / maxLatency) * 100));
                const colorClass =
                  bar.status === 'succeeded'
                    ? 'bg-emerald-500/80'
                    : bar.status === 'blocked_ssrf'
                    ? 'bg-fuchsia-500/80'
                    : bar.status === 'dead_letter'
                    ? 'bg-rose-500/80'
                    : 'bg-amber-500/80';
                return (
                  <div key={`${bar.label}-${idx}`} className="group flex flex-1 flex-col items-center gap-1">
                    <span className="font-mono text-[10px] text-slate-400 opacity-0 transition group-hover:opacity-100">
                      {bar.latencyMs}ms
                    </span>
                    <div
                      className={`w-full max-w-[32px] rounded-t ${colorClass} transition-all`}
                      style={{ height: `${heightPct}%` }}
                      title={`${bar.status}: ${bar.latencyMs}ms`}
                    />
                    <span className="font-mono text-[10px] text-slate-500">{bar.label}</span>
                  </div>
                );
              })}
            </div>
          )}

          <div className="mt-4 flex flex-wrap gap-4 text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-500" /> Succeeded
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-amber-500" /> Retrying
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-rose-500" /> Dead Letter
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-fuchsia-500" /> SSRF Blocked
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-fuchsia-400" />
              <h2 className="text-sm font-semibold text-slate-100">Egress Firewall Log</h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('security')}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              Test SSRF →
            </button>
          </div>
          <div className="mt-4 space-y-2.5">
            {recentBlocks.length === 0 ? (
              <p className="text-xs text-slate-500">No blocked egress targets yet.</p>
            ) : (
              recentBlocks.slice(0, 5).map((blk) => (
                <div
                  key={blk.id}
                  className="rounded-lg border border-fuchsia-500/20 bg-fuchsia-500/5 p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-semibold uppercase text-fuchsia-300">
                      {blk.blockCategory}
                    </span>
                    <span className="text-[11px] text-slate-500">{formatRelativeTime(blk.createdAt)}</span>
                  </div>
                  <div className="mt-1 truncate font-mono text-xs text-slate-200">{blk.targetUrl}</div>
                  <div className="mt-0.5 line-clamp-2 text-[11px] text-slate-400">{blk.reason}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5">
        <h2 className="text-sm font-semibold text-slate-100">Latest Deliveries</h2>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Event</th>
                <th className="py-2 pr-3 font-medium">Endpoint</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium">HTTP</th>
                <th className="py-2 pr-3 font-medium">Latency</th>
                <th className="py-2 font-medium text-right">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {recentDeliveries.slice(0, 8).map((dlv) => (
                <tr
                  key={dlv.id}
                  onClick={() => onInspectDelivery(dlv.id)}
                  className="cursor-pointer transition hover:bg-slate-900/70"
                >
                  <td className="py-2.5 pr-3 font-mono text-slate-200">{dlv.eventType}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{dlv.endpointName}</td>
                  <td className="py-2.5 pr-3">
                    <DeliveryStatusBadge status={dlv.status} />
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{dlv.lastHttpStatus ?? '—'}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">
                    {dlv.lastLatencyMs !== null ? `${dlv.lastLatencyMs}ms` : '—'}
                  </td>
                  <td className="py-2.5 text-right text-slate-500">{formatRelativeTime(dlv.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
