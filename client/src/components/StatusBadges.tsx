import type { CircuitState, DeliveryStatus } from '../types';

export function DeliveryStatusBadge({ status }: { status: DeliveryStatus }) {
  const styles: Record<DeliveryStatus, string> = {
    succeeded: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    pending: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    delivering: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    retrying: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    dead_letter: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    blocked_ssrf: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
  };

  const labels: Record<DeliveryStatus, string> = {
    succeeded: 'SUCCEEDED',
    pending: 'PENDING',
    delivering: 'DELIVERING',
    retrying: 'RETRYING',
    dead_letter: 'DEAD LETTER',
    blocked_ssrf: 'BLOCKED SSRF',
  };

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium tracking-wide ${styles[status]}`}
    >
      {labels[status]}
    </span>
  );
}

export function CircuitBadge({ state }: { state: CircuitState }) {
  const styles: Record<CircuitState, string> = {
    CLOSED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    HALF_OPEN: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    OPEN: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${styles[state]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          state === 'CLOSED'
            ? 'bg-emerald-400'
            : state === 'HALF_OPEN'
            ? 'bg-amber-400'
            : 'bg-rose-400 animate-pulse'
        }`}
      />
      CIRCUIT: {state}
    </span>
  );
}

export function formatRelativeTime(iso: string): string {
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  const sec = Math.max(0, Math.floor(ms / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return new Date(iso).toLocaleDateString();
}
