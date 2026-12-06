import { useState } from 'react';
import { CheckCircle2, Search, ShieldBan } from 'lucide-react';
import { api } from '../api';
import type { SecurityBlockDto } from '../types';
import { formatRelativeTime } from './StatusBadges';

interface SecurityTabProps {
  blocks: SecurityBlockDto[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'ok' | 'err') => void;
}

const ATTACK_PRESETS = [
  { label: 'AWS IMDS (169.254.169.254)', url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
  { label: 'IPv6 Mapped Loopback', url: 'http://[::ffff:127.0.0.1]:8080/admin' },
  { label: 'RFC1918 Private (10.0.0.1)', url: 'http://10.0.0.1:9000/internal' },
  { label: 'Userinfo Bypass', url: 'https://public.com@127.0.0.1/hook' },
  { label: 'Local File Scheme', url: 'file:///etc/passwd' },
  { label: 'Safe Webhook Sink', url: 'https://demo-sink.relayguard.example/webhooks/healthy' },
];

export function SecurityTab({ blocks, onRefresh, onNotify }: SecurityTabProps) {
  const [urlInput, setUrlInput] = useState('http://169.254.169.254/latest/meta-data/');
  const [inspectResult, setInspectResult] = useState<{
    allowed: boolean;
    hostname: string;
    pinnedIp: string | null;
    allResolvedIps: string[];
    category: string | null;
    reason: string;
  } | null>(null);
  const [checking, setChecking] = useState(false);

  async function runInspection(targetUrl: string) {
    setChecking(true);
    try {
      const res = await api.inspectUrl(targetUrl);
      setInspectResult(res);
      await onRefresh();
      onNotify(res.allowed ? 'Target URL passed SSRF egress checks' : 'Blocked dangerous egress target');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Inspection failed', 'err');
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Live SSRF & DNS-Rebinding Egress Analyzer</h2>
          <p className="text-xs text-slate-400">
            Resolves all A/AAAA DNS records, unwraps IPv4-mapped IPv6 encodings, validates every returned IP, and
            pins the verified socket address to stop TOCTOU rebinding attacks.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {ATTACK_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => {
                setUrlInput(preset.url);
                void runInspection(preset.url);
              }}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-fuchsia-500/50"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runInspection(urlInput);
          }}
          className="flex flex-wrap gap-2"
        >
          <input
            required
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="Paste URL to inspect against SSRF policy..."
            className="min-w-[260px] flex-1 rounded-lg border border-slate-700 bg-[#090b10] px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-fuchsia-500"
          />
          <button
            type="submit"
            disabled={checking}
            className="inline-flex items-center gap-1.5 rounded-lg bg-fuchsia-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-fuchsia-400 disabled:opacity-50"
          >
            <Search className="h-3.5 w-3.5" /> {checking ? 'Inspecting...' : 'Inspect Target'}
          </button>
        </form>

        {inspectResult && (
          <div
            className={`rounded-xl border p-4 text-xs ${
              inspectResult.allowed
                ? 'border-emerald-500/40 bg-emerald-500/10'
                : 'border-fuchsia-500/40 bg-fuchsia-500/10'
            }`}
          >
            <div className="flex items-center gap-2 font-semibold">
              {inspectResult.allowed ? (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <span className="text-emerald-300">ALLOWED — Safe Pinned Egress</span>
                </>
              ) : (
                <>
                  <ShieldBan className="h-4 w-4 text-fuchsia-400" />
                  <span className="text-fuchsia-300">
                    BLOCKED — {inspectResult.category ?? 'ssrf_policy'}
                  </span>
                </>
              )}
            </div>
            <p className="mt-1.5 text-slate-200">{inspectResult.reason}</p>
            <div className="mt-2 font-mono text-[11px] text-slate-400">
              Hostname: {inspectResult.hostname || 'N/A'} · Resolved IPs:{' '}
              {inspectResult.allResolvedIps.length > 0 ? inspectResult.allResolvedIps.join(', ') : 'None'} · Pinned:{' '}
              {inspectResult.pinnedIp ?? 'Rejected'}
            </div>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0f1420] p-5">
        <h2 className="text-sm font-semibold text-slate-100">SSRF & Unsafe Redirect Audit Trail</h2>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Category</th>
                <th className="py-2 pr-3 font-medium">Blocked URL</th>
                <th className="py-2 pr-3 font-medium">Resolved IP</th>
                <th className="py-2 pr-3 font-medium">Reason</th>
                <th className="py-2 font-medium text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {blocks.map((blk) => (
                <tr key={blk.id}>
                  <td className="py-2.5 pr-3 font-mono text-[11px] font-semibold uppercase text-fuchsia-300">
                    {blk.blockCategory}
                  </td>
                  <td className="max-w-[260px] truncate py-2.5 pr-3 font-mono text-slate-200">
                    {blk.targetUrl}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{blk.resolvedIp ?? '—'}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{blk.reason}</td>
                  <td className="py-2.5 text-right text-slate-500">{formatRelativeTime(blk.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
