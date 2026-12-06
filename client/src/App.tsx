import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Database,
  KeyRound,
  PauseCircle,
  PlayCircle,
  Send,
  Server,
  Shield,
  Sparkles,
} from 'lucide-react';
import { api } from './api';
import { DeliveriesTab } from './components/DeliveriesTab';
import { EndpointsTab } from './components/EndpointsTab';
import { OverviewTab } from './components/OverviewTab';
import { PlaygroundTab } from './components/PlaygroundTab';
import { SecurityTab } from './components/SecurityTab';
import type { EndpointDto, OverviewResponse, SecurityBlockDto } from './types';

type TabKey = 'overview' | 'endpoints' | 'deliveries' | 'security' | 'playground';

export function App() {
  const [tab, setTab] = useState<TabKey>('overview');
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [endpoints, setEndpoints] = useState<EndpointDto[]>([]);
  const [blocks, setBlocks] = useState<SecurityBlockDto[]>([]);
  const [selectedDeliveryId, setSelectedDeliveryId] = useState<string | null>(null);
  const [livePoll, setLivePoll] = useState(true);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; tone: 'ok' | 'err' } | null>(null);

  const notify = useCallback((msg: string, tone: 'ok' | 'err' = 'ok') => {
    setToast({ msg, tone });
    setTimeout(() => {
      setToast((current) => (current?.msg === msg ? null : current));
    }, 4000);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [ov, ep, blk] = await Promise.all([
        api.getOverview(),
        api.listEndpoints(),
        api.listSecurityBlocks(),
      ]);
      setOverview(ov);
      setEndpoints(ep.endpoints);
      setBlocks(blk.blocks);
      setBackendError(null);
    } catch (err) {
      setBackendError(
        err instanceof Error ? err.message : 'Unable to reach RelayGuard backend API on port 4000'
      );
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!livePoll) return;
    const id = setInterval(() => {
      void refreshAll();
    }, 2500);
    return () => clearInterval(id);
  }, [livePoll, refreshAll]);

  async function handleSeedDemo() {
    try {
      await api.seedDemo();
      await refreshAll();
      notify('Loaded fresh demo endpoints, deliveries, and SSRF intercepts');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Seed failed', 'err');
    }
  }

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Activity; badge?: number }> = [
    { key: 'overview', label: 'Telemetry', icon: Activity },
    { key: 'endpoints', label: 'Endpoints', icon: Server, badge: endpoints.length },
    {
      key: 'deliveries',
      label: 'Deliveries & DLQ',
      icon: Send,
      badge: overview?.totals.deadLetter ?? 0,
    },
    {
      key: 'security',
      label: 'SSRF Firewall',
      icon: Shield,
      badge: blocks.length,
    },
    { key: 'playground', label: 'HMAC Playground', icon: KeyRound },
  ];

  return (
    <div className="min-h-screen bg-[#090b10] text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-[#090b10]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 text-emerald-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">RelayGuard</h1>
                <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  v1.0
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                SSRF-Hardened Webhook Delivery Engine & Egress Security Console
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setLivePoll((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
                livePoll
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              {livePoll ? <PauseCircle className="h-3.5 w-3.5" /> : <PlayCircle className="h-3.5 w-3.5" />}
              {livePoll ? 'Live Telemetry' : 'Paused'}
            </button>

            <button
              type="button"
              onClick={() => void handleSeedDemo()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-600"
            >
              <Sparkles className="h-3.5 w-3.5 text-amber-400" /> Load Demo Scenario
            </button>

            <a
              href="/metrics"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-300 hover:border-slate-600"
            >
              <Database className="h-3.5 w-3.5 text-sky-400" /> /metrics
            </a>
          </div>
        </div>

        <nav className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 pb-2 sm:px-6">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.key;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => setTab(item.key)}
                className={`inline-flex items-center gap-2 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded bg-slate-700/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-200">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {toast && (
          <div
            className={`mb-4 rounded-lg border px-4 py-2.5 text-xs font-medium ${
              toast.tone === 'ok'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
            }`}
          >
            {toast.msg}
          </div>
        )}

        {backendError && (
          <div className="mb-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200">
            <strong>Backend offline:</strong> {backendError}. Run <code className="font-mono">npm run dev</code> from
            the project root to launch the Node.js engine and Vite UI together.
          </div>
        )}

        {tab === 'overview' && (
          <OverviewTab
            overview={overview}
            onNavigateTab={(target) => setTab(target)}
            onInspectDelivery={(id) => {
              setSelectedDeliveryId(id);
              setTab('deliveries');
            }}
          />
        )}

        {tab === 'endpoints' && (
          <EndpointsTab endpoints={endpoints} onRefresh={refreshAll} onNotify={notify} />
        )}

        {tab === 'deliveries' && (
          <DeliveriesTab
            selectedDeliveryId={selectedDeliveryId}
            onSelectDelivery={setSelectedDeliveryId}
            onRefreshOverview={refreshAll}
            onNotify={notify}
          />
        )}

        {tab === 'security' && (
          <SecurityTab blocks={blocks} onRefresh={refreshAll} onNotify={notify} />
        )}

        {tab === 'playground' && <PlaygroundTab onNotify={notify} />}
      </main>
    </div>
  );
}

export default App;
