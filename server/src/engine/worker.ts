import type { AppConfig } from '../config.js';
import type { RelayRepository } from '../db/repository.js';
import type { InspectOptions } from '../security/ssrfGuard.js';
import { dispatchSingleDelivery } from './dispatcher.js';

export class DeliveryWorker {
  private readonly repo: RelayRepository;
  private readonly config: AppConfig;
  private readonly inspectOptions?: InspectOptions;
  private readonly retryScheduleMs?: readonly number[];
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private ticking = false;
  private rerunRequested = false;

  constructor(
    repo: RelayRepository,
    config: AppConfig,
    inspectOptions?: InspectOptions,
    retryScheduleMs?: readonly number[]
  ) {
    this.repo = repo;
    this.config = config;
    this.inspectOptions = inspectOptions;
    this.retryScheduleMs = retryScheduleMs;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.timer = setInterval(() => {
      void this.tick();
    }, this.config.WORKER_POLL_MS);
    this.timer.unref();
    void this.tick();
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    while (this.ticking) {
      await new Promise((r) => setTimeout(r, 20));
    }
  }

  nudge(): void {
    if (!this.running) return;
    if (this.ticking) {
      this.rerunRequested = true;
      return;
    }
    void this.tick();
  }

  async processBatch(batchSize: number = 10): Promise<number> {
    this.repo.reclaimExpiredLeases();
    const jobs = this.repo.leaseDueDeliveries(batchSize, this.config.LEASE_DURATION_MS);
    if (jobs.length === 0) return 0;

    await Promise.all(
      jobs.map((job) =>
        dispatchSingleDelivery(
          {
            repo: this.repo,
            config: this.config,
            inspectOptions: this.inspectOptions,
            retryScheduleMs: this.retryScheduleMs,
          },
          job
        )
      )
    );
    return jobs.length;
  }

  private async tick(): Promise<void> {
    if (!this.running || this.ticking) return;
    this.ticking = true;
    try {
      do {
        this.rerunRequested = false;
        const processed = await this.processBatch(10);
        if (processed === 10 && this.running) {
          this.rerunRequested = true;
        }
      } while (this.rerunRequested && this.running);
    } finally {
      this.ticking = false;
    }
  }
}
