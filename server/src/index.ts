import { loadConfig } from './config.js';
import { openDatabase } from './db/database.js';
import { RelayRepository } from './db/repository.js';
import { seedDemoIfEmpty } from './demo/seed.js';
import { DeliveryWorker } from './engine/worker.js';
import { createApp } from './app.js';

const config = loadConfig();
const db = openDatabase(config.DB_PATH);
const repo = new RelayRepository(db);
const worker = new DeliveryWorker(repo, config);

seedDemoIfEmpty(repo, worker);

const app = createApp({ config, repo, worker });
const server = app.listen(config.PORT, () => {
  console.log(`RelayGuard engine listening on http://127.0.0.1:${config.PORT}`);
  worker.start();
});

async function shutdown(signal: string): Promise<void> {
  console.log(`Received ${signal}; shutting down gracefully...`);
  await worker.stop();
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
  });
  db.close();
  process.exit(0);
}

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});
