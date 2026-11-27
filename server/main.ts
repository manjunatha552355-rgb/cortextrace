// Fleet server entry point: node server/main.ts [config.yaml]
// Needs CORTEXTRACE_SERVER_KEK (base64, 32 bytes) and storage.postgres_url (or storage.pglite_dir for evaluation only).
import { loadServerConfig } from './config.ts';
import { Db, pgDriver, pgliteDriver } from './db.ts';
import { createFleetServer } from './server.ts';

const cfg = loadServerConfig(process.argv[2] ?? null);
const kekB64 = process.env[cfg.kek_env];
if (!kekB64) throw new Error(`set ${cfg.kek_env} to a base64 32-byte key-encryption key (e.g. openssl rand -base64 32)`);
const kek = Buffer.from(kekB64, 'base64');
let driver;
if (cfg.storage.postgres_url) driver = await pgDriver(cfg.storage.postgres_url);
else if (cfg.storage.pglite_dir) {
  const { PGlite } = await import('@electric-sql/pglite');
  driver = pgliteDriver(new PGlite(cfg.storage.pglite_dir, { parsers: { 20: Number } } as never) as never);
} else throw new Error('configure storage.postgres_url (production) or storage.pglite_dir (evaluation only)');
const db = new Db(driver);
await db.migrate();
const srv = await createFleetServer({ config: cfg, db, kek });
const boot = await srv.bootstrap();
if (boot.api_key) console.log(`first start: tenant ${boot.tenant_id}. Bootstrap admin API key (valid 24 hours, shown once): ${boot.api_key}`);
const l = await srv.listen();
console.log(`fleet server listening on ${cfg.listen.host}:${l.port} (TLS 1.3, mutual TLS for devices)`);
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, async () => { await l.close(); await srv.stop(); process.exit(0); });
