import type { Server } from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdirSync, chmodSync, rmSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';
import { platformDataDir } from './core/paths.ts';
import { Engine, socketPath, writeSecretFile, type EngineOptions } from './core/engine.ts';
import { createApiServer, listen, listenPath } from './api/server.ts';
import { connect } from 'node:net';

// Matches Electron's userData location for productName "Cortextrace", so the desktop app and headless engine share data.
export function defaultDataDir() {
  return process.env.CORTEXTRACE_HOME || platformDataDir();
}

/** True when another Cortextrace process is serving this socket / pipe (desktop app or another headless engine). */
export function socketAlive(path: string): Promise<boolean> {
  return new Promise((resolve) => {
    const c = connect(path);
    const done = (v: boolean) => { c.destroy(); resolve(v); };
    c.once('connect', () => done(true));
    c.once('error', () => done(false));
    c.setTimeout(1000, () => done(false));
  });
}

export interface Runtime {
  engine: Engine;
  api: Server | null;
  socket: Server | null;
  otlp: Server | null;
  errors: string[];
  /** `onStep` reports shutdown progress (diagnostics); each listener gets at most 5 s to close */
  stop(onStep?: (step: string) => void): Promise<void>;
}

export async function startRuntime(opts: EngineOptions): Promise<Runtime> {
  // A second engine on the same data dir would rotate the live engine's tokens and steal its socket.
  if (await socketAlive(socketPath(opts.dataDir))) throw new Error(`Cortextrace is already running for ${opts.dataDir} (desktop app or another engine)`);
  const engine = new Engine(opts);
  const errors: string[] = [];
  engine.start();

  const cfg = engine.cfg();
  let api: Server | null = null;
  engine.interfaces.tcp = { enabled: cfg.api.tcp_enabled, listening: false, port: cfg.api.port };
  if (cfg.api.tcp_enabled) {
    api = createApiServer(engine, { port: cfg.api.port, via: 'tcp' });
    try {
      await listen(api, cfg.api.port);
      engine.interfaces.tcp.listening = true;
    } catch (e) {
      // Port conflicts degrade functionality (no hooks/API) but must not stop local monitoring.
      errors.push(`API port ${cfg.api.port} unavailable: ${(e as Error).message}`);
      engine.log.error('api', errors.at(-1)!);
      api = null;
    }
  }

  // User-only socket: the only place the CLI control path is served, and only by a headless engine.
  const removeControlToken = () => { try { rmSync(engine.controlTokenFile, { force: true }); } catch { /* best effort */ } };
  let socket: Server | null = null;
  const path = socketPath(engine.dataDir);
  engine.interfaces.socket = { enabled: cfg.api.socket_enabled, listening: false, path };
  if (cfg.api.socket_enabled) {
    const controlToken = opts.headless ? randomBytes(32).toString('hex') : null;
    socket = createApiServer(engine, { via: 'socket', controlToken });
    try {
      if (process.platform !== 'win32') {
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
        try { chmodSync(dirname(path), 0o700); } catch { /* best effort */ }
        if (existsSync(path)) rmSync(path, { force: true }); // stale socket from a crash
      }
      await listenPath(socket, path);
      if (process.platform !== 'win32') { try { chmodSync(path, 0o600); } catch { /* best effort */ } }
      engine.interfaces.socket.listening = true;
      if (controlToken) {
        writeSecretFile(engine.controlTokenFile, controlToken);
        // Deleted on stop, on any process exit (crash, kill from a parent, process.exit), and on the next start.
        process.once('exit', removeControlToken);
        engine.interfaces.control_cli = true;
      }
    } catch (e) {
      errors.push(`local socket ${path} unavailable: ${(e as Error).message}`);
      engine.log.warn('api', errors.at(-1)!);
      socket = null;
    }
  }

  // Egress proxy (item 15): loopback only; used by agents launched through `cortextrace run`.
  let proxy: Server | null = null;
  if (cfg.features.egress) {
    proxy = engine.proxy.server;
    try {
      await listen(proxy, cfg.egress.port);
    } catch (e) {
      errors.push(`egress proxy port ${cfg.egress.port} unavailable: ${(e as Error).message}`);
      engine.log.warn('egress', errors.at(-1)!);
      proxy = null;
    }
  }

  let otlp: Server | null = null;
  if (cfg.monitoring.otlp.enabled) {
    otlp = createApiServer(engine, { port: cfg.monitoring.otlp.port, otlpOpen: true });
    try {
      await listen(otlp, cfg.monitoring.otlp.port);
    } catch (e) {
      errors.push(`OTLP port ${cfg.monitoring.otlp.port} unavailable (another collector running?): ${(e as Error).message}`);
      engine.log.warn('otlp', errors.at(-1)!);
      otlp = null;
    }
  }

  return {
    engine, api, socket, otlp, errors,
    async stop(onStep: (step: string) => void = () => {}) {
      // A listener whose close() waits on a connection closeAllConnections() does not track (an upgraded CONNECT tunnel,
      // a held long-poll) must not keep the app from quitting: each gets at most 5 s, and overruns are logged.
      // The timer is cleared when the close wins, so a clean close is never also logged as timed out.
      const closeOne = (name: string, s: Server | null) => s && new Promise<void>((done) => {
        const timer = setTimeout(() => { onStep(`${name} close timed out`); engine.log.warn('runtime', `${name} listener did not close within 5 s`); done(); }, 5000);
        timer.unref();
        s.closeAllConnections();
        s.close(() => { clearTimeout(timer); onStep(`${name} closed`); done(); });
      });
      await Promise.all([closeOne('api', api), closeOne('socket', socket), closeOne('otlp', otlp), closeOne('proxy', proxy)]);
      removeControlToken();
      process.off('exit', removeControlToken);
      await engine.stop(onStep);
      onStep('engine stopped');
    },
  };
}
