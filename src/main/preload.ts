import { contextBridge, ipcRenderer } from 'electron';

import { CHANNELS as LIST } from './channels.ts';

const CHANNELS = new Set<string>(LIST);

// The renderer gets a narrow, allow-listed bridge; no Node or Electron objects cross into the page.
contextBridge.exposeInMainWorld('cortex', {
  invoke: (channel: string, args?: unknown) => {
    if (!CHANNELS.has(channel)) return Promise.reject(new Error(`channel not allowed: ${channel}`));
    return ipcRenderer.invoke(channel, args);
  },
  onStream: (fn: (batch: unknown) => void) => {
    const h = (_e: unknown, b: unknown) => fn(b);
    ipcRenderer.on('stream', h);
    return () => ipcRenderer.removeListener('stream', h);
  },
  /** held / resolved gate approvals pushed by the main process (the answer goes back only through gate.respond) */
  onGate: (fn: (msg: unknown) => void) => {
    const h = (_e: unknown, m: unknown) => fn(m);
    ipcRenderer.on('gate', h);
    return () => ipcRenderer.removeListener('gate', h);
  },
  onToast: (fn: (m: unknown) => void) => {
    const h = (_e: unknown, m: unknown) => fn(m);
    ipcRenderer.on('toast', h);
    return () => ipcRenderer.removeListener('toast', h);
  },
  onNavigate: (fn: (target: unknown) => void) => {
    const h = (_e: unknown, t: unknown) => fn(t);
    ipcRenderer.on('navigate', h);
    return () => ipcRenderer.removeListener('navigate', h);
  },
});
