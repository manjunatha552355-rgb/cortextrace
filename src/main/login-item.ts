import type { App } from 'electron';

const ARGS = ['--hidden'];

/**
 * Makes the OS login item match the setting. Windows compares the whole command line, so the args must be passed when
 * reading too: without them the item always reads as off and could never be removed. A development run is skipped: it
 * would register the bare electron.exe, which then starts (and locks node_modules) at every login.
 */
export function applyLoginItem(app: Pick<App, 'isPackaged' | 'getLoginItemSettings' | 'setLoginItemSettings'>, want: boolean, platform = process.platform) {
  if (!app.isPackaged || platform === 'linux') return; // Linux autostart is handled by the .desktop file documented in docs/INSTALL.md
  if (app.getLoginItemSettings({ args: ARGS }).openAtLogin !== want) app.setLoginItemSettings({ openAtLogin: want, args: ARGS });
}
