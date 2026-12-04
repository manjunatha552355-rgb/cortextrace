// Saving generated files (exports, reports, graph images). The browser default is an <a download> link; the desktop
// app installs a saver that goes through the save dialog in the main process (IPC), so nothing is written silently.

export type Saver = (name: string, data: string | Uint8Array, mime: string) => Promise<void>;

let saver: Saver = async (name, data, mime) => {
  const url = URL.createObjectURL(new Blob([data as BlobPart], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
};
export const setSaver = (s: Saver) => { saver = s; };
export const saveFile: Saver = (name, data, mime) => saver(name, data, mime);
export const stamp = () => new Date().toISOString().slice(0, 10);
