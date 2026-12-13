// Preload of the console visual-regression windows (item 52): fixes the page clock before any page script runs, so every relative time
// and date on screen is the same on every run. The fixed instant arrives as --ct-fixed-now=<ms>.
const { webFrame } = require('electron');
const arg = process.argv.find((a) => a.startsWith('--ct-fixed-now='));
if (arg) webFrame.executeJavaScript(`(() => { const FIXED = ${Number(arg.slice('--ct-fixed-now='.length))}; const D = Date; window.Date = class extends D { constructor(...a) { if (a.length) super(...a); else super(FIXED); } static now() { return FIXED; } }; })();`);
