// Sends actions to the native messaging host (cortextrace native-host) and replies to the content script with allow or block.
const HOST = 'com.cortextrace.host';
async function report(msg) {
  return new Promise((resolve) => chrome.runtime.sendNativeMessage(HOST, msg, (r) => resolve(chrome.runtime.lastError || !r ? { allow: false, reason: 'CorteXtrace is not reachable' } : r)));
}
chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId === 0) void report({ url_host: new URL(d.url).hostname, action: 'navigate', field_types: [], browser: 'chrome', automated: d.transitionType === 'auto_toplevel' || d.transitionQualifiers.includes('from_address_bar') === false });
});
chrome.runtime.onMessage.addListener((m, _s, reply) => { report(m).then(reply); return true; });
