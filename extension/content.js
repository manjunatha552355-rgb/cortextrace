// Only field TYPES are read (password, email, cc-number ...), never values or page text.
const automated = navigator.webdriver === true;
document.addEventListener('submit', (e) => {
  const types = [...e.target.querySelectorAll('input')].map((i) => (i.autocomplete && i.autocomplete !== 'on' ? i.autocomplete : i.type)).slice(0, 64);
  chrome.runtime.sendMessage({ url_host: location.hostname, action: 'submit_form', field_types: types, browser: 'chrome', automated }, (r) => { if (r && r.allow === false) alert('Blocked by CorteXtrace: ' + (r.reason || 'automation on a sensitive site')); });
  if (automated) e.preventDefault(); // held until the engine answers; a human resubmits
}, true);
