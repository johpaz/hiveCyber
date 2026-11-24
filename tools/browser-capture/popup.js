const $ = (id) => document.getElementById(id);
chrome.storage.local.get(['gateway', 'token']).then((v) => { $('gw').value = v.gateway ?? ''; $('tk').value = v.token ?? ''; });
const save = () => chrome.storage.local.set({ gateway: $('gw').value.trim(), token: $('tk').value.trim() });
$('start').onclick = async () => {
  await save();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  await chrome.runtime.sendMessage({ cmd: 'start', tabId: tab.id });
  $('st').textContent = 'capturando la pestaña actual';
};
$('stop').onclick = async () => { await chrome.runtime.sendMessage({ cmd: 'stop' }); $('st').textContent = 'detenido'; };
