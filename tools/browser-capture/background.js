// Captura mínima: método, URL y estado. NO lee cabeceras de credenciales ni cuerpos
// (MV3 no los expone sin permisos extra); el gateway filtra por alcance y redacta.
let capturing = false;
let tabId = null;
let queue = [];

chrome.runtime.onMessage.addListener((msg, _s, reply) => {
  if (msg.cmd === 'start') { capturing = true; tabId = msg.tabId; queue = []; reply({ ok: true }); }
  else if (msg.cmd === 'stop') { capturing = false; flush().then(() => reply({ ok: true })); return true; }
  else if (msg.cmd === 'state') { reply({ capturing, queued: queue.length }); }
});

chrome.webRequest.onCompleted.addListener((d) => {
  if (!capturing || d.tabId !== tabId) return;
  queue.push({ method: d.method, url: d.url, status: d.statusCode });
  if (queue.length >= 50) void flush();
}, { urls: ['<all_urls>'] });

async function flush() {
  if (!queue.length) return;
  const { gateway, token } = await chrome.storage.local.get(['gateway', 'token']);
  if (!gateway || !token) return;
  const entries = queue.splice(0, 50);
  try {
    await fetch(`${gateway.replace(/\/$/, '')}/api/traffic/ingest`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ entries }),
    });
  } catch { /* gateway caído: se descarta el lote, no se reintenta con datos viejos */ }
}
setInterval(() => { if (capturing) void flush(); }, 5000);
