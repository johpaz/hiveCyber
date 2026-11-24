const KEY = 'hc_token';

export const getToken = () => sessionStorage.getItem(KEY);
export const setToken = (t: string) => sessionStorage.setItem(KEY, t.trim());
export const clearToken = () => sessionStorage.removeItem(KEY);

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch('/api' + path, {
    ...init,
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${getToken() ?? ''}`,
      ...(init.headers ?? {}),
    },
  });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event('hc:unauth'));
    throw new ApiError(401, 'token inválido');
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, body?.error ?? res.statusText);
  return body as T;
}

/** Opens the chat WebSocket using a one-shot ticket (browsers can't set WS headers). */
export async function openChat(agent: string, thread?: string, rehydrate = false): Promise<WebSocket> {
  const { ticket } = await api<{ ticket: string }>('/ws-ticket', { method: 'POST' });
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const q = new URLSearchParams({ ticket, ...(thread ? { thread } : {}), ...(rehydrate ? { rehydrate: 'true' } : {}) });
  return new WebSocket(`${proto}://${location.host}/api/chat/${encodeURIComponent(agent)}?${q}`);
}

/**
 * Flujo SSE de /api/events (solo metadatos: runs, tools, aprobaciones). EventSource no
 * admite cabeceras, así que se lee con fetch + ReadableStream. Devuelve la función de cierre.
 */
export function streamEvents(onEvent: (e: Record<string, unknown>) => void): () => void {
  const ctl = new AbortController();
  void (async () => {
    while (!ctl.signal.aborted) {
      try {
        const res = await fetch('/api/events', { headers: { authorization: `Bearer ${getToken() ?? ''}` }, signal: ctl.signal });
        if (!res.ok || !res.body) throw new Error(String(res.status));
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let i: number;
          while ((i = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const data = block.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('');
            if (data) {
              try { onEvent(JSON.parse(data)); } catch { /* evento mal formado: se ignora */ }
            }
          }
        }
      } catch {
        if (ctl.signal.aborted) return;
      }
      await new Promise((r) => setTimeout(r, 2000)); // reconecta
    }
  })();
  return () => ctl.abort();
}
