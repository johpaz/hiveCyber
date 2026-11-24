import { View, html } from 'rune-ts';
import { api, getToken } from '../api';
import type { ArtifactRow } from '../types';

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') =>
  Object.assign(document.createElement(tag), { textContent: text, className: cls });

/** Evidencia: artefactos con sha256 verificable. La descarga lleva el Bearer (no hay URL pública). */
export class EvidencePage extends View<ArtifactRow[]> {
  override template() {
    return html`
      <section>
        <h2>Evidencia</h2>
        <p class="muted">Capturas de tráfico y archivos de evidencia. Se guardan con secretos redactados, permisos 0600 y caducan. «Verificar» recalcula el sha256 del archivo en disco.</p>
        <table><thead><tr><th>Nombre</th><th>Tipo</th><th>Tamaño</th><th>sha256</th><th>Caduca</th><th></th></tr></thead><tbody class="rows"></tbody></table>
        <p class="msg muted"></p>
      </section>
    `;
  }

  protected override onRender() {
    const rows = this.element().querySelector('.rows') as HTMLElement;
    const msg = this.element().querySelector('.msg') as HTMLElement;
    if (!this.data.length) {
      rows.replaceChildren(Object.assign(el('td', 'Sin artefactos todavía.', 'muted'), { colSpan: 6 }));
      return;
    }
    rows.replaceChildren(...this.data.map((a) => {
      const tr = el('tr');
      const act = el('td');
      const ver = Object.assign(el('button', 'Verificar'), { type: 'button' });
      ver.onclick = async () => {
        try {
          const r = await api<{ ok: boolean; error?: string }>(`/artifacts/${encodeURIComponent(a.id)}/inspect`);
          msg.textContent = r.ok ? `${a.name}: íntegro` : `${a.name}: ${r.error}`;
          msg.className = r.ok ? 'ok' : 'bad';
        } catch (e) { msg.textContent = (e as Error).message; msg.className = 'bad'; }
      };
      const dl = Object.assign(el('button', 'Descargar'), { type: 'button' });
      dl.onclick = async () => {
        const res = await fetch(`/api/artifacts/${encodeURIComponent(a.id)}`, { headers: { authorization: `Bearer ${getToken() ?? ''}` } });
        if (!res.ok) { msg.textContent = `descarga: ${res.status}`; msg.className = 'bad'; return; }
        const url = URL.createObjectURL(await res.blob());
        const link = Object.assign(document.createElement('a'), { href: url, download: a.name });
        link.click();
        URL.revokeObjectURL(url);
      };
      act.append(ver, dl);
      tr.append(el('td', a.name), el('td', a.mime_type), el('td', `${a.size} B`), el('td', a.sha256.slice(0, 12), 'mono'), el('td', a.status === 'active' ? a.expires_at.slice(0, 10) : 'vencido'), act);
      return tr;
    }));
  }
}
