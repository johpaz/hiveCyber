import { View, html } from 'rune-ts';
import { api } from '../api';
import type { Finding } from '../types';

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') =>
  Object.assign(document.createElement(tag), { textContent: text, className: cls });

const REVIEW_TO = ['ready', 'rejected', 'duplicate', 'needs_human_review', 'submitted', 'accepted'];

/** Hallazgos: revisión humana y borrador de reporte local (nunca se envía desde aquí). */
export class FindingsPage extends View<Finding[]> {
  override template() {
    return html`
      <section>
        <h2>Hallazgos</h2>
        <p class="muted">Un agente solo crea borradores. Pasar a <b>ready/submitted/accepted</b> es decisión tuya y exige pasos de reproducción. El reporte es un borrador local: lo envías tú.</p>
        <table><thead><tr><th>Estado</th><th>Sev.</th><th>Vulnerabilidad</th><th>Host · endpoint</th><th></th></tr></thead><tbody class="rows"></tbody></table>
        <div class="detail"></div>
      </section>
    `;
  }

  protected override onRender() {
    const rows = this.element().querySelector('.rows') as HTMLElement;
    if (!this.data.length) {
      rows.replaceChildren(Object.assign(el('td', 'Sin hallazgos todavía.', 'muted'), { colSpan: 5 }));
      return;
    }
    rows.replaceChildren(...this.data.map((f) => {
      const tr = el('tr');
      const st = el('td'); st.append(el('span', f.status, `pill ${f.status === 'ready' || f.status === 'accepted' ? 'ok' : f.status === 'rejected' ? 'bad' : ''}`));
      const act = el('td');
      const open = Object.assign(el('button', 'Revisar'), { type: 'button' });
      open.onclick = () => this.open(f);
      act.append(open);
      tr.append(st, el('td', f.severity ?? '-'), el('td', f.title || f.vulnerability), el('td', `${f.host} ${f.endpoint}`, 'mono'), act);
      return tr;
    }));
  }

  private open(f: Finding) {
    const box = this.element().querySelector('.detail') as HTMLElement;
    const msg = el('p', '', 'muted');
    const note = Object.assign(el('input'), { placeholder: 'Nota de revisión (opcional)' });
    const sel = el('select');
    REVIEW_TO.forEach((s) => sel.append(Object.assign(el('option', s), { value: s })));
    const go = Object.assign(el('button', 'Aplicar', 'primary'), { type: 'button' });
    const rep = Object.assign(el('button', 'Ver borrador de reporte'), { type: 'button' });
    const pre = el('pre');
    go.onclick = async () => {
      try {
        await api(`/findings/${encodeURIComponent(f.id)}/review`, { method: 'POST', body: JSON.stringify({ status: sel.value, note: note.value || null }) });
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      } catch (e) { msg.textContent = (e as Error).message; msg.className = 'bad'; }
    };
    rep.onclick = async () => {
      try {
        pre.textContent = (await api<{ markdown: string }>(`/findings/${encodeURIComponent(f.id)}/report`)).markdown;
      } catch (e) { msg.textContent = (e as Error).message; msg.className = 'bad'; }
    };
    box.replaceChildren(el('h3', f.title || f.vulnerability), el('p', `${f.host}${f.endpoint} · estado actual: ${f.status}`, 'mono'), sel, note, go, rep, msg, pre);
  }
}
