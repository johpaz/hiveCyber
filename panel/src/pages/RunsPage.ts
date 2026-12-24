import { View, html } from 'rune-ts';
import { api, streamEvents } from '../api';
import type { Run, RunsData, TaskRow } from '../types';

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') =>
  Object.assign(document.createElement(tag), { textContent: text, className: cls });

/**
 * Runs: lanzar, cancelar, reanudar y ver las tareas delegadas. Se refresca con el
 * flujo SSE (/api/events) en vez de sondear. Todo el texto entra por textContent.
 */
export class RunsPage extends View<RunsData> {
  private stop: (() => void) | null = null;
  private timer = 0;

  override template() {
    const d = this.data;
    return html`
      <section>
        <h2>Runs</h2>
        <form class="launch">
          <label>Agente
            <select class="agent">${d.agents.filter((a) => a.enabled).map((a) => html`<option value="${a.id}" ${a.role === 'coordinator' ? 'selected' : ''}>${a.name} (${a.role})</option>`)}</select>
          </label>
          <textarea class="prompt" rows="2" placeholder="Objetivo del run (dentro del alcance activo)"></textarea>
          <button class="primary" type="submit">Lanzar run</button>
          <span class="note muted"></span>
        </form>
        <table><thead><tr><th>Run</th><th>Agente</th><th>Tipo</th><th>Estado</th><th>Uso</th><th></th></tr></thead><tbody class="runs"></tbody></table>
        <h3>Tareas delegadas</h3>
        <table><thead><tr><th>Tarea</th><th>Worker</th><th>Estado</th><th>Descripción</th><th></th></tr></thead><tbody class="tasks"></tbody></table>
      </section>
    `;
  }

  protected override onRender() {
    const root = this.element();
    this.paint(this.data.runs, this.data.tasks);
    (root.querySelector('.launch') as HTMLFormElement).onsubmit = (e) => {
      e.preventDefault();
      void this.launch();
    };
    this.stop = streamEvents((ev) => {
      if (ev.type === 'run' || ev.type === 'task') this.schedule();
    });
  }

  dispose() {
    this.stop?.();
    this.stop = null;
    clearTimeout(this.timer);
  }

  private note(t: string, bad = false) {
    const n = this.element().querySelector('.note') as HTMLElement;
    n.textContent = t;
    n.className = `note ${bad ? 'bad' : 'muted'}`;
  }

  private async launch() {
    const root = this.element();
    const prompt = (root.querySelector('.prompt') as HTMLTextAreaElement).value.trim();
    const agent_id = (root.querySelector('.agent') as HTMLSelectElement).value;
    if (!prompt) return;
    try {
      const r = await api<{ thread_id: string }>('/runs', { method: 'POST', body: JSON.stringify({ prompt, agent_id }) });
      (root.querySelector('.prompt') as HTMLTextAreaElement).value = '';
      this.note(`Run lanzado (thread ${r.thread_id.slice(0, 8)})`);
      this.schedule();
    } catch (e) {
      this.note((e as Error).message, true);
    }
  }

  private schedule() {
    clearTimeout(this.timer);
    this.timer = window.setTimeout(() => void this.reload(), 300);
  }

  private async reload() {
    try {
      const [runs, tasks] = await Promise.all([api<Run[]>('/runs'), api<TaskRow[]>('/tasks')]);
      this.paint(runs, tasks);
    } catch { /* se reintenta con el siguiente evento */ }
  }

  private paint(runs: Run[], tasks: TaskRow[]) {
    const root = this.element();
    const rb = root.querySelector('.runs') as HTMLElement;
    rb.replaceChildren(...runs.map((r) => this.runRow(r)));
    if (!runs.length) rb.replaceChildren(Object.assign(el('td', 'Sin runs todavía.', 'muted'), { colSpan: 6 }));
    const tb = root.querySelector('.tasks') as HTMLElement;
    tb.replaceChildren(...tasks.map((t) => {
      const tr = el('tr');
      const st = el('span', t.status, `pill ${t.status === 'completed' ? 'ok' : t.status === 'running' ? '' : 'bad'}`);
      const c3 = el('td'); c3.append(st);
      tr.append(el('td', t.id.slice(0, 8), 'mono'), el('td', t.worker_id), c3, el('td', t.description ?? ''), this.taskActions(t));
      return tr;
    }));
  }

  /** Una tarea interrumpida pudo tocar el objetivo: no se repite sin que el operador lo decida. */
  private taskActions(t: TaskRow) {
    const td = el('td');
    if (t.status !== 'interrupted') return td;
    const action = (label: string, path: string, question: string) => {
      const b = Object.assign(el('button', label), { type: 'button' });
      b.onclick = async () => {
        if (!confirm(question)) return;
        b.disabled = true;
        try { await api(`/tasks/${encodeURIComponent(t.id)}/${path}`, { method: 'POST' }); } catch (e) { this.note((e as Error).message, true); }
        this.schedule();
      };
      return b;
    };
    td.append(
      action('Relanzar', 'retry', 'La tarea se interrumpió a medias y pudo enviar peticiones al objetivo. ¿Repetirla desde el principio?'),
      action('Descartar', 'discard', '¿Darla por fallida y avisar al coordinador?'),
    );
    return td;
  }

  private runRow(r: Run) {
    const tr = el('tr');
    const pill = el('span', r.status, `pill ${r.status === 'completed' ? 'ok' : r.status === 'running' ? '' : 'bad'}`);
    const c4 = el('td'); c4.append(pill);
    const act = el('td');
    if (r.status === 'interrupted' || r.status === 'failed') {
      const a = el('a', 'Reanudar');
      a.href = `#/chat?agent=${encodeURIComponent(r.agent_id)}&thread=${encodeURIComponent(r.thread_id)}&resume=1`;
      act.append(a);
    }
    if (r.status === 'running' || r.status === 'pending') {
      const b = Object.assign(el('button', 'Cancelar'), { type: 'button' });
      b.onclick = async () => {
        b.disabled = true;
        try { await api(`/runs/${encodeURIComponent(r.id)}/cancel`, { method: 'POST' }); } catch (e) { this.note((e as Error).message, true); }
        this.schedule();
      };
      act.append(b);
    }
    tr.append(el('td', r.id.slice(0, 8), 'mono'), el('td', r.agent_id), el('td', r.kind), c4, el('td', `${r.iterations_used} it · ${r.turns_used} turnos`), act);
    return tr;
  }
}
