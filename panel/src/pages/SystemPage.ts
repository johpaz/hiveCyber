import { View, html } from 'rune-ts';
import { api } from '../api';
import type { DoctorResp } from '../types';

export interface SystemData {
  doctor: DoctorResp;
  skills: { name: string; category: string; version: string; description: string }[];
  mcp: { name?: string; id?: string; transport?: string; status?: string; enabled?: boolean }[];
}

/** Doctor + skills + MCP, all read-only. */
export class SystemPage extends View<SystemData> {
  override template() {
    const d = this.data.doctor;
    return html`
      <section>
        <h2>Entorno</h2>
        <p>${d.platform} · sandbox del worker:
          <span class="pill ${d.sandbox_available ? 'ok' : 'bad'}">${d.sandbox_available ? 'disponible' : d.allow_unsandboxed ? 'NO (sin confinar, forzado)' : 'no disponible (fail-closed)'}</span>
          · Obscura (navegador MCP): ${d.obscura_mcp ? 'OK' + (d.obscura_path ? ' · ' + d.obscura_path : '') + ' — regístralo con: obscura mcp' : 'ausente'}</p>
        <div class="checks">${d.tools.map((t) => html`<span class="${t.ok ? 'ok' : 'bad'}">${t.ok ? '●' : '○'} ${t.name} <span class="muted">(${t.binary})</span></span>`)}</div>
        <h2>Skills (${this.data.skills.length})</h2>
        <table><thead><tr><th>Skill</th><th>Categoría</th><th>Versión</th><th>Descripción</th></tr></thead>
        <tbody>${this.data.skills.map((s) => html`<tr><td>${s.name}</td><td>${s.category}</td><td>${s.version}</td><td>${s.description}</td><td><button type="button" class="rm-skill" data-name="${s.name}">Quitar</button></td></tr>`)}</tbody></table>
        <form class="add-skill"><input class="skill-path" placeholder="Ruta absoluta de la skill (carpeta con SKILL.md)" size="50"><button class="primary" type="submit">Añadir skill</button></form>
        <h2>Servidores MCP (${this.data.mcp.length})</h2>
        ${this.data.mcp.length ? html`<ul>${this.data.mcp.map((m) => html`<li>${m.name ?? m.id} · ${m.transport ?? ''} · <span class="pill ${m.enabled ? 'ok' : ''}">${m.enabled ? 'activo' : 'desactivado'}</span>
          <button type="button" class="tog-mcp" data-name="${m.name ?? m.id}" data-on="${m.enabled ? '1' : '0'}">${m.enabled ? 'Desactivar' : 'Activar'}</button>
          <button type="button" class="rm-mcp" data-name="${m.name ?? m.id}">Quitar</button></li>`)}</ul>` : html`<p class="muted">Ninguno registrado. Las credenciales de MCP nunca se muestran.</p>`}
        <form class="add-mcp">
          <input class="mcp-name" placeholder="nombre" size="14">
          <select class="mcp-transport"><option>sse</option><option>http</option><option>ws</option><option>stdio</option></select>
          <input class="mcp-target" placeholder="URL (o comando si es stdio)" size="40">
          <button class="primary" type="submit">Registrar (nace desactivado)</button>
        </form>
        <p class="sys-msg muted">Las skills y los MCP se aplican desde el siguiente turno de los agentes. Activar un MCP stdio exige arrancar el gateway con --allow-cli-exec.</p>
      </section>
    `;
  }

  protected override onRender() {
    const root = this.element();
    const msg = root.querySelector('.sys-msg') as HTMLElement;
    const run = async (fn: () => Promise<unknown>) => {
      try {
        await fn();
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      } catch (e) {
        msg.textContent = (e as Error).message;
        msg.className = 'sys-msg bad';
      }
    };
    root.querySelectorAll<HTMLButtonElement>('.rm-skill').forEach((b) => (b.onclick = () => void run(() => api(`/skills/${encodeURIComponent(b.dataset.name ?? '')}`, { method: 'DELETE' }))));
    root.querySelectorAll<HTMLButtonElement>('.rm-mcp').forEach((b) => (b.onclick = () => void run(() => api(`/mcp/${encodeURIComponent(b.dataset.name ?? '')}`, { method: 'DELETE' }))));
    root.querySelectorAll<HTMLButtonElement>('.tog-mcp').forEach((b) => (b.onclick = () => void run(() => api(`/mcp/${encodeURIComponent(b.dataset.name ?? '')}/${b.dataset.on === '1' ? 'disable' : 'enable'}`, { method: 'POST' }))));
    (root.querySelector('.add-skill') as HTMLFormElement).onsubmit = (e) => {
      e.preventDefault();
      const path = (root.querySelector('.skill-path') as HTMLInputElement).value.trim();
      if (path) void run(() => api('/skills', { method: 'POST', body: JSON.stringify({ path }) }));
    };
    (root.querySelector('.add-mcp') as HTMLFormElement).onsubmit = (e) => {
      e.preventDefault();
      const name = (root.querySelector('.mcp-name') as HTMLInputElement).value.trim();
      const transport = (root.querySelector('.mcp-transport') as HTMLSelectElement).value;
      const target = (root.querySelector('.mcp-target') as HTMLInputElement).value.trim();
      if (!name || !target) return;
      const body = transport === 'stdio' ? { name, transport, command: target } : { name, transport, url: target };
      void run(() => api('/mcp', { method: 'POST', body: JSON.stringify(body) }));
    };
  }
}
