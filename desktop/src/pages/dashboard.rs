use super::prelude::*;
use crate::shell::{Nav, Page};

pub struct DashboardPage {
    data: Value,
    error: Option<String>,
}
impl EventEmitter<Nav> for DashboardPage {}

impl DashboardPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut me = Self { data: Value::Null, error: None };
        me.load(window, cx);
        me
    }

    pub fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, "/dashboard/summary", None, |t: &mut Self, r, _, _| match r {
            Ok(v) => (t.data, t.error) = (v, None),
            Err(e) => t.error = Some(e.message),
        });
    }

    fn tile(&self, id: &'static str, label: &str, value: String, sub: String, color: u32, to: Page, cx: &mut Context<Self>) -> impl IntoElement {
        card()
            .id(id)
            .w(px(300.))
            .flex_grow(1.)
            .gap_1()
            .cursor_pointer()
            .border_color(ca(color, 0.35))
            .hover(|d| d.border_color(ca(color, 0.8)))
            .child(heading(label).pt_0())
            .child(div().text_2xl().font_weight(FontWeight::BOLD).text_color(c(color)).child(value))
            .child(muted(sub))
            .on_click(cx.listener(move |_, _, _, cx| cx.emit(Nav::Go(to))))
    }
}

impl Render for DashboardPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let d = &self.data;
        let n = |a: &str, b: &str| d[a][b].as_u64().unwrap_or(0);
        let ok = d["audit"]["verified"] == true;
        let scope = d["scope"]["has_policy"] == true;
        let body = if d.is_null() {
            v_flex().child(muted(self.error.clone().unwrap_or_else(|| "Cargando…".into())))
        } else {
            v_flex().gap_4().child(
                h_flex()
                    .flex_wrap()
                    .gap_4()
                    .child(self.tile("t-scope", "Alcance", if scope { s(&d["scope"], "program") } else { "Sin política".into() },
                        if scope { count(n("scope", "targets"), "regla activa", "reglas activas") } else { "Define y activa una para operar".into() },
                        if scope { OK } else { WARN }, Page::Policy, cx))
                    .child(self.tile("t-run", "Runs en curso", n("runs", "running").to_string(), format!("{} completados", n("runs", "completed")), ACC, Page::Runs, cx))
                    .child(self.tile("t-int", "Requieren atención", (n("runs", "interrupted") + n("runs", "failed")).to_string(),
                        format!("{} interrumpidos · {} fallidos", n("runs", "interrupted"), n("runs", "failed")),
                        if n("runs", "interrupted") + n("runs", "failed") > 0 { WARN } else { MUTED }, Page::Runs, cx))
                    .child(self.tile("t-ag", "Agentes activos", format!("{}/{}", n("agents", "enabled"), n("agents", "total")), "Coordinador y workers".into(), ACC2, Page::Agents, cx))
                    .child(self.tile("t-aud", "Auditoría", if ok { "Íntegra".into() } else { "ROTA".into() },
                        if ok { count(n("audit", "entries"), "entrada encadenada", "entradas encadenadas") } else { count(n("audit", "errors"), "error en la cadena", "errores en la cadena") },
                        if ok { OK } else { BAD }, Page::Audit, cx)),
            )
        };
        let reload = Button::new("reload").icon(IconName::RefreshCw).ghost().tooltip("Actualizar").on_click(cx.listener(|t, _, w, cx| t.load(w, cx)));
        page("dashboard", "Resumen", "Estado del gateway y de los agentes.", reload, body)
    }
}
