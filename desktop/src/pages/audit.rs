use super::prelude::*;

/// Solo lectura: la cadena de auditoría no se edita ni se borra.
pub struct AuditPage {
    entries: Vec<Value>,
    verdict: Option<Result<(), Vec<String>>>,
    error: Option<String>,
    filter: Entity<InputState>,
    _sub: Subscription,
}

impl AuditPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let filter = input("Filtrar por tool, target, worker u operador", "", window, cx);
        let _sub = cx.subscribe(&filter, |_, _, e: &InputEvent, cx| if matches!(e, InputEvent::Change) { cx.notify() });
        let mut me = Self { entries: vec![], verdict: None, error: None, filter, _sub };
        me.load(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.verdict = None;
        get_all(window, cx, &["/audit?limit=200", "/audit/verify"], |t: &mut Self, r, _, _| match r {
            Ok(v) => {
                t.entries = arr(&v[0]);
                t.verdict = Some(if v[1]["verified"] == true { Ok(()) } else { Err(crate::policy::strs(&v[1]["errors"])) });
                t.error = None;
            }
            Err(e) => t.error = Some(e.message),
        });
        cx.notify();
    }
}

impl Render for AuditPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let q = self.filter.read(cx).value().to_lowercase();
        let rows = self.entries.iter()
            .filter(|e| q.is_empty() || ["tool", "target", "worker", "operator_id"].iter().any(|k| raw(e, k).to_lowercase().contains(&q)))
            .map(|e| vec![
                muted(raw(e, "timestamp").replace('T', " ").chars().take(19).collect::<String>()).into_any_element(),
                div().child(s(e, "tool")).into_any_element(),
                mono(s(e, "target")).into_any_element(),
                muted(s(e, "worker")).into_any_element(),
                muted(s(e, "operator_id")).into_any_element(),
                mono(cut(&raw(e, "hash_chain_prev"), 10)).into_any_element(),
            ]).collect();
        let verdict = match &self.verdict {
            None => pill("verificando…", MUTED),
            Some(Ok(())) => pill("CADENA ÍNTEGRA", OK),
            Some(Err(_)) => pill("CADENA ROTA", BAD),
        };
        let errors = match &self.verdict { Some(Err(e)) => e.clone(), _ => vec![] };
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .child(h_flex().gap_3().child(verdict).child(Input::new(&self.filter).w(px(360.))))
            .children(errors.into_iter().map(|e| div().text_sm().text_color(c(BAD)).child(e)))
            .child(table(&[("Fecha (UTC)", -160.), ("Tool", 1.5), ("Target", 3.), ("Worker", 1.2), ("Operador", 1.2), ("Hash previo", -110.)], rows, "Sin entradas."));
        page("audit", "Auditoría", "Últimas 200 entradas de la cadena de hashes. Solo lectura.",
            Button::new("verify").label("Verificar de nuevo").icon(IconName::RefreshCw).on_click(cx.listener(|t, _, w, cx| t.load(w, cx))), body)
    }
}
