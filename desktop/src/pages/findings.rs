use super::prelude::*;

const REVIEW: [(&str, &str); 6] = [
    ("ready", "Listo para enviar"), ("needs_human_review", "Requiere revisión"), ("duplicate", "Duplicado"),
    ("rejected", "Rechazado"), ("submitted", "Enviado"), ("accepted", "Aceptado"),
];

pub struct FindingsPage {
    items: Vec<Value>,
    loaded: bool,
    error: Option<String>,
    open: Option<Value>,
    to: Entity<SelectState<Vec<Opt>>>,
    note: Entity<InputState>,
    report: Option<(String, Entity<TextareaState>)>,
}

impl FindingsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let opts: Vec<Opt> = REVIEW.iter().map(|(v, l)| Opt::new(*l, *v)).collect();
        let mut me = Self {
            items: vec![],
            loaded: false,
            error: None,
            open: None,
            to: cx.new(|cx| SelectState::new(opts, None, window, cx)),
            note: input("Nota de revisión (opcional)", "", window, cx),
            report: None,
        };
        me.load(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, "/findings", None, |t: &mut Self, r, _, _| {
            t.loaded = true;
            match r {
                Ok(v) => (t.items, t.error) = (arr(&v), None),
                Err(e) => t.error = Some(e.message),
            }
        });
    }

    fn select(&mut self, f: Value, window: &mut Window, cx: &mut Context<Self>) {
        self.open = Some(f);
        self.report = None;
        self.note.update(cx, |n, cx| n.set_value("", window, cx));
        self.to.update(cx, |s, cx| s.set_selected_index(None, window, cx)); // decidir siempre a mano
        cx.notify();
    }

    fn review(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.open.as_ref().map(|f| raw(f, "id")) else { return };
        let Some(to) = self.to.read(cx).selected_value().cloned() else {
            return toast_err("Elige el nuevo estado", window, cx);
        };
        let note = self.note.read(cx).value().to_string();
        let body = json!({ "status": to, "note": if note.trim().is_empty() { Value::Null } else { json!(note) } });
        call(window, cx, Method::POST, format!("/findings/{}/review", enc(&id)), Some(body), |t: &mut Self, r, window, cx| match r {
            Ok(f) => {
                toast_ok("Revisión guardada y auditada", window, cx);
                t.select(f, window, cx);
                t.load(window, cx);
            }
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn load_report(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.open.as_ref().map(|f| raw(f, "id")) else { return };
        call(window, cx, Method::GET, format!("/findings/{}/report", enc(&id)), None, move |t: &mut Self, r, window, cx| match r {
            Ok(v) if t.open.as_ref().map(|f| raw(f, "id")) == Some(id) => {
                let md = raw(&v, "markdown");
                // Texto plano a propósito: el contenido viene de objetivos y agentes no confiables.
                let ed = textarea("", &md, 10, window, cx);
                t.report = Some((md, ed));
            }
            Ok(_) => {}
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn detail(&self, f: &Value, cx: &mut Context<Self>) -> impl IntoElement {
        let repro = raw(f, "reproduction");
        let title = if raw(f, "title").is_empty() { s(f, "vulnerability") } else { raw(f, "title") };
        card()
            .child(
                h_flex().gap_3().child(div().flex_1().min_w_0().text_lg().font_weight(FontWeight::BOLD).child(title)).child(status_pill(&raw(f, "status")))
                    .child(Button::new("close").icon(IconName::Close).ghost().small().on_click(cx.listener(|t, _, _, cx| { t.open = None; t.report = None; cx.notify(); }))),
            )
            .child(mono(format!("{}{}", raw(f, "host"), raw(f, "endpoint"))))
            .child(muted(format!("Severidad: {} · CVSS: {} · Creado por: {} · Evidencias: {}", s(f, "severity"), s(f, "cvss"), s(f, "created_by"), arr(&f["evidence"]).len())))
            .when(!raw(f, "review_note").is_empty(), |d| d.child(muted(format!("Última nota: {}", raw(f, "review_note")))))
            .child(heading("Pasos de reproducción"))
            .child(if repro.is_empty() { div().text_sm().text_color(c(WARN)).child("Faltan. Son obligatorios para marcarlo como listo, enviado o aceptado.") } else { div().text_sm().child(repro) })
            .child(
                h_flex().gap_3().items_end()
                    .child(field("Nuevo estado", Select::new(&self.to).placeholder("Elegir…")).w(px(220.)))
                    .child(field("Nota", Input::new(&self.note)).flex_1())
                    .child(Button::new("apply").label("Aplicar").primary().on_click(cx.listener(|t, _, w, cx| t.review(w, cx))))
                    .child(Button::new("report").label("Ver borrador de reporte").on_click(cx.listener(|t, _, w, cx| t.load_report(w, cx)))),
            )
            .when_some(self.report.as_ref(), |d, (md, ed)| {
                let md = md.clone();
                d.child(
                    h_flex().child(heading("Borrador local (Markdown)").flex_1()).child(
                        Button::new("copy").label("Copiar").icon(IconName::Copy).small().on_click(move |_, w, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(md.clone()));
                            toast_ok("Reporte copiado", w, cx);
                        }),
                    ),
                )
                .child(Textarea::new(ed).readonly(true))
            })
    }
}

impl Render for FindingsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let rows = self.items.iter().enumerate().map(|(i, f)| {
            let item = f.clone();
            vec![
                h_flex().child(status_pill(&raw(f, "status"))).into_any_element(),
                div().child(s(f, "severity")).into_any_element(),
                div().child(if raw(f, "title").is_empty() { s(f, "vulnerability") } else { raw(f, "title") }).into_any_element(),
                mono(format!("{}{}", raw(f, "host"), raw(f, "endpoint"))).into_any_element(),
                Button::new(("rev", i)).label("Revisar").small().on_click(cx.listener(move |t, _, w, cx| t.select(item.clone(), w, cx))).into_any_element(),
            ]
        }).collect();
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .when_some(self.open.clone(), |d, f| d.child(self.detail(&f, cx)))
            .child(table(&[("Estado", -150.), ("Sev.", -80.), ("Vulnerabilidad", 3.), ("Host · endpoint", 3.), ("", -90.)], rows,
                if self.loaded { "Sin hallazgos todavía." } else { "Cargando…" }));
        page("findings", "Hallazgos", "Los agentes solo crean borradores. Marcar listo, enviado o aceptado es decisión tuya; el envío lo haces tú en la plataforma.",
            Button::new("reload").icon(IconName::RefreshCw).ghost().tooltip("Actualizar").on_click(cx.listener(|t, _, w, cx| t.load(w, cx))), body)
    }
}
