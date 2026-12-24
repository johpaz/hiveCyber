use super::prelude::*;
use crate::shell::Nav;
use std::time::Duration;

pub struct RunsPage {
    agent: Entity<SelectState<Vec<Opt>>>,
    prompt: Entity<TextareaState>,
    runs: Vec<Value>,
    tasks: Vec<Value>,
    error: Option<String>,
    sending: bool,
    loaded: bool,
    timer: Option<Task<()>>,
}
impl EventEmitter<Nav> for RunsPage {}

impl RunsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let agent = cx.new(|cx| SelectState::new(vec![], None, window, cx));
        let prompt = textarea("Objetivo del run, dentro del alcance activo", "", 2, window, cx);
        call(window, cx, Method::GET, "/agents", None, |t: &mut Self, r, window, cx| {
            if let Ok(v) = r {
                t.agent.update(cx, |a, cx| {
                    a.set_items(agent_options(&arr(&v)), window, cx); // el coordinador va primero
                    a.set_selected_index(Some(IndexPath::default()), window, cx);
                });
            }
        });
        let mut me = Self { agent, prompt, runs: vec![], tasks: vec![], error: None, sending: false, loaded: false, timer: None };
        me.load(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        get_all(window, cx, &["/runs", "/tasks"], |t: &mut Self, r, _, _| {
            t.loaded = true;
            match r {
                Ok(v) => (t.runs, t.tasks, t.error) = (arr(&v[0]), arr(&v[1]), None),
                Err(e) => t.error = Some(e.message),
            }
        });
    }

    /// Agrupa ráfagas de eventos SSE en una sola recarga.
    pub fn schedule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.timer = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(300)).await;
            this.update_in(cx, |t, w, cx| t.load(w, cx)).ok();
        }));
    }

    fn launch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = self.prompt.read(cx).value().trim().to_string();
        let Some(agent) = self.agent.read(cx).selected_value().cloned() else { return };
        if prompt.is_empty() || self.sending {
            return;
        }
        self.sending = true;
        call(window, cx, Method::POST, "/runs", Some(json!({ "prompt": prompt, "agent_id": agent })), |t: &mut Self, r, window, cx| {
            t.sending = false;
            match r {
                Ok(_) => {
                    t.prompt.update(cx, |p, cx| p.set_value("", window, cx));
                    toast_ok("Run lanzado", window, cx);
                    t.schedule(window, cx);
                }
                Err(e) => toast_err(e.message, window, cx),
            }
        });
    }

    fn cancel(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::POST, format!("/runs/{}/cancel", enc(&id)), None, |t: &mut Self, r, window, cx| {
            match r {
                Ok(_) => toast_ok("Run cancelado. Los trabajos ya despachados pueden terminar su tarea actual.", window, cx),
                Err(e) => toast_err(e.message, window, cx),
            }
            t.schedule(window, cx);
        });
    }
}

impl RunsPage {
    /// Una tarea interrumpida pudo tocar ya el objetivo: solo se repite si el operador lo decide.
    fn decide(&mut self, id: String, retry: bool, window: &mut Window, cx: &mut Context<Self>) {
        let (title, text, ok, path) = if retry {
            ("Relanzar tarea", "Se interrumpió a medias y pudo enviar peticiones al objetivo. Se repetirá desde el principio.", "Relanzar", "retry")
        } else {
            ("Descartar tarea", "Se dará por fallida y se avisará al coordinador.", "Descartar", "discard")
        };
        let me = cx.entity();
        confirm(title, text.into(), ok, window, cx, move |w, cx| {
            let url = format!("/tasks/{}/{path}", enc(&id));
            me.update(cx, |_, cx| {
                call(w, cx, Method::POST, url, None, move |t: &mut Self, r, w, cx| {
                    match r {
                        Ok(_) => toast_ok(if retry { "Tarea relanzada" } else { "Tarea descartada" }, w, cx),
                        Err(e) => toast_err(e.message, w, cx),
                    }
                    t.schedule(w, cx);
                })
            })
        });
    }
}

impl Render for RunsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let empty = if self.loaded { "Sin runs todavía." } else { "Cargando…" };
        let runs = self.runs.iter().map(|r| {
            let (id, st) = (raw(r, "id"), raw(r, "status"));
            let action = match st.as_str() {
                "interrupted" | "failed" => {
                    let (agent, thread) = (raw(r, "agent_id"), raw(r, "thread_id"));
                    Button::new(SharedString::from(format!("res-{id}"))).label("Reanudar").small()
                        .on_click(cx.listener(move |_, _, _, cx| cx.emit(Nav::Resume { agent: agent.clone(), thread: thread.clone() })))
                        .into_any_element()
                }
                "running" | "pending" => {
                    let rid = id.clone();
                    Button::new(SharedString::from(format!("can-{id}"))).label("Cancelar").small()
                        .on_click(cx.listener(move |t, _, w, cx| t.cancel(rid.clone(), w, cx)))
                        .into_any_element()
                }
                _ => div().into_any_element(),
            };
            vec![
                mono(cut(&id, 8)).into_any_element(),
                div().child(s(r, "agent_id")).into_any_element(),
                muted(s(r, "kind")).into_any_element(),
                h_flex().child(status_pill(&st)).into_any_element(),
                muted(format!("{} it · {} turnos", r["iterations_used"].as_u64().unwrap_or(0), r["turns_used"].as_u64().unwrap_or(0))).into_any_element(),
                muted(cut(&s(r, "created_at").replace('T', " "), 16).replace('…', "")).into_any_element(),
                action,
            ]
        }).collect();
        let tasks = self.tasks.iter().enumerate().map(|(i, t)| vec![
            mono(cut(&raw(t, "id"), 8)).into_any_element(),
            div().child(s(t, "worker_id")).into_any_element(),
            h_flex().child(status_pill(&raw(t, "status"))).into_any_element(),
            muted(s(t, "description")).into_any_element(),
            h_flex().gap_2().when(raw(t, "status") == "interrupted", |d| {
                let (a, b) = (raw(t, "id"), raw(t, "id"));
                d.child(Button::new(("retry", i)).label("Relanzar").small().on_click(cx.listener(move |t, _, w, cx| t.decide(a.clone(), true, w, cx))))
                    .child(Button::new(("discard", i)).label("Descartar").ghost().small().on_click(cx.listener(move |t, _, w, cx| t.decide(b.clone(), false, w, cx))))
            }).into_any_element(),
        ]).collect();
        let body = v_flex()
            .gap_4()
            .child(
                card()
                    .child(field("Agente", Select::new(&self.agent).w(px(320.))))
                    .child(field("Objetivo", Textarea::new(&self.prompt)))
                    .child(h_flex().child(Button::new("launch").label("Lanzar run").primary().icon(IconName::Play).loading(self.sending).on_click(cx.listener(|t, _, w, cx| t.launch(w, cx))))),
            )
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .child(table(&[("Run", -90.), ("Agente", 2.), ("Tipo", 1.), ("Estado", -130.), ("Uso", 1.5), ("Creado (UTC)", -140.), ("", -100.)], runs, empty))
            .child(heading("Tareas delegadas"))
            .child(table(&[("Tarea", -90.), ("Worker", 1.5), ("Estado", -130.), ("Descripción", 4.), ("", -190.)], tasks, "Sin tareas delegadas."));
        page("runs", "Runs", "Trabajos en segundo plano. Se actualiza en vivo.", div(), body)
    }
}
