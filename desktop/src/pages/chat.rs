use super::prelude::*;
use crate::api::{self, ChatEvent};
use futures::StreamExt;
use std::time::{Duration, Instant};

#[derive(PartialEq, Clone, Copy)]
enum Decision { Pending, Approved, Denied, Expired }

enum Item {
    User(String),
    Agent(String),
    Reason(String),
    Call(String),
    Result(String),
    Info(String),
    Error(String),
    Approval { id: String, category: String, tool: String, args: String, until: Instant, decision: Decision },
}

const MAX_ITEMS: usize = 600;

/// Chat en vivo. Los textos del modelo y de las herramientas se pintan como texto plano.
pub struct ChatPage {
    agents: Entity<SelectState<Vec<Opt>>>,
    agent: String,
    thread: String,
    input: Entity<TextareaState>,
    items: Vec<Item>,
    /// `true` mientras llegan trozos del mismo mensaje del agente.
    streaming: bool,
    tx: Option<tokio::sync::mpsc::UnboundedSender<Value>>,
    /// Descarta eventos de conexiones anteriores.
    epoch: u64,
    open: bool,
    conn: String,
    busy: bool,
    allowed: bool,
    scroll: ScrollHandle,
    _subs: Vec<Subscription>,
    _tick: Task<()>,
}

impl ChatPage {
    pub fn new(allowed: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let agents = cx.new(|cx| SelectState::new(vec![], None, window, cx));
        let input = cx.new(|cx| TextareaState::new(window, cx).auto_grow(2, 8).submit_on_enter(true).placeholder("Mensaje para el agente (Enter envía, Mayús+Enter nueva línea)"));
        let _subs = vec![
            cx.subscribe_in(&input, window, |t, _, e: &InputEvent, w, cx| {
                if matches!(e, InputEvent::PressEnter { shift: false, .. }) { t.send(w, cx) }
            }),
            cx.subscribe_in(&agents, window, |t, _, e: &SelectEvent<Vec<Opt>>, w, cx| {
                if let SelectEvent::Confirm(Some(a)) = e {
                    if *a != t.agent {
                        t.agent = a.clone();
                        t.fresh(w, cx);
                    }
                }
            }),
        ];
        call(window, cx, Method::GET, "/agents", None, |t: &mut Self, r, w, cx| match r {
            Ok(v) => {
                let opts = agent_options(&arr(&v));
                if t.agent.is_empty() {
                    t.agent = opts.first().map(|o| o.value.clone()).unwrap_or_default(); // coordinador
                }
                let ix = opts.iter().position(|o| o.value == t.agent).map(|i| IndexPath::default().row(i));
                t.agents.update(cx, |a, cx| {
                    a.set_items(opts, w, cx);
                    a.set_selected_index(ix, w, cx);
                });
                if t.tx.is_none() { t.connect(false, w, cx) }
            }
            Err(e) => t.conn = e.message,
        });
        // Caduca las aprobaciones sin responder.
        let _tick = cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_secs(5)).await;
            let r = this.update(cx, |t, cx| {
                for i in &mut t.items {
                    if let Item::Approval { until, decision: d @ Decision::Pending, .. } = i {
                        if *until < Instant::now() { *d = Decision::Expired }
                        cx.notify();
                    }
                }
            });
            if r.is_err() { return }
        });
        Self {
            agents, agent: String::new(), thread: uuid::Uuid::new_v4().to_string(), input, items: vec![], streaming: false, tx: None, epoch: 0,
            open: false, conn: "desconectado".into(), busy: false, allowed, scroll: ScrollHandle::new(), _subs, _tick,
        }
    }

    pub fn set_allowed(&mut self, ok: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.allowed = ok;
        if ok && !self.open { self.connect(false, window, cx) }
        cx.notify();
    }

    fn fresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.thread = uuid::Uuid::new_v4().to_string();
        self.items.clear();
        self.connect(false, window, cx);
    }

    /// Continúa un run interrumpido: muestra su historial y lo rehidrata en el gateway.
    pub fn resume(&mut self, agent: String, thread: String, window: &mut Window, cx: &mut Context<Self>) {
        self.agent = agent.clone();
        self.thread = thread.clone();
        self.items.clear();
        self.agents.update(cx, |a, cx| a.set_selected_value(&agent, window, cx));
        call(window, cx, Method::GET, format!("/runs/by-thread/{}/messages", enc(&thread)), None, move |t: &mut Self, r, _, _| {
            if t.thread != thread { return }
            let Ok(v) = r else { return };
            let mut old: Vec<Item> = arr(&v).iter().filter_map(|m| {
                let text = m["content"].as_str().map(String::from).unwrap_or_else(|| m["content"].to_string());
                match m["role"].as_str()? { "user" => Some(Item::User(text)), "assistant" => Some(Item::Agent(text)), _ => None }
            }).collect();
            old.push(Item::Info("Historial recuperado. Escribe para continuar.".into()));
            old.append(&mut t.items);
            t.items = old;
            t.scroll.scroll_to_bottom();
        });
        self.connect(true, window, cx);
    }

    fn connect(&mut self, rehydrate: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.epoch += 1;
        self.tx = None;
        self.open = false;
        self.busy = false;
        self.streaming = false;
        self.expire(); // las aprobaciones pendientes mueren con su conexión
        if !self.allowed {
            self.conn = "bloqueado: sin política activa".into();
            return;
        }
        if self.agent.is_empty() { return }
        self.conn = "conectando…".into();
        let (tx, mut rx) = cx.global::<Api>().chat(&self.agent, &self.thread, rehydrate);
        self.tx = Some(tx);
        let epoch = self.epoch;
        cx.spawn_in(window, async move |this, cx| {
            while let Some(ev) = rx.next().await {
                let r = this.update_in(cx, |t, _, cx| {
                    if t.epoch != epoch { return false }
                    t.on_chat(ev);
                    cx.notify();
                    true
                });
                if !matches!(r, Ok(true)) { return }
            }
        })
        .detach();
        cx.notify();
    }

    fn expire(&mut self) {
        for i in &mut self.items {
            if let Item::Approval { decision: d @ Decision::Pending, .. } = i { *d = Decision::Expired }
        }
    }

    fn push(&mut self, i: Item) {
        self.streaming = false;
        self.items.push(i);
        if self.items.len() > MAX_ITEMS { self.items.drain(..self.items.len() - MAX_ITEMS); }
    }

    fn on_chat(&mut self, ev: ChatEvent) {
        // Solo sigue el final si el operador ya estaba abajo.
        let at_end = self.scroll.offset().y.abs() + px(60.) >= self.scroll.max_offset().y.abs();
        match ev {
            ChatEvent::Open => (self.open, self.conn) = (true, "conectado".into()),
            ChatEvent::Closed(e) => {
                self.open = false;
                self.busy = false;
                self.tx = None;
                self.expire();
                self.conn = if e.is_empty() { "desconectado".into() } else { format!("desconectado: {e}") };
            }
            ChatEvent::Chunk(v) => self.on_chunk(v),
        }
        if at_end { self.scroll.scroll_to_bottom() }
    }

    fn on_chunk(&mut self, v: Value) {
        let pretty = |x: &Value| serde_json::to_string_pretty(x).unwrap_or_default();
        match v["type"].as_str().unwrap_or("") {
            "Agent" => {
                let t = raw(&v, "text");
                if t.is_empty() { return } // turnos que solo llaman herramientas
                match (self.streaming, self.items.last_mut()) {
                    (true, Some(Item::Agent(s))) => s.push_str(&t),
                    _ => {
                        self.push(Item::Agent(t));
                        self.streaming = true;
                    }
                }
            }
            "Reasoning" => match (self.streaming, self.items.last_mut()) {
                (true, Some(Item::Reason(s))) => s.push_str(&raw(&v, "text")),
                _ => {
                    self.push(Item::Reason(raw(&v, "text")));
                    self.streaming = true;
                }
            },
            "ToolCall" => self.push(Item::Call(format!("{}({})", raw(&v, "name"), cut(&v["args"].to_string(), 2000)))),
            "ToolResult" => self.push(Item::Result(format!("{}: {}", raw(&v, "name"), cut(&v["result"].to_string(), 2000)))),
            "Usage" => self.push(Item::Info(format!("tokens: {} entrada · {} salida", s(&v, "input_tokens"), s(&v, "output_tokens")))),
            "ApprovalRequired" => {
                self.busy = v["origin"] != "worker" && self.busy;
                self.push(Item::Approval {
                    id: raw(&v, "id"),
                    category: raw(&v, "category"),
                    tool: raw(&v, "tool"),
                    args: pretty(&v["args"]), // completos: se aprueba exactamente esto
                    until: Instant::now() + Duration::from_secs(v["ttl_secs"].as_u64().unwrap_or(300)),
                    decision: Decision::Pending,
                })
            }
            "Error" => {
                let m = raw(&v, "message");
                if !m.contains("turno en curso") { self.busy = false }
                self.push(Item::Error(m));
            }
            "Done" => {
                let t = raw(&v, "final_text");
                if !self.streaming && !t.is_empty() { self.push(Item::Agent(t)) }
                self.streaming = false;
                self.busy = false;
            }
            _ => {}
        }
    }

    fn emit(&mut self, v: Value) -> bool {
        self.open && self.tx.as_ref().is_some_and(|t| t.send(v).is_ok())
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.input.read(cx).value().trim().to_string();
        if text.is_empty() || self.busy || !self.allowed { return }
        if !self.emit(api::user_message(&text)) {
            return toast_err("El chat no está conectado", window, cx);
        }
        self.push(Item::User(text));
        self.busy = true;
        self.input.update(cx, |i, cx| i.set_value("", window, cx));
        self.scroll.scroll_to_bottom();
        cx.notify();
    }

    fn decide(&mut self, ix: usize, approve: bool, cx: &mut Context<Self>) {
        // Con un turno en marcha el gateway descartaría la decisión: el botón está desactivado.
        let Some(Item::Approval { id, category, until, decision: Decision::Pending, .. }) = self.items.get(ix) else { return };
        if self.busy || *until < Instant::now() { return }
        let v = json!({ "type": if approve { "approve" } else { "deny" }, "id": id, "category": category });
        if self.emit(v) {
            if let Some(Item::Approval { decision, .. }) = self.items.get_mut(ix) {
                *decision = if approve { Decision::Approved } else { Decision::Denied };
            }
            self.busy = true;
        }
        cx.notify();
    }

    fn item(&self, ix: usize, i: &Item, cx: &mut Context<Self>) -> AnyElement {
        let bubble = |t: &str| div().max_w(relative(0.86)).px_3().py_2().rounded_lg().text_sm().child(t.to_string());
        let copy = |t: &str| {
            let t = t.to_string();
            Button::new(("copy", ix)).icon(IconName::Copy).ghost().xsmall().tooltip("Copiar").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(t.clone())))
        };
        match i {
            Item::User(t) => h_flex().w_full().justify_end().child(bubble(t).bg(linear_gradient(135., linear_color_stop(rgb(0x1d4e7a), 0.), linear_color_stop(rgb(0x3a2f7a), 1.)))).into_any_element(),
            Item::Agent(t) => h_flex().w_full().items_start().gap_1().child(bubble(t).bg(ca(FG, 0.06))).child(copy(t)).into_any_element(),
            Item::Reason(t) => muted(t.clone()).text_xs().italic().into_any_element(),
            Item::Call(t) => mono(format!("▶ {t}")).text_color(c(ACC)).into_any_element(),
            Item::Result(t) => mono(format!("◀ {t}")).text_color(c(MUTED)).into_any_element(),
            Item::Info(t) => muted(t.clone()).text_xs().into_any_element(),
            Item::Error(t) => div().text_sm().text_color(c(BAD)).child(t.clone()).into_any_element(),
            Item::Approval { category, tool, args, until, decision, .. } => {
                let left = until.saturating_duration_since(Instant::now()).as_secs();
                let d = card().border_color(ca(WARN, 0.7)).bg(ca(WARN, 0.08))
                    .child(h_flex().gap_2().child(div().font_weight(FontWeight::BOLD).child("Aprobación humana requerida")).child(pill(category.clone(), WARN)))
                    .child(mono(tool.clone()).font_weight(FontWeight::BOLD))
                    .child(mono(args.clone()));
                match decision {
                    Decision::Pending => d
                        .child(muted(if self.busy { "Podrás decidir cuando termine el turno en curso.".to_string() } else { format!("Vale para esta llamada exacta, una sola vez. Caduca en ~{} min.", left.div_ceil(60)) }).text_xs())
                        .child(h_flex().gap_2()
                            .child(Button::new(("yes", ix)).label("Aprobar").warning().disabled(self.busy).on_click(cx.listener(move |t, _, _, cx| t.decide(ix, true, cx))))
                            .child(Button::new(("no", ix)).label("Denegar").disabled(self.busy).on_click(cx.listener(move |t, _, _, cx| t.decide(ix, false, cx))))),
                    Decision::Approved => d.child(h_flex().child(pill("aprobado", OK))),
                    Decision::Denied => d.child(h_flex().child(pill("denegado", BAD))),
                    Decision::Expired => d.child(h_flex().child(pill("caducado", MUTED))),
                }
                .into_any_element()
            }
        }
    }
}

impl Render for ChatPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let items: Vec<_> = self.items.iter().enumerate().map(|(ix, i)| self.item(ix, i, cx)).collect();
        v_flex().size_full().p_6().gap_3()
            .child(h_flex().gap_3()
                .child(div().flex_none().text_2xl().font_weight(FontWeight::BOLD).child("Chat"))
                .child(div().w(px(300.)).flex_none().child(Select::new(&self.agents)))
                .child(div().flex_1().min_w_0().child(muted(self.conn.clone()).truncate().text_color(c(if self.open { OK } else { MUTED }))))
                .when(!self.open && self.allowed, |d| d.child(Button::new("reconnect").label("Reconectar").small().on_click(cx.listener(|t, _, w, cx| {
                    let again = t.items.iter().any(|i| matches!(i, Item::User(_)));
                    t.connect(again, w, cx)
                }))))
                .child(Button::new("new").label("Nueva conversación").icon(IconName::Plus).small().on_click(cx.listener(|t, _, w, cx| t.fresh(w, cx)))))
            .child(
                v_flex().id("log").flex_1().min_h_0().w_full().p_4().gap_3().rounded_lg().bg(c(PANEL2)).border_1().border_color(c(LINE)).overflow_y_scroll().track_scroll(&self.scroll)
                    .when(items.is_empty(), |d| d.child(muted(if self.allowed { "Escribe al agente para empezar." } else { "Activa una política en «Alcance» para poder chatear." })))
                    .children(items)
                    .when(self.busy, |d| d.child(h_flex().gap_2().child(gpui_kit::component::spinner::Spinner::new().small().color(c(ACC))).child(muted("El agente está trabajando…")))),
            )
            .child(h_flex().gap_3().items_end()
                .child(div().flex_1().child(Textarea::new(&self.input).disabled(!self.allowed)))
                .child(Button::new("send").label("Enviar").primary().disabled(!self.allowed || !self.open || self.busy).on_click(cx.listener(|t, _, w, cx| t.send(w, cx)))))
    }
}
