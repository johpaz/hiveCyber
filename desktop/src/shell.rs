//! Ventana principal: conexión con el gateway, barra lateral, banner de alcance y navegación.

use crate::api::{self, Api, Method};
use crate::pages::{agents, audit, chat, dashboard, evidence, findings, hive, policy, providers, runs, system};
use crate::ui::*;
use futures::StreamExt;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{h_flex, v_flex, Disableable as _, Icon, IconName, Sizable as _, TitleBar, WindowExt as _};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::Value;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Page { Dashboard, Hive, Chat, Runs, Findings, Evidence, Audit, Policy, Agents, Providers, System }

const NAV: [(&str, &[(Page, &str, IconName)]); 3] = [
    ("Operación", &[
        (Page::Dashboard, "Resumen", IconName::LayoutDashboard),
        (Page::Hive, "Colmena", IconName::Network),
        (Page::Chat, "Chat", IconName::Inbox),
        (Page::Runs, "Runs", IconName::Play),
    ]),
    ("Resultados", &[
        (Page::Findings, "Hallazgos", IconName::TriangleAlert),
        (Page::Evidence, "Evidencia", IconName::Folder),
        (Page::Audit, "Auditoría", IconName::BookOpen),
    ]),
    ("Control", &[
        (Page::Policy, "Alcance", IconName::Globe),
        (Page::Agents, "Agentes", IconName::Bot),
        (Page::Providers, "Proveedores", IconName::Cpu),
        (Page::System, "Sistema", IconName::Settings),
    ]),
];

enum Conn {
    Checking,
    /// Gateway parado o inaccesible; el texto explica el último error.
    Down(String),
    /// `gateway.sh` en marcha.
    Busy(&'static str),
    Up,
}

/// Peticiones de una página a la ventana.
pub enum Nav {
    Resume { agent: String, thread: String },
    ScopeChanged,
    RestartGateway,
    Go(Page),
}

pub struct Shell {
    conn: Conn,
    status: Value,
    page: Page,
    view: Option<AnyView>,
    // Se conservan al navegar: una conversación viva y un borrador a medio editar.
    chat: Option<Entity<chat::ChatPage>>,
    policy: Option<Entity<policy::PolicyPage>>,
    runs: Option<WeakEntity<runs::RunsPage>>,
    dashboard: Option<WeakEntity<dashboard::DashboardPage>>,
    _subs: Vec<Subscription>,
}

impl Shell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.spawn_in(window, async move |this, cx| loop {
            let Ok(fut) = this.update(cx, |_, cx| cx.global::<Api>().request(Method::GET, "/security/status".into(), None)) else { return };
            let r = fut.await;
            if this.update_in(cx, |t, window, cx| t.on_status(r, window, cx)).is_err() {
                return;
            }
            cx.background_executor().timer(Duration::from_secs(4)).await;
        })
        .detach();
        let mut events = cx.global::<Api>().events();
        cx.spawn_in(window, async move |this, cx| {
            while let Some(ev) = events.next().await {
                if this.update_in(cx, |t, window, cx| t.on_event(ev, window, cx)).is_err() {
                    return;
                }
            }
        })
        .detach();
        Self {
            conn: Conn::Checking,
            status: Value::Null,
            page: Page::Dashboard,
            view: None,
            chat: None,
            policy: None,
            runs: None,
            dashboard: None,
            _subs: vec![],
        }
    }

    fn on_status(&mut self, r: api::ApiResult, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.conn, Conn::Busy(_)) {
            return; // lo resuelve quien lanzó el script
        }
        match r {
            Ok(v) => {
                let scope_changed = self.status["active_policy_version"] != v["active_policy_version"];
                let was_up = matches!(self.conn, Conn::Up);
                self.status = v;
                self.conn = Conn::Up;
                if !was_up {
                    self.go(self.page, window, cx);
                } else if scope_changed {
                    self.sync_chat_block(window, cx);
                }
            }
            Err(e) => {
                if e.status == 401 {
                    cx.global::<Api>().reload_token(); // el token pudo rotar
                }
                self.conn = Conn::Down(match e.status {
                    0 => String::new(),
                    401 => "El gateway rechazó el token local. Si lo arrancaste con otro HOME, define HIVECYBER_GATEWAY_HOME.".into(),
                    _ => e.message,
                });
                self.drop_views();
            }
        }
        cx.notify();
    }

    fn drop_views(&mut self) {
        self.view = None;
        self.chat = None;
        self.policy = None;
        self.status = Value::Null;
    }

    fn sync_chat_block(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ok = self.status["has_policy"] == true;
        if let Some(chat) = &self.chat {
            chat.update(cx, |p, cx| p.set_allowed(ok, window, cx));
        }
    }

    fn on_event(&mut self, ev: Value, window: &mut Window, cx: &mut Context<Self>) {
        match ev["type"].as_str() {
            Some("run" | "task") => {
                if let Some(r) = self.runs.as_ref().and_then(|r| r.upgrade()) {
                    r.update(cx, |p, cx| p.schedule(window, cx));
                }
                if let Some(d) = self.dashboard.as_ref().and_then(|d| d.upgrade()) {
                    d.update(cx, |p, cx| p.load(window, cx));
                }
            }
            Some("ApprovalRequired") if self.page != Page::Chat => {
                let t = format!("{} · {}. Revísala en Chat.", s(&ev, "category"), s(&ev, "tool"));
                window.push_notification(Notification::warning(t).title("Aprobación humana requerida").autohide(false), cx);
            }
            _ => {}
        }
    }

    fn gateway(&mut self, cmd: &'static str, label: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        self.conn = Conn::Busy(label);
        self.drop_views();
        let fut = api::script(cmd);
        cx.spawn_in(window, async move |this, cx| {
            let r = fut.await;
            this.update_in(cx, |t, window, cx| {
                cx.global::<Api>().reload_token();
                t.conn = match r {
                    Ok(()) if cmd == "stop" => Conn::Down(String::new()),
                    Ok(()) => Conn::Checking,
                    Err(e) => Conn::Down(e),
                };
                if cmd != "stop" {
                    api::call(window, cx, Method::GET, "/security/status", None, Self::on_status);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn on_nav(&mut self, n: &Nav, window: &mut Window, cx: &mut Context<Self>) {
        match n {
            Nav::Resume { agent, thread } => {
                let p = self.chat_page(window, cx);
                p.update(cx, |p, cx| p.resume(agent.clone(), thread.clone(), window, cx));
                self.go(Page::Chat, window, cx);
            }
            Nav::ScopeChanged => api::call(window, cx, Method::GET, "/security/status", None, Self::on_status),
            Nav::RestartGateway => self.ask_restart(window, cx),
            Nav::Go(p) => self.go(*p, window, cx),
        }
    }

    fn ask_restart(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity();
        confirm(
            "Reiniciar el gateway",
            "Se cortarán los runs y chats en curso, y se cerrará el navegador acotado.".into(),
            "Reiniciar",
            window,
            cx,
            move |window, cx| me.update(cx, |t, cx| t.gateway("restart", "Reiniciando el gateway…", window, cx)),
        );
    }

    fn ask_stop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity();
        confirm(
            "Detener el gateway",
            "Los agentes se paran y se interrumpen los runs en curso.".into(),
            "Detener",
            window,
            cx,
            move |window, cx| me.update(cx, |t, cx| t.gateway("stop", "Deteniendo el gateway…", window, cx)),
        );
    }

    fn chat_page(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<chat::ChatPage> {
        if let Some(c) = &self.chat {
            return c.clone();
        }
        let allowed = self.status["has_policy"] == true;
        let p = cx.new(|cx| chat::ChatPage::new(allowed, window, cx));
        self.chat = Some(p.clone());
        p
    }

    pub fn go(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        self.page = page;
        self.runs = None;
        self.dashboard = None;
        macro_rules! nav {
            ($e:expr) => {{
                let e = $e;
                self._subs = vec![cx.subscribe_in(&e, window, |t, _, n: &Nav, window, cx| t.on_nav(n, window, cx))];
                e
            }};
        }
        self.view = Some(match page {
            Page::Dashboard => {
                let e = nav!(cx.new(|cx| dashboard::DashboardPage::new(window, cx)));
                self.dashboard = Some(e.downgrade());
                e.into()
            }
            Page::Hive => cx.new(|cx| hive::HivePage::new(window, cx)).into(),
            Page::Chat => self.chat_page(window, cx).into(),
            Page::Runs => {
                let e = nav!(cx.new(|cx| runs::RunsPage::new(window, cx)));
                self.runs = Some(e.downgrade());
                e.into()
            }
            Page::Findings => cx.new(|cx| findings::FindingsPage::new(window, cx)).into(),
            Page::Evidence => cx.new(|cx| evidence::EvidencePage::new(window, cx)).into(),
            Page::Audit => cx.new(|cx| audit::AuditPage::new(window, cx)).into(),
            Page::Policy => {
                let e = match &self.policy {
                    Some(p) => p.clone(),
                    None => cx.new(|cx| policy::PolicyPage::new(window, cx)),
                };
                self.policy = Some(e.clone());
                nav!(e).into()
            }
            Page::Agents => cx.new(|cx| agents::AgentsPage::new(window, cx)).into(),
            Page::Providers => nav!(cx.new(|cx| providers::ProvidersPage::new(window, cx))).into(),
            Page::System => cx.new(|cx| system::SystemPage::new(window, cx)).into(),
        });
        cx.notify();
    }

    fn banner(&self) -> impl IntoElement {
        let st = &self.status;
        let has = st["has_policy"] == true;
        let tone = if has { OK } else { WARN };
        let item = |k: &str, v: String| {
            h_flex().gap_1().child(div().text_color(c(MUTED)).child(k.to_string())).child(v)
        };
        let list = |k: &str| crate::policy::strs(&st[k]).join(", ");
        let w = &st["window"];
        let hours = w["allowed_hours_utc"].as_array().map(|h| format!(" · {:02}:00–{:02}:00 UTC", h[0].as_u64().unwrap_or(0), h[1].as_u64().unwrap_or(0))).unwrap_or_default();
        h_flex()
            .w_full()
            .flex_none()
            .flex_wrap()
            .px_6()
            .py_2()
            .gap_x_5()
            .gap_y_1()
            .text_xs()
            .bg(ca(tone, 0.09))
            .border_b_1()
            .border_color(ca(tone, 0.3))
            .child(if has {
                item("Alcance", format!("{} · v{}", s(st, "program"), s(st, "active_policy_version"))).font_weight(FontWeight::SEMIBOLD)
            } else {
                div().text_color(c(WARN)).font_weight(FontWeight::SEMIBOLD).child("SIN política activa — chat y runs bloqueados")
            })
            .when(has, |d| {
                let a = list("require_human_approval");
                d.child(item("Aprobación humana", if a.is_empty() { "ninguna".into() } else { a }))
            })
            .when(w.is_object(), |d| {
                let open = w["open_now"] == true;
                d.child(pill(format!("Ventana {}{hours}", if open { "ABIERTA" } else { "CERRADA" }), if open { OK } else { BAD }))
            })
            .when(!list("required_headers").is_empty(), |d| d.child(item("Cabeceras", list("required_headers"))))
            .when(st["unsafe_mode"] == true, |d| d.child(pill("UNSAFE MODE", BAD)))
            .when(st["allow_cli_exec"] == true, |d| d.child(pill("cli_exec ACTIVO", BAD)))
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .w(px(212.))
            .h_full()
            .flex_none()
            .p_3()
            .gap_1()
            .bg(c(PANEL2))
            .border_r_1()
            .border_color(c(LINE))
            .children(NAV.iter().map(|(group, items)| {
                v_flex().gap_1().pb_2().child(heading(group).px_2()).children(items.iter().map(|(p, label, icon)| {
                    let (p, on) = (*p, self.page == *p);
                    h_flex()
                        .id(*label)
                        .test_support()
                        .role(Role::Button)
                        .aria_label(*label)
                        .px_2()
                        .py_1p5()
                        .gap_2()
                        .rounded_md()
                        .text_sm()
                        .cursor_pointer()
                        .text_color(c(if on { FG } else { MUTED }))
                        .when(on, |d| d.bg(ca(ACC, 0.16)).font_weight(FontWeight::SEMIBOLD))
                        .when(!on, |d| d.hover(|d| d.bg(ca(FG, 0.05)).text_color(c(FG))))
                        .child(Icon::new(icon.clone()).small().text_color(c(if on { ACC } else { MUTED })))
                        .child(*label)
                        .on_click(cx.listener(move |t, _, window, cx| t.go(p, window, cx)))
                }))
            }))
            .child(div().flex_1())
            .child(
                v_flex()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(c(LINE))
                    .child(
                        h_flex()
                            .px_2()
                            .gap_2()
                            .text_xs()
                            .text_color(c(MUTED))
                            .child(div().size_2().rounded_full().bg(c(OK)))
                            .child(format!("Gateway · {}", crate::gateway::port())),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(Button::new("gw-restart").label("Reiniciar").ghost().xsmall().on_click(cx.listener(|t, _, w, cx| t.ask_restart(w, cx))))
                            .child(Button::new("gw-stop").label("Detener").ghost().xsmall().on_click(cx.listener(|t, _, w, cx| t.ask_stop(w, cx)))),
                    ),
            )
    }

    fn offline(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, text, busy) = match &self.conn {
            Conn::Checking => ("Conectando con el gateway…", String::new(), true),
            Conn::Busy(l) => (*l, "Suele tardar unos segundos.".to_string(), true),
            Conn::Down(e) if e.is_empty() => (
                "El gateway está detenido",
                format!("Arráncalo para operar los agentes. Escuchará solo en 127.0.0.1:{}.", crate::gateway::port()),
                false,
            ),
            Conn::Down(e) => ("No se pudo conectar con el gateway", e.clone(), false),
            Conn::Up => ("", String::new(), false),
        };
        v_flex().size_full().items_center().justify_center().child(
            card()
                .max_w(px(480.))
                .p_8()
                .items_center()
                .child(hexagon(56.))
                .child(div().text_xl().font_weight(FontWeight::BOLD).child(title))
                .child(muted(text).text_center())
                .when(busy, |d| d.child(Spinner::new().color(c(ACC))))
                .when(!busy, |d| {
                    d.child(Button::new("gw-start").label("Arrancar gateway").primary().disabled(busy).on_click(cx.listener(|t, _, w, cx| {
                        t.gateway("start", "Arrancando el gateway…", w, cx)
                    })))
                }),
        )
    }
}

/// Logotipo: hexágono en degradado.
pub fn hexagon(sz: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        |b, _, window, _| {
            let (o, w, h) = (b.origin, b.size.width, b.size.height);
            let pts: Vec<_> = [(0.5, 0.), (0.95, 0.25), (0.95, 0.75), (0.5, 1.), (0.05, 0.75), (0.05, 0.25)]
                .iter()
                .map(|(x, y)| point(o.x + w * *x, o.y + h * *y))
                .collect();
            let mut p = PathBuilder::fill();
            p.add_polygon(&pts, true);
            if let Ok(p) = p.build() {
                window.paint_path(p, linear_gradient(135., linear_color_stop(c(ACC), 0.), linear_color_stop(c(ACC2), 1.)));
            }
        },
    )
    .size(px(sz))
}

impl Render for Shell {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let up = matches!(self.conn, Conn::Up);
        v_flex()
            .size_full()
            .bg(c(BG))
            .text_color(c(FG))
            .child(
                TitleBar::new().child(
                    h_flex().gap_2().px_2().child(hexagon(16.)).child(div().text_sm().font_weight(FontWeight::BOLD).child("hiveCyber")),
                ),
            )
            .map(|d| match (up, &self.view) {
                (true, Some(view)) => d.child(
                    h_flex().flex_1().min_h_0().w_full().items_start().child(self.sidebar(cx)).child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .child(self.banner())
                            .child(div().flex_1().min_h_0().w_full().child(view.clone())),
                    ),
                ),
                _ => d.child(self.offline(cx)),
            })
    }
}
