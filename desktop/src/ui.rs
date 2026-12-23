//! Tema (la paleta del panel web) y piezas visuales compartidas.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::searchable_list::SearchableListItem;
use gpui_kit::component::{h_flex, v_flex, Disableable as _, IconName, Sizable as _, Theme, ThemeMode, WindowExt as _};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::Value;

pub const BG: u32 = 0x070b12;
pub const PANEL: u32 = 0x111a29;
pub const PANEL2: u32 = 0x0b1220;
pub const LINE: u32 = 0x1f2b40;
pub const FG: u32 = 0xe8eef7;
pub const MUTED: u32 = 0x8a97ab;
pub const OK: u32 = 0x3ddc97;
pub const BAD: u32 = 0xff5d73;
pub const WARN: u32 = 0xffb454;
pub const ACC: u32 = 0x5cc8ff;
pub const ACC2: u32 = 0x9b7bff;

pub fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}
pub fn ca(hex: u32, a: f32) -> Hsla {
    c(hex).opacity(a)
}

pub fn apply_theme(cx: &mut App) {
    gpui_kit::component::set_locale("es");
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |t| {
        t.radius = px(8.);
        t.radius_lg = px(12.);
        let k = &mut t.colors;
        k.background = c(BG);
        k.foreground = c(FG);
        k.muted = c(PANEL);
        k.muted_foreground = c(MUTED);
        k.border = c(LINE);
        k.input = c(0x2b3a55);
        k.ring = c(ACC);
        k.caret = c(ACC);
        k.popover = c(PANEL);
        k.popover_foreground = c(FG);
        k.accent = c(0x1a2740);
        k.accent_foreground = c(FG);
        k.title_bar = c(PANEL2);
        k.title_bar_border = c(LINE);
        k.primary = c(ACC);
        k.primary_hover = c(0x7ad3ff);
        k.primary_active = c(0x46b4ec);
        k.primary_foreground = c(0x04121f);
        k.button_primary = c(ACC);
        k.button_primary_hover = c(0x7ad3ff);
        k.button_primary_active = c(0x46b4ec);
        k.button_primary_foreground = c(0x04121f);
        k.selection = ca(ACC, 0.3);
    });
}

/// Texto de un campo JSON; `—` si falta.
pub fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(t) if !t.is_empty() => t.clone(),
        Value::Null | Value::String(_) => "—".into(),
        o => o.to_string(),
    }
}
/// Igual, pero vacío si falta.
pub fn raw(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}
pub fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
pub fn cut(t: &str, n: usize) -> String {
    if t.chars().count() <= n { t.into() } else { t.chars().take(n).chain(['…']).collect() }
}

/// Página con desplazamiento, título y zona de acciones.
pub fn page(id: &'static str, title: &str, sub: &str, actions: impl IntoElement, body: impl IntoElement) -> impl IntoElement {
    v_flex().id(id).size_full().overflow_y_scrollbar().child(
        v_flex()
            .w_full()
            .p_6()
            .gap_4()
            .child(
                h_flex()
                    .w_full()
                    .gap_4()
                    .items_start()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(div().text_2xl().font_weight(FontWeight::BOLD).child(title.to_string()))
                            .when(!sub.is_empty(), |d| d.child(muted(sub))),
                    )
                    .child(actions),
            )
            .child(body),
    )
}

pub fn muted(t: impl Into<SharedString>) -> Div {
    div().text_sm().text_color(c(MUTED)).child(t.into())
}
pub fn heading(t: &str) -> Div {
    div().pt_2().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(c(MUTED)).child(t.to_uppercase())
}
pub fn mono(t: impl Into<SharedString>) -> Div {
    div().font_family("Noto Sans Mono").text_xs().child(t.into())
}
pub fn card() -> Div {
    v_flex().w_full().p_4().gap_3().rounded_lg().bg(c(PANEL)).border_1().border_color(c(LINE))
}
pub fn pill(t: impl Into<SharedString>, color: u32) -> Div {
    div()
        .flex_none()
        .px_2()
        .rounded_full()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .border_1()
        .border_color(ca(color, 0.55))
        .bg(ca(color, 0.12))
        .text_color(c(color))
        .child(t.into())
}
pub fn status_pill(st: &str) -> Div {
    let (t, k) = match st {
        "completed" => ("completado", OK),
        "ready" => ("listo", OK),
        "accepted" => ("aceptado", OK),
        "submitted" => ("enviado", OK),
        "running" => ("en curso", ACC),
        "pending" => ("pendiente", ACC),
        "interrupted" => ("interrumpido", WARN),
        "cancelled" => ("cancelado", MUTED),
        "failed" => ("fallido", BAD),
        "rejected" => ("rechazado", BAD),
        "duplicate" => ("duplicado", MUTED),
        "possible_duplicate" => ("posible duplicado", WARN),
        "needs_human_review" => ("requiere revisión", WARN),
        "draft" => ("borrador", MUTED),
        o => return pill(o.to_string(), MUTED),
    };
    pill(t, k)
}

/// Campo con etiqueta.
pub fn field(label: &str, input: impl IntoElement) -> Div {
    v_flex().w_full().gap_1().child(muted(label.to_string()).text_xs()).child(input)
}

/// Tabla sencilla: columnas (título, peso). Peso negativo = ancho fijo en px.
pub fn table(cols: &[(&str, f32)], rows: Vec<Vec<AnyElement>>, empty: &str) -> Div {
    let cell = |w: f32| {
        let d = div().min_w_0().overflow_hidden();
        if w < 0. { d.w(px(-w)).flex_none() } else { d.flex_basis(relative(0.)).flex_grow(w).flex_shrink(1.) }
    };
    let none = rows.is_empty();
    v_flex()
        .w_full()
        .rounded_lg()
        .bg(c(PANEL))
        .border_1()
        .border_color(c(LINE))
        .overflow_hidden()
        .child(
            h_flex().w_full().px_4().py_2().gap_3().bg(ca(PANEL2, 0.8)).text_xs().text_color(c(MUTED)).children(
                cols.iter().map(|(t, w)| cell(*w).font_weight(FontWeight::SEMIBOLD).child(t.to_uppercase())),
            ),
        )
        .when(none, |d| d.child(div().px_4().py_6().child(muted(empty.to_string()))))
        .children(rows.into_iter().map(|r| {
            h_flex()
                .w_full()
                .px_4()
                .py_2()
                .gap_3()
                .text_sm()
                .border_t_1()
                .border_color(c(LINE))
                .hover(|d| d.bg(ca(ACC, 0.05)))
                .children(r.into_iter().zip(cols).map(|(e, (_, w))| cell(*w).child(e)))
        }))
}

pub fn toast_ok(t: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    window.push_notification(Notification::success(t), cx);
}
pub fn toast_err(t: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    window.push_notification(Notification::error(t), cx);
}

/// Diálogo de confirmación para acciones que afectan a algo más que la vista.
pub fn confirm(title: &str, text: String, ok: &str, window: &mut Window, cx: &mut App, run: impl Fn(&mut Window, &mut App) + 'static) {
    let (title, ok) = (title.to_string(), ok.to_string());
    let run = std::rc::Rc::new(run);
    window.open_alert_dialog(cx, move |d, _, _| {
        let run = run.clone();
        d.confirm()
            .title(title.clone())
            .description(text.clone())
            .ok_text(ok.clone())
            .cancel_text("Cancelar")
            .on_ok(move |_, window, cx| {
                run(window, cx);
                true
            })
    });
}

pub fn input<T: 'static>(ph: &str, val: &str, window: &mut Window, cx: &mut Context<T>) -> Entity<InputState> {
    let (ph, val) = (ph.to_string(), val.to_string());
    cx.new(|cx| InputState::new(window, cx).placeholder(ph).default_value(val))
}
pub fn textarea<T: 'static>(ph: &str, val: &str, rows: usize, window: &mut Window, cx: &mut Context<T>) -> Entity<TextareaState> {
    let (ph, val) = (ph.to_string(), val.to_string());
    cx.new(|cx| TextareaState::new(window, cx).auto_grow(rows, 12).placeholder(ph).default_value(val))
}

/// Opción de un desplegable: etiqueta visible + valor real.
#[derive(Clone)]
pub struct Opt {
    pub label: SharedString,
    pub value: String,
}
impl Opt {
    pub fn new(label: impl Into<SharedString>, value: impl Into<String>) -> Self {
        Self { label: label.into(), value: value.into() }
    }
}
impl SearchableListItem for Opt {
    type Value = String;
    fn title(&self) -> SharedString {
        self.label.clone()
    }
    fn value(&self) -> &String {
        &self.value
    }
}

/// Botón que rellena un campo con uno de los modelos conocidos (el campo sigue siendo libre).
pub fn model_menu(id: impl Into<ElementId>, target: &Entity<InputState>, models: Vec<String>) -> impl IntoElement {
    let target = target.clone();
    Button::new(id)
        .icon(IconName::ChevronDown)
        .ghost()
        .small()
        .tooltip("Elegir modelo")
        .disabled(models.is_empty())
        .dropdown_menu(move |menu, _, _| {
            models.iter().fold(menu.scrollable(true).max_h(px(320.)), |menu, m| {
                let (t, v) = (target.clone(), m.clone());
                menu.item(PopupMenuItem::new(m.clone()).on_click(move |_, window, cx| {
                    t.update(cx, |i, cx| i.set_value(v.clone(), window, cx));
                }))
            })
        })
}

pub fn agent_options(agents: &[Value]) -> Vec<Opt> {
    agents
        .iter()
        .filter(|a| a["enabled"] != false)
        .map(|a| Opt::new(format!("{} · {}", s(a, "name"), s(a, "role")), raw(a, "id")))
        .collect()
}
