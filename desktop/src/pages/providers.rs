use super::prelude::*;
use crate::shell::Nav;
use std::collections::HashMap;

struct Card {
    key: Entity<InputState>,
    base: Entity<InputState>,
    model: Entity<InputState>,
}

pub struct ProvidersPage {
    data: Value,
    cards: HashMap<String, Card>,
    catalog: HashMap<String, Vec<String>>,
    live: HashMap<String, Vec<String>>,
    /// Estado del servidor local (texto, color).
    server: Option<(String, u32)>,
    restart_needed: bool,
    error: Option<String>,
}
impl EventEmitter<Nav> for ProvidersPage {}

const LOCAL: &str = "hiveagents";
const LOCAL_URL: &str = "https://llm.hiveagents.io/v1";

impl ProvidersPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut me = Self { data: Value::Null, cards: HashMap::new(), catalog: HashMap::new(), live: HashMap::new(), server: None, restart_needed: false, error: None };
        me.load(window, cx);
        me.detect(LOCAL.into(), false, window, cx);
        me.refresh_server(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        get_all(window, cx, &["/providers", "/models"], |t: &mut Self, r, window, cx| match r {
            Ok(v) => {
                t.data = v[0].clone();
                t.catalog = super::agents::catalog(&v[1]);
                for p in arr(&t.data["providers"]) {
                    if t.cards.contains_key(&raw(&p, "id")) {
                        continue; // no pisar lo que se esté escribiendo
                    }
                    let ph = if p["key_set"] == true { "•••••••• (vacío = conservar)" } else { "pega aquí la API key" };
                    let key = cx.new(|cx| InputState::new(window, cx).placeholder(ph).masked(true));
                    let card = Card { key, base: input("la integrada del proveedor", &raw(&p, "base_url"), window, cx), model: input("modelo", &raw(&p, "model"), window, cx) };
                    t.cards.insert(raw(&p, "id"), card);
                }
            }
            Err(e) => t.error = Some(e.message),
        });
    }

    fn save(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(k) = self.cards.get(&id) else { return };
        let v = |i: &Entity<InputState>| Some(i.read(cx).value().trim().to_string()).filter(|x| !x.is_empty());
        let body = json!({ "api_key": v(&k.key), "base_url": v(&k.base), "model": v(&k.model) });
        call(window, cx, Method::PUT, format!("/providers/{}", enc(&id)), Some(body), move |t: &mut Self, r, window, cx| match r {
            Ok(_) => {
                if let Some(k) = t.cards.get(&id) {
                    k.key.update(cx, |i, cx| i.set_value("", window, cx)); // el secreto no se queda en pantalla
                }
                t.restart_needed = true;
                toast_ok(format!("{id}: guardado"), window, cx);
                t.load(window, cx);
            }
            Err(e) => toast_err(format!("{id}: {}", e.message), window, cx),
        });
    }

    fn make_default(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(k) = self.cards.get(&id) else { return };
        let model = k.model.read(cx).value().trim().to_string();
        let body = json!({ "id": id, "model": if model.is_empty() { Value::Null } else { json!(model) } });
        call(window, cx, Method::PUT, "/providers/default", Some(body), move |t: &mut Self, r, window, cx| match r {
            Ok(_) => {
                t.restart_needed = true;
                toast_ok(format!("{id} será el proveedor por defecto al reiniciar"), window, cx);
            }
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn detect(&mut self, id: String, loud: bool, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, format!("/providers/{}/live-models", enc(&id)), None, move |t: &mut Self, r, window, cx| match r {
            Ok(v) => {
                let ids: Vec<String> = arr(&v["models"]).iter().map(|m| raw(m, "id")).collect();
                if loud {
                    toast_ok(format!("{id}: {} modelos detectados", ids.len()), window, cx);
                }
                t.live.insert(id, ids);
            }
            Err(e) if loud => toast_err(format!("{id}: {}", e.message), window, cx),
            Err(_) => {}
        });
    }

    fn refresh_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, format!("/providers/{LOCAL}/server-status"), None, |t: &mut Self, r, window, cx| {
            let loading = matches!(&r, Ok(v) if v["loading"] == true);
            t.server = Some(match r {
                Ok(_) if loading => ("cargando modelo…".into(), WARN),
                Ok(v) if v["loaded"] == true => (format!("cargado: {}", s(&v, "model")), OK),
                Ok(v) if !v["error"].is_null() => (format!("error: {}", s(&v, "error")), BAD),
                Ok(_) => ("sin modelo cargado".into(), MUTED),
                Err(_) => ("no responde".into(), BAD),
            });
            if loading {
                cx.spawn_in(window, async move |this, cx| {
                    cx.background_executor().timer(std::time::Duration::from_secs(2)).await;
                    this.update_in(cx, |t, w, cx| t.refresh_server(w, cx)).ok();
                })
                .detach();
            }
        });
    }

    fn ask_load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let model = self.cards.get(LOCAL).map(|k| k.model.read(cx).value().trim().to_string()).unwrap_or_default();
        if model.is_empty() {
            return toast_err("Elige primero un modelo", window, cx);
        }
        let me = cx.entity();
        confirm("Cargar modelo", format!("Se cargará «{model}» en el servidor de {LOCAL}. Afecta a TODOS los clientes de ese servidor."), "Cargar", window, cx, move |w, cx| {
            let body = json!({ "model": model });
            me.update(cx, |_, cx| {
                call(w, cx, Method::POST, format!("/providers/{LOCAL}/load-model"), Some(body), |t: &mut Self, r, w, cx| match r {
                    Ok(_) => {
                        toast_ok("Carga solicitada", w, cx);
                        t.refresh_server(w, cx);
                    }
                    Err(e) => toast_err(e.message, w, cx),
                })
            });
        });
    }

    fn card(&self, p: &Value, cx: &mut Context<Self>) -> Option<AnyElement> {
        let id = raw(p, "id");
        let k = self.cards.get(&id)?;
        let (def, key, local) = (p["is_default"] == true, p["key_set"] == true, id == LOCAL);
        let models = self.live.get(&id).or_else(|| self.catalog.get(&id)).cloned().unwrap_or_default();
        let bid = |x: &str| SharedString::from(format!("{x}-{id}"));
        let (i1, i2, i3) = (id.clone(), id.clone(), id.clone());
        let base = k.base.clone();
        Some(
            card()
                .w(px(420.))
                .flex_grow(1.)
                .when(def, |d| d.border_color(ca(ACC, 0.6)))
                .child(h_flex().gap_2().child(div().flex_1().font_weight(FontWeight::BOLD).child(id.clone()))
                    .when(def, |d| d.child(pill("por defecto", ACC)))
                    .child(if key { pill("clave guardada", OK) } else { pill("sin clave", MUTED) }))
                .child(field("API key", Input::new(&k.key).small()))
                .child(field("URL base", h_flex().gap_2().child(Input::new(&k.base).small().flex_1()).when(local, |d| {
                    d.child(Button::new(bid("preset")).label("Usar la de HiveAgents").small().tooltip(LOCAL_URL).on_click(move |_, w, cx| base.update(cx, |b, cx| b.set_value(LOCAL_URL, w, cx))))
                })))
                .child(field("Modelo por defecto", h_flex().gap_1().child(Input::new(&k.model).small().flex_1()).child(model_menu(bid("mm"), &k.model, models))))
                .when(local, |d| {
                    let (t, col) = self.server.clone().unwrap_or(("consultando…".into(), MUTED));
                    d.child(h_flex().gap_2().child(muted("Servidor:")).child(div().flex_1().min_w_0().text_sm().text_color(c(col)).child(t))
                        .child(Button::new(bid("load")).label("Cargar modelo").small().on_click(cx.listener(|t, _, w, cx| t.ask_load(w, cx)))))
                })
                .child(div().flex_1())
                .child(h_flex().gap_2()
                    .child(Button::new(bid("save")).label("Guardar").primary().small().on_click(cx.listener(move |t, _, w, cx| t.save(i1.clone(), w, cx))))
                    .child(Button::new(bid("detect")).label("Detectar modelos").small().on_click(cx.listener(move |t, _, w, cx| t.detect(i2.clone(), true, w, cx))))
                    .child(Button::new(bid("def")).label("Usar por defecto").small().disabled(def).on_click(cx.listener(move |t, _, w, cx| t.make_default(i3.clone(), w, cx)))))
                .into_any_element(),
        )
    }
}

impl Render for ProvidersPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut ps = arr(&self.data["providers"]);
        ps.sort_by_key(|p| (p["is_default"] != true, !raw(p, "id").starts_with(LOCAL), p["key_set"] != true, raw(p, "id")));
        let cards: Vec<_> = ps.iter().filter_map(|p| self.card(p, cx)).collect();
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .when(self.restart_needed, |d| {
                d.child(card().border_color(ca(WARN, 0.5)).child(h_flex().gap_3()
                    .child(div().flex_1().child("Hay cambios guardados que se aplican al reiniciar el gateway."))
                    .child(Button::new("restart").label("Reiniciar gateway").small().on_click(cx.listener(|_, _, _, cx| cx.emit(Nav::RestartGateway))))))
            })
            .child(h_flex().flex_wrap().items_stretch().gap_4().children(cards));
        page("providers", "Proveedores", "Las claves se guardan cifradas en el gateway y nunca se vuelven a mostrar.", div(), body)
    }
}
