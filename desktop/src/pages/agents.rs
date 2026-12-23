use super::prelude::*;
use std::collections::HashMap;

struct Row {
    provider: Entity<SelectState<Vec<Opt>>>,
    model: Entity<InputState>,
    _sub: Subscription,
}

pub struct AgentsPage {
    agents: Vec<Value>,
    rows: HashMap<String, Row>,
    providers: Vec<String>,
    default_provider: String,
    models: HashMap<String, Vec<String>>,
    error: Option<String>,
}

/// provider → modelos del catálogo integrado.
pub fn catalog(models: &Value) -> HashMap<String, Vec<String>> {
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    for x in arr(models) {
        m.entry(raw(&x, "provider_id")).or_default().push(raw(&x, "model_id"));
    }
    m
}

impl AgentsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        get_all(window, cx, &["/agents", "/providers", "/models"], |t: &mut Self, r, window, cx| match r {
            Ok(v) => {
                t.agents = arr(&v[0]);
                t.providers = arr(&v[1]["providers"]).iter().map(|p| raw(p, "id")).collect();
                t.default_provider = raw(&v[1], "default_provider");
                t.models = catalog(&v[2]);
                for a in t.agents.clone() {
                    t.add_row(&a, window, cx);
                }
                let mut used: Vec<String> = t.agents.iter().map(|a| t.provider_of(a)).collect();
                used.sort();
                used.dedup();
                for p in used {
                    t.fetch_live(p, window, cx);
                }
            }
            Err(e) => t.error = Some(e.message),
        });
        Self { agents: vec![], rows: HashMap::new(), providers: vec![], default_provider: String::new(), models: HashMap::new(), error: None }
    }

    fn provider_of(&self, a: &Value) -> String {
        let p = raw(a, "provider_id");
        if p.is_empty() { self.default_provider.clone() } else { p }
    }

    fn add_row(&mut self, a: &Value, window: &mut Window, cx: &mut Context<Self>) {
        let id = raw(a, "id");
        let mut opts = vec![Opt::new(format!("Por defecto ({})", self.default_provider), "")];
        opts.extend(self.providers.iter().map(|p| Opt::new(p.clone(), p.clone())));
        let cur = raw(a, "provider_id");
        let ix = opts.iter().position(|o| o.value == cur).unwrap_or(0);
        let provider = cx.new(|cx| SelectState::new(opts, Some(IndexPath::default().row(ix)), window, cx).searchable(true));
        let model = input("el del proveedor", &raw(a, "model_id"), window, cx);
        let rid = id.clone();
        let _sub = cx.subscribe_in(&provider, window, move |t, _, e: &SelectEvent<Vec<Opt>>, window, cx| {
            let SelectEvent::Confirm(Some(p)) = e else { return };
            if let Some(r) = t.rows.get(&rid) {
                r.model.update(cx, |m, cx| m.set_value("", window, cx)); // el modelo era de otro proveedor
            }
            let p = if p.is_empty() { t.default_provider.clone() } else { p.clone() };
            t.fetch_live(p, window, cx);
            cx.notify();
        });
        self.rows.insert(id, Row { provider, model, _sub });
    }

    /// Lo que el servidor del proveedor ofrece de verdad; si no responde, queda el catálogo.
    fn fetch_live(&mut self, p: String, window: &mut Window, cx: &mut Context<Self>) {
        if p.is_empty() {
            return;
        }
        call(window, cx, Method::GET, format!("/providers/{}/live-models", enc(&p)), None, move |t: &mut Self, r, _, _| {
            if let Ok(v) = r {
                t.models.insert(p, arr(&v["models"]).iter().map(|m| raw(m, "id")).collect());
            }
        });
    }

    fn apply(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(r) = self.rows.get(&id) else { return };
        let provider = r.provider.read(cx).selected_value().cloned().unwrap_or_default();
        let model = r.model.read(cx).value().trim().to_string();
        let path = format!("/agents/{}", enc(&id));
        call(window, cx, Method::PUT, format!("{path}/provider"), Some(json!({ "provider": provider })), move |_: &mut Self, r, window, cx| match r {
            Err(e) => toast_err(format!("{id}: {}", e.message), window, cx),
            Ok(_) => call(window, cx, Method::PUT, format!("{path}/model"), Some(json!({ "model": model })), move |t: &mut Self, r, window, cx| match r {
                Ok(a) => {
                    t.replace(a);
                    toast_ok(format!("{id}: proveedor y modelo guardados"), window, cx);
                }
                Err(e) => toast_err(format!("{id}: proveedor guardado, modelo no — {}", e.message), window, cx),
            }),
        });
    }

    fn toggle(&mut self, id: String, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::POST, format!("/agents/{}/{}", enc(&id), if on { "enable" } else { "disable" }), None, move |t: &mut Self, r, window, cx| match r {
            Ok(a) => {
                t.replace(a);
                toast_ok(format!("{id}: {}", if on { "habilitado" } else { "deshabilitado" }), window, cx);
            }
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn replace(&mut self, a: Value) {
        if let Some(x) = self.agents.iter_mut().find(|x| x["id"] == a["id"]) {
            *x = a;
        }
    }
}

impl Render for AgentsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let rows = self.agents.iter().filter_map(|a| {
            let id = raw(a, "id");
            let r = self.rows.get(&id)?;
            let on = a["enabled"] == true;
            let coord = a["role"] == "coordinator";
            let sel = r.provider.read(cx).selected_value().cloned().unwrap_or_default();
            let models = self.models.get(if sel.is_empty() { &self.default_provider } else { &sel }).cloned().unwrap_or_default();
            let (i1, i2) = (id.clone(), id.clone());
            Some(vec![
                v_flex().child(div().font_weight(FontWeight::SEMIBOLD).child(s(a, "name"))).child(muted(cut(&s(a, "description"), 90)).text_xs()).into_any_element(),
                h_flex().child(if on { pill("activo", OK) } else { pill("deshabilitado", MUTED) }).into_any_element(),
                Select::new(&r.provider).small().into_any_element(),
                h_flex().gap_1().child(Input::new(&r.model).small().flex_1()).child(model_menu(SharedString::from(format!("mm-{id}")), &r.model, models)).into_any_element(),
                h_flex().gap_2()
                    .child(Button::new(SharedString::from(format!("ap-{id}"))).label("Aplicar").primary().small().on_click(cx.listener(move |t, _, w, cx| t.apply(i1.clone(), w, cx))))
                    .child(Button::new(SharedString::from(format!("tg-{id}"))).label(if on { "Deshabilitar" } else { "Habilitar" }).small().disabled(coord)
                        .when(coord, |b| b.tooltip("El coordinador no se puede deshabilitar"))
                        .on_click(cx.listener(move |t, _, w, cx| t.toggle(i2.clone(), !on, w, cx))))
                    .into_any_element(),
            ])
        }).collect();
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .child(table(&[("Agente", 2.5), ("Estado", -120.), ("Proveedor", 1.6), ("Modelo", 2.4), ("", -210.)], rows, "Cargando…"));
        page("agents", "Agentes", "Proveedor y modelo por agente. «Por defecto» usa el proveedor global.", div(), body)
    }
}
