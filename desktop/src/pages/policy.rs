use super::prelude::*;
use crate::policy::{self as pol, Form, TargetForm, Tone};
use crate::shell::Nav;
use gpui_kit::component::checkbox::Checkbox;

struct Rule {
    base: Value,
    host: Entity<InputState>,
    paths: Entity<InputState>,
    methods: Entity<InputState>,
    rps: Entity<InputState>,
    own: bool,
}

/// Borrador guardado, pendiente de activar.
struct Draft {
    version: u64,
    diff: Vec<(Tone, String)>,
    confirmed: bool,
}

/// Guardar borrador → revisar diferencias → activar: dos pasos separados y auditados.
pub struct PolicyPage {
    active: Value,
    base: Value,
    loaded: bool,
    program: Entity<InputState>,
    rules: Vec<Rule>,
    excluded: Entity<TextareaState>,
    headers: Entity<TextareaState>,
    prohibited: Vec<String>,
    approval: Vec<String>,
    days: Entity<InputState>,
    from: Entity<InputState>,
    to: Entity<InputState>,
    why: Entity<TextareaState>,
    /// Controles que se relajan: hay que escribir el nombre exacto de cada uno.
    relax: Vec<(String, Entity<InputState>)>,
    draft: Option<Draft>,
    error: Option<String>,
    saving: bool,
    /// Resultado del formulario recién cargado, para detectar ediciones sin guardar.
    clean: Option<Value>,
}
impl EventEmitter<Nav> for PolicyPage {}

impl PolicyPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut me = Self {
            active: Value::Null,
            base: pol::empty_policy(),
            loaded: false,
            program: input("p. ej. acme-bugcrowd", "", window, cx),
            rules: vec![],
            excluded: textarea("un host por línea", "", 2, window, cx),
            headers: textarea("Nombre: valor (una por línea)", "", 2, window, cx),
            prohibited: vec![],
            approval: vec![],
            days: input("Mon, Tue, Wed…", "", window, cx),
            from: input("desde", "", window, cx),
            to: input("hasta", "", window, cx),
            why: textarea("Obligatoria si relajas algún control", "", 2, window, cx),
            relax: vec![],
            draft: None,
            error: None,
            saving: false,
            clean: None,
        };
        me.load(window, cx);
        me
    }

    /// Descarta la edición y vuelve a lo guardado en el gateway.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, "/engagement-policy", None, |t: &mut Self, r, window, cx| match r {
            Ok(v) => {
                let ver = |d: &Value| d["version"].as_u64().unwrap_or(0);
                t.active = v["active"].clone();
                let d = &v["latest_draft"];
                let newer = d.is_object() && ver(d) > ver(&t.active);
                t.base = if newer { d["policy"].clone() } else if t.active.is_object() { t.active["policy"].clone() } else { pol::empty_policy() };
                t.draft = newer.then(|| Draft { version: ver(d), diff: pol::diff(t.active.get("policy"), &d["policy"]), confirmed: false });
                t.relax.clear();
                t.error = None;
                t.loaded = true;
                t.fill(window, cx);
            }
            Err(e) => t.error = Some(e.message),
        });
    }

    fn fill(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let b = self.base.clone();
        let w = &b["time_windows"];
        let hour = |i: usize| w["allowed_hours_utc"][i].as_u64().map(|h| h.to_string()).unwrap_or_default();
        let days = pol::strs(&w["allowed_days"]).join(", ");
        for (i, v) in [(&self.program, raw(&b, "program")), (&self.days, days), (&self.from, hour(0)), (&self.to, hour(1))] {
            i.update(cx, |i, cx| i.set_value(v, window, cx));
        }
        for (i, v) in [(&self.excluded, pol::strs(&b["excluded"]).join("\n")), (&self.headers, pol::headers_text(&b)), (&self.why, String::new())] {
            i.update(cx, |i, cx| i.set_value(v, window, cx));
        }
        self.prohibited = pol::strs(&b["prohibited"]);
        self.approval = pol::strs(&b["require_human_approval"]);
        self.rules = arr(&b["targets"]).into_iter().map(|t| Self::rule(t, window, cx)).collect();
        self.clean = pol::build(&self.base, &self.form(cx)).ok();
    }

    fn rule(t: Value, window: &mut Window, cx: &mut Context<Self>) -> Rule {
        Rule {
            host: input("host, dominio o CIDR", &raw(&t, "host"), window, cx),
            paths: input("/api/**, /login", &pol::strs(&t["paths"]).join(", "), window, cx),
            methods: input("GET, POST", &pol::strs(&t["methods"]).join(", "), window, cx),
            rps: input("sin límite", &t["rate_limit_rps"].as_f64().map(|n| n.to_string()).unwrap_or_default(), window, cx),
            own: t["only_own_accounts"] == true,
            base: t,
        }
    }

    fn form(&self, cx: &App) -> Form {
        let i = |e: &Entity<InputState>| e.read(cx).value().to_string();
        let t = |e: &Entity<TextareaState>| e.read(cx).value().to_string();
        Form {
            program: i(&self.program),
            targets: self.rules.iter().map(|r| TargetForm {
                base: r.base.clone(), host: i(&r.host), paths: i(&r.paths), methods: i(&r.methods), rps: i(&r.rps), own_accounts: r.own,
            }).collect(),
            excluded: t(&self.excluded),
            headers: t(&self.headers),
            prohibited: self.prohibited.clone(),
            approval: self.approval.clone(),
            days: i(&self.days),
            from: i(&self.from),
            to: i(&self.to),
        }
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        cx.notify();
        let next = match pol::build(&self.base, &self.form(cx)) {
            Ok(p) => p,
            Err(e) => return self.error = Some(e),
        };
        let why = self.why.read(cx).value().trim().to_string();
        let loose = if self.active.is_object() { pol::loosened(&self.active["policy"], &next) } else { vec![] };
        if !loose.is_empty() {
            if self.relax.iter().map(|r| &r.0).ne(loose.iter()) {
                self.relax = loose.iter().map(|n| (n.clone(), input(n, "", window, cx))).collect();
                return; // primero se muestran las casillas de confirmación
            }
            if why.is_empty() {
                return self.error = Some("Escribe una justificación para relajar controles.".into());
            }
            if let Some((n, _)) = self.relax.iter().find(|(n, i)| i.read(cx).value().as_ref() != n.as_str()) {
                return self.error = Some(format!("Escribe exactamente «{n}» para confirmar."));
            }
        }
        self.relax.clear();
        self.saving = true;
        let body = json!({ "policy": next, "justification": if why.is_empty() { Value::Null } else { json!(why) } });
        call(window, cx, Method::PUT, "/engagement-policy", Some(body), |t: &mut Self, r, window, cx| {
            t.saving = false;
            match r {
                Ok(d) => {
                    toast_ok(format!("Borrador v{} guardado. Aún no está activo.", s(&d, "version")), window, cx);
                    t.load(window, cx);
                }
                Err(e) => t.error = Some(e.message),
            }
        });
    }

    fn activate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = self.draft.as_ref().filter(|d| d.confirmed) else { return };
        // Lo que se activa es el borrador guardado: no puede haber ediciones sin guardar.
        if pol::build(&self.base, &self.form(cx)).ok() != self.clean {
            return toast_err("Hay cambios sin guardar: guárdalos como borrador o descártalos antes de activar.", window, cx);
        }
        let v = d.version;
        call(window, cx, Method::POST, format!("/engagement-policy/{v}/activate"), None, move |t: &mut Self, r, window, cx| match r {
            Ok(_) => {
                toast_ok(format!("Política v{v} activada y auditada"), window, cx);
                cx.emit(Nav::ScopeChanged);
                t.load(window, cx);
            }
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn checks(&self, names: &'static [&'static str], approval: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let on = if approval { &self.approval } else { &self.prohibited };
        h_flex().flex_wrap().gap_y_2().children(names.iter().map(|n| {
            div().w(px(240.)).child(
                Checkbox::new(SharedString::from(format!("{}{n}", if approval { "a-" } else { "p-" })))
                    .label(label(n))
                    .checked(on.iter().any(|x| x == n))
                    .on_change(cx.listener(move |t, v: &bool, _, cx| {
                        let l = if approval { &mut t.approval } else { &mut t.prohibited };
                        l.retain(|x| x != n);
                        if *v { l.push(n.to_string()); }
                        cx.notify();
                    })),
            )
        }))
    }

    fn draft_card(&self, d: &Draft, cx: &mut Context<Self>) -> impl IntoElement {
        card()
            .border_color(ca(ACC, 0.6))
            .child(div().font_weight(FontWeight::BOLD).child(format!("Borrador v{} — revisa antes de activar", d.version)))
            .when(d.diff.is_empty(), |x| x.child(muted("Sin diferencias con la política activa.")))
            .children(d.diff.iter().map(|(t, l)| {
                let col = match t { Tone::Good => OK, Tone::Bad => BAD, Tone::Info => ACC };
                h_flex().gap_2().items_start().text_sm().child(div().mt_1p5().size_2().flex_none().rounded_full().bg(c(col))).child(div().flex_1().min_w_0().child(l.clone()))
            }))
            .child(Checkbox::new("authorized").label("Confirmo que este alcance está autorizado por el programa").checked(d.confirmed).on_change(cx.listener(|t, v: &bool, _, cx| {
                if let Some(d) = &mut t.draft { d.confirmed = *v }
                cx.notify();
            })))
            .child(h_flex().child(Button::new("activate").label(format!("Activar v{}", d.version)).primary().disabled(!d.confirmed).on_click(cx.listener(|t, _, w, cx| t.activate(w, cx)))))
    }
}

/// Nombre legible; el identificador técnico se conserva entre paréntesis en las confirmaciones.
fn label(n: &str) -> &'static str {
    match n {
        "denial_of_service" => "Denegación de servicio",
        "credential_stuffing" => "Credential stuffing",
        "social_engineering" => "Ingeniería social",
        "automated_scanning" => "Escaneo automatizado",
        "data_access" => "Acceso a datos",
        "destructive_test" => "Pruebas destructivas",
        "social_media_contact" => "Contacto por redes sociales",
        "physical_testing" => "Pruebas físicas",
        "exploit" => "Explotación",
        "credential_use" => "Uso de credenciales",
        _ => "Otro",
    }
}

impl Render for PolicyPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sub = if self.active.is_object() {
            format!("Activa: v{} · {}. Guardar crea un borrador; los agentes no cambian de alcance hasta activarlo.", s(&self.active, "version"), s(&self.active["policy"], "program"))
        } else {
            "No hay política activa: chat y runs están bloqueados. Guardar crea un borrador que después activas.".into()
        };
        let discard = Button::new("discard").label("Descartar cambios").ghost().on_click(cx.listener(|t, _, w, cx| t.load(w, cx)));
        if !self.loaded {
            return page("policy", "Alcance", "", div(), muted(self.error.clone().unwrap_or_else(|| "Cargando…".into()))).into_any_element();
        }
        let rules = self.rules.iter().enumerate().map(|(i, r)| {
            h_flex().gap_2().items_end().pb_1()
                .child(field("Host", Input::new(&r.host).small()).flex_1())
                .child(field("Rutas", Input::new(&r.paths).small()).flex_1())
                .child(field("Métodos", Input::new(&r.methods).small()).w(px(150.)))
                .child(field("Req/s", Input::new(&r.rps).small()).w(px(90.)))
                .child(div().pb_1().child(Checkbox::new(("own", i)).label("Solo cuentas propias").checked(r.own).on_change(cx.listener(move |t, v: &bool, _, cx| {
                    t.rules[i].own = *v;
                    cx.notify();
                }))))
                .child(Button::new(("rm", i)).icon(IconName::Close).ghost().small().tooltip("Quitar regla").on_click(cx.listener(move |t, _, _, cx| {
                    t.rules.remove(i);
                    cx.notify();
                })))
        }).collect::<Vec<_>>();
        let ai = &self.base["ai_policy"];
        let body = v_flex().gap_4()
            .when_some(self.draft.as_ref(), |d, x| d.child(self.draft_card(x, cx)))
            .child(card().child(field("Programa", Input::new(&self.program)).w(px(360.))))
            .child(card()
                .child(heading("Reglas en alcance").pt_0())
                .when(rules.is_empty(), |d| d.child(muted("Sin reglas. Añade al menos una.")))
                .children(rules)
                .child(h_flex().child(Button::new("add").label("Añadir regla").icon(IconName::Plus).small().on_click(cx.listener(|t, _, w, cx| {
                    let r = Self::rule(json!({ "host": "", "paths": ["/**"], "methods": ["GET"] }), w, cx);
                    t.rules.push(r);
                    cx.notify();
                })))))
            .child(h_flex().gap_4().items_stretch()
                .child(card().flex_1().child(field("Exclusiones (una por línea)", Textarea::new(&self.excluded))))
                .child(card().flex_1().child(field("Cabeceras obligatorias (Nombre: valor)", Textarea::new(&self.headers)))))
            .child(card().child(heading("Actividades prohibidas").pt_0()).child(self.checks(&pol::PROHIBITED, false, cx)))
            .child(card().child(heading("Requieren aprobación humana").pt_0()).child(self.checks(&pol::APPROVAL, true, cx)))
            .child(card().child(heading("Ventana horaria (UTC, opcional)").pt_0()).child(h_flex().gap_3()
                .child(field("Días", Input::new(&self.days)).w(px(320.)))
                .child(field("Desde (0–23)", Input::new(&self.from)).w(px(110.)))
                .child(field("Hasta (0–23)", Input::new(&self.to)).w(px(110.)))))
            .when(ai.is_object(), |d| d.child(muted(format!(
                "Política de IA (se conserva al guardar): declarar uso de IA {} · envío autónomo {}",
                if ai["disclosure_required"] == false { "no" } else { "sí" }, if ai["autonomous_submission_allowed"] == true { "PERMITIDO" } else { "no permitido" }))))
            .child(card()
                .child(field("Justificación", Textarea::new(&self.why)))
                .when(!self.relax.is_empty(), |d| {
                    d.child(div().text_sm().text_color(c(WARN)).child("Vas a RELAJAR controles. Escribe el nombre exacto de cada uno y vuelve a guardar:"))
                        .children(self.relax.iter().map(|(n, i)| field(n, Input::new(i).small()).w(px(360.))))
                })
                .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
                .child(h_flex().child(Button::new("save").label("Guardar borrador").primary().loading(self.saving).on_click(cx.listener(|t, _, w, cx| t.save(w, cx))))));
        page("policy", "Alcance", &sub, discard, body).into_any_element()
    }
}
