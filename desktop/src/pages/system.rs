use super::prelude::*;

pub struct SystemPage {
    data: Option<(Value, Vec<Value>, Vec<Value>)>,
    error: Option<String>,
    skill_path: Entity<InputState>,
    mcp_name: Entity<InputState>,
    mcp_target: Entity<InputState>,
    transport: Entity<SelectState<Vec<Opt>>>,
}

impl SystemPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let tr: Vec<Opt> = ["sse", "http", "ws", "stdio"].iter().map(|t| Opt::new(*t, *t)).collect();
        let mut me = Self {
            data: None,
            error: None,
            skill_path: input("Ruta absoluta de la carpeta con SKILL.md", "", window, cx),
            mcp_name: input("nombre", "", window, cx),
            mcp_target: input("URL (o comando si es stdio)", "", window, cx),
            transport: cx.new(|cx| SelectState::new(tr, Some(IndexPath::default()), window, cx)),
        };
        me.load(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        get_all(window, cx, &["/doctor", "/skills", "/mcp"], |t: &mut Self, r, _, _| match r {
            Ok(v) => (t.data, t.error) = (Some((v[0].clone(), arr(&v[1]), arr(&v[2]))), None),
            Err(e) => t.error = Some(e.message),
        });
    }

    fn run(&mut self, m: Method, path: String, body: Option<Value>, ok: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, m, path, body, move |t: &mut Self, r, window, cx| match r {
            Ok(_) => {
                toast_ok(ok, window, cx);
                for i in [&t.skill_path, &t.mcp_name, &t.mcp_target] {
                    i.update(cx, |i, cx| i.set_value("", window, cx));
                }
                t.load(window, cx);
            }
            Err(e) => toast_err(e.message, window, cx),
        });
    }

    fn remove(&mut self, what: &str, path: String, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity();
        confirm(&format!("Quitar {what}"), format!("Se quitará «{name}» del gateway."), "Quitar", window, cx, move |w, cx| {
            me.update(cx, |t, cx| t.run(Method::DELETE, path.clone(), None, "Quitado", w, cx))
        });
    }

    fn add_mcp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let v = |i: &Entity<InputState>| i.read(cx).value().trim().to_string();
        let (name, target) = (v(&self.mcp_name), v(&self.mcp_target));
        let tr = self.transport.read(cx).selected_value().cloned().unwrap_or_default();
        if name.is_empty() || target.is_empty() {
            return toast_err("Faltan el nombre o el destino", window, cx);
        }
        let mut body = json!({ "name": name, "transport": tr });
        if tr == "stdio" {
            // «cmd arg1 arg2»: el gateway espera comando y argumentos por separado.
            let mut parts = target.split_whitespace();
            body["command"] = json!(parts.next());
            body["args"] = json!(parts.collect::<Vec<_>>());
        } else {
            body["url"] = json!(target);
        }
        self.run(Method::POST, "/mcp".into(), Some(body), "MCP registrado (desactivado)", window, cx);
    }
}

impl Render for SystemPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let reload = Button::new("reload").icon(IconName::RefreshCw).ghost().tooltip("Actualizar").on_click(cx.listener(|t, _, w, cx| t.load(w, cx)));
        let Some((d, skills, mcp)) = self.data.clone() else {
            return page("system", "Sistema", "", reload, muted(self.error.clone().unwrap_or_else(|| "Cargando…".into()))).into_any_element();
        };
        let sandbox = if d["sandbox_available"] == true { pill("disponible", OK) }
            else if d["allow_unsandboxed"] == true { pill("NO — sin confinar, forzado", BAD) }
            else { pill("no disponible (se bloquea)", WARN) };
        let skill_rows = skills.iter().enumerate().map(|(i, k)| {
            let name = raw(k, "name");
            vec![
                div().child(name.clone()).into_any_element(),
                muted(s(k, "category")).into_any_element(),
                muted(s(k, "version")).into_any_element(),
                muted(cut(&s(k, "description"), 160)).into_any_element(),
                Button::new(("rm-skill", i)).label("Quitar").ghost().small()
                    .on_click(cx.listener(move |t, _, w, cx| t.remove("la skill", format!("/skills/{}", enc(&name)), &name, w, cx))).into_any_element(),
            ]
        }).collect();
        let mcp_rows = mcp.iter().enumerate().map(|(i, m)| {
            let name = if raw(m, "name").is_empty() { raw(m, "id") } else { raw(m, "name") };
            let on = m["enabled"] == true;
            let (n1, n2) = (name.clone(), name.clone());
            vec![
                div().child(name).into_any_element(),
                muted(s(m, "transport")).into_any_element(),
                h_flex().child(if on { pill("activo", OK) } else { pill("desactivado", MUTED) }).into_any_element(),
                h_flex().gap_2()
                    .child(Button::new(("tog", i)).label(if on { "Desactivar" } else { "Activar" }).small().on_click(cx.listener(move |t, _, w, cx| {
                        t.run(Method::POST, format!("/mcp/{}/{}", enc(&n1), if on { "disable" } else { "enable" }), None, if on { "MCP desactivado" } else { "MCP activado" }, w, cx)
                    })))
                    .child(Button::new(("rm-mcp", i)).label("Quitar").ghost().small().on_click(cx.listener(move |t, _, w, cx| t.remove("el MCP", format!("/mcp/{}", enc(&n2)), &n2, w, cx))))
                    .into_any_element(),
            ]
        }).collect();
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |x, e| x.child(div().text_color(c(BAD)).child(e)))
            .child(
                card()
                    .child(h_flex().gap_3().flex_wrap().child(muted("Plataforma")).child(s(&d, "platform")).child(muted("Sandbox del worker")).child(sandbox)
                        .child(muted("Navegador Obscura")).child(if d["obscura_mcp"] == true { pill("instalado", OK) } else { pill("ausente", MUTED) }))
                    .child(heading("Herramientas externas"))
                    .child(h_flex().flex_wrap().gap_2().children(arr(&d["tools"]).iter().map(|t| pill(s(t, "name"), if t["ok"] == true { OK } else { MUTED })))),
            )
            .child(heading(&format!("Servidores MCP ({})", mcp.len())))
            .child(table(&[("Nombre", 2.), ("Transporte", 1.), ("Estado", 1.), ("", -210.)], mcp_rows, "Ninguno registrado."))
            .child(card()
                .child(h_flex().gap_3().items_end()
                    .child(field("Nombre", Input::new(&self.mcp_name)).w(px(170.)))
                    .child(field("Transporte", Select::new(&self.transport)).w(px(120.)))
                    .child(field("Destino", Input::new(&self.mcp_target)).flex_1())
                    .child(Button::new("add-mcp").label("Registrar").primary().on_click(cx.listener(|t, _, w, cx| t.add_mcp(w, cx)))))
                .child(muted("Nace desactivado. Los MCP stdio exigen arrancar el gateway con --allow-cli-exec.").text_xs()))
            .child(heading(&format!("Skills ({})", skills.len())))
            .child(card().child(h_flex().gap_3().items_end()
                .child(field("Añadir skill", Input::new(&self.skill_path)).flex_1())
                .child(Button::new("add-skill").label("Añadir").primary().on_click(cx.listener(|t, _, w, cx| {
                    let p = t.skill_path.read(cx).value().trim().to_string();
                    if !p.is_empty() { t.run(Method::POST, "/skills".into(), Some(json!({ "path": p })), "Skill añadida", w, cx) }
                })))))
            .child(table(&[("Skill", 2.), ("Categoría", 1.), ("Versión", -80.), ("Descripción", 4.), ("", -90.)], skill_rows, "Sin skills."));
        page("system", "Sistema", "Entorno, servidores MCP y skills. Los cambios valen desde el siguiente turno de los agentes.", reload, body).into_any_element()
    }
}
