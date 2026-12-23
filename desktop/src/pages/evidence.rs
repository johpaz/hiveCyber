use super::prelude::*;
use std::collections::HashMap;

pub struct EvidencePage {
    items: Vec<Value>,
    loaded: bool,
    error: Option<String>,
    /// id → resultado de la última verificación.
    checks: HashMap<String, Result<(), String>>,
}

impl EvidencePage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut me = Self { items: vec![], loaded: false, error: None, checks: HashMap::new() };
        me.load(window, cx);
        me
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, "/artifacts", None, |t: &mut Self, r, _, _| {
            t.loaded = true;
            match r {
                Ok(v) => (t.items, t.error) = (arr(&v), None),
                Err(e) => t.error = Some(e.message),
            }
        });
    }

    fn verify(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        call(window, cx, Method::GET, format!("/artifacts/{}/inspect", enc(&id)), None, move |t: &mut Self, r, _, _| {
            let v = match r {
                Ok(v) if v["ok"] == true => Ok(()),
                Ok(v) => Err(s(&v, "error")),
                Err(e) => Err(e.message),
            };
            t.checks.insert(id, v);
        });
    }

    fn download(&mut self, id: &str, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        // El nombre viene del artefacto: solo se usa su último componente.
        let name = std::path::Path::new(name).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "evidencia".into());
        let dir = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_default();
        let dest = cx.prompt_for_new_path(&dir, Some(&name));
        let fut = cx.global::<Api>().download(format!("/artifacts/{}", enc(id)));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(path))) = dest.await else { return };
            let r = match fut.await {
                Ok(bytes) => {
                    let p = path.clone();
                    cx.background_executor().spawn(async move { write_private(&p, &bytes) }).await.map_err(|e| e.to_string())
                }
                Err(e) => Err(e.message),
            };
            this.update_in(cx, |_, w, cx| match r {
                Ok(()) => toast_ok(format!("Guardado en {}", path.display()), w, cx),
                Err(e) => toast_err(format!("No se pudo guardar: {e}"), w, cx),
            })
            .ok();
        })
        .detach();
    }
}

/// La evidencia puede ser sensible: se guarda 0600, como en el gateway.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(bytes)
}

fn human(n: u64) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1048575 => format!("{:.1} KB", n as f64 / 1024.),
        _ => format!("{:.1} MB", n as f64 / 1048576.),
    }
}

impl Render for EvidencePage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let rows = self.items.iter().enumerate().map(|(i, a)| {
            let (id, name) = (raw(a, "id"), raw(a, "name"));
            let (vid, active) = (id.clone(), a["status"] == "active");
            vec![
                div().child(name.clone()).into_any_element(),
                muted(s(a, "mime_type")).into_any_element(),
                muted(human(a["size"].as_u64().unwrap_or(0))).into_any_element(),
                mono(cut(&raw(a, "sha256"), 12)).into_any_element(),
                match self.checks.get(&id) {
                    None => muted("sin verificar").into_any_element(),
                    Some(Ok(())) => h_flex().child(pill("íntegro", OK)).into_any_element(),
                    Some(Err(e)) => div().text_sm().text_color(c(BAD)).child(e.clone()).into_any_element(),
                },
                muted(if active { raw(a, "expires_at").chars().take(10).collect() } else { "vencido".to_string() }).into_any_element(),
                h_flex().gap_2()
                    .child(Button::new(("ver", i)).label("Verificar").small().on_click(cx.listener(move |t, _, w, cx| t.verify(vid.clone(), w, cx))))
                    .child(Button::new(("dl", i)).label("Guardar…").small().disabled(!active).on_click(cx.listener(move |t, _, w, cx| t.download(&id, &name, w, cx))))
                    .into_any_element(),
            ]
        }).collect();
        let body = v_flex().gap_4()
            .when_some(self.error.clone(), |d, e| d.child(div().text_color(c(BAD)).child(e)))
            .child(table(&[("Nombre", 3.), ("Tipo", 1.5), ("Tamaño", -80.), ("sha256", -110.), ("Integridad", 1.5), ("Caduca", -100.), ("", -190.)], rows,
                if self.loaded { "Sin artefactos todavía." } else { "Cargando…" }));
        page("evidence", "Evidencia", "Capturas y archivos con secretos redactados. «Verificar» recalcula el sha256 del archivo en disco.",
            Button::new("reload").icon(IconName::RefreshCw).ghost().tooltip("Actualizar").on_click(cx.listener(|t, _, w, cx| t.load(w, cx))), body)
    }
}
