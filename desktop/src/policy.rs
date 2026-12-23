//! Lógica pura del editor de alcance: formulario → política, diferencias y relajaciones.
//! `build` parte SIEMPRE de la política base, así lo que el formulario no edita
//! (`ai_policy`, `knowledge`, campos futuros) nunca se pierde al guardar.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const PROHIBITED: [&str; 8] = [
    "denial_of_service", "credential_stuffing", "social_engineering", "automated_scanning",
    "data_access", "destructive_test", "social_media_contact", "physical_testing",
];
pub const APPROVAL: [&str; 4] = ["exploit", "data_access", "destructive_test", "credential_use"];

pub struct TargetForm {
    /// Regla original (o `{}` si es nueva).
    pub base: Value,
    pub host: String,
    pub paths: String,
    pub methods: String,
    pub rps: String,
    pub own_accounts: bool,
}

pub struct Form {
    pub program: String,
    pub targets: Vec<TargetForm>,
    pub excluded: String,
    pub headers: String,
    pub prohibited: Vec<String>,
    pub approval: Vec<String>,
    pub days: String,
    pub from: String,
    pub to: String,
}

pub fn empty_policy() -> Value {
    // Sin política previa: todas las prohibiciones activas.
    json!({ "program": "", "targets": [], "excluded": [], "prohibited": PROHIBITED,
            "require_human_approval": ["exploit", "credential_use"] })
}

pub fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn csv(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

pub fn headers_text(p: &Value) -> String {
    headers(p).iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n")
}

fn headers(p: &Value) -> BTreeMap<String, String> {
    p["required_headers"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect())
        .unwrap_or_default()
}

fn hour(s: &str) -> Result<Option<u64>, String> {
    match s.trim() {
        "" => Ok(None),
        t => t.parse::<u64>().ok().filter(|h| *h <= 23).map(Some).ok_or_else(|| format!("hora inválida: «{t}» (0–23)")),
    }
}

/// Entradas mal escritas son un error: nunca se descartan en silencio.
pub fn build(base: &Value, f: &Form) -> Result<Value, String> {
    let mut p = base.as_object().cloned().unwrap_or_default();
    if f.program.trim().is_empty() {
        return Err("escribe el nombre del programa".into());
    }
    let mut targets = vec![];
    for t in &f.targets {
        let host = t.host.trim();
        if host.is_empty() {
            return Err("hay una regla sin host: complétala o quítala".into());
        }
        let mut r = t.base.as_object().cloned().unwrap_or_default();
        r.insert("host".into(), json!(host));
        r.insert("paths".into(), json!(csv(&t.paths)));
        r.insert("methods".into(), json!(csv(&t.methods).iter().map(|m| m.to_uppercase()).collect::<Vec<_>>()));
        r.insert("only_own_accounts".into(), json!(t.own_accounts));
        match t.rps.trim() {
            "" => { r.remove("rate_limit_rps"); }
            s => {
                let n = s.replace(',', ".").parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0)
                    .ok_or_else(|| format!("{host}: req/s inválido «{s}»"))?;
                r.insert("rate_limit_rps".into(), json!(n));
            }
        }
        targets.push(Value::Object(r));
    }
    if targets.is_empty() {
        return Err("añade al menos una regla de alcance".into());
    }

    let mut hs = Map::new();
    for line in f.headers.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':').ok_or_else(|| format!("cabecera inválida «{line}» (usa Nombre: valor)"))?;
        if k.trim().is_empty() || v.trim().is_empty() {
            return Err(format!("cabecera incompleta «{line}»"));
        }
        hs.insert(k.trim().into(), json!(v.trim()));
    }

    let (h0, h1) = (hour(&f.from)?, hour(&f.to)?);
    let days = csv(&f.days);
    let hours = match (h0, h1) {
        (Some(a), Some(b)) => json!([a, b]),
        (None, None) => Value::Null,
        _ => return Err("la ventana horaria necesita hora de inicio y de fin".into()),
    };
    if days.is_empty() && hours.is_null() {
        p.remove("time_windows");
    } else {
        let mut w = base["time_windows"].as_object().cloned().unwrap_or_default();
        w.insert("allowed_days".into(), json!(days));
        if hours.is_null() { w.remove("allowed_hours_utc"); } else { w.insert("allowed_hours_utc".into(), hours); }
        p.insert("time_windows".into(), Value::Object(w));
    }

    p.insert("program".into(), json!(f.program.trim()));
    p.insert("targets".into(), json!(targets));
    p.insert("excluded".into(), json!(f.excluded.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>()));
    p.insert("prohibited".into(), json!(f.prohibited));
    p.insert("require_human_approval".into(), json!(f.approval));
    if hs.is_empty() { p.remove("required_headers"); } else { p.insert("required_headers".into(), Value::Object(hs)); }
    Ok(Value::Object(p))
}

fn gone(cur: &Value, next: &Value, key: &str) -> Vec<String> {
    let n = strs(&next[key]);
    strs(&cur[key]).into_iter().filter(|x| !n.contains(x)).collect()
}

/// Controles que se relajan respecto a la política activa: cada uno se confirma a mano.
pub fn loosened(cur: &Value, next: &Value) -> Vec<String> {
    let mut v = gone(cur, next, "prohibited");
    v.extend(gone(cur, next, "require_human_approval"));
    let n = headers(next);
    v.extend(headers(cur).into_iter().filter(|(k, x)| n.get(k) != Some(x)).map(|(k, _)| k));
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone())); // data_access y destructive_test están en ambas listas
    v
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Tone { Good, Bad, Info }

pub fn diff(cur: Option<&Value>, next: &Value) -> Vec<(Tone, String)> {
    let null = Value::Null;
    let cur = cur.unwrap_or(&null);
    let mut out = vec![];
    let mut add = |tone, label: &str, items: Vec<String>| {
        if !items.is_empty() {
            out.push((tone, format!("{label}: {}", items.join(", "))));
        }
    };
    let rules = |p: &Value| -> Vec<Value> { p["targets"].as_array().cloned().unwrap_or_default() };
    let host = |r: &Value| r["host"].as_str().unwrap_or("").to_string();
    let (a, b) = (rules(cur), rules(next));
    let uniq = |mut v: Vec<String>| { v.sort(); v.dedup(); v };
    let of = |rs: &[Value], h: &str| -> Vec<Value> { rs.iter().filter(|r| host(r) == h).cloned().collect() };
    let (ha, hb) = (uniq(a.iter().map(host).collect()), uniq(b.iter().map(host).collect()));
    add(Tone::Bad, "Hosts NUEVOS en alcance", hb.iter().filter(|h| !ha.contains(h)).cloned().collect());
    add(Tone::Good, "Hosts quitados", ha.iter().filter(|h| !hb.contains(h)).cloned().collect());
    add(Tone::Info, "Reglas modificadas (rutas, métodos, ritmo o cuentas)",
        hb.iter().filter(|h| ha.contains(h) && of(&a, h) != of(&b, h)).cloned().collect());
    add(Tone::Bad, "Exclusiones quitadas", gone(cur, next, "excluded"));
    add(Tone::Good, "Exclusiones añadidas", gone(next, cur, "excluded"));
    add(Tone::Bad, "Prohibiciones levantadas", gone(cur, next, "prohibited"));
    add(Tone::Good, "Prohibiciones añadidas", gone(next, cur, "prohibited"));
    add(Tone::Bad, "Aprobaciones humanas quitadas", gone(cur, next, "require_human_approval"));
    add(Tone::Good, "Aprobaciones humanas añadidas", gone(next, cur, "require_human_approval"));
    let (ca, cb) = (headers(cur), headers(next));
    add(Tone::Bad, "Cabeceras obligatorias quitadas", ca.keys().filter(|k| !cb.contains_key(*k)).cloned().collect());
    add(Tone::Info, "Cabeceras añadidas o cambiadas", cb.iter().filter(|(k, v)| ca.get(*k) != Some(v)).map(|(k, _)| k.clone()).collect());
    if cur["time_windows"] != next["time_windows"] && !cur.is_null() {
        out.push((Tone::Info, "Cambia la ventana horaria".into()));
    }
    if cur["program"] != next["program"] && !cur.is_null() {
        out.push((Tone::Info, format!("Programa: {} → {}", cur["program"].as_str().unwrap_or("—"), next["program"].as_str().unwrap_or("—"))));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({"program":"p","targets":[{"host":"a.com","paths":["/**"],"methods":["GET"],"rate_limit_rps":1.0,"only_own_accounts":true}],
               "excluded":["b.com"],"prohibited":["denial_of_service"],"require_human_approval":["exploit"],
               "required_headers":{"X-Request-Purpose":"Research"},
               "ai_policy":{"disclosure_required":true,"autonomous_submission_allowed":false},
               "knowledge":{"ingest_scope_on_load":false,"dedup_threshold":0.9},
               "time_windows":{"allowed_days":["Mon"],"allowed_hours_utc":[9,17]}})
    }

    pub fn form(p: &Value) -> Form {
        Form {
            program: p["program"].as_str().unwrap().into(),
            targets: p["targets"].as_array().unwrap().iter().map(|t| TargetForm {
                base: t.clone(), host: t["host"].as_str().unwrap().into(),
                paths: strs(&t["paths"]).join(", "), methods: strs(&t["methods"]).join(", "),
                rps: t["rate_limit_rps"].as_f64().map(|n| n.to_string()).unwrap_or_default(),
                own_accounts: t["only_own_accounts"] == true,
            }).collect(),
            excluded: strs(&p["excluded"]).join("\n"),
            headers: headers_text(p),
            prohibited: strs(&p["prohibited"]),
            approval: strs(&p["require_human_approval"]),
            days: strs(&p["time_windows"]["allowed_days"]).join(", "),
            from: "9".into(), to: "17".into(),
        }
    }

    #[test]
    fn saving_untouched_form_is_lossless() {
        let b = base();
        let out = build(&b, &form(&b)).unwrap();
        assert_eq!(out, b, "required_headers, ai_policy y knowledge deben sobrevivir");
        assert!(diff(Some(&b), &out).is_empty());
        assert!(loosened(&b, &out).is_empty());
    }

    #[test]
    fn dropping_headers_or_controls_counts_as_loosening() {
        let b = base();
        let mut f = form(&b);
        f.headers.clear();
        f.prohibited.clear();
        f.approval.clear();
        let out = build(&b, &f).unwrap();
        assert_eq!(loosened(&b, &out), ["denial_of_service", "exploit", "X-Request-Purpose"]);
        assert_eq!(diff(Some(&b), &out).iter().filter(|d| d.0 == Tone::Bad).count(), 3);
    }

    #[test]
    fn bad_input_is_an_error() {
        let b = base();
        for edit in [
            (|f: &mut Form| f.headers = "sin dos puntos".into()) as fn(&mut Form),
            |f| f.targets[0].rps = "rápido".into(),
            |f| f.targets[0].host = " ".into(),
            |f| f.to.clear(),
            |f| f.from = "24".into(),
            |f| f.targets.clear(),
        ] {
            let mut f = form(&b);
            edit(&mut f);
            assert!(build(&b, &f).is_err());
        }
    }

    #[test]
    fn diff_flags_widened_scope() {
        let b = base();
        let mut f = form(&b);
        f.targets[0].methods = "get, post".into();
        f.excluded.clear();
        let out = build(&b, &f).unwrap();
        assert_eq!(out["targets"][0]["methods"], json!(["GET", "POST"]));
        let d = diff(Some(&b), &out);
        assert!(d.iter().any(|x| x.1.starts_with("Reglas modificadas")));
        assert!(d.iter().any(|x| x.1.starts_with("Exclusiones quitadas")));
    }
}
