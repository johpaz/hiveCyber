//! Colmena: escena 3D proyectada por software sobre un canvas de GPUI.

use super::prelude::*;
use std::collections::{HashMap, HashSet};
use std::f32::consts::{PI, TAU};
use std::time::{Duration, Instant};

const COLORS: [(&str, u32); 9] = [
    ("caelum", 0xffd166), ("recon_operator", 0x4cc9f0), ("vuln_scanner", 0xf9c74f), ("exploit_operator", 0xf94144), ("forensics_analyst", 0xb388ff),
    ("web_pentester", 0x80ed99), ("threat_intel_analyst", 0x4895ef), ("report_writer", 0xff7eb6), ("workspace_file_operator", 0x9aa5b1),
];
fn color(id: &str) -> u32 {
    COLORS.iter().find(|x| x.0 == id).map(|x| x.1).unwrap_or(0x9aa5b1)
}

type V3 = (f32, f32, f32);

#[derive(Clone)]
struct Node { id: String, name: String, pos: V3, coord: bool, working: bool, energy: f32, flash: f32 }
#[derive(Clone)]
struct Packet { from: V3, to: V3, t: f32, color: u32 }
#[derive(Clone)]
struct Floater { at: V3, text: String, life: f32, ok: bool }

#[derive(Clone)]
struct Scene { nodes: Vec<Node>, packets: Vec<Packet>, floaters: Vec<Floater>, yaw: f32, pitch: f32, zoom: f32, time: f32 }

pub struct HivePage {
    scene: Scene,
    feed: Vec<(String, u32)>,
    tasks: HashMap<String, String>,
    traces: HashSet<String>,
    primed: bool,
    drag: Option<Point<Pixels>>,
    spin: bool,
    last: Instant,
    sim: Option<Task<()>>,
    error: Option<String>,
    _loops: [Task<()>; 2],
}

impl HivePage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let poll = cx.spawn_in(window, async move |this, cx| loop {
            let Ok(fut) = this.update(cx, |_, cx| cx.global::<Api>().request(Method::GET, "/activity".into(), None)) else { return };
            let r = fut.await;
            let ok = this.update(cx, |t, _| match r {
                Ok(v) => {
                    t.error = None;
                    if t.scene.nodes.is_empty() { t.build(&v) }
                    if t.sim.is_none() { t.ingest(&v) }
                }
                Err(e) => t.error = Some(e.message),
            });
            if ok.is_err() { return }
            cx.background_executor().timer(Duration::from_millis(1200)).await;
        });
        // 30 fps bastan y solo corren con esta página abierta.
        let anim = cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_millis(33)).await;
            if this.update(cx, |t, cx| { t.step(); cx.notify() }).is_err() { return }
        });
        Self {
            scene: Scene { nodes: vec![], packets: vec![], floaters: vec![], yaw: 0.4, pitch: 0.55, zoom: 1., time: 0. },
            feed: vec![], tasks: HashMap::new(), traces: HashSet::new(), primed: false, drag: None, spin: true, last: Instant::now(), sim: None, error: None,
            _loops: [poll, anim],
        }
    }

    fn build(&mut self, v: &Value) {
        let agents = arr(&v["agents"]);
        let n = agents.iter().filter(|a| a["role"] != "coordinator").count().max(1);
        let mut i = 0;
        self.scene.nodes = agents.iter().map(|a| {
            let coord = a["role"] == "coordinator";
            let pos = if coord { (0., 0., 0.) } else {
                let ang = i as f32 / n as f32 * TAU;
                i += 1;
                (ang.cos() * 7.5, (i as f32 * 1.7).sin() * 0.9, ang.sin() * 7.5)
            };
            Node { id: raw(a, "id"), name: s(a, "name"), pos, coord, working: false, energy: 0.15, flash: 0. }
        }).collect();
    }

    fn pos(&self, id: &str) -> Option<V3> {
        self.scene.nodes.iter().find(|n| n.id == id).map(|n| n.pos)
    }

    fn log(&mut self, t: String, col: u32) {
        self.feed.insert(0, (t, col));
        self.feed.truncate(40);
    }

    /// Única entrada para actividad real y simulada.
    fn ingest(&mut self, v: &Value) {
        let jobs = v["running_jobs"].as_u64().unwrap_or(0) > 0;
        let working: HashSet<String> = arr(&v["agents"]).iter().filter(|a| a["working"] == true).map(|a| raw(a, "id")).collect();
        for n in &mut self.scene.nodes { n.working = working.contains(&n.id) || (n.coord && jobs) }
        let coord = self.scene.nodes.iter().find(|n| n.coord).map(|n| n.pos).unwrap_or_default();
        for t in arr(&v["tasks"]) {
            let (id, st, w) = (raw(&t, "id"), raw(&t, "status"), raw(&t, "worker_id"));
            let prev = self.tasks.insert(id, st.clone());
            if !self.primed || prev.as_ref() == Some(&st) { continue }
            let at = self.pos(&w);
            if prev.is_none() {
                if let Some(p) = at { self.scene.packets.push(Packet { from: coord, to: p, t: 0., color: color(&w) }) }
                self.log(format!("→ {w}: {}", cut(&s(&t, "description"), 80)), FG);
            }
            if st == "completed" || st == "failed" {
                if let Some(p) = at { self.scene.packets.push(Packet { from: p, to: coord, t: 0., color: color(&w) }) }
                let ok = st == "completed";
                self.log(format!("{} {w} {}", if ok { "✓" } else { "✗" }, if ok { "completó" } else { "falló" }), if ok { OK } else { BAD });
            }
        }
        for t in arr(&v["traces"]).iter().rev() {
            if !self.traces.insert(raw(t, "id")) || !self.primed { continue }
            let (a, tool, ok) = (raw(t, "agent_id"), raw(t, "tool_name"), t["success"] != false);
            if let Some(n) = self.scene.nodes.iter_mut().find(|n| n.id == a) {
                n.flash = 1.;
                let at = n.pos;
                self.scene.floaters.push(Floater { at, text: tool.clone(), life: 2.2, ok });
            }
            self.log(format!("{a} · {tool} ({} ms)", t["duration_ms"].as_u64().unwrap_or(0)), if ok { MUTED } else { BAD });
        }
        self.primed = true;
    }

    fn step(&mut self) {
        let dt = self.last.elapsed().as_secs_f32().min(0.1);
        self.last = Instant::now();
        let sc = &mut self.scene;
        sc.time += dt;
        if self.spin { sc.yaw += dt * 0.12 }
        for n in &mut sc.nodes {
            n.energy += ((if n.working { 1. } else { 0.15 }) - n.energy) * (dt * 4.).min(1.);
            n.flash = (n.flash - dt * 2.2).max(0.);
        }
        sc.packets.iter_mut().for_each(|p| p.t += dt * 0.9);
        sc.packets.retain(|p| p.t < 1.);
        sc.floaters.iter_mut().for_each(|f| f.life -= dt);
        sc.floaters.retain(|f| f.life > 0.);
    }

    fn toggle_sim(&mut self, cx: &mut Context<Self>) {
        self.tasks.clear();
        self.primed = self.sim.is_none();
        if self.sim.take().is_some() {
            self.log("Simulación detenida".into(), WARN);
            return;
        }
        self.log("SIMULACIÓN: nada de esto es actividad real".into(), WARN);
        const TOOLS: [&str; 6] = ["nmap", "dig", "nuclei", "semgrep", "web_fetch", "yara"];
        self.sim = Some(cx.spawn(async move |this, cx| {
            for seq in 0u64.. {
                for phase in 0..5u64 {
                    let r = this.update(cx, |t, _| {
                        let ws: Vec<String> = t.scene.nodes.iter().filter(|n| !n.coord).map(|n| n.id.clone()).collect();
                        if ws.is_empty() { return }
                        let w = &ws[(seq as usize * 5 + 2) % ws.len()];
                        let done = phase == 4;
                        let traces = if (1..4).contains(&phase) {
                            json!([{ "id": format!("sim-{seq}-{phase}"), "agent_id": w, "tool_name": TOOLS[((seq + phase * 2) % 6) as usize], "success": (seq + phase) % 7 != 0, "duration_ms": 200 + seq * 37 % 900 }])
                        } else { json!([]) };
                        t.ingest(&json!({
                            "running_jobs": if done { 0 } else { 1 }, "agents": [{ "id": w, "working": !done }],
                            "tasks": [{ "id": format!("sim-{seq}"), "worker_id": w, "status": if done { "completed" } else { "running" }, "description": "tarea simulada" }],
                            "traces": traces }));
                    });
                    if r.is_err() { return }
                    cx.background_executor().timer(Duration::from_millis(700)).await;
                }
            }
        }));
    }
}

/// Proyección en perspectiva: (posición en pantalla, escala, profundidad).
fn project(p: V3, sc: &Scene, b: Bounds<Pixels>) -> (Point<Pixels>, f32, f32) {
    let (sy, cy) = sc.yaw.sin_cos();
    let (sp, cp) = sc.pitch.sin_cos();
    let (x, z) = (p.0 * cy - p.2 * sy, p.0 * sy + p.2 * cy);
    let (y, z) = (p.1 * cp - z * sp, p.1 * sp + z * cp);
    let depth = 22. - z;
    let f = f32::from(b.size.width).min(f32::from(b.size.height) * 1.45) * 0.95 * sc.zoom / depth;
    let o = b.center();
    (point(o.x + px(x * f), o.y - px(y * f)), f, z)
}

fn disc(window: &mut Window, at: Point<Pixels>, r: f32, col: Hsla) {
    window.paint_quad(fill(Bounds::centered_at(at, size(px(r * 2.), px(r * 2.))), col).corner_radii(px(r)));
}

fn text(window: &mut Window, cx: &mut App, at: Point<Pixels>, t: &str, sz: f32, col: Hsla) {
    let t: SharedString = t.replace('\n', " ").into();
    let run = TextRun { len: t.len(), font: Font { weight: FontWeight::SEMIBOLD, ..window.text_style().font() }, color: col, background_color: None, underline: None, strikethrough: None };
    let line = window.text_system().shape_line(t, px(sz), &[run], None);
    let _ = line.paint(point(at.x - line.width() / 2., at.y), px(sz * 1.4), TextAlign::Left, None, window, cx);
}

fn paint(sc: &Scene, b: Bounds<Pixels>, window: &mut Window, cx: &mut App) {
    window.with_content_mask(Some(ContentMask { bounds: b, ..Default::default() }), |window| {
        // Suelo de anillos.
        for r in [3.5f32, 7.5, 11.5] {
            let mut p = PathBuilder::stroke(px(1.));
            for i in 0..=72 {
                let a = i as f32 / 72. * TAU;
                let (at, ..) = project((a.cos() * r, -2.2, a.sin() * r), sc, b);
                if i == 0 { p.move_to(at) } else { p.line_to(at) }
            }
            if let Ok(p) = p.build() { window.paint_path(p, ca(ACC, 0.10)) }
        }
        let coord = sc.nodes.iter().find(|n| n.coord).map(|n| n.pos).unwrap_or_default();
        for n in sc.nodes.iter().filter(|n| !n.coord) {
            let mut p = PathBuilder::stroke(px(1. + n.energy));
            p.move_to(project(coord, sc, b).0);
            p.line_to(project(n.pos, sc, b).0);
            if let Ok(p) = p.build() { window.paint_path(p, ca(color(&n.id), 0.15 + n.energy * 0.4)) }
        }
        let mut order: Vec<&Node> = sc.nodes.iter().collect();
        order.sort_by(|a, b2| project(a.pos, sc, b).2.total_cmp(&project(b2.pos, sc, b).2)); // de atrás adelante
        for n in order {
            let bob = (sc.time * 1.2 + n.pos.0).sin() * 0.12;
            let top = (n.pos.0, n.pos.1 + bob, n.pos.2);
            let (at, f, z) = project(top, sc, b);
            let fade = (0.72 + z * 0.03).clamp(0.45, 1.);
            let k = color(&n.id);
            let r = (if n.coord { 1.55 } else { 1.0 }) * (1. + n.flash * 0.15);
            for g in [2.1f32, 1.7, 1.35] { disc(window, at, f * r * g, ca(k, (0.02 + n.energy * 0.05 + n.flash * 0.08) * fade)) }
            let rot = sc.time * (0.25 + n.energy);
            let hex = |dy: f32, s: f32| -> Vec<Point<Pixels>> {
                (0..6).map(|i| {
                    let a = rot + i as f32 * PI / 3.;
                    project((top.0 + a.cos() * r * s, top.1 + dy, top.2 + a.sin() * r * s), sc, b).0
                }).collect()
            };
            let h = if n.coord { 0.55 } else { 0.3 };
            let (lo, hi) = (hex(-h, 1.), hex(h, 1.));
            let poly = |w: &mut Window, pts: &[Point<Pixels>], col: Hsla| {
                let mut p = PathBuilder::fill();
                p.add_polygon(pts, true);
                if let Ok(p) = p.build() { w.paint_path(p, col) }
            };
            let shade = |l: f32| { let mut x = c(k); x.l *= l; x.opacity(fade) };
            poly(window, &lo, shade(0.22));
            // Caras laterales visibles (las que miran a la cámara tienen giro horario en pantalla).
            for i in 0..6 {
                let j = (i + 1) % 6;
                let cross = f32::from(lo[j].x - lo[i].x) * f32::from(hi[i].y - lo[i].y) - f32::from(lo[j].y - lo[i].y) * f32::from(hi[i].x - lo[i].x);
                if cross > 0. { poly(window, &[lo[i], lo[j], hi[j], hi[i]], shade(0.32 + 0.05 * (i % 3) as f32)) }
            }
            poly(window, &hi, shade(0.5 + n.energy * 0.45));
            poly(window, &hex(h, 0.55), shade((0.8 + n.energy * 0.3 + n.flash * 0.3).min(1.25)));
            text(window, cx, point(at.x, at.y - px(f * (r + 0.55) + 14.)), &n.name, if n.coord { 15. } else { 12. }, c(k).opacity(fade));
        }
        for p in &sc.packets {
            let l = |a: f32, b: f32| a + (b - a) * p.t;
            let at = (l(p.from.0, p.to.0), l(p.from.1, p.to.1) + (PI * p.t).sin() * 1.3, l(p.from.2, p.to.2));
            let (at, f, _) = project(at, sc, b);
            disc(window, at, f * 0.42, ca(p.color, 0.25));
            disc(window, at, f * 0.2, c(p.color));
        }
        for x in &sc.floaters {
            let (at, ..) = project((x.at.0, x.at.1 + 1.2 + (2.2 - x.life) * 0.9, x.at.2), sc, b);
            text(window, cx, at, &x.text, 12., ca(if x.ok { FG } else { BAD }, (x.life / 1.5).min(1.)));
        }
    });
}

impl Render for HivePage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sc = self.scene.clone();
        let sim = self.sim.is_some();
        let stage = div()
            .id("stage").relative().flex_1().min_w_0().h_full().rounded_lg().overflow_hidden().border_1().border_color(c(LINE))
            .bg(linear_gradient(180., linear_color_stop(rgb(0x0e1a30), 0.), linear_color_stop(rgb(0x060a12), 1.)))
            .cursor_grab()
            .child(canvas(|_, _, _| (), move |b, _, window, cx| paint(&sc, b, window, cx)).size_full())
            .when(sim, |d| d.child(div().absolute().top_3().left_3().child(pill("SIMULACIÓN", WARN))))
            .on_mouse_down(MouseButton::Left, cx.listener(|t, e: &MouseDownEvent, _, _| { t.drag = Some(e.position); t.spin = false; }))
            .on_mouse_up(MouseButton::Left, cx.listener(|t, _, _, _| t.drag = None))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|t, _, _, _| t.drag = None))
            .on_mouse_move(cx.listener(|t, e: &MouseMoveEvent, _, _| {
                if let Some(p) = t.drag {
                    t.scene.yaw += f32::from(e.position.x - p.x) * 0.008;
                    t.scene.pitch = (t.scene.pitch + f32::from(e.position.y - p.y) * 0.006).clamp(0.05, 1.4);
                    t.drag = Some(e.position);
                }
            }))
            .on_scroll(cx.listener(|t, e: &ScrollEvent, _, _| {
                let dy = f32::from(e.delta.pixel_delta(px(20.)).y);
                t.scene.zoom = (t.scene.zoom * (1. + dy * 0.002)).clamp(0.5, 2.5);
            }));
        let side = v_flex().id("side").w(px(270.)).h_full().flex_none().overflow_y_scroll().p_4().gap_2().rounded_lg().bg(c(PANEL)).border_1().border_color(c(LINE))
            .child(heading("Agentes").pt_0())
            .children(self.scene.nodes.iter().map(|n| {
                h_flex().gap_2().text_sm().child(div().size_2p5().flex_none().rounded_sm().bg(c(color(&n.id)))).child(div().flex_1().min_w_0().child(n.name.clone()))
                    .when(n.working, |d| d.child(div().text_xs().text_color(c(OK)).child("trabajando")))
            }))
            .child(heading("Eventos en vivo"))
            .when_some(self.error.clone(), |d, e| d.child(div().text_sm().text_color(c(BAD)).child(e)))
            .when(self.feed.is_empty(), |d| d.child(muted("Sin actividad por ahora.")))
            .children(self.feed.iter().map(|(t, k)| div().text_xs().text_color(c(*k)).child(t.clone())));
        v_flex().size_full().p_6().gap_4()
            .child(h_flex().gap_3()
                .child(v_flex().flex_1().child(div().text_2xl().font_weight(FontWeight::BOLD).child("Colmena")).child(muted("Arrastra para rotar, rueda para acercar. Los nodos brillan cuando un agente trabaja.")))
                .child(Button::new("spin").label(if self.spin { "Parar giro" } else { "Girar" }).ghost().on_click(cx.listener(|t, _, _, _| t.spin = !t.spin)))
                .child(Button::new("sim").label(if sim { "Detener simulación" } else { "Simular actividad" }).on_click(cx.listener(|t, _, _, cx| t.toggle_sim(cx)))))
            .child(h_flex().flex_1().min_h_0().w_full().gap_4().items_stretch().child(stage).child(side))
    }
}
