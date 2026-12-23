//! Colmena: actividad de los agentes sobre la escena 3D de `hive3d`.

use super::prelude::*;
use crate::hive3d::bees::{self, Bee, Camera, Courier};
use crate::hive3d::Renderer;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const COLORS: [(&str, u32); 9] = [
    ("caelum", 0xffd166), ("recon_operator", 0x4cc9f0), ("vuln_scanner", 0xf9c74f), ("exploit_operator", 0xf94144), ("forensics_analyst", 0xb388ff),
    ("web_pentester", 0x80ed99), ("threat_intel_analyst", 0x4895ef), ("report_writer", 0xff7eb6), ("workspace_file_operator", 0x9aa5b1),
];
fn color(id: &str) -> u32 {
    COLORS.iter().find(|x| x.0 == id).map(|x| x.1).unwrap_or(0x9aa5b1)
}

struct Node { id: String, name: String, working: bool, bee: Bee }
struct Floater { node: usize, text: String, life: f32, ok: bool }

struct Scene { nodes: Vec<Node>, couriers: Vec<Courier>, floaters: Vec<Floater>, cam: Camera, time: f32 }

/// Ancho máximo del fotograma: por encima no se aprecia y cuesta copiarlo.
const MAX_W: f32 = 1920.;

pub struct HivePage {
    scene: Scene,
    feed: Vec<(String, u32)>,
    tasks: HashMap<String, String>,
    traces: HashSet<String>,
    primed: bool,
    image: Option<Arc<RenderImage>>,
    /// Tamaño del escenario en píxeles físicos, medido al pintar.
    stage: Rc<Cell<(f32, f32)>>,
    gpu_error: Option<String>,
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
        // Solo corre con esta página abierta; en segundo plano baja el ritmo.
        let anim = cx.spawn_in(window, async move |this, cx| {
            let gpu = Renderer::new();
            loop {
                let t0 = Instant::now();
                let r = this.update_in(cx, |t, window, _| {
                    t.step();
                    let (w, h) = t.stage.get();
                    let k = (MAX_W / w.max(1.)).min(1.);
                    let bees: Vec<Bee> = t.scene.nodes.iter().map(|n| n.bee.clone()).collect();
                    let frame = (w > 16. && h > 16. && !bees.is_empty() && t.gpu_error.is_none())
                        .then(|| bees::build(&bees, &t.scene.couriers, t.scene.cam, ((w * k) as u32, (h * k) as u32), t.scene.time));
                    (frame, window.is_window_active())
                });
                let Ok((frame, active)) = r else { return };
                if let Some(f) = frame {
                    let r = gpu.render(f).await.unwrap_or_else(|_| Err("el hilo de render se detuvo".into()));
                    let ok = this.update_in(cx, |t, window, cx| {
                        match r {
                            Ok(px) => {
                                let new = Arc::new(RenderImage::new(vec![image::Frame::new(px)]));
                                if let Some(old) = t.image.replace(new) { cx.drop_image(old, Some(window)) }
                            }
                            Err(e) => t.gpu_error = Some(e),
                        }
                        cx.notify();
                    });
                    if ok.is_err() { return }
                }
                let period = Duration::from_millis(if active { 33 } else { 120 });
                cx.background_executor().timer(period.saturating_sub(t0.elapsed()).max(Duration::from_millis(4))).await;
            }
        });
        // La última imagen se libera al cerrar la página.
        cx.on_release(|t, cx| if let Some(i) = t.image.take() { cx.drop_image(i, None) }).detach();
        Self {
            scene: Scene { nodes: vec![], couriers: vec![], floaters: vec![], cam: Camera { yaw: 0.4, pitch: 0.62, zoom: 1. }, time: 0. },
            feed: vec![], tasks: HashMap::new(), traces: HashSet::new(), primed: false, image: None, stage: Rc::new(Cell::new((0., 0.))), gpu_error: None,
            drag: None, spin: true, last: Instant::now(), sim: None, error: None,
            _loops: [poll, anim],
        }
    }

    fn build(&mut self, v: &Value) {
        let agents = arr(&v["agents"]);
        let mut cells = bees::worker_cells(agents.iter().filter(|a| a["role"] != "coordinator").count()).into_iter();
        self.scene.nodes = agents.iter().map(|a| {
            let queen = a["role"] == "coordinator";
            let id = raw(a, "id");
            let cell = if queen { Default::default() } else { cells.next().unwrap_or_default() };
            Node { bee: Bee { color: color(&id), cell, queen, energy: 0., flash: 0. }, name: s(a, "name"), id, working: false }
        }).collect();
    }

    fn node(&self, id: &str) -> Option<usize> {
        self.scene.nodes.iter().position(|n| n.id == id)
    }

    fn log(&mut self, t: String, col: u32) {
        self.feed.insert(0, (t, col));
        self.feed.truncate(40);
    }

    /// Única entrada para actividad real y simulada.
    fn ingest(&mut self, v: &Value) {
        let jobs = v["running_jobs"].as_u64().unwrap_or(0) > 0;
        let working: HashSet<String> = arr(&v["agents"]).iter().filter(|a| a["working"] == true).map(|a| raw(a, "id")).collect();
        for n in &mut self.scene.nodes { n.working = working.contains(&n.id) || (n.bee.queen && jobs) }
        let hub = self.scene.nodes.iter().find(|n| n.bee.queen).map(|n| n.bee.cell).unwrap_or_default();
        for t in arr(&v["tasks"]) {
            let (id, st, w) = (raw(&t, "id"), raw(&t, "status"), raw(&t, "worker_id"));
            let prev = self.tasks.insert(id, st.clone());
            if !self.primed || prev.as_ref() == Some(&st) { continue }
            let at = self.node(&w).map(|i| self.scene.nodes[i].bee.cell);
            if prev.is_none() {
                if let Some(p) = at { self.scene.couriers.push(Courier { from: hub, to: p, t: 0., color: color(&w) }) }
                self.log(format!("→ {w}: {}", cut(&s(&t, "description"), 80)), FG);
            }
            if st == "completed" || st == "failed" {
                if let Some(p) = at { self.scene.couriers.push(Courier { from: p, to: hub, t: 0., color: color(&w) }) }
                let ok = st == "completed";
                self.log(format!("{} {w} {}", if ok { "✓" } else { "✗" }, if ok { "completó" } else { "falló" }), if ok { OK } else { BAD });
            }
        }
        for t in arr(&v["traces"]).iter().rev() {
            if !self.traces.insert(raw(t, "id")) || !self.primed { continue }
            let (a, tool, ok) = (raw(t, "agent_id"), raw(t, "tool_name"), t["success"] != false);
            if let Some(node) = self.node(&a) {
                self.scene.nodes[node].bee.flash = 1.;
                self.scene.floaters.push(Floater { node, text: tool.clone(), life: 2.2, ok });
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
        if self.spin { sc.cam.yaw += dt * 0.08 }
        for n in &mut sc.nodes {
            n.bee.energy += (f32::from(n.working) - n.bee.energy) * (dt * 2.5).min(1.);
            n.bee.flash = (n.bee.flash - dt * 1.4).max(0.);
        }
        sc.couriers.iter_mut().for_each(|p| p.t += dt * 0.55);
        sc.couriers.retain(|p| p.t < 1.);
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
                        let ws: Vec<String> = t.scene.nodes.iter().filter(|n| !n.bee.queen).map(|n| n.id.clone()).collect();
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

fn text(window: &mut Window, cx: &mut App, at: Point<Pixels>, l: &Label) {
    let t: SharedString = l.text.replace('\n', " ").into();
    let run = TextRun { len: t.len(), font: Font { weight: FontWeight::SEMIBOLD, ..window.text_style().font() }, color: l.color, background_color: None, underline: None, strikethrough: None };
    let line = window.text_system().shape_line(t, px(l.size), &[run], None);
    let (w, h) = (line.width(), px(l.size * 1.4));
    let o = point(at.x - w / 2., at.y - h);
    if l.plate {
        let plate = Bounds::new(point(o.x - px(8.), o.y - px(2.)), size(w + px(16.), h + px(4.)));
        window.paint_quad(fill(plate, ca(0x05080f, 0.62)).corner_radii(px(6.)));
    }
    let _ = line.paint(o, h, TextAlign::Left, None, window, cx);
}

/// Etiqueta ya situada en coordenadas de recorte (-1..1).
struct Label { x: f32, y: f32, text: String, size: f32, color: Hsla, plate: bool }

fn labels(sc: &Scene, aspect: f32) -> Vec<Label> {
    let (vp, _) = sc.cam.view(aspect);
    let at = |p| { let q = vp.project_point3(p); (q.z < 1.).then_some((q.x, q.y)) };
    let mut out: Vec<Label> = sc.nodes.iter().filter_map(|n| {
        let (x, y) = at(bees::label_pos(&n.bee, sc.time))?;
        Some(Label { x, y, text: n.name.clone(), size: if n.bee.queen { 14. } else { 12. }, color: c(color(&n.id)).opacity(0.75 + 0.25 * n.bee.energy), plate: true })
    }).collect();
    out.extend(sc.floaters.iter().filter_map(|f| {
        let mut p = bees::label_pos(&sc.nodes.get(f.node)?.bee, sc.time);
        p.y += 0.45 + (2.2 - f.life) * 0.5;
        let (x, y) = at(p)?;
        Some(Label { x, y, text: f.text.clone(), size: 12., color: ca(if f.ok { FG } else { BAD }, (f.life / 1.2).min(1.)), plate: false })
    }));
    out
}

fn paint(image: Option<Arc<RenderImage>>, labels: &[Label], b: Bounds<Pixels>, window: &mut Window, cx: &mut App) {
    window.with_content_mask(Some(ContentMask { bounds: b, ..Default::default() }), |window| {
        let Some(img) = image else { return };
        let _ = window.paint_image(b, b, Corners::all(px(8.)), img, 0, false);
        for l in labels {
            let at = point(b.origin.x + b.size.width * (l.x * 0.5 + 0.5), b.origin.y + b.size.height * (0.5 - l.y * 0.5));
            text(window, cx, at, l);
        }
    });
}

impl Render for HivePage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (w, h) = self.stage.get();
        let names = labels(&self.scene, if h > 0. { w / h } else { 1.5 });
        let (img, stage_px) = (self.image.clone(), self.stage.clone());
        let sim = self.sim.is_some();
        let stage = div()
            .id("stage").relative().flex_1().min_w_0().h_full().rounded_lg().overflow_hidden().border_1().border_color(c(LINE))
            .bg(linear_gradient(180., linear_color_stop(rgb(0x0e1a30), 0.), linear_color_stop(rgb(0x060a12), 1.)))
            .cursor_grab()
            .child(canvas(
                move |b, window, _| stage_px.set((f32::from(b.size.width) * window.scale_factor(), f32::from(b.size.height) * window.scale_factor())),
                move |b, _, window, cx| paint(img, &names, b, window, cx),
            ).size_full())
            .when(self.image.is_none(), |d| d.child(div().absolute().inset_0().flex().items_center().justify_center().child(muted(
                self.gpu_error.clone().map(|e| format!("Vista 3D no disponible: {e}. La actividad sigue en el panel de la derecha.")).unwrap_or_else(|| "Preparando la colmena…".into())))))
            .when(sim, |d| d.child(div().absolute().top_3().left_3().child(pill("SIMULACIÓN", WARN))))
            .on_mouse_down(MouseButton::Left, cx.listener(|t, e: &MouseDownEvent, _, _| { t.drag = Some(e.position); t.spin = false; }))
            .on_mouse_up(MouseButton::Left, cx.listener(|t, _, _, _| t.drag = None))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|t, _, _, _| t.drag = None))
            .on_mouse_move(cx.listener(|t, e: &MouseMoveEvent, _, _| {
                if let Some(p) = t.drag {
                    t.scene.cam.yaw -= f32::from(e.position.x - p.x) * 0.008;
                    t.scene.cam.pitch = (t.scene.cam.pitch + f32::from(e.position.y - p.y) * 0.006).clamp(0.12, 1.45);
                    t.drag = Some(e.position);
                }
            }))
            .on_scroll(cx.listener(|t, e: &ScrollEvent, _, _| {
                let dy = f32::from(e.delta.pixel_delta(px(20.)).y);
                t.scene.cam.zoom = (t.scene.cam.zoom * (1. + dy * 0.002)).clamp(0.7, 3.);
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
                .child(v_flex().flex_1().child(div().text_2xl().font_weight(FontWeight::BOLD).child("Colmena")).child(muted("Arrastra para rotar, rueda para acercar. Las abejas vuelan mientras su agente trabaja y descansan en su celda cuando no.")))
                .child(Button::new("spin").label(if self.spin { "Parar giro" } else { "Girar" }).ghost().on_click(cx.listener(|t, _, _, _| t.spin = !t.spin)))
                .child(Button::new("sim").label(if sim { "Detener simulación" } else { "Simular actividad" }).on_click(cx.listener(|t, _, _, cx| t.toggle_sim(cx)))))
            .child(h_flex().flex_1().min_h_0().w_full().gap_4().items_stretch().child(stage).child(side))
    }
}
