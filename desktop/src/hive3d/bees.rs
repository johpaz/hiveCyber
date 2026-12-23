//! Convierte el estado de los agentes en geometría: panal, abejas, conductos y mensajeras.

use super::{Frame, Instance, Light, Mesh};
use glam::{vec3, Mat4, Quat, Vec3, Vec4};
use std::f32::consts::{FRAC_PI_2, PI, TAU};

const CELL: f32 = 1.732; // distancia entre celdas vecinas
const RINGS: i32 = 7;

#[derive(Clone)]
pub struct Bee {
    pub color: u32,
    pub cell: Vec3,
    pub queen: bool,
    /// 0 = en reposo sobre su celda, 1 = trabajando en vuelo.
    pub energy: f32,
    /// Destello breve al usar una herramienta.
    pub flash: f32,
}

/// Mensajera que lleva una tarea o un resultado. `t` va de 0 a 1.
#[derive(Clone)]
pub struct Courier { pub from: Vec3, pub to: Vec3, pub t: f32, pub color: u32 }

#[derive(Clone, Copy)]
pub struct Camera { pub yaw: f32, pub pitch: f32, pub zoom: f32 }

impl Camera {
    pub fn view(&self, aspect: f32) -> (Mat4, Vec3) {
        let target = vec3(0., 0.5, 0.);
        let dist = 16.5 * (1.35 / aspect).max(1.) / self.zoom;
        let (sp, cp) = self.pitch.sin_cos();
        let eye = target + vec3(self.yaw.sin() * cp, sp, self.yaw.cos() * cp) * dist;
        (Mat4::perspective_rh(0.60, aspect, 0.3, 90.) * Mat4::look_at_rh(eye, target, Vec3::Y), eye)
    }
}

fn axial(q: i32, r: i32) -> Vec3 {
    vec3(CELL * (q as f32 + r as f32 / 2.), 0., CELL * r as f32 * 0.866)
}

fn comb() -> impl Iterator<Item = (i32, i32)> {
    (-RINGS..=RINGS).flat_map(|q| ((-RINGS).max(-q - RINGS)..=RINGS.min(-q + RINGS)).map(move |r| (q, r)))
}

/// Celdas de los workers: repartidas en círculo sobre el tercer anillo.
pub fn worker_cells(n: usize) -> Vec<Vec3> {
    let mut ring: Vec<Vec3> = comb().filter(|(q, r)| q.abs().max(r.abs()).max((q + r).abs()) == 3).map(|(q, r)| axial(q, r)).collect();
    ring.sort_by(|a, b| a.z.atan2(a.x).total_cmp(&b.z.atan2(b.x)));
    // Con más de 18 workers se comparten celdas; hoy son 8.
    (0..n).map(|i| ring[(i * ring.len() / n.max(1)) % ring.len()]).collect()
}

pub fn srgb(c: u32) -> Vec3 {
    vec3((c >> 16 & 255) as f32, (c >> 8 & 255) as f32, (c & 255) as f32).map(|x| (x / 255.).powf(2.2))
}

fn inst(model: Mat4, color: Vec3, a: f32, kind: f32, emit: f32, rough: f32, extra: f32) -> Instance {
    Instance { model, color: color.extend(a), mat: Vec4::new(kind, emit, rough, extra) }
}
fn trs(t: Vec3, r: Quat, s: Vec3) -> Mat4 {
    Mat4::from_scale_rotation_translation(s, r, t)
}
/// Tubo de radio `r` entre dos puntos.
fn rod(a: Vec3, b: Vec3, r: f32) -> Mat4 {
    let d = b - a;
    trs((a + b) / 2., Quat::from_rotation_arc(Vec3::Y, d.normalize_or(Vec3::Y)), vec3(r, d.length(), r))
}
fn hash(q: i32, r: i32) -> f32 {
    ((q as f32 * 127.1 + r as f32 * 311.7).sin() * 43758.547).fract().abs()
}

/// Altura del pedestal de una celda de agente.
fn pedestal(b: &Bee) -> f32 {
    if b.queen { 1.0 } else { 0.55 }
}

/// Centro del cuerpo de la abeja, incluido el vaivén del vuelo.
fn body_pos(b: &Bee, time: f32) -> Vec3 {
    let e = b.energy * b.energy * (3. - 2. * b.energy);
    let ph = b.cell.x * 1.7 + b.cell.z;
    let hover = if b.queen { 0.55 } else { 0.8 } + 0.10 * (time * 2.3 + ph).sin();
    let rest = if b.queen { 0.62 } else { 0.42 };
    let drift = vec3((time * 1.1 + ph).sin(), 0., (time * 0.9 + ph * 2.).cos()) * 0.13 * e;
    b.cell + Vec3::Y * (pedestal(b) + rest + hover * e) + drift
}

/// Punto donde va el nombre del agente.
pub fn label_pos(b: &Bee, time: f32) -> Vec3 {
    body_pos(b, time) + Vec3::Y * if b.queen { 1.25 } else { 0.8 }
}

fn bee(f: &mut Frame, base: Mat4, color: Vec3, energy: f32, flash: f32, queen: bool, time: f32) {
    let q = Quat::IDENTITY;
    let mut add = |mesh, m: Mat4, col: Vec3, kind: f32, emit: f32, rough: f32| f.solid.push((mesh, inst(base * m, col, 1., kind, emit, rough, 0.)));
    let dark = vec3(0.016, 0.013, 0.014);
    let fur = color.lerp(vec3(0.75, 0.42, 0.10), 0.45) * 0.75;
    let glow = 0.06 + energy * 0.28 + flash * 1.6;
    let long = if queen { 1.35 } else { 1. };

    // Abdomen a franjas, tórax peludo y cabeza.
    let tilt = Quat::from_rotation_x(-0.28);
    let ab = vec3(0., -0.07, -0.30 - 0.34 * long);
    add(Mesh::Sphere, trs(ab, tilt, vec3(0.33, 0.31, 0.50 * long)), color, 1., glow, 0.38);
    let tail = ab + tilt * vec3(0., 0., -0.47 * long);
    add(Mesh::Cone, trs(tail, tilt * Quat::from_rotation_x(-FRAC_PI_2), vec3(0.045, 0.20, 0.045)), dark, 0., 0., 0.25);
    add(Mesh::Sphere, trs(vec3(0., 0.05, 0.02), q, vec3(0.30, 0.29, 0.31)), fur, 0., 0.05, 0.95);
    add(Mesh::Sphere, trs(vec3(0., 0.07, 0.17), q, vec3(0.27, 0.26, 0.15)), fur.lerp(vec3(0.9, 0.8, 0.6), 0.45), 0., 0.03, 1.);
    add(Mesh::Sphere, trs(vec3(0., 0.03, 0.43), q, vec3(0.22, 0.21, 0.18)), dark * 1.6, 0., 0., 0.35);
    for s in [-1., 1.] {
        add(Mesh::Sphere, trs(vec3(s * 0.155, 0.075, 0.46), Quat::from_rotation_z(s * -0.25), vec3(0.085, 0.13, 0.11)), color * 0.10 + dark, 0., 0.4 + flash * 6., 0.12);
        // Antena acodada con punta luminosa.
        let sway = (time * 1.7 + s).sin() * 0.03;
        let (a, b, c) = (vec3(s * 0.06, 0.18, 0.54), vec3(s * 0.12, 0.38 + sway, 0.62), vec3(s * 0.19, 0.42 + sway, 0.84));
        add(Mesh::Tube, rod(a, b, 0.015), dark, 0., 0., 0.4);
        add(Mesh::Tube, rod(b, c, 0.013), dark, 0., 0., 0.4);
        add(Mesh::Sphere, trs(b, q, Vec3::splat(0.018)), dark, 0., 0., 0.4);
        add(Mesh::Sphere, trs(c, q, Vec3::splat(0.032)), color, 0., 0.8 + energy * 2.5 + flash * 5., 0.4);
        // Patas: apoyadas en reposo, recogidas al volar.
        for (i, z) in [0.20f32, 0.02, -0.14].into_iter().enumerate() {
            let fwd = 0.16 - 0.17 * i as f32;
            let hip = vec3(s * 0.17, -0.13, z);
            let knee = hip + vec3(s * (0.24 - 0.08 * energy), 0.05 - 0.13 * energy, fwd);
            let foot = knee + vec3(s * (0.12 - 0.14 * energy), -0.33 + 0.08 * energy, fwd * 0.5 - 0.10 * energy);
            add(Mesh::Tube, rod(hip, knee, 0.026), dark, 0., 0., 0.4);
            add(Mesh::Sphere, trs(knee, q, Vec3::splat(0.030)), dark, 0., 0., 0.4);
            add(Mesh::Tube, rod(knee, foot, 0.018), dark, 0., 0., 0.4);
        }
    }
    if queen {
        let gold = vec3(1.0, 0.62, 0.16);
        let c = vec3(0., 0.27, 0.40);
        add(Mesh::Ring, trs(c, q, vec3(0.15, 0.9, 0.15)), gold, 9., 0.25, 0.22);
        for i in 0..6 {
            let a = i as f32 / 6. * TAU;
            let p = c + vec3(a.cos(), 0., a.sin()) * 0.15;
            add(Mesh::Cone, trs(p, q, vec3(0.045, 0.15, 0.045)), gold, 9., 0.3, 0.22);
            add(Mesh::Sphere, trs(p + Vec3::Y * 0.16, q, Vec3::splat(0.022)), gold, 9., 2.2, 0.2);
        }
    }

    // Alas: batido en vuelo, plegadas hacia atrás en reposo.
    let beat = (time * 34.).sin() * 0.75 * energy + (time * 1.3).sin() * 0.04;
    for s in [1f32, -1.] {
        for (z, len, sweep) in [(0.06, 0.98, 0.30), (-0.10, 0.70, 0.62)] {
            let back = sweep + (1. - energy) * 0.62;
            let m = Mat4::from_scale(vec3(s, 1., 1.))
                * Mat4::from_translation(vec3(0.13, 0.27, z))
                * Mat4::from_quat(Quat::from_rotation_y(back) * Quat::from_rotation_z(0.30 + beat) * Quat::from_rotation_x(0.12))
                * Mat4::from_scale(Vec3::splat(len));
            f.clear.push((Mesh::Wing, inst(base * m, color, 0.62, 3., 0., 0.2, 0.)));
        }
    }
}

pub fn build(bees: &[Bee], couriers: &[Courier], cam: Camera, size: (u32, u32), time: f32) -> Frame {
    let (view_proj, eye) = cam.view(size.0 as f32 / size.1.max(1) as f32);
    let mut f = Frame { size, view_proj, eye, time, ..Default::default() };
    let wax = vec3(0.50, 0.205, 0.040);
    let amber = vec3(0.95, 0.27, 0.012);

    // Panal: celdas vacías, con miel u operculadas, y un pedestal por agente.
    for (q, r) in comb() {
        let p = axial(q, r);
        let owner = bees.iter().find(|b| b.cell.distance_squared(p) < 0.01);
        let h = hash(q, r);
        if let Some(b) = owner {
            let c = srgb(b.color);
            let top = p + Vec3::Y * pedestal(b);
            let e = b.energy + b.flash;
            f.solid.push((Mesh::Cell, inst(Mat4::from_translation(top), wax.lerp(c, 0.30), 1., 8., 1. + e, 0.55, 0.25 + e * 1.3)));
            let level = -0.30 + 0.27 * b.energy;
            f.solid.push((Mesh::Honey, inst(Mat4::from_translation(top + Vec3::Y * level), c, 1., 2., 0.55 + e * 0.9, 0.2, 0.)));
            continue;
        }
        let edge = p.length() / 12.;
        let y = (h - 0.5) * 0.16 - edge * edge * 0.9; // el panal se curva hacia los bordes
        let top = p + Vec3::Y * y;
        f.solid.push((Mesh::Cell, inst(Mat4::from_translation(top), wax * (0.8 + 0.35 * hash(r, q)), 1., 8., 1., 0.6, 0.)));
        if h > 0.42 {
            let capped = h > 0.86;
            let (col, kind, emit, rough, dy) = if capped { (wax * 0.95, 0., 0.02, 0.75, -0.02) } else { (amber, 2., 0.55, 0.2, -0.10 - 0.42 * hash(q + 9, r)) };
            f.solid.push((Mesh::Honey, inst(Mat4::from_translation(top + Vec3::Y * dy), col, 1., kind, emit, rough, 0.)));
        }
    }

    let queen = bees.iter().find(|b| b.queen);
    for b in bees {
        let c = srgb(b.color);
        let pos = body_pos(b, time);
        // Los workers miran al centro; la reina gira despacio.
        let face = if b.queen { time * 0.15 } else { (-b.cell.x).atan2(-b.cell.z) + 0.5 * (b.cell.x * 3.).sin() * (1. - b.energy) };
        let bank = Quat::from_rotation_x(-0.10 * b.energy) * Quat::from_rotation_z((time * 1.6 + b.cell.x).sin() * 0.10 * b.energy);
        let s = if b.queen { 1.55 } else { 1.0 } * (1. + b.flash * 0.08);
        bee(&mut f, trs(pos, Quat::from_rotation_y(face) * bank, Vec3::splat(s)), c, b.energy, b.flash, b.queen, time);

        let top = b.cell + Vec3::Y * pedestal(b);
        if b.energy > 0.05 {
            // Haz y anillo que suben desde la celda mientras trabaja.
            f.clear.push((Mesh::Tube, inst(trs(top + Vec3::Y * 1.1, Quat::IDENTITY, vec3(0.66, 2.2, 0.66)), c, 0.20 * b.energy, 5., 1.0, 0., 0.)));
            let k = (time * 0.7 + b.cell.x).rem_euclid(1.);
            f.clear.push((Mesh::Ring, inst(trs(top + Vec3::Y * (0.1 + k * 1.6), Quat::IDENTITY, vec3(0.75 - 0.25 * k, 0.6, 0.75 - 0.25 * k)), c, (1. - k) * b.energy, 4., 2.2, 0., 0.)));
        }
        if b.flash > 0.02 {
            let k = 1. - b.flash;
            f.clear.push((Mesh::Ring, inst(trs(pos, Quat::IDENTITY, Vec3::splat(0.6 + k * 1.5)), c, b.flash, 4., 3., 0., 0.)));
        }
        f.lights.push(Light { pos: (top + Vec3::Y * 0.45).extend(0.), color: c.extend(0.35 + 1.5 * b.energy + 2. * b.flash) });

        // Conducto reina → worker, por encima de la cera.
        if let Some(q) = queen.filter(|_| !b.queen) {
            let dir = (b.cell - q.cell).normalize_or(Vec3::X);
            let a = q.cell + dir * 0.85 + Vec3::Y * 0.72;
            let z = b.cell - dir * 0.86 + Vec3::Y * 0.36;
            let mid = (a + z) / 2. + Vec3::Y * 0.45;
            let at = |t: f32| a.lerp(mid, t).lerp(mid.lerp(z, t), t);
            const N: usize = 16;
            for i in 0..N {
                let (t0, t1) = (i as f32 / N as f32, (i + 1) as f32 / N as f32);
                f.solid.push((Mesh::Tube, inst(rod(at(t0), at(t1), 0.030 + 0.018 * b.energy), c, 1., 6., 0.12 + b.energy * 0.9, 1. / N as f32, t0)));
            }
        }
    }

    for (i, k) in couriers.iter().enumerate() {
        let at = |t: f32| k.from.lerp(k.to, t) + Vec3::Y * (1.7 + (PI * t).sin() * 1.5);
        let c = srgb(k.color);
        let (p, next) = (at(k.t), at((k.t + 0.02).min(1.02)));
        let d = next - p;
        let face = d.x.atan2(d.z);
        let fade = (k.t * 8.).min((1. - k.t) * 8.).clamp(0., 1.);
        bee(&mut f, trs(p, Quat::from_rotation_y(face), Vec3::splat(0.5 * fade.max(0.01))), c, 1., 0.25, false, time + i as f32);
        // Gota de miel que transporta y su estela.
        f.solid.push((Mesh::Sphere, inst(trs(p - Vec3::Y * 0.24, Quat::IDENTITY, Vec3::splat(0.12 * fade)), c, 1., 0., 3.5, 0.3, 0.)));
        for j in 1..12 {
            let t = k.t - j as f32 * 0.016;
            if t > 0. {
                let s = 1. - j as f32 / 12.;
                f.clear.push((Mesh::Sphere, inst(trs(at(t) - Vec3::Y * 0.24, Quat::IDENTITY, Vec3::splat(0.07 * s)), c, s * 0.6, 4., 2.5, 0., 0.)));
            }
        }
        if f.lights.len() < 12 { f.lights.push(Light { pos: p.extend(0.), color: c.extend(2. * fade) }) }
    }

    // Polen en suspensión.
    for i in 0..70 {
        let (a, b, c) = (hash(i, 3), hash(i, 17), hash(i, 41));
        let ang = a * TAU + time * 0.03 * (0.5 + b);
        let p = vec3(ang.cos(), 0., ang.sin()) * (1.5 + b * 9.) + Vec3::Y * (0.6 + (c * 6. + time * 0.12).rem_euclid(5.5));
        f.clear.push((Mesh::Sphere, inst(trs(p, Quat::IDENTITY, Vec3::splat(0.012 + 0.016 * c)), vec3(1., 0.72, 0.30), 0.35 + 0.3 * (time * 1.5 + a * 40.).sin(), 4., 1.8, 0., 0.)));
    }
    f.clear.sort_by(|a, b| {
        let d = |x: &Instance| x.model.w_axis.truncate().distance_squared(eye);
        d(&b.1).total_cmp(&d(&a.1))
    });
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> Vec<Bee> {
        let cols = [0x4cc9f0, 0xf9c74f, 0xf94144, 0xb388ff, 0x80ed99, 0x4895ef, 0xff7eb6, 0x9aa5b1];
        let mut v = vec![Bee { color: 0xffd166, cell: Vec3::ZERO, queen: true, energy: 1., flash: 0. }];
        v.extend(worker_cells(8).into_iter().zip(cols).enumerate().map(|(i, (cell, color))| Bee { color, cell, queen: false, energy: (i % 2) as f32, flash: 0. }));
        v
    }

    #[test]
    fn workers_get_distinct_cells() {
        for n in 1..=18 {
            let c = worker_cells(n);
            assert!((0..n).all(|i| (0..i).all(|j| c[i].distance(c[j]) > 1.)), "{n} workers");
        }
    }

    /// `HIVE_SHOT=/ruta cargo test shot -- --ignored` escribe PNG para revisar el diseño.
    #[test]
    #[ignore = "necesita GPU"]
    fn shot() {
        let dir = std::env::var("HIVE_SHOT").expect("HIVE_SHOT");
        let bees = demo();
        let k = vec![Courier { from: Vec3::ZERO, to: bees[2].cell, t: 0.55, color: bees[2].color }];
        let r = super::super::Renderer::new();
        for (name, cam) in [("wide", Camera { yaw: 0.5, pitch: 0.62, zoom: 1. }), ("near", Camera { yaw: 0.9, pitch: 0.38, zoom: 2.3 })] {
            let mut last = std::time::Duration::ZERO;
            for i in 0..5 {
                let t = std::time::Instant::now();
                let mut img = futures::executor::block_on(r.render(build(&bees, &k, cam, (1400, 900), 3. + i as f32 * 0.03))).unwrap().unwrap();
                last = t.elapsed();
                if i == 4 {
                    img.pixels_mut().for_each(|p| p.0.swap(0, 2));
                    assert!(img.pixels().any(|p| p.0[0] > 128), "imagen negra");
                    img.save(format!("{dir}/{name}.png")).unwrap();
                }
            }
            println!("{name}: {last:?} por fotograma");
        }
    }
}
