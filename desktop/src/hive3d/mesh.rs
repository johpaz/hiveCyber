//! Mallas de la colmena, generadas por código.

use bytemuck::{Pod, Zeroable};
use glam::{vec3, Vec3};
use std::f32::consts::{PI, TAU};

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct Vertex { pub pos: [f32; 3], pub nrm: [f32; 3] }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mesh { Sphere, Cell, Honey, Wing, Tube, Cone, Ring }
pub const MESHES: [Mesh; 7] = [Mesh::Sphere, Mesh::Cell, Mesh::Honey, Mesh::Wing, Mesh::Tube, Mesh::Cone, Mesh::Ring];

type Out = Vec<Vertex>;

fn tri(o: &mut Out, p: [Vec3; 3], n: [Vec3; 3]) {
    for i in 0..3 { o.push(Vertex { pos: p[i].into(), nrm: n[i].into() }) }
}
fn quad(o: &mut Out, a: Vec3, b: Vec3, c: Vec3, d: Vec3, na: Vec3, nb: Vec3) {
    // a-b abajo/arriba con normales na (a,d) y nb (b,c)
    tri(o, [a, b, c], [na, nb, nb]);
    tri(o, [a, c, d], [na, nb, na]);
}
fn hex(i: usize, r: f32, y: f32) -> Vec3 {
    let a = PI / 6. + i as f32 * PI / 3.;
    vec3(a.cos() * r, y, a.sin() * r)
}

/// Perfil (radio, y) girado sobre seis lados, con caras planas.
fn hex_lathe(o: &mut Out, prof: &[(f32, f32)]) {
    for w in prof.windows(2) {
        for i in 0..6 {
            let (a, b, c, d) = (hex(i, w[0].0, w[0].1), hex(i, w[1].0, w[1].1), hex(i + 1, w[1].0, w[1].1), hex(i + 1, w[0].0, w[0].1));
            let mut n = (b - a).cross(d - a);
            if n.length_squared() < 1e-9 { n = (c - b).cross(d - b) }
            let n = n.normalize_or_zero();
            quad(o, a, b, c, d, n, n);
        }
    }
}
fn revolve(o: &mut Out, prof: &[(Vec3, Vec3)], seg: usize) {
    // prof: (radio, y, _) y normal (nr, ny, _)
    let at = |p: Vec3, k: usize| { let a = k as f32 / seg as f32 * TAU; vec3(p.x * a.cos(), p.y, p.x * a.sin()) };
    for w in prof.windows(2) {
        for k in 0..seg {
            let (a, b, c, d) = (at(w[0].0, k), at(w[1].0, k), at(w[1].0, k + 1), at(w[0].0, k + 1));
            let (na, nb, nc, nd) = (at(w[0].1, k), at(w[1].1, k), at(w[1].1, k + 1), at(w[0].1, k + 1));
            tri(o, [a, b, c], [na, nb, nc]);
            tri(o, [a, c, d], [na, nc, nd]);
        }
    }
}

pub fn build(m: Mesh) -> Out {
    let mut o = vec![];
    match m {
        Mesh::Sphere => {
            let prof: Vec<_> = (0..=20).map(|i| { let a = i as f32 / 20. * PI; let p = vec3(a.sin(), a.cos(), 0.); (p, p) }).collect();
            revolve(&mut o, &prof, 32);
        }
        // Celda hueca: pared exterior, labio biselado, pared interior y fondo. El labio está en y = 0.
        Mesh::Cell => hex_lathe(&mut o, &[(0.985, -4.), (0.985, -0.07), (0.93, 0.), (0.85, 0.), (0.80, -0.05), (0.76, -0.75), (0., -0.9)]),
        // Menisco de miel, algo abombado.
        Mesh::Honey => hex_lathe(&mut o, &[(0.79, -0.03), (0.6, 0.02), (0.3, 0.045), (0., 0.05)]),
        Mesh::Wing => {
            // Ala en el plano XZ, raíz en el origen y punta hacia +X.
            let n = 26;
            let edge = |i: usize| {
                let u = i as f32 / n as f32;
                let w = (u * PI).sin().powf(0.62) * (0.16 + 0.26 * u);
                (vec3(u, 0.05 * (u * PI).sin(), -w * 0.75), vec3(u, 0., w))
            };
            for i in 0..n {
                let ((a, b), (d, e)) = (edge(i), edge(i + 1));
                quad(&mut o, a, b, e, d, Vec3::Y, Vec3::Y);
            }
        }
        Mesh::Tube => revolve(&mut o, &[(vec3(1., 0.5, 0.), Vec3::X), (vec3(1., -0.5, 0.), Vec3::X)], 16),
        Mesh::Cone => {
            let n = vec3(0.9, 0.43, 0.);
            revolve(&mut o, &[(vec3(0., 1., 0.), n), (vec3(1., 0., 0.), n), (vec3(0., 0., 0.), -Vec3::Y)], 16);
        }
        Mesh::Ring => {
            let prof: Vec<_> = (0..=10).map(|i| { let a = -(i as f32) / 10. * TAU; (vec3(1. + 0.025 * a.cos(), 0.025 * a.sin(), 0.), vec3(a.cos(), a.sin(), 0.)) }).collect();
            revolve(&mut o, &prof, 72);
        }
    }
    o
}
