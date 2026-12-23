struct Globals {
  view_proj: mat4x4f, light_vp: mat4x4f, inv_vp: mat4x4f,
  eye: vec4f,            // xyz, tiempo
  sun: vec4f,            // dirección hacia la luz
  lights: array<Light, 12>,
};
struct Light { pos: vec4f, color: vec4f };
@group(0) @binding(0) var<uniform> g: Globals;
@group(1) @binding(0) var shadow_map: texture_depth_2d;
@group(1) @binding(1) var shadow_smp: sampler_comparison;

struct VIn {
  @location(0) pos: vec3f, @location(1) nrm: vec3f,
  @location(2) m0: vec4f, @location(3) m1: vec4f, @location(4) m2: vec4f, @location(5) m3: vec4f,
  @location(6) color: vec4f,
  @location(7) mat: vec4f,   // tipo, emisión, rugosidad, parámetro
};
struct VOut {
  @builtin(position) clip: vec4f,
  @location(0) world: vec3f, @location(1) nrm: vec3f, @location(2) local: vec3f,
  @location(3) @interpolate(flat) color: vec4f, @location(4) @interpolate(flat) mat: vec4f,
};

@vertex fn vs(v: VIn) -> VOut {
  let m = mat4x4f(v.m0, v.m1, v.m2, v.m3);
  let w = m * vec4f(v.pos, 1.0);
  let s2 = vec3f(dot(v.m0.xyz, v.m0.xyz), dot(v.m1.xyz, v.m1.xyz), dot(v.m2.xyz, v.m2.xyz));
  var o: VOut;
  o.clip = g.view_proj * w;
  o.world = w.xyz;
  o.nrm = (m * vec4f(v.nrm / max(s2, vec3f(1e-8)), 0.0)).xyz;
  o.local = v.pos;
  o.color = v.color;
  o.mat = v.mat;
  return o;
}
@vertex fn vs_shadow(v: VIn) -> @builtin(position) vec4f {
  return g.light_vp * (mat4x4f(v.m0, v.m1, v.m2, v.m3) * vec4f(v.pos, 1.0));
}

fn hash(p: vec2f) -> f32 { return fract(sin(dot(p, vec2f(127.1, 311.7))) * 43758.5453); }
fn noise(p: vec2f) -> f32 {
  let i = floor(p); let f = fract(p); let u = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash(i), hash(i + vec2f(1, 0)), u.x), mix(hash(i + vec2f(0, 1)), hash(i + vec2f(1, 1)), u.x), u.y);
}
fn shadow(w: vec3f, n: vec3f) -> f32 {
  let p = g.light_vp * vec4f(w + n * 0.05, 1.0);
  let uv = p.xy * vec2f(0.5, -0.5) + 0.5;
  var s = 0.0;
  for (var x = -1; x <= 1; x++) { for (var y = -1; y <= 1; y++) {
    s += textureSampleCompareLevel(shadow_map, shadow_smp, uv + vec2f(f32(x), f32(y)) / 2048.0 * 1.4, p.z - 0.0015);
  } }
  return s / 9.0;
}
fn ggx(n: vec3f, v: vec3f, l: vec3f, rough: f32) -> f32 {
  let h = normalize(v + l); let a = rough * rough; let nh = max(dot(n, h), 0.0);
  let d = nh * nh * (a * a - 1.0) + 1.0;
  return min(a * a / (3.14159 * d * d) * 0.25, 12.0);
}
const FOG = vec3f(0.006, 0.010, 0.022);

@fragment fn fs(i: VOut) -> @location(0) vec4f {
  let kind = i32(i.mat.x + 0.5);
  let t = g.eye.w;
  let v = normalize(g.eye.xyz - i.world);
  var n = normalize(i.nrm);
  if (kind == 3 && dot(n, v) < 0.0) { n = -n; }
  let fres = pow(1.0 - clamp(dot(n, v), 0.0, 1.0), 4.0);
  let dist = length(i.world.xz);
  let fog = smoothstep(6.5, 13.0, dist);

  // --- sin iluminación (con mezcla alfa) ---
  if (kind == 3) { // ala: membrana iridiscente con nervios
    let u = i.local.x; let w = i.local.z;
    let vein = smoothstep(0.035, 0.0, abs(w - 0.10 * sin(u * 3.0))) + smoothstep(0.025, 0.0, abs(fract(u * 4.0 + w * 2.0) - 0.5) - 0.01) * 0.35;
    let iri = 0.5 + 0.5 * cos(6.283 * (vec3f(0.0, 0.33, 0.67) + dot(n, v) * 1.3 + u * 0.5));
    let col = mix(vec3f(0.55, 0.75, 1.0), iri, 0.45) * 0.55 + i.color.rgb * 0.35 + vec3f(vein * 0.55);
    return vec4f(col * (1.0 + fres), i.color.a * (0.35 + vein * 0.4 + fres * 0.5));
  }
  if (kind == 4) { return vec4f(i.color.rgb * i.mat.y * (1.0 - fog), i.color.a); }
  if (kind == 5) { // haz vertical
    let h = i.local.y + 0.5;
    let edge = pow(clamp(abs(dot(n, v)), 0.0, 1.0), 1.5);
    return vec4f(i.color.rgb * i.mat.y, i.color.a * edge * pow(clamp(1.0 - h, 0.0, 1.0), 2.0));
  }
  if (kind == 6) { // conducto con pulsos que avanzan
    let p = fract(i.mat.w + (i.local.y + 0.5) * i.mat.z - t * 0.55);
    let pulse = pow(1.0 - abs(p * 2.0 - 1.0), 6.0);
    return vec4f(i.color.rgb * (0.25 + i.mat.y * (0.25 + pulse * 5.0)), 1.0);
  }

  // --- iluminados ---
  var base = i.color.rgb;
  var rough = i.mat.z;
  var glow = base * i.mat.y;
  var metal = 0.0;
  if (kind == 1) { // abdomen: franjas negras sobre el color del agente
    let s = smoothstep(-0.12, 0.12, sin(i.local.z * 8.5 + 0.6));
    let dark = vec3f(0.012, 0.012, 0.018);
    glow = mix(vec3f(0.0), glow, s);
    rough = mix(0.28, rough, s);
    base = mix(dark, base, s);
  } else if (kind == 2) { // miel: superficie viscosa con luz interior
    let p = i.world.xz;
    let q = noise(p * 2.2 + vec2f(t * 0.12, -t * 0.09)) + 0.5 * noise(p * 5.0 - vec2f(t * 0.15, 0.0));
    let e = 0.12;
    let qx = noise((p + vec2f(e, 0.0)) * 2.2 + vec2f(t * 0.12, -t * 0.09)) - noise((p - vec2f(e, 0.0)) * 2.2 + vec2f(t * 0.12, -t * 0.09));
    let qz = noise((p + vec2f(0.0, e)) * 2.2 + vec2f(t * 0.12, -t * 0.09)) - noise((p - vec2f(0.0, e)) * 2.2 + vec2f(t * 0.12, -t * 0.09));
    n = normalize(n + vec3f(-qx, 0.0, -qz) * 0.55);
    glow = base * (0.10 + 0.40 * q * q) * i.mat.y;
    rough = 0.16;
  } else if (kind == 8) { // cera: borde claro, interior oscuro y cálido
    let depth = clamp(-i.local.y / 0.8, 0.0, 1.0);
    let grain = noise(i.world.xz * 9.0 + i.world.y * 7.0);
    base = base * (0.80 + 0.35 * grain) * mix(1.0, 0.16, depth);
    glow = vec3f(1.0, 0.42, 0.06) * 0.05 * smoothstep(0.10, 0.0, -i.local.y) * i.mat.y + i.color.rgb * i.mat.w * 0.45 * smoothstep(0.14, 0.0, -i.local.y);
  } else if (kind == 9) { metal = 1.0; }

  let sh = shadow(i.world, n);
  let l = g.sun.xyz;
  let nl = max(dot(n, l), 0.0);
  let f0 = mix(vec3f(0.045), base, metal);
  let diff = base * (1.0 - metal * 0.7);
  var c = (diff * 0.32 + f0 * ggx(n, v, l, rough)) * vec3f(1.0, 0.80, 0.58) * 2.3 * nl * sh;
  let back = normalize(vec3f(-l.x, 0.35, -l.z));  // contraluz frío
  c += (diff * 0.3 + f0 * ggx(n, v, back, rough)) * vec3f(0.35, 0.55, 1.0) * 1.3 * max(dot(n, back), 0.0);
  c += diff * mix(vec3f(0.030, 0.022, 0.018), vec3f(0.075, 0.105, 0.17), n.y * 0.5 + 0.5);
  c += mix(f0, vec3f(1.0), 0.15) * vec3f(0.16, 0.26, 0.46) * fres * 1.5;
  for (var k = 0; k < 12; k++) {
    let q = g.lights[k];
    if (q.color.w <= 0.0) { continue; }
    let d = q.pos.xyz - i.world; let r2 = dot(d, d); let ld = d / sqrt(r2);
    let att = q.color.w / (1.0 + r2 * 1.6) * smoothstep(6.0, 1.0, sqrt(r2));
    c += (diff * 0.32 + f0 * ggx(n, v, ld, max(rough, 0.25))) * q.color.rgb * att * max(dot(n, ld), 0.0);
  }
  return vec4f(mix(c + glow, FOG, fog), i.color.a);
}

// ---- pantalla completa ----
struct FOut { @builtin(position) pos: vec4f, @location(0) uv: vec2f };
@vertex fn vs_full(@builtin(vertex_index) i: u32) -> FOut {
  let p = vec2f(f32((i << 1u) & 2u), f32(i & 2u));
  return FOut(vec4f(p * vec2f(2.0, -2.0) + vec2f(-1.0, 1.0), 1.0, 1.0), p);
}
@fragment fn fs_sky(i: FOut) -> @location(0) vec4f {
  let a = g.inv_vp * vec4f(i.uv * vec2f(2.0, -2.0) + vec2f(-1.0, 1.0), 1.0, 1.0);
  let d = normalize(a.xyz / a.w - g.eye.xyz);
  let h = clamp(d.y * 1.6 + 0.55, 0.0, 1.0);
  var c = mix(FOG, vec3f(0.018, 0.030, 0.070), h);
  c += vec3f(0.055, 0.020, 0.090) * pow(noise(d.xz * 3.0 + d.y * 2.0), 3.0) * h;
  let sp = vec2f(atan2(d.z, d.x) * 60.0, d.y * 90.0);
  let s = hash(floor(sp));
  c += vec3f(0.7, 0.85, 1.0) * step(0.985, s) * smoothstep(0.32, 0.0, length(fract(sp) - 0.5)) * (0.35 + 0.3 * sin(g.eye.w * 1.5 + s * 900.0));
  return vec4f(c, 1.0);
}

@group(0) @binding(0) var src: texture_2d<f32>;
@group(0) @binding(1) var smp: sampler;
@group(0) @binding(2) var bloom_tex: texture_2d<f32>;
fn blur(uv: vec2f, dir: vec2f) -> vec3f {
  let px = dir / vec2f(textureDimensions(src));
  var c = textureSampleLevel(src, smp, uv, 0.0).rgb * 0.1964;
  var w = array<f32, 3>(0.2969, 0.0945, 0.0104);
  var o = array<f32, 3>(1.4117, 3.2941, 5.1765);
  for (var k = 0; k < 3; k++) {
    c += (textureSampleLevel(src, smp, uv + px * o[k], 0.0).rgb + textureSampleLevel(src, smp, uv - px * o[k], 0.0).rgb) * w[k];
  }
  return c;
}
@fragment fn fs_bright(i: FOut) -> @location(0) vec4f {
  let px = 1.0 / vec2f(textureDimensions(src));
  var c = vec3f(0.0);
  for (var k = 0; k < 4; k++) {
    let s = min(textureSampleLevel(src, smp, i.uv + px * vec2f(f32(k & 1) * 2.0 - 1.0, f32(k >> 1u) * 2.0 - 1.0), 0.0).rgb, vec3f(8.0));
    c += s * smoothstep(0.75, 2.0, max(s.r, max(s.g, s.b)));
  }
  return vec4f(c * 0.25, 1.0);
}
@fragment fn fs_blur_h(i: FOut) -> @location(0) vec4f { return vec4f(blur(i.uv, vec2f(1.5, 0.0)), 1.0); }
@fragment fn fs_blur_v(i: FOut) -> @location(0) vec4f { return vec4f(blur(i.uv, vec2f(0.0, 1.5)), 1.0); }
@fragment fn fs_final(i: FOut) -> @location(0) vec4f {
  var c = textureSampleLevel(src, smp, i.uv, 0.0).rgb + textureSampleLevel(bloom_tex, smp, i.uv, 0.0).rgb * 0.75;
  let q = i.uv - 0.5;
  c *= 1.0 - dot(q, q) * 0.7;
  c = c * 0.92;
  c = clamp((c * (2.51 * c + 0.03)) / (c * (2.43 * c + 0.59) + 0.14), vec3f(0.0), vec3f(1.0));
  let grain = (hash(i.pos.xy) - 0.5) / 255.0; // evita bandas en los degradados oscuros
  return vec4f(pow(c, vec3f(1.0 / 2.2)) + grain, 1.0);
}
