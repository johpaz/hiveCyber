//! Render 3D de la colmena en la GPU (wgpu), fuera del hilo de UI: sombras, HDR, MSAA y bloom.
//! Devuelve píxeles BGRA que la página pinta como imagen.

pub mod bees;
mod mesh;

use bytemuck::{Pod, Zeroable};
use futures::channel::oneshot;
use glam::{Mat4, Vec3, Vec4};
pub use mesh::Mesh;
use mesh::{Vertex, MESHES};
use std::sync::mpsc;
use wgpu::util::DeviceExt as _;

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct Instance { pub model: Mat4, pub color: Vec4, pub mat: Vec4 }

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Default)]
pub struct Light { pub pos: Vec4, pub color: Vec4 }

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Globals { view_proj: Mat4, light_vp: Mat4, inv_vp: Mat4, eye: Vec4, sun: Vec4, lights: [Light; 12] }

/// Lista de dibujo de un fotograma. `clear` son las piezas translúcidas, que van al final.
#[derive(Default)]
pub struct Frame {
    pub size: (u32, u32),
    pub view_proj: Mat4,
    pub eye: Vec3,
    pub time: f32,
    pub solid: Vec<(Mesh, Instance)>,
    pub clear: Vec<(Mesh, Instance)>,
    pub lights: Vec<Light>,
}

type Reply = Result<image::RgbaImage, String>;

/// Hilo con su propio dispositivo de GPU; muere al soltar el emisor.
pub struct Renderer(mpsc::Sender<(Frame, oneshot::Sender<Reply>)>);

impl Renderer {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<(Frame, oneshot::Sender<Reply>)>();
        std::thread::Builder::new()
            .name("colmena-3d".into())
            .spawn(move || {
                let mut gpu = pollster::block_on(Gpu::new());
                while let Ok((f, reply)) = rx.recv() {
                    let r = match &mut gpu { Ok(g) => g.render(&f), Err(e) => Err(e.clone()) };
                    let _ = reply.send(r);
                }
            })
            .expect("hilo de render");
        Self(tx)
    }

    pub fn render(&self, f: Frame) -> oneshot::Receiver<Reply> {
        let (tx, rx) = oneshot::channel();
        let _ = self.0.send((f, tx));
        rx
    }
}

const HDR: wgpu::TextureFormat = wgpu::TextureFormat::Rgba16Float;
const DEPTH: wgpu::TextureFormat = wgpu::TextureFormat::Depth32Float;
const OUT: wgpu::TextureFormat = wgpu::TextureFormat::Bgra8Unorm;
const SHADOW: u32 = 2048;
const MSAA: u32 = 4;

struct Targets {
    size: (u32, u32),
    msaa: wgpu::TextureView,
    depth: wgpu::TextureView,
    hdr: wgpu::TextureView,
    blooms: [wgpu::TextureView; 2],
    out: wgpu::Texture,
    read: wgpu::Buffer,
    stride: u32,
}

struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    verts: wgpu::Buffer,
    ranges: Vec<std::ops::Range<u32>>,
    globals: wgpu::Buffer,
    globals_bg: wgpu::BindGroup,
    shadow_bg: wgpu::BindGroup,
    shadow: wgpu::TextureView,
    post_bgl: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    p_shadow: wgpu::RenderPipeline,
    p_solid: wgpu::RenderPipeline,
    p_clear: wgpu::RenderPipeline,
    p_sky: wgpu::RenderPipeline,
    p_bright: wgpu::RenderPipeline,
    p_blur: [wgpu::RenderPipeline; 2],
    p_final: wgpu::RenderPipeline,
    targets: Option<Targets>,
}

impl Gpu {
    async fn new() -> Result<Self, String> {
        let e = |e: &dyn std::fmt::Display| format!("GPU no disponible: {e}");
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends: wgpu::Backends::VULKAN | wgpu::Backends::GL,
            flags: wgpu::InstanceFlags::empty(),
            backend_options: wgpu::BackendOptions::default(),
            memory_budget_thresholds: wgpu::MemoryBudgetThresholds::default(),
            display: None,
        });
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::LowPower, // deja la GPU dedicada para los modelos
                compatible_surface: None,
                force_fallback_adapter: false,
                apply_limit_buckets: false,
            })
            .await
            .map_err(|x| e(&x))?;
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("colmena"),
                required_features: wgpu::Features::empty(),
                required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
                memory_hints: wgpu::MemoryHints::MemoryUsage,
                trace: wgpu::Trace::Off,
                experimental_features: wgpu::ExperimentalFeatures::disabled(),
                default_queue: wgpu::QueueDescriptor::default(),
            })
            .await
            .map_err(|x| e(&x))?;

        let (mut data, mut ranges) = (vec![], vec![]);
        for m in MESHES {
            let a = data.len() as u32;
            data.extend(mesh::build(m));
            ranges.push(a..data.len() as u32);
        }
        let verts = device.create_buffer_init(&wgpu::util::BufferInitDescriptor { label: None, contents: bytemuck::cast_slice(&data), usage: wgpu::BufferUsages::VERTEX });
        let globals = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: std::mem::size_of::<Globals>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let vf = wgpu::ShaderStages::VERTEX_FRAGMENT;
        let fs = wgpu::ShaderStages::FRAGMENT;
        let entry = |binding, visibility, ty| wgpu::BindGroupLayoutEntry { binding, visibility, ty, count: None };
        let tex = |sample_type| wgpu::BindingType::Texture { sample_type, view_dimension: wgpu::TextureViewDimension::D2, multisampled: false };
        let color = tex(wgpu::TextureSampleType::Float { filterable: true });
        let bgl = |entries: &[wgpu::BindGroupLayoutEntry]| device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor { label: None, entries });
        let globals_bgl = bgl(&[entry(0, vf, wgpu::BindingType::Buffer { ty: wgpu::BufferBindingType::Uniform, has_dynamic_offset: false, min_binding_size: None })]);
        let shadow_bgl = bgl(&[
            entry(0, fs, tex(wgpu::TextureSampleType::Depth)),
            entry(1, fs, wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Comparison)),
        ]);
        let post_bgl = bgl(&[entry(0, fs, color), entry(1, fs, wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering)), entry(2, fs, color)]);

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor { mag_filter: wgpu::FilterMode::Linear, min_filter: wgpu::FilterMode::Linear, ..Default::default() });
        let cmp = device.create_sampler(&wgpu::SamplerDescriptor {
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            compare: Some(wgpu::CompareFunction::LessEqual),
            ..Default::default()
        });
        let shadow = texture(&device, (SHADOW, SHADOW), DEPTH, 1, wgpu::TextureUsages::TEXTURE_BINDING).create_view(&Default::default());
        let globals_bg = device.create_bind_group(&wgpu::BindGroupDescriptor { label: None, layout: &globals_bgl, entries: &[wgpu::BindGroupEntry { binding: 0, resource: globals.as_entire_binding() }] });
        let shadow_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: None,
            layout: &shadow_bgl,
            entries: &[
                wgpu::BindGroupEntry { binding: 0, resource: wgpu::BindingResource::TextureView(&shadow) },
                wgpu::BindGroupEntry { binding: 1, resource: wgpu::BindingResource::Sampler(&cmp) },
            ],
        });

        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor { label: Some("colmena"), source: wgpu::ShaderSource::Wgsl(include_str!("shader.wgsl").into()) });
        let layout = |l: &[Option<&wgpu::BindGroupLayout>]| device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor { label: None, bind_group_layouts: l, immediate_size: 0 });
        let l_shadow = layout(&[Some(&globals_bgl)]);
        let l_scene = layout(&[Some(&globals_bgl), Some(&shadow_bgl)]);
        let l_post = layout(&[Some(&post_bgl)]);
        let va = wgpu::vertex_attr_array![0 => Float32x3, 1 => Float32x3];
        let ia = wgpu::vertex_attr_array![2 => Float32x4, 3 => Float32x4, 4 => Float32x4, 5 => Float32x4, 6 => Float32x4, 7 => Float32x4];
        let buffers = [
            Some(wgpu::VertexBufferLayout { array_stride: std::mem::size_of::<Vertex>() as u64, step_mode: wgpu::VertexStepMode::Vertex, attributes: &va }),
            Some(wgpu::VertexBufferLayout { array_stride: std::mem::size_of::<Instance>() as u64, step_mode: wgpu::VertexStepMode::Instance, attributes: &ia }),
        ];
        // (capa, vértice, fragmento + formato, mezcla, profundidad, MSAA)
        let pipe = |layout: &wgpu::PipelineLayout, vs: &str, fs: Option<(&str, wgpu::TextureFormat)>, blend: bool, depth: Option<bool>, samples: u32| {
            let targets = [fs.map(|(_, format)| wgpu::ColorTargetState { format, blend: blend.then_some(wgpu::BlendState::ALPHA_BLENDING), write_mask: wgpu::ColorWrites::ALL })];
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(vs),
                layout: Some(layout),
                vertex: wgpu::VertexState { module: &module, entry_point: Some(vs), compilation_options: Default::default(), buffers: if vs == "vs_full" { &[] } else { &buffers } },
                primitive: wgpu::PrimitiveState::default(),
                depth_stencil: depth.map(|write| wgpu::DepthStencilState {
                    format: DEPTH,
                    depth_write_enabled: Some(write),
                    depth_compare: Some(wgpu::CompareFunction::LessEqual),
                    stencil: Default::default(),
                    bias: Default::default(),
                }),
                multisample: wgpu::MultisampleState { count: samples, ..Default::default() },
                fragment: fs.map(|(name, _)| wgpu::FragmentState { module: &module, entry_point: Some(name), compilation_options: Default::default(), targets: &targets }),
                multiview_mask: None,
                cache: None,
            })
        };
        Ok(Self {
            p_shadow: pipe(&l_shadow, "vs_shadow", None, false, Some(true), 1),
            p_solid: pipe(&l_scene, "vs", Some(("fs", HDR)), false, Some(true), MSAA),
            p_clear: pipe(&l_scene, "vs", Some(("fs", HDR)), true, Some(false), MSAA),
            p_sky: pipe(&l_shadow, "vs_full", Some(("fs_sky", HDR)), false, Some(false), MSAA),
            p_bright: pipe(&l_post, "vs_full", Some(("fs_bright", HDR)), false, None, 1),
            p_blur: [pipe(&l_post, "vs_full", Some(("fs_blur_h", HDR)), false, None, 1), pipe(&l_post, "vs_full", Some(("fs_blur_v", HDR)), false, None, 1)],
            p_final: pipe(&l_post, "vs_full", Some(("fs_final", OUT)), false, None, 1),
            verts, ranges, globals, globals_bg, shadow_bg, shadow, post_bgl, sampler, targets: None, device, queue,
        })
    }

    fn resize(&mut self, size: (u32, u32)) {
        if self.targets.as_ref().is_some_and(|t| t.size == size) { return }
        let d = &self.device;
        let tb = wgpu::TextureUsages::TEXTURE_BINDING;
        let none = wgpu::TextureUsages::empty();
        let v = |t: wgpu::Texture| t.create_view(&Default::default());
        let half = ((size.0 / 4).max(1), (size.1 / 4).max(1));
        let stride = (size.0 * 4).next_multiple_of(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
        self.targets = Some(Targets {
            size,
            msaa: v(texture(d, size, HDR, MSAA, none)),
            depth: v(texture(d, size, DEPTH, MSAA, none)),
            hdr: v(texture(d, size, HDR, 1, tb)),
            blooms: [v(texture(d, half, HDR, 1, tb)), v(texture(d, half, HDR, 1, tb))],
            out: texture(d, size, OUT, 1, wgpu::TextureUsages::COPY_SRC),
            read: d.create_buffer(&wgpu::BufferDescriptor { label: None, size: stride as u64 * size.1 as u64, usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ, mapped_at_creation: false }),
            stride,
        });
    }

    fn render(&mut self, f: &Frame) -> Reply {
        let max = self.device.limits().max_texture_dimension_2d;
        let size = (f.size.0.clamp(16, max), f.size.1.clamp(16, max));
        self.resize(size);
        let t = self.targets.as_ref().unwrap();

        let sun = Vec3::new(0.45, 1.0, 0.35).normalize();
        let light_vp = Mat4::orthographic_rh(-13., 13., -13., 13., 1., 45.) * Mat4::look_at_rh(sun * 22., Vec3::ZERO, Vec3::Z);
        let mut lights = [Light::default(); 12];
        lights.iter_mut().zip(&f.lights).for_each(|(a, b)| *a = *b);
        let g = Globals { view_proj: f.view_proj, light_vp, inv_vp: f.view_proj.inverse(), eye: f.eye.extend(f.time), sun: sun.extend(0.), lights };
        self.queue.write_buffer(&self.globals, 0, bytemuck::bytes_of(&g));

        // Una llamada por malla (los translúcidos conservan su orden de atrás adelante).
        let mut inst: Vec<Instance> = vec![];
        let mut solid = vec![];
        for (k, m) in MESHES.iter().enumerate() {
            let a = inst.len() as u32;
            inst.extend(f.solid.iter().filter(|x| x.0 == *m).map(|x| x.1));
            solid.push((k, a..inst.len() as u32));
        }
        let clear: Vec<_> = f.clear.iter().map(|(m, x)| {
            inst.push(*x);
            (MESHES.iter().position(|y| y == m).unwrap(), inst.len() as u32 - 1..inst.len() as u32)
        }).collect();
        if inst.is_empty() { return Err("escena vacía".into()) }
        let ib = self.device.create_buffer_init(&wgpu::util::BufferInitDescriptor { label: None, contents: bytemuck::cast_slice(&inst), usage: wgpu::BufferUsages::VERTEX });

        let mut enc = self.device.create_command_encoder(&Default::default());
        let depth = |view, store| Some(wgpu::RenderPassDepthStencilAttachment { view, depth_ops: Some(wgpu::Operations { load: wgpu::LoadOp::Clear(1.), store }), stencil_ops: None });
        let draw = |p: &mut wgpu::RenderPass, list: &[(usize, std::ops::Range<u32>)]| {
            p.set_vertex_buffer(0, self.verts.slice(..));
            p.set_vertex_buffer(1, ib.slice(..));
            for (k, r) in list { if !r.is_empty() { p.draw(self.ranges[*k].clone(), r.clone()) } }
        };
        {
            let mut p = enc.begin_render_pass(&wgpu::RenderPassDescriptor { depth_stencil_attachment: depth(&self.shadow, wgpu::StoreOp::Store), ..Default::default() });
            p.set_pipeline(&self.p_shadow);
            p.set_bind_group(0, &self.globals_bg, &[]);
            draw(&mut p, &solid);
        }
        {
            let mut p = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &t.msaa,
                    depth_slice: None,
                    resolve_target: Some(&t.hdr),
                    ops: wgpu::Operations { load: wgpu::LoadOp::Clear(wgpu::Color::BLACK), store: wgpu::StoreOp::Discard },
                })],
                depth_stencil_attachment: depth(&t.depth, wgpu::StoreOp::Discard),
                ..Default::default()
            });
            p.set_bind_group(0, &self.globals_bg, &[]);
            p.set_pipeline(&self.p_sky);
            p.draw(0..3, 0..1);
            p.set_bind_group(1, &self.shadow_bg, &[]);
            p.set_pipeline(&self.p_solid);
            draw(&mut p, &solid);
            p.set_pipeline(&self.p_clear);
            draw(&mut p, &clear);
        }
        let out = t.out.create_view(&Default::default());
        let [b0, b1] = &t.blooms;
        // (tubería, entrada, segunda entrada, salida)
        for (pipe, src, aux, dst) in [
            (&self.p_bright, &t.hdr, &t.hdr, b0),
            (&self.p_blur[0], b0, b0, b1),
            (&self.p_blur[1], b1, b1, b0),
            (&self.p_blur[0], b0, b0, b1),
            (&self.p_blur[1], b1, b1, b0),
            (&self.p_final, &t.hdr, b0, &out),
        ] {
            let bg = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: None,
                layout: &self.post_bgl,
                entries: &[
                    wgpu::BindGroupEntry { binding: 0, resource: wgpu::BindingResource::TextureView(src) },
                    wgpu::BindGroupEntry { binding: 1, resource: wgpu::BindingResource::Sampler(&self.sampler) },
                    wgpu::BindGroupEntry { binding: 2, resource: wgpu::BindingResource::TextureView(aux) },
                ],
            });
            let mut p = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                color_attachments: &[Some(wgpu::RenderPassColorAttachment { view: dst, depth_slice: None, resolve_target: None, ops: wgpu::Operations { load: wgpu::LoadOp::Clear(wgpu::Color::BLACK), store: wgpu::StoreOp::Store } })],
                ..Default::default()
            });
            p.set_pipeline(pipe);
            p.set_bind_group(0, &bg, &[]);
            p.draw(0..3, 0..1);
        }
        enc.copy_texture_to_buffer(
            t.out.as_image_copy(),
            wgpu::TexelCopyBufferInfo { buffer: &t.read, layout: wgpu::TexelCopyBufferLayout { offset: 0, bytes_per_row: Some(t.stride), rows_per_image: None } },
            wgpu::Extent3d { width: size.0, height: size.1, depth_or_array_layers: 1 },
        );
        self.queue.submit([enc.finish()]);
        let (tx, rx) = mpsc::channel();
        t.read.map_async(wgpu::MapMode::Read, .., move |r| { let _ = tx.send(r); });
        self.device.poll(wgpu::PollType::Wait { submission_index: None, timeout: Some(std::time::Duration::from_secs(5)) }).map_err(|e| e.to_string())?;
        rx.recv_timeout(std::time::Duration::from_secs(1)).map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
        let mut px = Vec::with_capacity((size.0 * size.1 * 4) as usize);
        {
            let m = t.read.get_mapped_range(..).map_err(|e| e.to_string())?;
            for row in m.chunks(t.stride as usize) { px.extend_from_slice(&row[..size.0 as usize * 4]) }
        }
        t.read.unmap();
        image::RgbaImage::from_raw(size.0, size.1, px).ok_or_else(|| "tamaño de imagen inesperado".into())
    }
}

fn texture(d: &wgpu::Device, size: (u32, u32), format: wgpu::TextureFormat, samples: u32, extra: wgpu::TextureUsages) -> wgpu::Texture {
    d.create_texture(&wgpu::TextureDescriptor {
        label: None,
        size: wgpu::Extent3d { width: size.0, height: size.1, depth_or_array_layers: 1 },
        mip_level_count: 1,
        sample_count: samples,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | extra,
        view_formats: &[],
        texture_binding_view_dimension: None,
    })
}
