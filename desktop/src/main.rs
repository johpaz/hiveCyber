//! hiveCyber Desktop: cliente nativo (GPUI) de `hivecyber-gateway`.
//! Igual que el panel web, no es fuente de autorización: el alcance, las
//! aprobaciones y la auditoría los impone el gateway.

mod api;
mod gateway;
mod hive3d;
mod pages;
mod policy;
mod shell;
mod ui;

use gpui_kit::component::TitleBar;
use gpui_kit::*;

actions!(hivecyber, [Quit]);

fn main() {
    gpui_kit::application().with_assets(gpui_kit::assets::Assets).run(|cx| {
        gpui_kit::init(cx);
        ui::apply_theme(cx);
        cx.set_global(api::Api::new());
        cx.bind_keys([KeyBinding::new("ctrl-q", Quit, None)]);
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1320.), px(860.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(980.), px(620.))),
            app_id: Some("hivecyber-desktop".into()),
            window_decorations: Some(WindowDecorations::Client),
            ..TitleBar::window_options()
        };
        gpui_kit::open_window(options, cx, |window, cx| {
            window.set_window_title("hiveCyber");
            cx.new(|cx| shell::Shell::new(window, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
