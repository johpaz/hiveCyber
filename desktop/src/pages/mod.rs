pub mod agents;
pub mod audit;
pub mod chat;
pub mod dashboard;
pub mod evidence;
pub mod findings;
pub mod hive;
pub mod policy;
pub mod providers;
pub mod runs;
pub mod system;

/// Lo que casi todas las vistas necesitan.
pub mod prelude {
    pub use crate::api::{call, enc, get_all, Api, Method};
    pub use crate::ui::*;
    pub use gpui_kit::component::button::{Button, ButtonVariants as _};
    pub use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
    pub use gpui_kit::component::select::{Select, SelectEvent, SelectState};
    pub use gpui_kit::component::{h_flex, v_flex, Disableable as _, IconName, IndexPath, Sizable as _};
    pub use gpui_kit::prelude::*;
    pub use gpui_kit::*;
    pub use serde_json::{json, Value};
}
