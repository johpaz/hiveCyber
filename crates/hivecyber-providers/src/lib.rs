pub mod traits;
pub mod sdk;
pub mod registry;
#[cfg(test)]
mod tests;

pub use traits::{LlmProvider, CallRequest, LlmResponse, Message, Content, ToolCall, ToolDef};
pub use registry::ProviderRegistry;
/// Registro local (0600) del motivo con que un proveedor rechaza una petición.
pub use hive_agent_core::provider::log_refusals_to;
