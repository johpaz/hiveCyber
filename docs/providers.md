# Providers LLM

## Trait LlmProvider

```rust
#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn call(&self, req: &CallRequest) -> Result<LlmResponse>;
}

pub struct CallRequest {
    pub system: Option<String>,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: Option<u64>,
}

pub struct Message {
    pub role: String,                   // user, assistant, tool, system
    pub content: Content,
}

pub enum Content {
    Text(String),
    ToolResult { tool_call_id, tool_name, content },
    AssistantWithTools { text, tool_calls, native },  // native: estado que el proveedor exige de vuelta
}

pub struct LlmResponse {
    pub content: Vec<ContentBlock>,      // Text or ToolUse
    pub tool_calls: Vec<ToolCall>,
    pub stop_reason: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}
```

## Adaptador (`crates/hivecyber-providers/src/sdk.rs`)

Los 17 providers pasan por un único adaptador, `SdkProvider`, sobre el crate publicado
[`hive-agent-core`](https://crates.io/crates/hive-agent-core). El SDK pone el protocolo, el perfil
de cada proveedor (nombres de tools, esquemas, `reasoning_content`, cabeceras) y los reintentos.

| provider | protocolo | ruta que se añade a la base URL |
|---|---|---|
| anthropic | Messages, `anthropic-version: 2026-10-21` | `/messages` |
| gemini | `streamGenerateContent`, clave en `x-goog-api-key` | `/models/{model}:…` |
| ollama | nativo, `num_ctx` 16384, con tools | `/api/chat` |
| los otros 13 | Chat Completions | `/chat/completions` |

IDs, base URLs y modelos por defecto: `registry.rs` (iguales a Hive). La base URL se acepta con o
sin segmento de versión (`…/v1`, `…/v4`); si falta se añade.

Comportamiento:

- En streaming; si el servidor lo ignora y contesta JSON, se repite la petición sin él. Timeout: 300 s (Ollama 900 s).
- Se reintenta (hasta 3 intentos) solo lo que con certeza no se procesó: conexión no abierta, 429 y 503.
- En endpoints locales se envía `chat_template_kwargs.enable_thinking=false`.
- Una respuesta cortada por el límite de salida o con argumentos JSON inválidos llega al loop
  (`stop_reason: "length"` o argumentos `null`). En Anthropic, el corte por límite es un error.
- El texto con que un proveedor rechaza una petición no aparece en el error; queda en
  `$HIVECYBER_HOME/logs/provider-refusals.jsonl` (0600).

Límite conocido: `hive-agent-core` 0.1.4 rechaza los bloques `thinking` que los modelos Claude 5.x
devuelven por defecto, así que con ellos la llamada falla cuando el modelo razona. El adaptador
anterior tampoco los leía. Lo fija la prueba `anthropic_thinking_blocks_are_not_supported_yet`.

## Resolucion en el agent loop

```rust
let provider = agent.get("provider_id").or(config.models.default_provider);  // "anthropic"
let model = agent.get("model_id").or(default_model_for(provider));          // "claude-sonnet-4-20250514"
let api_key = match provider {
    "anthropic" => std::env::var("ANTHROPIC_API_KEY")?,
    "openai" => std::env::var("OPENAI_API_KEY")?,
    "gemini" => std::env::var("GOOGLE_API_KEY")?,
    "ollama" => std::env::var("OLLAMA_API_KEY").or(String::new()),
    "groq" => std::env::var("GROQ_API_KEY")?,
    _ => std::env::var("ANTHROPIC_API_KEY")?,
};
let registry = ProviderRegistry::new();
let client = registry.get(provider, model, &api_key)?;
let response = client.call(&req).await?;
```

## Herencia en delegacion

Workers sin `provider_id`/`model_id` heredan del coordinador:
```rust
let (provider, model) = match (&agent.provider_id, &agent.model_id) {
    (Some(p), Some(m)) => (p, m),
    _ => (parent_provider, parent_model),
};
```

`exploit_operator` y `vuln_scanner` tienen `model_override = {required_capabilities: ["code", "function_calling"], fallback: "general"}` (pendiente de usar en resolucion).

## CLI

No hay comando `providers` explicito. La verificacion se hace via tests:

```bash
cargo test -p hivecyber-providers
# registro, claves por entorno y peticiones contra un servidor falso (tests/wire.rs)
```

Para usar un provider especifico:

```bash
ANTHROPIC_API_KEY=sk-ant-... hivecyber chat
OPENAI_API_KEY=sk-... hivecyber chat   # pendiente wire default_provider config
GROQ_API_KEY=gsk-... hivecyber chat     # pendiente wire default_provider config
```

`default_provider` y `default_model` son configurables via `HIVECYBER_DEFAULT_PROVIDER` / `HIVECYBER_DEFAULT_MODEL` (o `config.models`). Base URLs y modelos alineados con Hive; default de producción `hiveagents`.