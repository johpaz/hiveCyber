//! Adaptador único de modelos sobre el SDK de Hive (`hive-agent-core`).
//!
//! El SDK pone el protocolo de cada proveedor (OpenAI-compatible, Anthropic, Gemini, Ollama),
//! los perfiles por proveedor y los reintentos seguros. Aquí solo se traduce entre el contrato
//! de hiveCyber (`LlmProvider`) y el del SDK, y se conserva lo que el agente ya esperaba:
//! una respuesta cortada por el límite de salida o una llamada con JSON roto llega al loop
//! (que sabe corregirla) en vez de tumbar el run.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use hive_agent_core::provider::{ModelEvent, NativeProvider};
use hive_agent_core::{Error as SdkError, Message as SdkMessage, ModelReply, ModelRequest, Tool};
use serde_json::{json, Value};

use crate::traits::*;

const DEFAULT_MAX_TOKENS: u64 = 8192;
const TIMEOUT_MS: u64 = 300_000;
/// Un Ollama local puede tardar bastante más (carga del modelo incluida).
const OWN_SERVER_TIMEOUT_MS: u64 = 900_000;
const OLLAMA_NUM_CTX: u64 = 16_384;

pub struct SdkProvider {
    id: String,
    model: String,
    /// Una configuración inválida (p. ej. una base URL mal escrita) se informa al llamar.
    inner: std::result::Result<NativeProvider, String>,
    /// El servidor ignoró `stream: true` y contestó JSON: no se le vuelve a pedir streaming.
    no_stream: AtomicBool,
    /// Turnos compartidos por todos los agentes que usan el mismo servidor.
    turns: Option<Arc<tokio::sync::Semaphore>>,
}

/// `hiveagents` (llm-api) arranca llama-server con un solo hueco: varios agentes a la vez
/// agotan el tiempo de espera unos a otros. Se atiende de una en una, salvo que se indique
/// `HIVECYBER_HIVEAGENTS_PARALLEL`. El resto de proveedores no se limita.
///
/// El turno va por máquina, no por ruta: `/v1` y `/cyber/v1` comparten la misma GPU.
fn server_turns(id: &str, base_url: &str) -> Option<Arc<tokio::sync::Semaphore>> {
    if !is_hiveagents(id) {
        return None;
    }
    static TURNS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>> = OnceLock::new();
    let slots = std::env::var("HIVECYBER_HIVEAGENTS_PARALLEL")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 64);
    let mut map = TURNS.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    let key = host_of(base_url);
    Some(map.entry(key).or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(slots))).clone())
}

impl SdkProvider {
    pub fn new(id: &str, api_key: &str, model: &str, base_url: &str) -> Self {
        let config = sdk_config(id, api_key, model, base_url);
        SdkProvider {
            id: id.to_string(),
            model: model.to_string(),
            inner: NativeProvider::from_json(&config.to_string()).map_err(|e| e.to_string()),
            no_stream: AtomicBool::new(false),
            turns: server_turns(id, base_url),
        }
    }
}

/// La base URL tal como la usa el SDK, que solo le añade la ruta final. Se acepta con o sin
/// segmento de versión (`https://api.openai.com`, `…/v1`, `…/paas/v4`).
fn versioned(base_url: &str, version: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    let last = base.rsplit('/').next().unwrap_or("");
    let has_version = last
        .strip_prefix('v')
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    if has_version {
        base.to_string()
    } else {
        format!("{base}/{version}")
    }
}

/// Las dos API del servidor propio: la general y la de ciberseguridad.
fn is_hiveagents(id: &str) -> bool {
    matches!(id, "hiveagents" | "hiveagents-cyber")
}

/// `host[:puerto]` de una base URL.
fn host_of(base_url: &str) -> String {
    let rest = base_url.trim().split_once("://").map_or(base_url.trim(), |(_, r)| r);
    rest.split('/').next().unwrap_or("").to_ascii_lowercase()
}

fn is_local(base_url: &str) -> bool {
    ["127.0.0.1", "localhost", "0.0.0.0"].iter().any(|h| base_url.contains(h))
}

pub(crate) fn sdk_config(id: &str, api_key: &str, model: &str, base_url: &str) -> Value {
    let mut config = json!({
        "timeout_ms": TIMEOUT_MS,
        // Solo se repite lo que con certeza no se procesó: conexión no abierta, 429 o 503.
        "resilience": {"retry": {"max_attempts": 3}},
    });
    if !api_key.is_empty() {
        config["api_key"] = json!(api_key);
    }
    match id {
        "anthropic" => {
            config["preset"] = json!(id);
            config["base_url"] = json!(versioned(base_url, "v1"));
        }
        "gemini" => {
            config["preset"] = json!(id);
            config["base_url"] = json!(versioned(base_url, "v1beta"));
        }
        "ollama" => {
            // API nativa (`/api/chat`): es la única que deja elegir el contexto.
            let base = base_url.trim().trim_end_matches('/');
            let base = base.trim_end_matches("/v1").trim_end_matches("/api");
            config["kind"] = json!("ollama");
            config["base_url"] = json!(format!("{base}/api"));
            config["num_ctx"] = json!(OLLAMA_NUM_CTX);
            config["timeout_ms"] = json!(OWN_SERVER_TIMEOUT_MS);
        }
        _ => {
            // El SDK solo conoce `hiveagents`; la API de ciberseguridad habla igual.
            config["preset"] = json!(if is_hiveagents(id) { "hiveagents" } else { id });
            config["base_url"] = json!(versioned(base_url, "v1"));
            if id != "openai" {
                // Los compatibles no siempre conocen `max_completion_tokens`.
                config["output_token_parameter"] = json!("max_tokens");
            }
            if is_hiveagents(id) {
                // Con contextos largos, leer el prompt de cero supera los 5 minutos.
                config["timeout_ms"] = json!(OWN_SERVER_TIMEOUT_MS);
            }
            if is_local(base_url) || is_hiveagents(id) {
                // Los Qwen de llama-server gastan el turno razonando si no se les apaga.
                config["profile"] = json!({
                    "thinking": true,
                    "thinking_kwargs": [{"models": [model], "kwargs": {"enable_thinking": false}}],
                });
            }
        }
    }
    config
}

fn sdk_message(role: &str, content: Option<String>) -> SdkMessage {
    SdkMessage {
        role: role.into(),
        content,
        attachments: vec![],
        tool_calls: vec![],
        tool_call_id: None,
        provider_state: None,
    }
}

fn to_sdk_message(message: &Message) -> SdkMessage {
    match &message.content {
        Content::Text(text) => sdk_message(&message.role, Some(text.clone())),
        Content::ToolResult { tool_call_id, content, .. } => {
            let mut out = sdk_message("tool", Some(content.clone()));
            out.tool_call_id = Some(tool_call_id.clone());
            out
        }
        Content::AssistantWithTools { native: Some(native), .. } => (**native).clone(),
        Content::AssistantWithTools { text, tool_calls, native: None } => {
            let mut out = sdk_message("assistant", (!text.is_empty()).then(|| text.clone()));
            out.tool_calls = tool_calls
                .iter()
                .map(|call| hive_agent_core::ToolCall {
                    id: call.id.clone(),
                    name: call.name.clone(),
                    // Los proveedores exigen un objeto; una llamada con JSON roto llega como null.
                    arguments: if call.arguments.is_object() { call.arguments.clone() } else { json!({}) },
                })
                .collect();
            out
        }
    }
}

fn to_sdk_request(model: &str, req: &CallRequest) -> ModelRequest {
    let system = req
        .system
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| sdk_message("system", Some(s.clone())));
    ModelRequest {
        model: model.to_string(),
        messages: system.chain(req.messages.iter().map(to_sdk_message)).collect(),
        tools: req
            .tools
            .iter()
            .map(|t| Tool {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters: t.parameters.clone(),
                allow_repeated_results: false,
            })
            .collect(),
        max_output_tokens: Some(req.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS)),
        deadline_unix_ms: None,
        context: None,
        structured_output: None,
    }
}

#[derive(Default)]
struct PartialCall {
    id: Option<String>,
    name: String,
    arguments: String,
}

/// Lo recibido hasta el momento, por si el SDK no puede confirmar la respuesta completa.
#[derive(Default)]
struct Partial {
    text: String,
    reasoning: String,
    calls: BTreeMap<usize, PartialCall>,
    input_tokens: u64,
    output_tokens: u64,
}

/// Un mismo carácter repetido tantas veces al final de la respuesta es un modelo degenerado, que
/// seguiría así hasta agotar el límite de salida (minutos). En los argumentos de una tool el umbral
/// es mayor: ahí un relleno largo puede ser intencionado.
const MAX_REPEATED_TEXT: usize = 600;
const MAX_REPEATED_ARGUMENTS: usize = 4_000;

fn is_repeating(s: &str, limit: usize) -> bool {
    let mut tail = s.chars().rev();
    tail.next().is_some_and(|last| tail.take(limit - 1).take_while(|c| *c == last).count() == limit - 1)
}

impl Partial {
    fn degenerated(&self) -> bool {
        is_repeating(&self.text, MAX_REPEATED_TEXT)
            || is_repeating(&self.reasoning, MAX_REPEATED_TEXT)
            || self.calls.values().any(|c| is_repeating(&c.arguments, MAX_REPEATED_ARGUMENTS))
    }

    /// Lo aprovechable de una respuesta degenerada: el texto sin la repetición, y ninguna tool.
    fn without_repetition(mut self) -> LlmResponse {
        if is_repeating(&self.text, MAX_REPEATED_TEXT) {
            let last = self.text.chars().next_back().unwrap_or_default();
            self.text.truncate(self.text.trim_end_matches(last).len());
        }
        self.text.push_str("\n[Respuesta cortada: el modelo empezó a repetir el mismo carácter.]");
        response(self.text, "", vec![], None, "length", (self.input_tokens, self.output_tokens))
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty() && self.reasoning.is_empty() && self.calls.is_empty()
    }

    /// Respuesta utilizable a partir de lo recibido, solo para los fallos en los que el servidor
    /// SÍ terminó de contestar: corte por límite de salida, argumentos con JSON inválido o solo
    /// razonamiento. Un stream caído, un filtro o un error HTTP nunca se rescatan.
    fn rescue(self, error: &SdkError, known_tools: &[ToolDef]) -> Option<LlmResponse> {
        let SdkError::Provider(reason) = error else { return None };
        let truncated = reason.contains("output token limit reached")
            || reason.contains("truncated by the output limit");
        let bad_arguments = reason.contains("invalid assembled tool arguments JSON");
        let empty = reason.contains("empty streamed response");
        if !(truncated || bad_arguments || empty) {
            return None;
        }
        let mut calls = Vec::new();
        for call in self.calls.into_values() {
            let id = call.id.filter(|id| !id.is_empty())?;
            // Los deltas llevan el nombre de red; si no es el de una tool real, no se adivina.
            if !known_tools.iter().any(|t| t.name == call.name) {
                return None;
            }
            let arguments = if call.arguments.trim().is_empty() && !truncated {
                json!({})
            } else {
                // null: la tool responde con su error de parámetros y el modelo corrige.
                serde_json::from_str(&call.arguments).unwrap_or(Value::Null)
            };
            calls.push(ToolCall { id, name: call.name, arguments });
        }
        if self.text.is_empty() && self.reasoning.is_empty() && calls.is_empty() {
            return None;
        }
        Some(response(
            self.text,
            &self.reasoning,
            calls,
            None,
            if truncated { "length" } else { "stop" },
            (self.input_tokens, self.output_tokens),
        ))
    }
}

fn response(
    text: String,
    reasoning: &str,
    tool_calls: Vec<ToolCall>,
    native: Option<Box<SdkMessage>>,
    stop_reason: &str,
    (input_tokens, output_tokens): (u64, u64),
) -> LlmResponse {
    // Un modelo que solo razonó: se muestra ese texto para que el loop no vea un turno vacío.
    let text = if text.is_empty() && tool_calls.is_empty() { reasoning.to_string() } else { text };
    let mut content = Vec::new();
    if !text.is_empty() {
        content.push(ContentBlock::Text { text });
    }
    content.extend(tool_calls.iter().map(|call| ContentBlock::ToolUse {
        id: call.id.clone(),
        name: call.name.clone(),
        input: call.arguments.clone(),
    }));
    LlmResponse {
        content,
        tool_calls,
        stop_reason: stop_reason.into(),
        input_tokens,
        output_tokens,
        native,
    }
}

fn from_reply(reply: ModelReply, reasoning: &str) -> LlmResponse {
    let tool_calls: Vec<ToolCall> = reply
        .tool_calls
        .iter()
        .map(|c| ToolCall { id: c.id.clone(), name: c.name.clone(), arguments: c.arguments.clone() })
        .collect();
    let usage = reply.usage.unwrap_or_default();
    // Estado que el proveedor exige de vuelta con sus llamadas (firmas de Gemini,
    // `reasoning_content` de DeepSeek/Kimi): se guarda el mensaje exacto para reenviarlo.
    let native = reply.provider_state.map(|state| {
        let mut message = sdk_message("assistant", reply.content.clone());
        message.tool_calls = reply.tool_calls;
        message.provider_state = Some(state);
        Box::new(message)
    });
    let stop = if tool_calls.is_empty() { "stop" } else { "tool_calls" };
    response(
        reply.content.unwrap_or_default(),
        reasoning,
        tool_calls,
        native,
        stop,
        (usage.input_tokens, usage.output_tokens),
    )
}

#[async_trait]
impl LlmProvider for SdkProvider {
    async fn call(&self, req: &CallRequest) -> Result<LlmResponse> {
        let provider = self
            .inner
            .as_ref()
            .map_err(|e| anyhow!("proveedor '{}' mal configurado: {e}", self.id))?;
        // Antes de abrir la petición: el tiempo en cola no cuenta para su límite.
        let _turn = match &self.turns {
            Some(turns) => Some(turns.acquire().await?),
            None => None,
        };
        let request = to_sdk_request(&self.model, req);
        let mut streaming = !self.no_stream.load(Ordering::Relaxed);
        let mut stream = provider.start(request.clone(), streaming);
        let mut partial = Partial::default();
        let mut retried = false;
        loop {
            if partial.degenerated() {
                tracing::warn!("{} ({}): el modelo repite el mismo carácter; reintento: {}", self.id, self.model, !retried);
                if retried {
                    return Ok(partial.without_repetition());
                }
                // Aún no se ha ejecutado nada: se corta la respuesta y se pide otra, una sola vez.
                retried = true;
                drop(stream);
                partial = Partial::default();
                stream = provider.start(request.clone(), streaming);
            }
            match stream.next().await {
                Ok(Some(ModelEvent::TextDelta { text })) => partial.text.push_str(&text),
                Ok(Some(ModelEvent::ReasoningDelta { text })) => partial.reasoning.push_str(&text),
                Ok(Some(ModelEvent::ToolCallDelta { index, id, name, arguments })) => {
                    let call = partial.calls.entry(index).or_default();
                    if id.is_some() {
                        call.id = id;
                    }
                    call.name.push_str(name.as_deref().unwrap_or(""));
                    call.arguments.push_str(&arguments);
                }
                Ok(Some(ModelEvent::Usage { usage })) => {
                    partial.input_tokens = usage.input_tokens;
                    partial.output_tokens = usage.output_tokens;
                }
                Ok(Some(ModelEvent::Reply { reply })) => {
                    return Ok(from_reply(reply, &partial.reasoning));
                }
                Ok(None) => {
                    return Err(anyhow!("{} ({}): la respuesta terminó sin completarse", self.id, self.model));
                }
                // 200 sin un solo evento: el servidor no hace streaming. Se repite una vez sin él.
                Err(SdkError::Provider(reason))
                    if streaming && partial.is_empty() && reason.starts_with("stream ended before") =>
                {
                    self.no_stream.store(true, Ordering::Relaxed);
                    streaming = false;
                    stream = provider.start(request.clone(), false);
                }
                Err(error) => {
                    if let Some(rescued) = partial.rescue(&error, &req.tools) {
                        tracing::warn!("{} ({}): respuesta incompleta: {error}", self.id, self.model);
                        return Ok(rescued);
                    }
                    return Err(anyhow!("{} ({}): {error}", self.id, self.model));
                }
            }
        }
    }
}
