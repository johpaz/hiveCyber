//! Cliente de `hivecyber-gateway`: REST, WebSocket del chat y SSE de eventos.
//! Todo corre en un runtime tokio propio; la UI solo espera futuros y canales.

use crate::gateway;
use futures::channel::mpsc as fmpsc;
use futures::{SinkExt, StreamExt};
use gpui_kit::{Context, Global, Window};
pub use reqwest::Method;
use serde_json::{json, Value};
use std::future::Future;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("runtime tokio")
});

#[derive(Debug, Clone)]
pub struct ApiError {
    /// 0 = no hubo respuesta (gateway parado).
    pub status: u16,
    pub message: String,
}

pub type ApiResult = Result<Value, ApiError>;

fn offline(e: impl std::fmt::Display) -> ApiError {
    ApiError { status: 0, message: e.to_string() }
}

#[derive(Clone)]
pub struct Api {
    port: u16,
    http: reqwest::Client,
    token: Arc<RwLock<String>>,
}

impl Global for Api {}

pub enum ChatEvent {
    Open,
    Chunk(Value),
    Closed(String),
}

/// Segmento de ruta seguro.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Api {
    pub fn new() -> Self {
        // Sin proxy: el token solo viaja a loopback aunque haya HTTP_PROXY.
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .build()
            .expect("cliente http");
        Self { port: gateway::port(), http, token: Arc::new(RwLock::new(gateway::token().unwrap_or_default())) }
    }

    pub fn reload_token(&self) {
        *self.token.write().unwrap() = gateway::token().unwrap_or_default();
    }

    fn bearer(&self) -> String {
        self.token.read().unwrap().clone()
    }

    async fn send(&self, m: Method, path: &str, body: Option<Value>) -> Result<reqwest::Response, ApiError> {
        let mut rq = self
            .http
            .request(m, format!("http://127.0.0.1:{}/api{path}", self.port))
            .timeout(Duration::from_secs(60))
            .bearer_auth(self.bearer());
        if let Some(b) = body {
            rq = rq.json(&b);
        }
        let r = rq.send().await.map_err(|e| offline(e.without_url()))?;
        let status = r.status();
        if status.is_success() {
            return Ok(r);
        }
        let v: Value = r.json().await.unwrap_or(Value::Null);
        let message = v["error"].as_str().map(String::from).unwrap_or_else(|| status.to_string());
        Err(ApiError { status: status.as_u16(), message })
    }

    pub fn request(&self, m: Method, path: String, body: Option<Value>) -> impl Future<Output = ApiResult> {
        let me = self.clone();
        let h = RT.spawn(async move { me.send(m, &path, body).await?.json::<Value>().await.map_err(offline) });
        async move { h.await.unwrap_or_else(|e| Err(offline(e))) }
    }

    pub fn download(&self, path: String) -> impl Future<Output = Result<Vec<u8>, ApiError>> {
        let me = self.clone();
        let h = RT.spawn(async move {
            Ok(me.send(Method::GET, &path, None).await?.bytes().await.map_err(offline)?.to_vec())
        });
        async move { h.await.unwrap_or_else(|e| Err(offline(e))) }
    }

    /// Chat por WebSocket con ticket de un solo uso. Soltar el emisor cierra la conexión.
    pub fn chat(&self, agent: &str, thread: &str, rehydrate: bool) -> (mpsc::UnboundedSender<Value>, fmpsc::UnboundedReceiver<ChatEvent>) {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
        let (mut in_tx, in_rx) = fmpsc::unbounded();
        let me = self.clone();
        let (agent, thread) = (enc(agent), enc(thread));
        RT.spawn(async move {
            let end = async {
                let t = me.send(Method::POST, "/ws-ticket", None).await.map_err(|e| e.message)?;
                let t: Value = t.json().await.map_err(|e| e.to_string())?;
                let url = format!(
                    "ws://127.0.0.1:{}/api/chat/{agent}?ticket={}&thread={thread}{}",
                    me.port,
                    enc(t["ticket"].as_str().unwrap_or("")),
                    if rehydrate { "&rehydrate=true" } else { "" }
                );
                let (ws, _) = tokio_tungstenite::connect_async(url).await.map_err(|_| "no se pudo abrir el WebSocket".to_string())?;
                let (mut sink, mut stream) = ws.split();
                let _ = in_tx.send(ChatEvent::Open).await;
                loop {
                    tokio::select! {
                        out = out_rx.recv() => match out {
                            Some(v) => sink.send(Message::Text(v.to_string())).await.map_err(|e| e.to_string())?,
                            None => { let _ = sink.close().await; return Ok(()); }
                        },
                        msg = stream.next() => match msg {
                            Some(Ok(Message::Text(t))) => {
                                if let Ok(v) = serde_json::from_str(&t) {
                                    if in_tx.send(ChatEvent::Chunk(v)).await.is_err() { return Ok(()); }
                                }
                            }
                            Some(Ok(Message::Close(_))) | None => return Ok(()),
                            Some(Ok(_)) => {}
                            Some(Err(e)) => return Err(e.to_string()),
                        },
                    }
                }
            };
            let end: Result<(), String> = end.await;
            let _ = in_tx.send(ChatEvent::Closed(end.err().unwrap_or_default())).await;
        });
        (out_tx, in_rx)
    }

    /// Flujo SSE de `/api/events` con reconexión; termina al soltar el receptor.
    pub fn events(&self) -> fmpsc::UnboundedReceiver<Value> {
        let (tx, rx) = fmpsc::unbounded();
        let me = self.clone();
        RT.spawn(async move {
            while !tx.is_closed() {
                let rq = me.http.get(format!("http://127.0.0.1:{}/api/events", me.port)).bearer_auth(me.bearer());
                if let Ok(r) = rq.send().await.and_then(|r| r.error_for_status()) {
                    let mut body = r.bytes_stream();
                    let mut sse = Sse::default();
                    while let Some(Ok(chunk)) = body.next().await {
                        for v in sse.push(&chunk) {
                            if tx.unbounded_send(v).is_err() {
                                return;
                            }
                        }
                        if tx.is_closed() {
                            return;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        rx
    }
}

/// Decodificador SSE incremental: junta bytes para no partir caracteres UTF-8.
#[derive(Default)]
struct Sse(Vec<u8>);

impl Sse {
    fn push(&mut self, chunk: &[u8]) -> Vec<Value> {
        self.0.extend_from_slice(chunk);
        let mut out = vec![];
        while let Some(i) = self.0.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.0.drain(..i + 2).collect();
            let data: String = String::from_utf8_lossy(&block)
                .lines()
                .filter_map(|l| l.strip_prefix("data:").map(|d| d.trim().to_string()))
                .collect();
            out.extend(serde_json::from_str(&data).ok());
        }
        out
    }
}

/// Lanza una petición y entrega el resultado a la vista en el hilo de UI.
pub fn call<T: 'static>(
    window: &Window,
    cx: &mut Context<T>,
    m: Method,
    path: impl Into<String>,
    body: Option<Value>,
    done: impl FnOnce(&mut T, ApiResult, &mut Window, &mut Context<T>) + 'static,
) {
    let fut = cx.global::<Api>().request(m, path.into(), body);
    cx.spawn_in(window, async move |this, cx| {
        let r = fut.await;
        this.update_in(cx, |t, window, cx| {
            done(t, r, window, cx);
            cx.notify();
        })
        .ok();
    })
    .detach();
}

/// Varias lecturas en paralelo; falla con el primer error.
pub fn get_all<T: 'static>(
    window: &Window,
    cx: &mut Context<T>,
    paths: &[&str],
    done: impl FnOnce(&mut T, Result<Vec<Value>, ApiError>, &mut Window, &mut Context<T>) + 'static,
) {
    let api = cx.global::<Api>().clone();
    let futs: Vec<_> = paths.iter().map(|p| api.request(Method::GET, p.to_string(), None)).collect();
    cx.spawn_in(window, async move |this, cx| {
        let r = futures::future::try_join_all(futs).await;
        this.update_in(cx, |t, window, cx| {
            done(t, r, window, cx);
            cx.notify();
        })
        .ok();
    })
    .detach();
}

/// Ejecuta `gateway.sh` fuera del hilo de UI.
pub fn script(cmd: &'static str) -> impl Future<Output = Result<(), String>> {
    let h = RT.spawn_blocking(move || gateway::script(cmd));
    async move { h.await.unwrap_or_else(|e| Err(e.to_string())) }
}

pub fn user_message(text: &str) -> Value {
    json!({ "type": "user_message", "text": text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_blocks_path_tricks() {
        assert_eq!(enc("../a b/ñ"), "..%2Fa%20b%2F%C3%B1");
    }

    #[test]
    fn sse_survives_split_chunks() {
        let mut s = Sse::default();
        let raw = "event: run\ndata: {\"type\":\"run\",\"x\":\"ñ\"}\n\n: keep\n\n".as_bytes();
        let cut = raw.iter().position(|b| *b == 0xC3).unwrap() + 1; // a mitad de «ñ»
        assert!(s.push(&raw[..cut]).is_empty());
        let v = s.push(&raw[cut..]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["x"], "ñ");
    }
}
