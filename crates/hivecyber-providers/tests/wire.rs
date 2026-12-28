//! Lo que sale por la red y cómo se interpreta la respuesta, contra un servidor HTTP falso.

use hivecyber_providers::{CallRequest, Content, LlmResponse, Message, ProviderRegistry, ToolCall, ToolDef};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct Seen {
    path: String,
    headers: String,
    body: Value,
}

/// Contesta cada petición con la siguiente respuesta `(status, content-type, cuerpo)`.
async fn server(replies: Vec<(u16, &'static str, String)>) -> (String, mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for (status, ctype, body) in replies {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let (end, len) = loop {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
                    let len = head.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok());
                    break (p + 4, len.unwrap_or(0usize));
                }
            };
            while buf.len() < end + len {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let _ = tx.send(Seen {
                path: head.split_whitespace().nth(1).unwrap().to_string(),
                headers: head.to_lowercase(),
                body: serde_json::from_slice(&buf[end..end + len]).unwrap(),
            });
            let out = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(out.as_bytes()).await.unwrap();
            let _ = s.shutdown().await;
        }
    });
    (url, rx)
}

const SSE: &str = "text/event-stream";

fn sse(events: &[Value], done: bool) -> String {
    let mut out: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
    if done {
        out.push_str("data: [DONE]\n\n");
    }
    out
}

fn delta(delta: Value, finish: Option<&str>) -> Value {
    json!({"choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
}

fn tool(name: &str) -> ToolDef {
    ToolDef {
        name: name.into(),
        description: "d".into(),
        parameters: json!({"type":"object","properties":{"target":{"type":"string"}}}),
    }
}

fn request(messages: Vec<Message>) -> CallRequest {
    CallRequest { system: Some("sys".into()), messages, tools: vec![tool("nmap")], max_tokens: Some(100) }
}

fn user(t: &str) -> Message {
    Message { role: "user".into(), content: Content::Text(t.into()) }
}

fn tool_turn(reply: &LlmResponse) -> Vec<Message> {
    let call = &reply.tool_calls[0];
    vec![
        user("hola"),
        Message { role: "assistant".into(), content: reply.to_content() },
        Message {
            role: "tool".into(),
            content: Content::ToolResult {
                tool_call_id: call.id.clone(),
                tool_name: call.name.clone(),
                content: "ok".into(),
            },
        },
    ]
}

async fn call(id: &str, base: String, req: &CallRequest) -> anyhow::Result<LlmResponse> {
    let mut reg = ProviderRegistry::new();
    reg.apply_override(id, Some(base), Some("modelo-x".into()));
    reg.get(id, "", "clave").unwrap().call(req).await
}

#[tokio::test]
async fn openai_compat_text_tools_usage_and_body() {
    let (url, mut seen) = server(vec![(200, SSE, sse(&[
        delta(json!({"content":"voy"}), None),
        delta(json!({"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"nmap","arguments":"{\"target\":"}}]}), None),
        delta(json!({"tool_calls":[{"index":0,"function":{"arguments":"\"h\"}"}}]}), None),
        delta(json!({}), Some("tool_calls")),
        json!({"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}),
    ], true))]).await;
    let r = call("hiveagents", format!("{url}/v1"), &request(vec![user("hola")])).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("voy"));
    assert_eq!(r.tool_calls[0].arguments, json!({"target":"h"}));
    assert_eq!((r.input_tokens, r.output_tokens), (7, 3));

    let s = seen.recv().await.unwrap();
    assert_eq!(s.path, "/v1/chat/completions");
    assert!(s.headers.contains("authorization: bearer clave"));
    assert_eq!(s.body["model"], "modelo-x");
    assert_eq!(s.body["max_tokens"], 100);
    assert!(s.body.get("max_completion_tokens").is_none());
    assert_eq!(s.body["messages"][0], json!({"role":"system","content":"sys"}));
    assert_eq!(s.body["tools"][0]["function"]["name"], "nmap");
    // Endpoint local: razonamiento apagado, como hacía el adaptador anterior.
    assert_eq!(s.body["chat_template_kwargs"]["enable_thinking"], false);
}

/// La versión de la URL se respeta (z-ai termina en /v4) y se añade cuando falta.
#[tokio::test]
async fn base_url_version_segment() {
    let ok = || (200, SSE, sse(&[delta(json!({"content":"x"}), Some("stop"))], true));
    let (url, mut seen) = server(vec![ok(), ok(), ok()]).await;
    for (id, suffix) in [("z-ai", "/api/paas/v4"), ("openai", ""), ("groq", "/openai/v1/")] {
        call(id, format!("{url}{suffix}"), &request(vec![user("a")])).await.unwrap();
    }
    assert_eq!(seen.recv().await.unwrap().path, "/api/paas/v4/chat/completions");
    let openai = seen.recv().await.unwrap();
    assert_eq!(openai.path, "/v1/chat/completions");
    assert_eq!(openai.body["max_completion_tokens"], 100);
    assert_eq!(seen.recv().await.unwrap().path, "/openai/v1/chat/completions");
}

#[tokio::test]
async fn truncated_and_malformed_replies_reach_the_loop() {
    let args = |a: &str| delta(json!({"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"nmap","arguments":a}}]}), None);
    let (url, _seen) = server(vec![
        (200, SSE, sse(&[delta(json!({"content":"parcial"}), None), delta(json!({}), Some("length"))], true)),
        (200, SSE, sse(&[args("{\"target\": oops"), delta(json!({}), Some("tool_calls"))], true)),
        (200, SSE, sse(&[args(""), delta(json!({}), Some("tool_calls"))], true)),
        (200, SSE, sse(&[delta(json!({"reasoning_content":"pienso"}), None), delta(json!({}), Some("stop"))], true)),
    ]).await;
    let base = format!("{url}/v1");
    let req = request(vec![user("a")]);

    let r = call("hiveagents", base.clone(), &req).await.unwrap();
    assert_eq!((r.content_text().as_deref(), r.stop_reason.as_str()), (Some("parcial"), "length"));
    let r = call("hiveagents", base.clone(), &req).await.unwrap();
    assert_eq!(r.tool_calls[0].arguments, Value::Null);
    let r = call("hiveagents", base.clone(), &req).await.unwrap();
    assert_eq!(r.tool_calls[0].arguments, json!({}));
    let r = call("hiveagents", base, &req).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("pienso"));
}

/// Un stream caído o filtrado no se hace pasar por respuesta, y un 400 no se reintenta.
#[tokio::test]
async fn unconfirmed_replies_are_errors() {
    let (url, mut seen) = server(vec![
        (200, SSE, sse(&[delta(json!({"content":"medio"}), None)], false)),
        (200, SSE, sse(&[delta(json!({"content":"medio"}), None), delta(json!({}), Some("content_filter"))], true)),
        (400, "application/json", json!({"error":"secreto-interno"}).to_string()),
    ]).await;
    let base = format!("{url}/v1");
    let req = request(vec![user("a")]);
    assert!(call("hiveagents", base.clone(), &req).await.is_err());
    assert!(call("hiveagents", base.clone(), &req).await.is_err());
    let e = call("hiveagents", base, &req).await.unwrap_err().to_string();
    assert!(e.contains("400") && !e.contains("secreto-interno"), "{e}");
    for _ in 0..3 {
        seen.recv().await.unwrap();
    }
    assert!(seen.recv().await.is_none(), "petición de más");
}

#[tokio::test]
async fn overloaded_server_is_retried() {
    let (url, mut seen) = server(vec![
        (503, "text/plain", "x".into()),
        (200, SSE, sse(&[delta(json!({"content":"ya"}), Some("stop"))], true)),
    ]).await;
    let r = call("groq", format!("{url}/v1"), &request(vec![user("a")])).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("ya"));
    assert_eq!(seen.recv().await.unwrap().body, seen.recv().await.unwrap().body);
}

/// DeepSeek exige su `reasoning_content` de vuelta junto a la llamada a la tool.
#[tokio::test]
async fn reasoning_round_trips_when_required() {
    let (url, mut seen) = server(vec![
        (200, SSE, sse(&[
            delta(json!({"reasoning_content":"plan"}), None),
            delta(json!({"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"nmap","arguments":"{}"}}]}), None),
            delta(json!({}), Some("tool_calls")),
        ], true)),
        (200, SSE, sse(&[delta(json!({"content":"fin"}), Some("stop"))], true)),
    ]).await;
    let base = format!("{url}/v1");
    let first = call("deepseek", base.clone(), &request(vec![user("hola")])).await.unwrap();
    call("deepseek", base, &request(tool_turn(&first))).await.unwrap();
    seen.recv().await.unwrap();
    let body = seen.recv().await.unwrap().body;
    assert_eq!(body["messages"][2]["reasoning_content"], "plan");
    assert_eq!(body["messages"][3]["tool_call_id"], "c1");
}

#[tokio::test]
async fn anthropic_tool_round_trip() {
    let stream = |block: Value, d: Value, stop: &str| sse(&[
        json!({"type":"message_start","message":{"type":"message","role":"assistant","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}),
        json!({"type":"content_block_start","index":0,"content_block":block}),
        json!({"type":"content_block_delta","index":0,"delta":d}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_delta","delta":{"stop_reason":stop},"usage":{"output_tokens":4}}),
        json!({"type":"message_stop"}),
    ], false);
    let (url, mut seen) = server(vec![
        (200, SSE, stream(json!({"type":"tool_use","id":"t1","name":"nmap","input":{}}), json!({"type":"input_json_delta","partial_json":"{\"target\":\"h\"}"}), "tool_use")),
        (200, SSE, stream(json!({"type":"text","text":""}), json!({"type":"text_delta","text":"fin"}), "end_turn")),
    ]).await;
    let first = call("anthropic", url.clone(), &request(vec![user("hola")])).await.unwrap();
    assert_eq!(first.tool_calls[0].arguments, json!({"target":"h"}));
    let r = call("anthropic", url, &request(tool_turn(&first))).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("fin"));
    let s = seen.recv().await.unwrap();
    assert_eq!(s.path, "/v1/messages");
    assert!(s.headers.contains("authorization: bearer clave"));
    assert_eq!(seen.recv().await.unwrap().body["messages"][2]["content"][0]["tool_use_id"], "t1");
}

/// Hueco conocido de hive-agent-core 0.1.4 (el adaptador anterior tampoco los leía): los bloques
/// `thinking` que Claude 5.x manda por defecto se rechazan. Si esta prueba empieza a fallar, el SDK
/// ya los acepta: hay que cambiarla por una de ida y vuelta.
#[tokio::test]
async fn anthropic_thinking_blocks_are_not_supported_yet() {
    let (url, _seen) = server(vec![(200, SSE, sse(&[
        json!({"type":"message_start","message":{"type":"message","role":"assistant","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
    ], false))]).await;
    assert!(call("anthropic", url, &request(vec![user("hola")])).await.is_err());
}

/// Gemini exige su firma de razonamiento de vuelta con la llamada.
#[tokio::test]
async fn gemini_signature_round_trips() {
    let part = json!({"functionCall":{"name":"nmap","args":{"target":"h"}},"thoughtSignature":"firma"});
    let chunk = |part: Value| sse(&[json!({"candidates":[{"index":0,"content":{"role":"model","parts":[part]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":2}})], false);
    let (url, mut seen) = server(vec![
        (200, SSE, chunk(part.clone())),
        (200, SSE, chunk(json!({"text":"fin"}))),
    ]).await;
    let first = call("gemini", url.clone(), &request(vec![user("hola")])).await.unwrap();
    call("gemini", url, &request(tool_turn(&first))).await.unwrap();
    let s = seen.recv().await.unwrap();
    assert_eq!(s.path, "/v1beta/models/modelo-x:streamGenerateContent?alt=sse");
    assert!(s.headers.contains("x-goog-api-key: clave"));
    assert_eq!(seen.recv().await.unwrap().body["contents"][1]["parts"][0], part);
}

#[tokio::test]
async fn ollama_native_sends_tools_and_context() {
    let line = json!({"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"nmap","arguments":{"target":"h"}}}]},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2});
    let (url, mut seen) = server(vec![(200, "application/x-ndjson", format!("{line}\n"))]).await;
    let r = call("ollama", url, &request(vec![user("hola")])).await.unwrap();
    assert_eq!(r.tool_calls[0].name, "nmap");
    let s = seen.recv().await.unwrap();
    assert_eq!(s.path, "/api/chat");
    assert_eq!(s.body["options"]["num_ctx"], 16384);
    assert_eq!(s.body["tools"][0]["function"]["name"], "nmap");
}

#[tokio::test]
async fn bad_base_url_is_reported() {
    let e = call("groq", "no-es-url".into(), &request(vec![user("a")])).await.unwrap_err().to_string();
    assert!(e.contains("mal configurado"), "{e}");
    // Una llamada con argumentos null en el historial no rompe la petición siguiente.
    let bad = ToolCall { id: "c".into(), name: "nmap".into(), arguments: Value::Null };
    let (url, mut seen) = server(vec![(200, SSE, sse(&[delta(json!({"content":"x"}), Some("stop"))], true))]).await;
    let msgs = vec![
        user("a"),
        Message { role: "assistant".into(), content: Content::AssistantWithTools { text: String::new(), tool_calls: vec![bad], native: None } },
        Message { role: "tool".into(), content: Content::ToolResult { tool_call_id: "c".into(), tool_name: "nmap".into(), content: "Error".into() } },
    ];
    call("groq", format!("{url}/v1"), &request(msgs)).await.unwrap();
    assert_eq!(seen.recv().await.unwrap().body["messages"][2]["tool_calls"][0]["function"]["arguments"], "{}");
}

/// Un servidor que ignora `stream: true` y contesta JSON sigue sirviendo, y solo se descubre una vez.
#[tokio::test]
async fn server_without_streaming_still_works() {
    let reply = || (200, "application/json", json!({"choices":[{"message":{"role":"assistant","content":"hola"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1}}).to_string());
    let (url, mut seen) = server(vec![reply(), reply(), reply()]).await;
    let mut reg = ProviderRegistry::new();
    reg.apply_override("groq", Some(format!("{url}/v1")), None);
    let provider = reg.get("groq", "", "clave").unwrap();
    for _ in 0..2 {
        let r = provider.call(&request(vec![user("a")])).await.unwrap();
        assert_eq!((r.content_text().as_deref(), r.input_tokens), (Some("hola"), 2));
    }
    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(seen.recv().await.unwrap().body["stream"].clone());
    }
    assert_eq!(streams, [json!(true), json!(false), json!(false)]);
}

/// Pico de peticiones simultáneas que recibe un servidor cuando tres agentes llaman a la vez.
async fn peak_concurrency(id: &str) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (n, p) = (now.clone(), peak.clone());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (n, p) = (n.clone(), p.clone());
            tokio::spawn(async move {
                p.fetch_max(n.fetch_add(1, SeqCst) + 1, SeqCst);
                let mut tmp = [0u8; 16384];
                let _ = s.read(&mut tmp).await;
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                let body = sse(&[delta(json!({"content":"ok"}), Some("stop"))], true);
                let out = format!("HTTP/1.1 200 X\r\ncontent-type: {SSE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                n.fetch_sub(1, SeqCst);
                let _ = s.write_all(out.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let req = request(vec![user("hola")]);
    // Cada agente crea su propio cliente: el turno se comparte por servidor.
    let (a, b, c) = tokio::join!(call(id, url.clone(), &req), call(id, url.clone(), &req), call(id, url, &req));
    for r in [a, b, c] {
        assert_eq!(r.unwrap().content_text().unwrap(), "ok");
    }
    peak.load(SeqCst)
}

#[tokio::test]
async fn hiveagents_requests_take_turns_and_others_do_not() {
    assert_eq!(peak_concurrency("hiveagents").await, 1);
    assert_eq!(peak_concurrency("hiveagents-cyber").await, 1);
    assert_eq!(peak_concurrency("groq").await, 3);
}

/// La API de ciberseguridad cuelga de una ruta (`/cyber/v1`): no se debe perder ni duplicar.
#[tokio::test]
async fn hiveagents_cyber_keeps_its_path_and_turns_thinking_off() {
    let (url, mut seen) = server(vec![(200, SSE, sse(&[delta(json!({"content":"ok"}), Some("stop"))], true))]).await;
    let r = call("hiveagents-cyber", format!("{url}/cyber/v1"), &request(vec![user("hola")])).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("ok"));
    let s = seen.recv().await.unwrap();
    assert_eq!(s.path, "/cyber/v1/chat/completions");
    assert_eq!(s.body["chat_template_kwargs"]["enable_thinking"], false);
}

/// Un modelo que repite el mismo carácter se corta y se pide otra vez; si insiste, se conserva lo útil.
#[tokio::test]
async fn degenerate_repetition_is_cut_and_retried_once() {
    let broken = || {
        let mut events = vec![delta(json!({"content":"informe"}), None)];
        events.extend((0..900).map(|_| delta(json!({"content":"/"}), None)));
        (200, SSE, sse(&events, false))
    };
    let good = (200, SSE, sse(&[delta(json!({"content":"informe completo"}), Some("stop"))], true));
    let (url, mut seen) = server(vec![broken(), good]).await;
    let r = call("hiveagents", format!("{url}/v1"), &request(vec![user("a")])).await.unwrap();
    assert_eq!(r.content_text().as_deref(), Some("informe completo"));
    assert_eq!(seen.recv().await.unwrap().body, seen.recv().await.unwrap().body);

    let (url, _seen) = server(vec![broken(), broken()]).await;
    let r = call("hiveagents", format!("{url}/v1"), &request(vec![user("a")])).await.unwrap();
    let text = r.content_text().unwrap();
    assert!(text.starts_with("informe\n[Respuesta cortada"), "{text}");
    assert_eq!(r.stop_reason, "length");
}

/// Una línea separadora larga o un relleno en los argumentos de una tool son normales.
#[tokio::test]
async fn ordinary_repetition_is_left_alone() {
    let (line, padding) = ("-".repeat(300), "A".repeat(2000));
    let args = json!({"target": padding}).to_string();
    let (url, _seen) = server(vec![(200, SSE, sse(&[
        delta(json!({"content": line}), None),
        delta(json!({"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"nmap","arguments":args}}]}), None),
        delta(json!({}), Some("tool_calls")),
    ], true))]).await;
    let r = call("hiveagents", format!("{url}/v1"), &request(vec![user("a")])).await.unwrap();
    assert_eq!(r.content_text(), Some(line));
    assert_eq!(r.tool_calls[0].arguments["target"], padding);
}
