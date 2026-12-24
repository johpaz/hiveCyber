//! Cierre de un agente que se queda sin pasos: se le avisa antes de llegar al límite y, si aun
//! así lo agota, se le pide un informe final. Sin esto el trabajo hecho se perdía en silencio.

use hivecyber_providers::{CallRequest, Content, LlmProvider, LlmResponse, Message, ToolDef};

/// Pasos restantes (contando el actual) con los que se avisa.
const WARN_REMAINING: u32 = 4;

/// Aviso para el paso `iteration` (desde 0) de `max_iter`, o `None` si no toca.
pub fn step_notice(iteration: u32, max_iter: u32) -> Option<Message> {
    (max_iter > WARN_REMAINING && max_iter - iteration == WARN_REMAINING).then(|| {
        user(format!(
            "[sistema] Te quedan {WARN_REMAINING} pasos. No abras líneas nuevas: registra con tus herramientas \
             los hallazgos ya comprobados que falten y termina con el informe final."
        ))
    })
}

/// Pide el informe final con lo ya reunido. Se envían las tools (algunos proveedores las exigen
/// si el historial contiene llamadas), pero cualquier llamada que devuelva se ignora.
pub async fn final_report(
    client: &dyn LlmProvider,
    system: &str,
    messages: &[Message],
    tools: &[ToolDef],
) -> anyhow::Result<(String, LlmResponse)> {
    let mut messages = messages.to_vec();
    messages.push(user(
        "[sistema] Has agotado los pasos: ya no puedes usar herramientas. Escribe ahora el informe final \
         solo con lo que has visto en esta sesión: qué comprobaste (con su evidencia), qué quedó sin \
         comprobar y qué faltó por hacer."
            .into(),
    ));
    let response = client
        .call(&CallRequest {
            system: Some(system.to_string()),
            messages,
            tools: tools.to_vec(),
            max_tokens: Some(4096),
        })
        .await?;
    let text = response.content_text().unwrap_or_default().trim().to_string();
    Ok((text, response))
}

fn user(text: String) -> Message {
    Message { role: "user".into(), content: Content::Text(text) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_once_and_not_on_tiny_budgets() {
        let at: Vec<u32> = (0..20).filter(|i| step_notice(*i, 20).is_some()).collect();
        assert_eq!(at, [16]);
        assert!((0..4).all(|i| step_notice(i, 4).is_none()));
    }

    struct Fake(std::sync::Mutex<Vec<CallRequest>>);
    #[async_trait::async_trait]
    impl LlmProvider for Fake {
        async fn call(&self, req: &CallRequest) -> anyhow::Result<LlmResponse> {
            self.0.lock().unwrap().push(req.clone());
            Ok(LlmResponse {
                content: vec![hivecyber_providers::traits::ContentBlock::Text { text: " informe ".into() }],
                tool_calls: vec![],
                stop_reason: "stop".into(),
                input_tokens: 1,
                output_tokens: 1,
                native: None,
            })
        }
    }

    #[tokio::test]
    async fn final_report_keeps_history_and_asks_for_text() {
        let fake = Fake(Default::default());
        let history = vec![user("misión".into())];
        let (text, _) = final_report(&fake, "sys", &history, &[]).await.unwrap();
        assert_eq!(text, "informe");
        let seen = fake.0.lock().unwrap();
        assert_eq!(seen[0].messages.len(), 2, "el historial más la petición de informe");
        assert_eq!(history.len(), 1, "no altera el historial del llamador");
    }
}
