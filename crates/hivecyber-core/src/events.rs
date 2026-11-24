//! Bus de eventos del proceso (broadcast). Lo alimentan el harness y los workers;
//! lo consumen el chat WebSocket y el stream SSE del gateway. Los eventos nunca
//! llevan secretos: solo metadatos y los argumentos ya auditados de la llamada.

use serde_json::Value;
use std::sync::OnceLock;
use tokio::sync::broadcast;

fn bus() -> &'static broadcast::Sender<Value> {
    static BUS: OnceLock<broadcast::Sender<Value>> = OnceLock::new();
    BUS.get_or_init(|| broadcast::channel(512).0)
}

/// Publica un evento; sin suscriptores se descarta en silencio.
pub fn publish(event: Value) {
    let _ = bus().send(event);
}

pub fn subscribe() -> broadcast::Receiver<Value> {
    bus().subscribe()
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn subscriber_receives_published_event() {
        let mut rx = super::subscribe();
        super::publish(serde_json::json!({"type":"x","n":1}));
        let got = rx.recv().await.unwrap();
        assert_eq!(got["type"], "x");
    }
}
