use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthProbeReport {
    pub target: String,
    pub reachable: bool,
    pub error: Option<String>,
}

pub async fn probe_tcp(target: &str, timeout: Duration) -> HealthProbeReport {
    match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        Ok(Ok(_)) => HealthProbeReport {
            target: target.to_string(),
            reachable: true,
            error: None,
        },
        Ok(Err(e)) => HealthProbeReport {
            target: target.to_string(),
            reachable: false,
            error: Some(e.to_string()),
        },
        Err(_) => HealthProbeReport {
            target: target.to_string(),
            reachable: false,
            error: Some("timeout".to_string()),
        },
    }
}
