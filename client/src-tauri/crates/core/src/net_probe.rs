use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::error::{ClientError, ClientResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPingMeasurement {
    pub address: String,
    pub reachable: bool,
    pub latency_ms: Option<f64>,
}

/// Executes a safe single-packet ICMP ping probe against a validated IP address.
/// Strictly parses `address` as `IpAddr` to eliminate any command argument injection surface.
pub async fn ping_ip_once(address: &str) -> ClientResult<PeerPingMeasurement> {
    let clean_ip: IpAddr = address
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| ClientError::InvalidConfig(format!("测速目标不是合法的 IP 地址: {address}")))?;
    let ip_str = clean_ip.to_string();

    let started = Instant::now();
    let output_res = tokio::time::timeout(Duration::from_millis(1600), async {
        #[cfg(target_os = "macos")]
        {
            Command::new("/sbin/ping")
                .args(["-n", "-c", "1", "-W", "1000", &ip_str])
                .output()
                .await
        }
        #[cfg(target_os = "linux")]
        {
            Command::new("ping")
                .args(["-n", "-c", "1", "-W", "1", &ip_str])
                .output()
                .await
        }
        #[cfg(target_os = "windows")]
        {
            Command::new("ping")
                .args(["-n", "1", "-w", "1000", &ip_str])
                .output()
                .await
        }
    })
    .await;

    let Ok(Ok(output)) = output_res else {
        return Ok(PeerPingMeasurement {
            address: ip_str,
            reachable: false,
            latency_ms: None,
        });
    };

    if !output.status.success() {
        return Ok(PeerPingMeasurement {
            address: ip_str,
            reachable: false,
            latency_ms: None,
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed_ms = extract_ping_time_ms(&stdout)
        .unwrap_or_else(|| (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0);

    Ok(PeerPingMeasurement {
        address: ip_str,
        reachable: true,
        latency_ms: Some(parsed_ms),
    })
}

fn extract_ping_time_ms(stdout: &str) -> Option<f64> {
    for token in stdout.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if let Some(rest) = lower
            .strip_prefix("time=")
            .or_else(|| lower.strip_prefix("time<"))
        {
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(val) = num.parse::<f64>() {
                return Some((val * 10.0).round() / 10.0);
            }
        }
    }
    None
}
