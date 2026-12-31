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

/// Executes a resilient ICMP ping probe against a validated IP address.
/// Returns immediately on the first successful echo reply (0ms extra overhead on healthy links),
/// while retrying up to 2 fast follow-up attempts on transient packet loss or cold WG/Disco handshake wakeup.
pub async fn ping_ip_once(address: &str) -> ClientResult<PeerPingMeasurement> {
    let clean_ip: IpAddr = address
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| ClientError::InvalidConfig(format!("测速目标不是合法的 IP 地址: {address}")))?;
    let ip_str = clean_ip.to_string();

    for timeout_ms in [700u64, 800u64, 1000u64] {
        if let Some(latency_ms) = try_single_icmp_probe(&ip_str, timeout_ms).await {
            return Ok(PeerPingMeasurement {
                address: ip_str,
                reachable: true,
                latency_ms: Some(latency_ms),
            });
        }
    }

    Ok(PeerPingMeasurement {
        address: ip_str,
        reachable: false,
        latency_ms: None,
    })
}

async fn try_single_icmp_probe(ip_str: &str, timeout_ms: u64) -> Option<f64> {
    let started = Instant::now();
    let guard_wait = Duration::from_millis(timeout_ms + 250);
    let output_res = tokio::time::timeout(guard_wait, async {
        #[cfg(target_os = "macos")]
        {
            let w_arg = timeout_ms.to_string();
            Command::new("/sbin/ping")
                .args(["-n", "-c", "1", "-W", &w_arg, ip_str])
                .output()
                .await
        }
        #[cfg(target_os = "linux")]
        {
            let w_sec = ((timeout_ms + 999) / 1000).max(1).to_string();
            Command::new("ping")
                .args(["-n", "-c", "1", "-W", &w_sec, ip_str])
                .output()
                .await
        }
        #[cfg(target_os = "windows")]
        {
            let w_arg = timeout_ms.to_string();
            Command::new("ping")
                .args(["-n", "1", "-w", &w_arg, ip_str])
                .output()
                .await
        }
    })
    .await;

    let output = output_res.ok()?.ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed_ms = extract_ping_time_ms(&stdout)
        .unwrap_or_else(|| (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0);
    Some(parsed_ms)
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
