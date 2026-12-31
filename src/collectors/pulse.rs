//! Read-only anonymous background poller for NerfCheck (`https://www.nerfcheck.com`).
//!
//! Fetches public JSON only (zero API key, zero local user data sent upstream).

use crate::server::AppShared;
use chrono::Utc;
use std::time::Duration;
use thread_bell_core::pulse::{
    GlobalPulse, NERFCHECK_PROBES_URL, NERFCHECK_STATUS_URL, is_elevated_status, is_spike_status,
    parse_nerfcheck_probes_json, parse_nerfcheck_status_json,
};

const POLL_INTERVAL: Duration = Duration::from_secs(180);
const REQ_TIMEOUT: Duration = Duration::from_secs(8);

pub async fn fetch_nerfcheck(client: &reqwest::Client) -> GlobalPulse {
    let status_fut = client
        .get(NERFCHECK_STATUS_URL)
        .header("User-Agent", "thread-bell/2.1")
        .timeout(REQ_TIMEOUT)
        .send();
    let probes_fut = client
        .get(NERFCHECK_PROBES_URL)
        .header("User-Agent", "thread-bell/2.1")
        .timeout(REQ_TIMEOUT)
        .send();

    let (status_res, probes_res) = tokio::join!(status_fut, probes_fut);

    let (models, tools) = match status_res {
        Ok(resp) if resp.status().is_success() => match resp.text().await {
            Ok(txt) => match parse_nerfcheck_status_json(&txt) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return GlobalPulse {
                        enabled: true,
                        fetched_at: Some(Utc::now()),
                        last_error: Some(err),
                        ..Default::default()
                    };
                }
            },
            Err(err) => {
                return GlobalPulse {
                    enabled: true,
                    fetched_at: Some(Utc::now()),
                    last_error: Some(format!("status body: {err}")),
                    ..Default::default()
                };
            }
        },
        Ok(resp) => {
            return GlobalPulse {
                enabled: true,
                fetched_at: Some(Utc::now()),
                last_error: Some(format!("status HTTP {}", resp.status())),
                ..Default::default()
            };
        }
        Err(err) => {
            return GlobalPulse {
                enabled: true,
                fetched_at: Some(Utc::now()),
                last_error: Some(format!("network error: {err}")),
                ..Default::default()
            };
        }
    };

    let probes = match probes_res {
        Ok(resp) if resp.status().is_success() => resp
            .text()
            .await
            .ok()
            .and_then(|t| parse_nerfcheck_probes_json(&t).ok())
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    let elevated_count = models
        .iter()
        .chain(tools.iter())
        .filter(|e| is_elevated_status(&e.status))
        .count();
    let spike_count = models
        .iter()
        .chain(tools.iter())
        .filter(|e| is_spike_status(&e.status))
        .count();

    GlobalPulse {
        enabled: true,
        fetched_at: Some(Utc::now()),
        source: "https://www.nerfcheck.com".into(),
        attribution: "Data by NerfCheck (nerfcheck.com)".into(),
        last_error: None,
        elevated_count,
        spike_count,
        models,
        tools,
        probes,
    }
}

pub async fn pulse_poll_loop(shared: AppShared) {
    loop {
        let enabled = shared.state.read().await.settings.enable_global_pulse;
        if enabled {
            let pulse = fetch_nerfcheck(&shared.http_client).await;
            shared.update_pulse(pulse).await;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
