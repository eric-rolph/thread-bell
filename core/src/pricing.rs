//! Conservative published-tier cost, prompt-cache savings, and throughput estimator.

use crate::model::UsageStats;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CostEstimate {
    pub input_usd: f64,
    pub cached_usd: f64,
    pub output_usd: f64,
    pub total_usd: f64,
    pub cache_savings_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tok_per_sec: Option<f64>,
    pub pricing_tier: String,
}

/// Rates are USD per 1M tokens: (input, cached_input, cache_write, output, label).
fn model_rates(model: &str) -> (f64, f64, f64, f64, &'static str) {
    let m = model.to_ascii_lowercase();
    if m.contains("opus") {
        (15.0, 1.50, 18.75, 75.0, "claude-opus (est)")
    } else if m.contains("sonnet") {
        (3.0, 0.30, 3.75, 15.0, "claude-sonnet (est)")
    } else if m.contains("haiku") {
        (0.80, 0.08, 1.00, 4.0, "claude-haiku (est)")
    } else if m.contains("gpt-6") && (m.contains("astra") || m.contains("pro")) {
        (5.0, 0.50, 5.0, 20.0, "gpt-6-pro (est)")
    } else if m.contains("gpt-6") || m.contains("gpt-5") {
        (2.50, 0.25, 2.50, 12.0, "gpt-flagship (est)")
    } else if m.contains("mini") || m.contains("luna") || m.contains("nano") {
        (0.40, 0.04, 0.40, 1.60, "gpt-fast (est)")
    } else if m.contains("gemini") && m.contains("flash") {
        (0.30, 0.075, 0.30, 2.50, "gemini-flash (est)")
    } else if m.contains("gemini") && (m.contains("neon") || m.contains("pro")) {
        (1.25, 0.31, 1.25, 10.0, "gemini-pro (est)")
    } else if m.contains("gemini") && m.contains("helium") {
        (0.50, 0.125, 0.50, 3.0, "gemini-balanced (est)")
    } else {
        (2.0, 0.20, 2.0, 8.0, "default-tier (est)")
    }
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

pub fn estimate_cost(
    model: Option<&str>,
    usage: &UsageStats,
    duration_ms: Option<f64>,
) -> Option<CostEstimate> {
    let input = usage.input_tokens.unwrap_or(0);
    let cached = usage.cached_input_tokens.unwrap_or(0);
    let cache_write = usage.cache_write_tokens.unwrap_or(0);
    let output = usage.output_tokens.unwrap_or(0);
    if input == 0 && cached == 0 && cache_write == 0 && output == 0 {
        return None;
    }

    let (r_in, r_cache, r_write, r_out, tier) = model_rates(model.unwrap_or(""));
    let input_usd =
        (input as f64 / 1_000_000.0) * r_in + (cache_write as f64 / 1_000_000.0) * r_write;
    let cached_usd = (cached as f64 / 1_000_000.0) * r_cache;
    let output_usd = (output as f64 / 1_000_000.0) * r_out;
    let total_usd = input_usd + cached_usd + output_usd;
    let uncached_equiv = (cached as f64 / 1_000_000.0) * r_in;
    let cache_savings_usd = (uncached_equiv - cached_usd).max(0.0);

    let output_tok_per_sec = duration_ms
        .filter(|ms| *ms >= 50.0 && output > 0)
        .map(|ms| ((output as f64 / (ms / 1000.0)) * 10.0).round() / 10.0);

    Some(CostEstimate {
        input_usd: round6(input_usd),
        cached_usd: round6(cached_usd),
        output_usd: round6(output_usd),
        total_usd: round6(total_usd),
        cache_savings_usd: round6(cache_savings_usd),
        output_tok_per_sec,
        pricing_tier: tier.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_claude_cache_savings_and_throughput() {
        let usage = UsageStats {
            input_tokens: Some(100),
            cached_input_tokens: Some(500_000),
            cache_write_tokens: Some(1_000),
            output_tokens: Some(2_000),
            ..Default::default()
        };
        let est = estimate_cost(Some("claude-opus-5-6"), &usage, Some(10_000.0)).unwrap();
        assert!(est.cache_savings_usd > 6.0);
        assert_eq!(est.output_tok_per_sec, Some(200.0));
        assert!(est.total_usd > 0.0);
    }

    #[test]
    fn returns_none_when_no_token_counts() {
        assert!(estimate_cost(Some("gpt-6.3-astra"), &UsageStats::default(), None).is_none());
    }
}
