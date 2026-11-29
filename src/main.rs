//! M0 spike: list tiled CT logs, fetch one checkpoint + the last full data tile,
//! save it as a fixture, print the first 20 leaves.
//!
//! Usage: cargo run -- [log-name-substring]
//! Env:   PANCING_CONTACT=<email>  (some logs, e.g. Geomys, 429 without it)

mod leaf;
mod names;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_LIST_URL: &str = "https://www.gstatic.com/ct/log_list/v3/log_list.json";
/// Certs issued today expire ~this far ahead, so they land in logs covering now + this.
const LOOKAHEAD_DAYS: u64 = 90;

#[derive(Deserialize)]
struct LogList {
    operators: Vec<Operator>,
}

#[derive(Deserialize)]
struct Operator {
    name: String,
    #[serde(default)]
    tiled_logs: Vec<TiledLog>,
}

#[derive(Deserialize)]
struct TiledLog {
    description: String,
    monitoring_url: String,
    #[serde(default)]
    state: serde_json::Map<String, serde_json::Value>,
    temporal_interval: Option<Interval>,
}

#[derive(Deserialize)]
struct Interval {
    start_inclusive: String,
    end_exclusive: String,
}

impl TiledLog {
    fn state_name(&self) -> &str {
        self.state.keys().next().map(String::as_str).unwrap_or("?")
    }
    /// RFC 3339 "YYYY-MM-DDT..Z" strings compare correctly as plain strings.
    fn covers(&self, date: &str) -> bool {
        self.temporal_interval
            .as_ref()
            .is_some_and(|i| i.start_inclusive.as_str() <= date && date < i.end_exclusive.as_str())
    }
}

/// Unix days -> "YYYY-MM-DD" (Howard Hinnant's civil_from_days), avoids a date crate.
fn civil_date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn user_agent() -> String {
    match std::env::var("PANCING_CONTACT") {
        Ok(c) if !c.is_empty() => format!("pancing/0.1 (CT monitor; contact: {c})"),
        _ => "pancing/0.1 (CT monitor)".to_string(),
    }
}

async fn get_bytes(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let resp = client.get(url).send().await.with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!("GET {url}: {status}: {}", String::from_utf8_lossy(&body[..body.len().min(200)]));
    }
    Ok(body.to_vec())
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = std::env::args().nth(1);
    // reqwest's gzip feature sends Accept-Encoding: gzip and decompresses transparently.
    let client = reqwest::Client::builder().user_agent(user_agent()).build()?;

    let list: LogList = serde_json::from_slice(&get_bytes(&client, LOG_LIST_URL).await?)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let target = civil_date(((now_secs / 86_400) + LOOKAHEAD_DAYS) as i64);

    println!("Tiled logs (* = usable and covers expiry {target}):");
    let mut picked: Option<&TiledLog> = None;
    for op in &list.operators {
        for log in &op.tiled_logs {
            let current = log.state_name() == "usable" && log.covers(&target);
            let wanted = filter.as_deref().is_none_or(|f| log.description.contains(f));
            println!(
                "{} {:<14} {:<36} {:<10} {}",
                if current { "*" } else { " " },
                op.name,
                log.description,
                log.state_name(),
                log.monitoring_url
            );
            if current && wanted && picked.is_none() {
                picked = Some(log);
            }
        }
    }
    let log = picked.context("no usable tiled log matched")?;
    let base = log.monitoring_url.trim_end_matches('/');
    println!("\nPicked: {} ({base})", log.description);

    let cp = String::from_utf8(get_bytes(&client, &format!("{base}/checkpoint")).await?)?;
    let mut lines = cp.lines();
    let origin = lines.next().unwrap_or_default();
    let size: u64 = lines.next().context("checkpoint missing size")?.trim().parse()?;
    println!("Checkpoint: origin={origin} tree_size={size}");

    let n = (size / leaf::TILE_WIDTH)
        .checked_sub(1)
        .context("log has no full tile yet")?;
    let path = leaf::tile_path(n);
    let tile = get_bytes(&client, &format!("{base}/tile/data/{path}")).await?;
    println!("Tile {n} ({path}): {} bytes decompressed", tile.len());

    let slug: String = log
        .description
        .split_whitespace()
        .last()
        .unwrap_or("log")
        .to_lowercase();
    let out = format!("tests/fixtures/{slug}_tile_{n}.bin");
    std::fs::write(&out, &tile)?;
    println!("Saved {out}");

    let leaves = leaf::parse_tile(&tile)?;
    let x509 = leaves.iter().filter(|l| l.entry_type == leaf::EntryType::X509).count();
    println!(
        "Parsed {} leaves: {x509} x509, {} precert\n",
        leaves.len(),
        leaves.len() - x509
    );
    for (i, l) in leaves.iter().take(20).enumerate() {
        let names = match names::leaf_names(l) {
            Ok(n) => n.join(", "),
            Err(e) => format!("<parse error: {e}>"),
        };
        let age_s = now_secs.saturating_sub(l.timestamp_ms / 1000);
        println!(
            "{i:3} {:<7} {age_s:>4}s ago der_len={:<5} {names}",
            format!("{:?}", l.entry_type),
            l.der.len()
        );
    }

    let (mut ok, mut failed, mut total) = (0, 0, 0);
    for l in &leaves {
        match names::leaf_names(l) {
            Ok(n) => {
                ok += 1;
                total += n.len();
            }
            Err(_) => failed += 1,
        }
    }
    println!("\nWhole tile: {ok} leaves parsed, {failed} failed, {total} names");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::civil_date;

    #[test]
    fn civil_date_known_values() {
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(20_421), "2025-11-29");
        assert_eq!(civil_date(20_786), "2026-11-29");
    }
}
