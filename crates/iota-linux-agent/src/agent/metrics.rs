//! Read fixed, non-identifying host counters. A failed source contributes no
//! points; a changed point set gets a new durable manifest revision.

use std::{collections::BTreeMap, fs, path::Path};

use iota_protocol::MAX_COUNTER;
use serde_json::{Value, json};

pub(super) type Values = BTreeMap<&'static str, Value>;

pub(super) fn manifest(keys: &[String]) -> Value {
    let mut points = serde_json::Map::new();
    for key in keys {
        let mut spec = json!({"type":"number","access":"r","min":0});
        if key.ends_with("_percent") {
            spec["unit"] = json!("%");
            spec["max"] = json!(100);
        } else if key.ends_with("_bytes") {
            spec["unit"] = json!("B");
        } else if key == "temperature_celsius" {
            spec["unit"] = json!("°C");
            spec["min"] = json!(-273.15);
            spec["max"] = json!(300);
        } else if key == "uptime_seconds" {
            spec["unit"] = json!("s");
        }
        points.insert(key.clone(), spec);
    }
    points.into()
}

#[derive(Default)]
pub(super) struct Sampler {
    cpu: Option<(u64, u64)>,
}

fn percent(used: u64, total: u64) -> Option<Value> {
    (used <= total && total > 0)
        .then(|| json!((used as f64 * 10000.0 / total as f64).round() / 100.0))
}

fn cpu_times(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    // guest and guest_nice are already counted in user and nice.
    let counters = parts
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let idle = counters
        .get(3)?
        .checked_add(counters.get(4).copied().unwrap_or(0))?;
    let total = counters.into_iter().try_fold(0u64, u64::checked_add)?;
    Some((total.checked_sub(idle)?, total))
}

fn memory(text: &str, key: &str) -> Option<u64> {
    let mut words = text
        .lines()
        .find_map(|line| line.strip_prefix(key))?
        .split_ascii_whitespace();
    let bytes = words.next()?.parse::<u64>().ok()?.checked_mul(1024)?;
    (words.next()? == "kB" && bytes <= MAX_COUNTER).then_some(bytes)
}

fn network(text: &str) -> Option<(u64, u64)> {
    let (mut rx, mut tx, mut count) = (0u64, 0u64, 0usize);
    for line in text.lines().skip(2) {
        let (interface, stats) = line.rsplit_once(':')?;
        if interface.trim() == "lo" {
            continue;
        }
        let mut fields = stats.split_ascii_whitespace();
        rx = rx.checked_add(fields.next()?.parse().ok()?)?;
        tx = tx.checked_add(fields.nth(7)?.parse().ok()?)?;
        count += 1;
    }
    (count > 0 && rx <= MAX_COUNTER && tx <= MAX_COUNTER).then_some((rx, tx))
}

impl Sampler {
    pub(super) fn read(&mut self, stats: &fs2::FsStats, extended: bool) -> Values {
        let mut out = Values::from([("disk_available_bytes", json!(stats.available_space()))]);
        if extended {
            let total = stats.total_space();
            if let Some(usage) = total
                .checked_sub(stats.free_space())
                .and_then(|used| percent(used, total))
            {
                out.insert("disk_total_bytes", json!(total));
                out.insert("disk_used_percent", usage);
            }
            self.host(
                &mut out,
                Path::new("/proc"),
                Path::new("/sys/class/thermal"),
            );
        }
        out
    }

    fn host(&mut self, out: &mut Values, proc: &Path, thermal: &Path) {
        let read = |name: &str| fs::read_to_string(proc.join(name)).ok();
        if let Some(text) = read("stat") {
            let cores = text
                .lines()
                .filter(|line| {
                    line.strip_prefix("cpu")
                        .is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()))
                })
                .count();
            if cores > 0 {
                out.insert("cpu_cores", json!(cores));
            }
            if let Some((used, total)) = text.lines().next().and_then(cpu_times) {
                // First reading averages since boot. Never report a negative
                // delta when the kernel resets counters or hotplugs cores.
                let (old_used, old_total) = self.cpu.replace((used, total)).unwrap_or_default();
                let usage = used
                    .checked_sub(old_used)
                    .zip(total.checked_sub(old_total))
                    .and_then(|(a, b)| percent(a, b));
                if let Some(value) = usage.or_else(|| percent(used, total)) {
                    out.insert("cpu_usage_percent", value);
                }
            }
        } else {
            self.cpu = None;
        }
        if let Some(text) = read("loadavg") {
            for (key, word) in ["load_1m", "load_5m", "load_15m"]
                .into_iter()
                .zip(text.split_ascii_whitespace())
            {
                if let Ok(n) = word.parse::<f64>() {
                    if n.is_finite() && n >= 0.0 {
                        out.insert(key, json!(n));
                    }
                }
            }
        }
        if let Some(text) = read("meminfo") {
            if let (Some(total), Some(available)) =
                (memory(&text, "MemTotal:"), memory(&text, "MemAvailable:"))
            {
                if let Some(value) = total.checked_sub(available).and_then(|n| percent(n, total)) {
                    out.insert("memory_total_bytes", json!(total));
                    out.insert("memory_available_bytes", json!(available));
                    out.insert("memory_used_percent", value);
                }
            }
        }
        if let Some((rx, tx)) = read("net/dev").as_deref().and_then(network) {
            out.insert("network_rx_bytes", json!(rx));
            out.insert("network_tx_bytes", json!(tx));
        }
        if let Some(seconds) =
            read("uptime").and_then(|s| s.split_ascii_whitespace().next()?.parse::<f64>().ok())
        {
            if seconds.is_finite() && seconds >= 0.0 {
                out.insert("uptime_seconds", json!(seconds.trunc() as u64));
            }
        }
        if let Some(text) = read("sys/kernel/osrelease") {
            for (key, word) in ["kernel_major", "kernel_minor"]
                .into_iter()
                .zip(text.trim().split('.'))
            {
                if let Ok(n) = word.parse::<u32>() {
                    out.insert(key, json!(n));
                }
            }
        }
        if let Ok(entries) = fs::read_dir(thermal) {
            let hottest = entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
                .filter_map(|e| {
                    fs::read_to_string(e.path().join("temp"))
                        .ok()?
                        .trim()
                        .parse::<i32>()
                        .ok()
                })
                .filter(|t| (-273_150..=300_000).contains(t))
                .max();
            if let Some(temp) = hottest {
                out.insert("temperature_celsius", json!(f64::from(temp) / 1000.0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_sources_cpu_deltas_counter_resets_and_missing_sensors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for child in ["net", "sys/kernel", "thermal_zone0", "thermal_zone1"] {
            fs::create_dir_all(root.join(child)).unwrap();
        }
        for (name, body) in [
            ("stat", "cpu 10 0 5 80 5 0 0 0 1 1\ncpu0 1\ncpu1 2"),
            ("loadavg", "0.03 0.04 0.05 1/200 87"),
            ("uptime", "700.86 801.8"),
            ("meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB"),
            ("sys/kernel/osrelease", "6.1.23-arm64"),
            ("thermal_zone0/temp", "41000"),
            ("thermal_zone1/temp", "53250"),
            (
                "net/dev",
                "header\nheader\n lo: 888\n eth0: 123 1 0 0 0 0 0 0 45\n wlan0: 1 0 0 0 0 0 0 0 2",
            ),
        ] {
            fs::write(root.join(name), body).unwrap();
        }
        let mut sampler = Sampler::default();
        let mut values = Values::new();
        sampler.host(&mut values, root, root);
        assert_eq!(values.len(), 14);
        assert_eq!(values["kernel_major"], 6);
        assert_eq!(values["temperature_celsius"], 53.25);
        assert_eq!(values["cpu_usage_percent"], 15.0);
        assert_eq!(values["cpu_cores"], 2);
        assert_eq!(values["load_5m"], 0.04);
        assert_eq!(values["network_rx_bytes"], 124);
        assert_eq!(values["network_tx_bytes"], 47);
        assert_eq!(values["memory_used_percent"], 75.0);
        assert_eq!(values["memory_available_bytes"], 256000);
        assert_eq!(values["uptime_seconds"], 700);
        fs::write(root.join("stat"), "cpu 25 0 10 100 5").unwrap();
        fs::write(root.join("meminfo"), "MemTotal: 1 kB\nMemAvailable: 2 kB").unwrap();
        values.clear();
        sampler.host(&mut values, root, &root.join("missing"));
        assert_eq!(values["cpu_usage_percent"], 50.0);
        assert!(!values.contains_key("memory_used_percent"));
        assert!(!values.contains_key("temperature_celsius"));
        fs::write(root.join("stat"), "cpu 1 0 0 3").unwrap();
        sampler.host(&mut values, root, root);
        assert_eq!(values["cpu_usage_percent"], 25.0);
        assert!(network("a\nb\n eth0: bad").is_none());
        assert!(memory("MemTotal: 18446744073709551615 kB", "MemTotal:").is_none());
    }
}
