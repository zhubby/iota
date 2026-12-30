//! Read-only Linux thermal zone publisher. Run as a single systemd service with
//! Restart=always and a private, persistent StateDirectory. Each process uses
//! exactly one MQTT connection, including its last will and report sequence.

use std::{
    env,
    error::Error,
    fs::{self, File},
    io::{self, Write},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iota_protocol::MAX_COUNTER;
use rumqttc::{
    Client, ConnectReturnCode, Connection, Event, Incoming, LastWill, MqttOptions, QoS,
    RecvTimeoutError, Transport,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MANIFEST: &str =
    r#"{"revision":1,"points":{"temperature":{"type":"number","unit":"C","access":"r"}}}"#;
const MANIFEST_TOPIC: &str = "iota/v1/lab/q8b-thermal/manifest";
const AVAILABILITY_TOPIC: &str = "iota/v1/lab/q8b-thermal/availability";
const REPORT_TOPIC: &str = "iota/v1/lab/q8b-thermal/report";
const PERIOD: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(10);

fn reserve_boot(dir: &Path) -> Result<u64> {
    let directory = File::open(dir)?;
    let path = dir.join("boot_id");
    let boot = match fs::read_to_string(&path) {
        Ok(s) => match s.trim().parse::<u64>()? {
            n if (1..MAX_COUNTER).contains(&n) => n + 1,
            _ => return Err("invalid or exhausted thermal generation".into()),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => 1,
        Err(e) => return Err(e.into()),
    };
    // Persist the generation before CONNECT, even for a failed TLS handshake.
    let pending = dir.join("boot_id.next");
    let mut file = File::create(&pending)?;
    writeln!(file, "{boot}")?;
    file.sync_all()?;
    fs::rename(pending, path)?;
    directory.sync_all()?;
    Ok(boot)
}

fn availability(boot: u64, online: bool) -> String {
    format!(r#"{{"boot_id":{boot},"online":{online}}}"#)
}

fn report(boot: u64, seq: u64, sampled_at_ms: u64, reading: &str) -> Result<String> {
    // Only numeric scalars enter the fixed v1 payload. Never forward raw sysfs text.
    let temperature = f64::from(reading.trim().parse::<i32>()?) / 1000.0;
    if !(1..=MAX_COUNTER).contains(&sampled_at_ms) {
        return Err("invalid sample time".into());
    }
    Ok(format!(
        r#"{{"boot_id":{boot},"seq":{seq},"revision":1,"sampled_at_ms":{sampled_at_ms},"values":{{"temperature":{temperature}}}}}"#
    ))
}

fn poll_until(connection: &mut Connection, until: Instant) -> Result<Option<Incoming>> {
    loop {
        let wait = until.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Ok(None);
        }
        match connection.recv_timeout(wait) {
            Ok(Ok(Event::Incoming(packet))) => return Ok(Some(packet)),
            Ok(Ok(Event::Outgoing(_))) => {}
            Ok(Err(rumqttc::ConnectionError::Tls(_))) => return Err("MQTT TLS failed".into()),
            Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => {
                return Err("MQTT connection failed".into());
            }
            Err(RecvTimeoutError::Timeout) => return Ok(None),
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [host, port, ca, cert, key, thermal, state] = args.as_slice() else {
        return Err(
            "usage: q8b_thermal HOST PORT CA_FILE CERT_FILE KEY_FILE TEMPERATURE_FILE STATE_DIR"
                .into(),
        );
    };
    let mut options = MqttOptions::new("q8b-thermal", host, port.parse()?);
    let auth = (fs::read(cert)?, fs::read(key)?);
    options.set_transport(Transport::tls(fs::read(ca)?, Some(auth), None));
    let boot = reserve_boot(Path::new(state))?;
    options
        .set_clean_session(true)
        .set_keep_alive(PERIOD)
        .set_last_will(LastWill::new(
            AVAILABILITY_TOPIC,
            availability(boot, false),
            QoS::AtLeastOnce,
            false,
        ));
    let (client, mut connection) = Client::new(options, 4);
    match poll_until(&mut connection, Instant::now() + TIMEOUT)? {
        Some(Incoming::ConnAck(ack)) if ack.code == ConnectReturnCode::Success => {}
        _ => return Err("MQTT CONNACK missing or refused".into()),
    }
    for seq in 1..=MAX_COUNTER {
        let next = Instant::now() + PERIOD;
        let reading = fs::read_to_string(thermal)?;
        let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        let sample = report(boot, seq, at.try_into()?, &reading)?;
        // Refresh the complete snapshot for a restarted site or a new preflight
        // subscriber. No retained messages, subscriptions or command channels.
        let batch = [
            (MANIFEST_TOPIC, MANIFEST.to_owned()),
            (AVAILABILITY_TOPIC, availability(boot, true)),
            (REPORT_TOPIC, sample),
        ];
        let mut pending = batch.len();
        for (topic, payload) in batch {
            client
                .try_publish(topic, QoS::AtLeastOnce, false, payload)
                .map_err(|_| "MQTT publisher unavailable")?;
        }
        let deadline = Instant::now() + TIMEOUT;
        while pending != 0 {
            match poll_until(&mut connection, deadline)? {
                Some(Incoming::PubAck(_)) => pending -= 1,
                Some(Incoming::PingResp) => {}
                _ => return Err("MQTT PUBACK missing or unexpected packet".into()),
            }
        }
        if seq == 1 {
            eprintln!("Q8B thermal snapshot acknowledged for boot {boot}");
        }
        while let Some(packet) = poll_until(&mut connection, next)? {
            if !matches!(packet, Incoming::PingResp) {
                return Err("unexpected MQTT packet".into());
            }
        }
    }
    Err("report sequence exhausted".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iota_protocol::{Message, decode, validate_report};

    #[test]
    fn thermal_snapshot_and_will_follow_the_read_only_protocol() {
        let Message::Manifest(manifest) = decode(MANIFEST_TOPIC, MANIFEST.as_bytes()).unwrap()
        else {
            panic!("missing manifest")
        };
        assert!(!manifest.points["temperature"].access.writable());
        assert_eq!(manifest.points["temperature"].unit.as_deref(), Some("C"));
        for online in [true, false] {
            let Message::Availability(value) =
                decode(AVAILABILITY_TOPIC, availability(7, online).as_bytes()).unwrap()
            else {
                panic!("missing availability")
            };
            assert_eq!((value.boot_id, value.online), (7, online));
        }
        for (input, expected) in [("26800\n", 26.8), ("-125", -0.125), ("0", 0.0)] {
            let payload = report(7, 2, 100, input).unwrap();
            let Message::Report(value) = decode(REPORT_TOPIC, payload.as_bytes()).unwrap() else {
                panic!("missing report")
            };
            validate_report(&value, &manifest).unwrap();
            assert_eq!((value.boot_id, value.seq, value.sampled_at_ms), (7, 2, 100));
            assert_eq!(value.values["temperature"].as_f64(), Some(expected));
        }
        for invalid in ["", "1.5", "NaN", "1234,5"] {
            assert!(report(7, 3, 101, invalid).is_err());
        }
        assert!(report(7, 3, 0, "26800").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn generation_advances_after_restart_and_rejects_corrupt_state() {
        let dir = env::temp_dir().join(format!("iota-thermal-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        assert_eq!(reserve_boot(&dir).unwrap(), 1);
        fs::write(dir.join("boot_id.next"), "interrupted").unwrap();
        assert_eq!(reserve_boot(&dir).unwrap(), 2);
        for invalid in ["0", "corrupt", &MAX_COUNTER.to_string()] {
            fs::write(dir.join("boot_id"), invalid).unwrap();
            assert!(reserve_boot(&dir).is_err());
        }
        fs::remove_file(dir.join("boot_id")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
