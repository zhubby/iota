//! Protocol-decoded reports must drive the M0 runtime with the same evidence.

use iota_core::{PointKey, PointValue};
use iota_protocol::{Manifest, Message, decode, normalize_report, parse_topic};
use iota_runtime::{Cooling, Cursor, Event, Fan, Input};

fn manifest(topic: &str, payload: &[u8]) -> Manifest {
    match decode(topic, payload).expect("decode manifest") {
        Message::Manifest(manifest) => manifest,
        _ => panic!("expected manifest"),
    }
}

fn report(
    topic: &str,
    payload: &[u8],
    manifest: &Manifest,
    manifest_topic: &str,
) -> (Cursor, std::collections::BTreeMap<PointKey, PointValue>) {
    let report = match decode(topic, payload).expect("decode report") {
        Message::Report(report) => report,
        _ => panic!("expected report"),
    };
    let topic = parse_topic(topic).expect("report topic");
    let manifest_topic = parse_topic(manifest_topic).expect("manifest topic");
    let (normalized, _) = normalize_report(&topic, &report, manifest, &manifest_topic, None)
        .expect("normalize report");
    (normalized.cursor, normalized.values)
}

#[test]
fn protocol_reports_preserve_the_normal_cooling_trace() {
    let temperature_manifest = manifest(
        "iota/v1/lab/sensor-01/manifest",
        r#"{"revision":1,"points":{"temperature":{"type":"number","unit":"°C","access":"r"}}}"#
            .as_bytes(),
    );
    let fan_manifest = manifest(
        "iota/v1/lab/fan-01/manifest",
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
    );

    let (fan_cursor, fan_values) = report(
        "iota/v1/lab/fan-01/report",
        br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#,
        &fan_manifest,
        "iota/v1/lab/fan-01/manifest",
    );
    let (temperature_cursor, temperature_values) = report(
        "iota/v1/lab/sensor-01/report",
        br#"{"boot_id":12,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"temperature":36.5}}"#,
        &temperature_manifest,
        "iota/v1/lab/sensor-01/manifest",
    );
    let temperature = match temperature_values
        .get(&PointKey::new("temperature").unwrap())
        .expect("temperature point")
    {
        PointValue::Number(value) => *value,
        _ => panic!("temperature must be numeric"),
    };
    let power = match fan_values.get(&PointKey::new("power").unwrap()) {
        Some(PointValue::Boolean(value)) => *value,
        _ => panic!("power must be boolean"),
    };
    let rpm = match fan_values.get(&PointKey::new("rpm").unwrap()) {
        Some(PointValue::Number(value)) => *value as u32,
        _ => panic!("rpm must be numeric"),
    };

    let mut cooling = Cooling::new(35.0, 30.0, 0, 15_000).expect("rule");
    assert!(
        cooling
            .accept(0, Input::Fan(fan_cursor, Fan { power, rpm }))
            .expect("fan input")
            .is_empty()
    );
    assert_eq!(
        cooling.accept(1, Input::Temperature(temperature_cursor, temperature)),
        Ok(vec![Event::Command(1)])
    );
    assert_eq!(
        cooling.accept(
            2,
            Input::Applied {
                command_id: 1,
                report: Cursor::new(8, 2).unwrap(),
            },
        ),
        Ok(vec![Event::Applied(1)])
    );
    assert_eq!(
        cooling.accept(
            3,
            Input::Fan(
                Cursor::new(8, 2).unwrap(),
                Fan {
                    power: true,
                    rpm: 600,
                },
            ),
        ),
        Ok(vec![Event::Powered(1), Event::Verified(1)])
    );
}
