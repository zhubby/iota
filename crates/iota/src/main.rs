//! IoTA command line. Replay, admin recovery and audit archives never contact devices.
mod archive;
mod recovery;
use std::{env, error::Error, fs, net::SocketAddr, process::ExitCode, time::Duration};

use iota_assistant::validate_answer;
use iota_mqtt::{IOTA_MQTT_QOS, MqttConfig, MqttConnection, RumqttcConnection};
use iota_protocol::{Message, TopicKind, decode, parse_topic, validate_topic_owner};
use iota_runtime::{Cooling, Cursor, Event, Fan, Input};
use iota_site_runtime::{HttpSection, SiteConfig, SiteProcess, SiteSection};
use serde::Deserialize;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const USAGE: &str = "IoTA · offline simulator\nUsage: iota replay <scenario.json>\n       iota validate-answer <scenario.json> <answer.json>\n       IOTA_SITE_TOKEN=... iota serve <site.sqlite> <site-id> <bind-address>\n       iota serve --config site.toml (set token environment variables named in the configuration)\n       iota recover-admin --config FILE --actor-id ID --output NEW_FILE\n       iota archive-audit --config FILE --output NEW_FILE\n       iota verify-audit --input FILE\n       iota device-preflight --broker-url mqtts://host:8883 --site lab --device fan-01 --ca ca.pem [--client-cert cert.pem --client-key key.pem] [--username-env NAME --password-env NAME] [--timeout-ms 10000]";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    version: u32,
    rule: Rule,
    events: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    above: f64,
    reset_below: f64,
    hold_ms: u64,
    max_gap_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    at_ms: u64,
    input: Reading,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Reading {
    Temperature {
        boot_id: u64,
        seq: u64,
        celsius: f64,
    },
    Fan {
        boot_id: u64,
        seq: u64,
        power: bool,
        rpm: u32,
    },
    Applied {
        boot_id: u64,
        command_id: u64,
        report_seq: u64,
    },
    Tick {},
}

impl Reading {
    fn normalize(self) -> Result<Input> {
        Ok(match self {
            Self::Temperature {
                boot_id,
                seq,
                celsius,
            } => Input::Temperature(Cursor::new(boot_id, seq)?, celsius),
            Self::Fan {
                boot_id,
                seq,
                power,
                rpm,
            } => Input::Fan(Cursor::new(boot_id, seq)?, Fan { power, rpm }),
            Self::Applied {
                boot_id,
                command_id,
                report_seq,
            } => Input::Applied {
                command_id,
                report: Cursor::new(boot_id, report_seq)?,
            },
            Self::Tick {} => Input::Tick,
        })
    }
}

fn label(event: Event) -> String {
    match event {
        Event::Command(id) => format!("command #{id}  fan-01/power ← true"),
        Event::Applied(id) => format!("applied #{id}  controller acknowledged"),
        Event::Powered(id) => format!("powered #{id}  switch readback confirmed"),
        Event::Verified(id) => format!("verified #{id}  fan-01/rpm >= 600"),
        Event::Unknown(id) => format!("unknown #{id}  no matching acknowledgement"),
        Event::Unverified(id) => format!("unverified #{id}  missing operating evidence"),
        Event::IgnoredAck => "ignored acknowledgement".into(),
        Event::IgnoredReport => "ignored repeated or old report".into(),
        Event::Unavailable => "blocked  no fresh fan report".into(),
        Event::Busy => "blocked  previous command pending".into(),
    }
}

fn replay(s: Scenario) -> Result<()> {
    if s.version != 1 || s.events.is_empty() {
        return Err("expected version 1 and at least one event".into());
    }
    let r = s.rule;
    let mut runtime = Cooling::new(r.above, r.reset_below, r.hold_ms, r.max_gap_ms)?;
    let mut failures = 0;
    let mut log = |ms: u64, events: Vec<Event>| {
        for event in events {
            if matches!(
                event,
                Event::Unknown(_) | Event::Unverified(_) | Event::Busy | Event::Unavailable
            ) {
                failures += 1;
            }
            println!("{ms:>8} ms   {}", label(event));
        }
    };
    println!("IoTA · lab · simulation only");
    for (index, row) in s.events.into_iter().enumerate() {
        let input = row
            .input
            .normalize()
            .map_err(|e| format!("event {}: {e}", index + 1))?;
        if let Some(d) = runtime.deadline().filter(|d| *d <= row.at_ms) {
            log(d, runtime.accept(d, Input::Tick)?);
        }
        let events = runtime
            .accept(row.at_ms, input)
            .map_err(|e| format!("event {}: {e}", index + 1))?;
        println!("{:>8} ms   {input:?}", row.at_ms);
        log(row.at_ms, events);
    }
    if let Some(d) = runtime.deadline() {
        log(d, runtime.accept(d, Input::Tick)?);
    }
    if failures > 0 {
        return Err(format!("{failures} blocked or unconfirmed action(s)").into());
    }
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [action, path] if action == "replay" => {
            let data = fs::read(path)?;
            replay(serde_json::from_slice(&data)?)
        }
        [action, scenario_path, answer_path] if action == "validate-answer" => {
            let scenario = fs::read_to_string(scenario_path)?;
            let answer = fs::read_to_string(answer_path)?;
            validate_answer(scenario_path.to_string_lossy().as_ref(), &scenario, &answer)?;
            println!("valid assistant answer: {}", answer_path.to_string_lossy());
            Ok(())
        }
        [action, flag, config_path] if action == "serve" && flag == "--config" => {
            serve_config(config_path)
        }
        [action, ..] if action == "recover-admin" => recovery::run(&args),
        [action, ..] if action == "archive-audit" => archive::export(&args),
        [action, ..] if action == "verify-audit" => archive::verify(&args),
        [action, args @ ..] if action == "device-preflight" => device_preflight(args),
        [action, database_path, site_id, bind_address] if action == "serve" => {
            serve(database_path, site_id, bind_address)
        }
        _ => Err(USAGE.into()),
    }
}

fn device_preflight(args: &[std::ffi::OsString]) -> Result<()> {
    fn option(args: &[std::ffi::OsString], name: &str) -> Result<String> {
        let flag = std::ffi::OsString::from(name);
        let Some(index) = args.iter().position(|value| value == &flag) else {
            return Err(format!("device-preflight requires {name}").into());
        };
        args.get(index + 1)
            .map(|value| value.to_string_lossy().into_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("device-preflight requires a value for {name}").into())
    }
    fn optional(args: &[std::ffi::OsString], name: &str) -> Option<String> {
        option(args, name).ok()
    }

    let broker_url = option(args, "--broker-url")?;
    let site = option(args, "--site")?;
    let device = option(args, "--device")?;
    let ca = option(args, "--ca")?;
    let client_cert = optional(args, "--client-cert");
    let client_key = optional(args, "--client-key");
    if client_cert.is_some() != client_key.is_some() {
        return Err("--client-cert and --client-key must be provided together".into());
    }
    let timeout_ms = optional(args, "--timeout-ms")
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(10_000);
    if timeout_ms == 0 {
        return Err("--timeout-ms must be greater than zero".into());
    }
    let username = optional(args, "--username-env")
        .map(|name| {
            env::var(&name)
                .map_err(|_| format!("missing MQTT username environment variable {name}"))
        })
        .transpose()?;
    let password = optional(args, "--password-env")
        .map(|name| {
            env::var(&name)
                .map_err(|_| format!("missing MQTT password environment variable {name}"))
        })
        .transpose()?;
    if username.is_some() != password.is_some() {
        return Err("--username-env and --password-env must be provided together".into());
    }
    let mut config = MqttConfig::new(broker_url, site.clone(), format!("iota-preflight-{device}"))?
        .with_tls_files(ca, client_cert, client_key);
    config.allow_device(device.clone())?;
    let mut connection = RumqttcConnection::new(username, password)
        .with_connect_timeout(Duration::from_millis(timeout_ms))
        .with_receive_timeout(Duration::from_millis(100));
    connection.connect(&config)?;
    let result = (|| -> Result<(bool, bool, bool, bool)> {
        for kind in ["manifest", "availability", "report", "ack"] {
            connection.subscribe(&format!("iota/v1/{site}/{device}/{kind}"), IOTA_MQTT_QOS)?;
        }
        println!("device-preflight connected site={site} device={device} read_only=true");
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut manifest = false;
        let mut availability = false;
        let mut report = false;
        let mut ack = false;
        while std::time::Instant::now() < deadline {
            let Some(message) = connection.receive()? else {
                continue;
            };
            let topic = parse_topic(&message.topic)?;
            validate_topic_owner(&topic, &site, &device)?;
            match (topic.kind, decode(&message.topic, &message.payload)?) {
                (TopicKind::Manifest, Message::Manifest(_)) => manifest = true,
                (TopicKind::Availability, Message::Availability(_)) => availability = true,
                (TopicKind::Report, Message::Report(_)) => report = true,
                (TopicKind::Ack, Message::Ack(_)) => ack = true,
                _ => {
                    return Err(
                        "device-preflight received a frame with a mismatched topic kind".into(),
                    );
                }
            }
            println!(
                "device-preflight received topic={} retained={}",
                message.topic, message.retained
            );
            if manifest && availability && report {
                break;
            }
        }
        Ok((manifest, availability, report, ack))
    })();
    let disconnect_result = connection.disconnect();
    let (manifest, availability, report, ack) = result?;
    disconnect_result?;
    if !manifest || !availability || !report {
        return Err(format!(
            "device-preflight incomplete manifest={manifest} availability={availability} report={report} ack={ack}"
        )
        .into());
    }
    println!(
        "device-preflight passed manifest=true availability=true report=true ack={ack} command_published=false"
    );
    Ok(())
}

fn serve(
    database_path: &std::ffi::OsString,
    site_id: &std::ffi::OsString,
    bind: &std::ffi::OsString,
) -> Result<()> {
    let address: SocketAddr = bind.to_string_lossy().parse()?;
    let config = SiteConfig {
        site: SiteSection {
            id: site_id.to_string_lossy().into_owned(),
            database_path: database_path.into(),
            database_backend: Default::default(),
            database_url: None,
            database_url_env: None,
            database_url_file: None,
        },
        http: HttpSection {
            bind: address,
            token_env: "IOTA_SITE_TOKEN".to_owned(),
            ..HttpSection::default()
        },
        ..SiteConfig::default()
    };
    let process = SiteProcess::new(config)?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(process.run())?;
    Ok(())
}

fn serve_config(path: &std::ffi::OsString) -> Result<()> {
    let process = SiteProcess::from_file(path)?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(process.run())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("iota: {e}");
            ExitCode::FAILURE
        }
    }
}
