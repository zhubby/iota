//! Durable connection generations and disk alarm hysteresis for one source.

use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use iota_device::{LINUX_AGENT_ALERT_CAPACITY, LinuxAgentHealth, LinuxAgentQueueStatus};
use iota_protocol::{
    MAX_COUNTER,
    configuration::{AgentTarget, EffectiveConfig, Sampling},
};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Alarm {
    low: bool,
    degraded: bool,
}

impl Alarm {
    /// Missing data never implies a full or recovered disk. Keep the previous
    /// low-space latch until a successful sample crosses the recovery mark.
    pub(crate) fn observe(
        &mut self,
        available: Option<u64>,
        low: u64,
        recover: u64,
    ) -> Option<LinuxAgentHealth> {
        let Some(bytes) = available else {
            let first_error = !self.degraded;
            self.degraded = true;
            return first_error.then_some(LinuxAgentHealth::Degraded);
        };
        self.degraded = false;
        if !self.low && bytes < low {
            self.low = true;
            Some(LinuxAgentHealth::DiskLow)
        } else if self.low && bytes >= recover {
            self.low = false;
            Some(LinuxAgentHealth::DiskRecovered)
        } else {
            None
        }
    }
}

// The queue and the latch must move in the same atomic replacement. Bound
// the checkpoint so an offline, flapping disk cannot exhaust its own volume.
const ALERT_CAPACITY: usize = LINUX_AGENT_ALERT_CAPACITY as usize;
pub(crate) type Alert = (u64, LinuxAgentHealth);
const STATE_VERSION: u8 = 2;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    version: u8,
    topic: String,
    disk_path: PathBuf,
    boot_id: u64,
    alarm: Alarm,
    // Retain the high water mark even after the queue drains. It is part
    // of the site's idempotency key and must survive a wall clock rollback.
    last_alert_at_ms: u64,
    pending_alerts: VecDeque<Alert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest: Option<(u64, Vec<String>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    configuration: Option<(AgentTarget, EffectiveConfig)>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SavedState {
    Current(Checkpoint),
    Legacy(LegacyCheckpoint),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCheckpoint {
    topic: String,
    disk_path: PathBuf,
    boot_id: u64,
    alarm: Alarm,
    last_alert: Option<Alert>,
}

impl Checkpoint {
    fn load(file: File) -> io::Result<Self> {
        // Enough room for all 1024 entries, including escaped path names.
        if file.metadata()?.len() > 128 * 1024 {
            return Err(io::Error::other("oversized Agent checkpoint"));
        }
        let saved = match serde_json::from_reader(file)? {
            SavedState::Current(saved) => saved,
            // Older versions had no receipt, so deliver the last event once
            // more with its original identity. The site may already have it.
            SavedState::Legacy(old) => Self {
                version: STATE_VERSION,
                topic: old.topic,
                disk_path: old.disk_path,
                boot_id: old.boot_id,
                alarm: old.alarm,
                last_alert_at_ms: old.last_alert.map_or(0, |(at, _)| at),
                manifest: None,
                configuration: None,
                pending_alerts: old.last_alert.into_iter().collect(),
            },
        };
        if saved.version != STATE_VERSION
            || !(1..=MAX_COUNTER).contains(&saved.boot_id)
            || saved.last_alert_at_ms > MAX_COUNTER
            || saved
                .configuration
                .as_ref()
                .is_some_and(|(target, config)| !target.valid() || !config.valid())
            || saved.manifest.as_ref().is_some_and(|(rev, keys)| {
                !(2..=MAX_COUNTER).contains(rev)
                    || keys.is_empty()
                    || keys.len() > iota_protocol::MAX_POINTS
            })
            || saved.pending_alerts.len() > ALERT_CAPACITY
        {
            return Err(io::Error::other("invalid Agent checkpoint"));
        }
        let mut previous = 0;
        for &(at, _) in &saved.pending_alerts {
            if at <= previous || at > saved.last_alert_at_ms {
                return Err(io::Error::other("invalid Agent alert order"));
            }
            previous = at;
        }
        if previous != 0 && previous != saved.last_alert_at_ms {
            return Err(io::Error::other("invalid Agent alert watermark"));
        }
        Ok(saved)
    }
}

pub(crate) struct State {
    directory: PathBuf,
    lock: File,
    data: Checkpoint,
}

impl State {
    pub(crate) fn open(dir: &Path, topic: &str, disk_path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(dir)?;
        if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other("state directory must be private (0700)"));
        }
        // Lock the directory rather than the atomically replaced checkpoint.
        let lock = File::open(dir)?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        let path = dir.join("state.json");
        let data = match fs::symlink_metadata(&path) {
            Ok(entry) if entry.is_file() => {
                let saved = Checkpoint::load(File::open(path)?)?;
                if saved.topic != topic || saved.disk_path != disk_path {
                    return Err(io::Error::other(
                        "Agent state belongs to a different source",
                    ));
                }
                saved
            }
            Ok(_) => return Err(io::Error::other("state.json must be a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Checkpoint {
                version: STATE_VERSION,
                topic: topic.into(),
                disk_path: disk_path.into(),
                boot_id: 0,
                alarm: Alarm::default(),
                last_alert_at_ms: 0,
                manifest: None,
                configuration: None,
                pending_alerts: VecDeque::new(),
            },
            Err(error) => return Err(error),
        };
        Ok(Self {
            directory: dir.into(),
            lock,
            data,
        })
    }

    /// Persist before exposing a new generation, including hot reconnects.
    pub(crate) fn begin_session(&mut self) -> io::Result<u64> {
        if self.data.boot_id >= MAX_COUNTER {
            return Err(io::Error::other("Agent session counter exhausted"));
        }
        self.data.boot_id += 1;
        self.save()?;
        Ok(self.data.boot_id)
    }

    pub(crate) fn configuration(
        &self,
        target: &AgentTarget,
        defaults: Sampling,
    ) -> io::Result<EffectiveConfig> {
        match &self.data.configuration {
            Some((existing, effective)) if existing == target => Ok(*effective),
            Some(_) => Err(io::Error::other("configuration belongs to another agent")),
            None if defaults.valid() => Ok(EffectiveConfig {
                revision: 1,
                settings: defaults,
                previous: None,
            }),
            None => Err(io::Error::other(
                "remote sampling requires 1000–3600000 ms and safe integer thresholds",
            )),
        }
    }

    pub(crate) fn store_configuration(
        &mut self,
        target: AgentTarget,
        effective: EffectiveConfig,
    ) -> io::Result<()> {
        self.data.configuration = Some((target, effective));
        self.save()
    }

    pub(crate) fn manifest(&self) -> (u64, Vec<String>) {
        self.data
            .manifest
            .clone()
            .unwrap_or_else(|| (1, vec!["disk_available_bytes".into()]))
    }

    pub(crate) fn bind_manifest(&mut self, keys: Vec<String>) -> io::Result<bool> {
        let (revision, previous) = self.manifest();
        if keys == previous {
            return Ok(false);
        }
        if revision == MAX_COUNTER {
            return Err(io::Error::other("manifest counter exhausted"));
        }
        self.data.manifest = Some((revision + 1, keys));
        self.save()?;
        Ok(true)
    }

    pub(crate) fn last_alert_at_ms(&self) -> u64 {
        self.data.last_alert_at_ms
    }

    pub(crate) fn pending(&self) -> Option<Alert> {
        self.data.pending_alerts.front().copied()
    }

    pub(crate) fn queue_status(&self, seq: u64, ack_timeout_ms: u64) -> LinuxAgentQueueStatus {
        LinuxAgentQueueStatus {
            boot_id: self.data.boot_id,
            seq,
            pending_count: self.data.pending_alerts.len() as u16,
            capacity: LINUX_AGENT_ALERT_CAPACITY,
            oldest_pending_at_ms: self.pending().map(|(at, _)| at),
            last_alert_at_ms: (self.data.last_alert_at_ms != 0)
                .then_some(self.data.last_alert_at_ms),
            ack_timeout_ms,
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.data.pending_alerts.len() >= ALERT_CAPACITY
    }

    pub(crate) fn acknowledge(&mut self, alert: Alert) -> io::Result<()> {
        if self.pending() != Some(alert) {
            return Err(io::Error::other("receipt does not match queue head"));
        }
        self.data.pending_alerts.pop_front();
        self.save()
    }

    pub(crate) fn observe(
        &mut self,
        at: u64,
        available: Option<u64>,
        low: u64,
        recover: u64,
    ) -> io::Result<Option<LinuxAgentHealth>> {
        let mut next = self.data.alarm;
        let alert = next.observe(available, low, recover);
        if let Some(code) = alert {
            if self.is_full() {
                return Err(io::Error::other("Agent alert queue full"));
            }
            let at = at.max(self.data.last_alert_at_ms + 1);
            if at > MAX_COUNTER {
                return Err(io::Error::other("Agent alert clock exhausted"));
            }
            self.data.pending_alerts.push_back((at, code));
            self.data.last_alert_at_ms = at;
        }
        if self.data.alarm != next {
            self.data.alarm = next;
            self.save()?;
        }
        Ok(alert)
    }

    fn save(&self) -> io::Result<()> {
        let mut tmp = NamedTempFile::new_in(&self.directory)?;
        tmp.write_all(&serde_json::to_vec(&self.data)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join("state.json"))?;
        self.lock.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LinuxAgentHealth::{Degraded, DiskLow, DiskRecovered};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn threshold_edges_noise_and_missing_samples_do_not_flap() {
        let mut alarm = Alarm::default();
        let mut observe = |sample| alarm.observe(sample, 10, 15);
        assert_eq!(observe(Some(10)), None);
        assert_eq!(observe(Some(9)), Some(DiskLow));
        assert_eq!(observe(Some(0)), None);
        assert_eq!(observe(None), Some(Degraded));
        assert_eq!(observe(None), None);
        assert_eq!(observe(Some(14)), None);
        assert_eq!(observe(Some(15)), Some(DiskRecovered));
        assert_eq!(observe(Some(11)), None);
        assert_eq!(observe(None), Some(Degraded));
        assert_eq!(observe(Some(16)), None);
        assert_eq!(observe(Some(0)), Some(DiskLow));
    }

    #[test]
    fn session_and_alarm_survive_reopen_and_reject_conflicting_owners() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let open = || State::open(dir.path(), "host-disk", Path::new("/"));
        let mut first = open().unwrap();
        assert!(open().is_err());
        assert_eq!(first.begin_session().unwrap(), 1);
        assert_eq!(first.observe(100, Some(5), 10, 20).unwrap(), Some(DiskLow));
        assert_eq!(first.begin_session().unwrap(), 2);
        drop(first);
        assert!(State::open(dir.path(), "other", Path::new("/")).is_err());
        let mut next = open().unwrap();
        assert_eq!(next.begin_session().unwrap(), 3);
        assert_eq!(next.pending(), Some((100, DiskLow)));
        assert_eq!(next.observe(200, Some(11), 10, 20).unwrap(), None);
        assert_eq!(
            next.observe(300, Some(20), 10, 20).unwrap(),
            Some(DiskRecovered)
        );
        next.data.boot_id = MAX_COUNTER;
        assert!(next.begin_session().is_err());
        drop(next);
        let path = dir.path().join("state.json");
        fs::write(&path, b"corrupt").unwrap();
        assert!(open().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"corrupt");
    }

    #[test]
    fn degraded_read_preserves_low_latch_and_transition_identity() {
        let dir = tempfile::tempdir().unwrap();
        let open = || State::open(dir.path(), "host-disk", Path::new("/"));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(open().is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut state = open().unwrap();
        state.begin_session().unwrap();
        assert_eq!(state.observe(10, Some(0), 10, 20).unwrap(), Some(DiskLow));
        assert_eq!(state.observe(20, None, 10, 20).unwrap(), Some(Degraded));
        drop(state);
        let mut state = open().unwrap();
        assert_eq!(state.observe(30, None, 10, 20).unwrap(), None);
        assert_eq!(state.observe(40, Some(8), 10, 20).unwrap(), None);
        assert_eq!(state.pending(), Some((10, DiskLow)));
        state.acknowledge((10, DiskLow)).unwrap();
        assert_eq!(state.pending(), Some((20, Degraded)));
        assert_eq!(
            state.observe(50, Some(20), 10, 20).unwrap(),
            Some(DiskRecovered)
        );
    }

    #[test]
    fn migrate_last_alert_once_then_keep_time_when_clock_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, br#"{"topic":"disk","disk_path":"/","boot_id":7,"alarm":{"low":true,"degraded":false},"last_alert":[100,"DiskLow"]}"#).unwrap();
        let open = || State::open(dir.path(), "disk", Path::new("/")).unwrap();
        let mut state = open();
        assert_eq!(state.begin_session().unwrap(), 8);
        assert_eq!(state.pending(), Some((100, DiskLow)));
        state.observe(100, Some(20), 10, 20).unwrap();
        state.observe(99, Some(5), 10, 20).unwrap();
        assert!(state.acknowledge((101, DiskRecovered)).is_err());
        assert!(state.acknowledge((100, Degraded)).is_err());
        state.acknowledge((100, DiskLow)).unwrap();
        drop(state);
        let mut state = open();
        assert_eq!(state.pending(), Some((101, DiskRecovered)));
        state.acknowledge((101, DiskRecovered)).unwrap();
        state.acknowledge((102, DiskLow)).unwrap();
        drop(state);
        let mut state = open();
        assert_eq!(state.pending(), None);
        state.observe(5, Some(30), 10, 20).unwrap();
        assert_eq!(state.pending(), Some((103, DiskRecovered)));
    }

    #[test]
    fn full_queue_preserves_oldest_and_latch_and_resumes_after_receipt() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let open = || State::open(dir.path(), "disk", Path::new("/"));
        let mut state = open().unwrap();
        state.data.pending_alerts = (1..=ALERT_CAPACITY as u64)
            .map(|at| (at, if at % 2 == 1 { DiskLow } else { DiskRecovered }))
            .collect();
        state.data.last_alert_at_ms = ALERT_CAPACITY as u64;
        state.begin_session().unwrap();
        drop(state);
        let mut state = open().unwrap();
        assert!(state.is_full());
        assert!(state.observe(2000, Some(5), 10, 20).is_err());
        assert_eq!(state.pending(), Some((1, DiskLow)));
        state.acknowledge((1, DiskLow)).unwrap();
        assert!(!state.is_full());
        assert_eq!(state.observe(2001, Some(5), 10, 20).unwrap(), Some(DiskLow));
        drop(state);
        let state = open().unwrap();
        assert_eq!(state.pending(), Some((2, DiskRecovered)));
        assert_eq!(state.data.pending_alerts.back(), Some(&(2001, DiskLow)));
        assert!(state.is_full());
    }

    #[test]
    fn corrupt_or_future_queue_is_rejected_without_overwriting_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("state.json");
        for (version, queue) in [
            (3, vec![]),
            (2, vec![0]),
            (2, vec![1, 1]),
            (2, vec![2, 1]),
            (2, vec![1]),
            (2, vec![3]),
            (2, (1..=ALERT_CAPACITY + 1).collect()),
        ] {
            let entries: Vec<_> = queue.into_iter().map(|at| (at, Degraded)).collect();
            let data = serde_json::to_vec(&serde_json::json!({
                "version":version, "topic":"disk", "disk_path":"/", "boot_id":1,
                "alarm":{"low":false,"degraded":true}, "last_alert_at_ms":2,
                "pending_alerts":entries
            }))
            .unwrap();
            fs::write(&path, &data).unwrap();
            assert!(State::open(dir.path(), "disk", Path::new("/")).is_err());
            assert_eq!(fs::read(&path).unwrap(), data);
        }
    }
}
