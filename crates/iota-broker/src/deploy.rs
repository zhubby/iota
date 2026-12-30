//! Supervised deployment of an ACL-capable Mosquitto process.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;

use crate::{MosquittoSettings, render_mosquitto_config};

/// The observable state of an external Broker deployment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MosquittoDeploymentStatus {
    /// Whether the supervised process is currently running.
    pub running: bool,
    /// The child process identifier when the process is running.
    pub pid: Option<u32>,
    /// Listener configured for the Broker.
    pub listen: std::net::SocketAddr,
    /// SHA-256 fingerprint of the installed rendered configuration.
    pub config_fingerprint: String,
}

/// Errors from Mosquitto configuration installation and process supervision.
#[derive(Debug, Error)]
pub enum MosquittoDeploymentError {
    /// Configuration validation or rendering failed.
    #[error("Mosquitto configuration failed: {0}")]
    Config(#[from] crate::MosquittoConfigError),
    /// The deployment filesystem operation failed.
    #[error("Mosquitto deployment I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// The Mosquitto configuration check returned a failure status.
    #[error("Mosquitto --test-config failed with status {0}")]
    ConfigCheck(ExitStatus),
    /// The process has already been started.
    #[error("Mosquitto deployment is already running")]
    AlreadyRunning,
    /// The process is not currently running.
    #[error("Mosquitto deployment is not running")]
    NotRunning,
    /// A signal command could not be delivered to the process.
    #[error("Mosquitto process signal failed: {0}")]
    Signal(String),
}

/// Installs a rendered Mosquitto ACL file with private permissions atomically.
pub fn install_mosquitto_acl(path: impl AsRef<Path>, contents: &str) -> Result<(), std::io::Error> {
    atomic_write(path.as_ref(), contents.as_bytes())
}

/// A deployment handle that owns a supervised Mosquitto child process.
pub struct MosquittoDeployer {
    executable: PathBuf,
    config_path: PathBuf,
    acl_path: PathBuf,
    config_text: String,
    acl_text: String,
    settings: MosquittoSettings,
    child: Option<Child>,
    config_fingerprint: String,
    private_env: Vec<String>,
}

impl std::fmt::Debug for MosquittoDeployer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MosquittoDeployer")
            .field("executable", &self.executable)
            .field("config_path", &self.config_path)
            .field("acl_path", &self.acl_path)
            .field("settings", &self.settings)
            .field("running", &self.child.is_some())
            .finish_non_exhaustive()
    }
}

impl MosquittoDeployer {
    /// Builds a deployer from rendered ACL and listener settings.
    pub fn new(
        executable: impl Into<PathBuf>,
        config_path: impl Into<PathBuf>,
        settings: MosquittoSettings,
        acl_text: impl Into<String>,
    ) -> Result<Self, MosquittoDeploymentError> {
        let config_path = config_path.into();
        let acl_path = settings.acl_file.clone();
        let acl_text = acl_text.into();
        let config_text = render_mosquitto_config(&settings)?;
        let config_fingerprint = fingerprint(config_text.as_bytes());
        Ok(Self {
            executable: executable.into(),
            config_path,
            acl_path,
            config_text,
            acl_text,
            settings,
            child: None,
            config_fingerprint,
            private_env: Vec::new(),
        })
    }

    /// Exclude the supervisor's credentials from all Broker and helper processes.
    pub fn exclude_environment(&mut self, names: impl IntoIterator<Item = String>) {
        self.private_env.extend(names);
    }

    fn command(&self, executable: &Path) -> Command {
        let mut command = Command::new(executable);
        for key in &self.private_env {
            command.env_remove(key);
        }
        command
    }

    /// Installs the ACL and configuration atomically, checks them, and starts Mosquitto.
    pub fn start(&mut self) -> Result<MosquittoDeploymentStatus, MosquittoDeploymentError> {
        if self.is_running()? {
            return Err(MosquittoDeploymentError::AlreadyRunning);
        }
        let previous_acl = read_optional(&self.acl_path)?;
        let previous_config = read_optional(&self.config_path)?;
        if let Err(error) = self.install_files() {
            restore_file(&self.acl_path, previous_acl.as_deref())?;
            restore_file(&self.config_path, previous_config.as_deref())?;
            return Err(error);
        }
        if let Err(error) = self.check_config() {
            restore_file(&self.acl_path, previous_acl.as_deref())?;
            restore_file(&self.config_path, previous_config.as_deref())?;
            return Err(error);
        }
        let child = self
            .command(&self.executable)
            .arg("-c")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match child {
            Ok(child) => {
                self.child = Some(child);
                Ok(self.status()?)
            }
            Err(error) => {
                restore_file(&self.acl_path, previous_acl.as_deref())?;
                restore_file(&self.config_path, previous_config.as_deref())?;
                Err(error.into())
            }
        }
    }

    /// Checks the currently rendered configuration without starting a process.
    pub fn check_config(&self) -> Result<(), MosquittoDeploymentError> {
        let status = self
            .command(&self.executable)
            .arg("--test-config")
            .arg("-c")
            .arg(&self.config_path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(MosquittoDeploymentError::ConfigCheck(status))
        }
    }

    /// Installs the ACL and configuration atomically without starting Mosquitto.
    pub fn install_artifacts(&self) -> Result<(), MosquittoDeploymentError> {
        let previous_acl = read_optional(&self.acl_path)?;
        let previous_config = read_optional(&self.config_path)?;
        if let Err(error) = self.install_files() {
            restore_file(&self.acl_path, previous_acl.as_deref())?;
            restore_file(&self.config_path, previous_config.as_deref())?;
            return Err(error);
        }
        Ok(())
    }

    /// Reloads a running Broker after checking the installed configuration.
    pub fn reload(&mut self) -> Result<MosquittoDeploymentStatus, MosquittoDeploymentError> {
        let pid = self
            .running_pid()?
            .ok_or(MosquittoDeploymentError::NotRunning)?;
        self.check_config()?;
        self.signal_process("-HUP", pid)?;
        self.status()
    }

    /// Stops the supervised Broker with SIGTERM and waits for its exit.
    pub fn stop(&mut self) -> Result<(), MosquittoDeploymentError> {
        let Some(mut child) = self.child.take() else {
            return Err(MosquittoDeploymentError::NotRunning);
        };
        let running = match child.try_wait() {
            Ok(status) => status.is_none(),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        };
        if running {
            #[cfg(unix)]
            if let Err(error) = self.signal_process("-TERM", child.id()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
            #[cfg(not(unix))]
            if let Err(error) = child.kill() {
                let _ = child.wait();
                return Err(error.into());
            }
        }
        let _ = child.wait()?;
        Ok(())
    }

    /// Returns a current process and configuration snapshot.
    pub fn status(&mut self) -> Result<MosquittoDeploymentStatus, MosquittoDeploymentError> {
        let pid = self.running_pid()?;
        Ok(MosquittoDeploymentStatus {
            running: pid.is_some(),
            pid,
            listen: self.settings.listen,
            config_fingerprint: self.config_fingerprint.clone(),
        })
    }

    fn is_running(&mut self) -> Result<bool, MosquittoDeploymentError> {
        Ok(self.running_pid()?.is_some())
    }

    fn running_pid(&mut self) -> Result<Option<u32>, MosquittoDeploymentError> {
        let Some(child) = &mut self.child else {
            return Ok(None);
        };
        if child.try_wait()?.is_some() {
            self.child = None;
            Ok(None)
        } else {
            Ok(Some(child.id()))
        }
    }

    fn signal_process(&self, signal: &str, pid: u32) -> Result<(), MosquittoDeploymentError> {
        let status = self
            .command(Path::new("kill"))
            .arg(signal)
            .arg(pid.to_string())
            .status()
            .map_err(|error| MosquittoDeploymentError::Signal(error.to_string()))?;
        if status.success() {
            Ok(())
        } else {
            Err(MosquittoDeploymentError::Signal(format!(
                "{signal} for pid {pid} exited with {status}"
            )))
        }
    }

    fn install_files(&self) -> Result<(), MosquittoDeploymentError> {
        atomic_write(&self.acl_path, self.acl_text.as_bytes())?;
        atomic_write(&self.config_path, self.config_text.as_bytes())?;
        Ok(())
    }
}

impl Drop for MosquittoDeployer {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = non_empty_parent(path) {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_nanos()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o640))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    if let Some(parent) = non_empty_parent(path) {
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    Ok(())
}

fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, std::io::Error> {
    match fs::read(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn restore_file(path: &Path, contents: Option<&[u8]>) -> Result<(), std::io::Error> {
    match contents {
        Some(contents) => atomic_write(path, contents),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        },
    }
}

fn fingerprint(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
