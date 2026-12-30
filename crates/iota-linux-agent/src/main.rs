//! Standalone, read-only disk monitor for one IoTA site.

#[cfg(unix)]
mod agent;
#[cfg(unix)]
mod listener;
#[cfg(unix)]
mod state;

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    agent::run().await
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("iota-linux-agent requires Unix domain sockets");
    std::process::ExitCode::FAILURE
}
