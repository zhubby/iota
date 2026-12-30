//! One connection per invocation. Run under docker exec -i, without a TTY.
//! Only the site user can access /run/iota in the example container.
use std::{
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    thread,
};

fn main() -> io::Result<()> {
    // An absent peer must not make the site report a live IPC connection.
    let mut magic = [0; 2];
    io::stdin().read_exact(&mut magic)?;
    if &magic != b"IA" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected IPC header",
        ));
    }
    let path = Path::new("/run/iota/q8b.sock");
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let (mut socket, _) = listener.accept()?;
    fs::remove_file(path)?;
    drop(listener);

    socket.write_all(&magic)?;
    let mut inbound = socket.try_clone()?;
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut inbound);
        let _ = inbound.shutdown(Shutdown::Both);
    });
    // Receipts contain binary frames. Flush each fragment even without a newline.
    let mut sink = io::stdout().lock();
    let mut buf = [0; 8192];
    loop {
        let n = socket.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        sink.write_all(&buf[..n])?;
        sink.flush()?;
    }
}
