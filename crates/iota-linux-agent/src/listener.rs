//! Own the Agent socket inside its dedicated runtime directory.

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::net::{UnixListener, UnixStream};

pub(crate) struct Listener {
    _path: SocketPath,
    listener: UnixListener,
}

struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|entry| {
            entry.file_type().is_socket() && entry.dev() == self.device && entry.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Listener {
    pub(crate) fn bind(path: &Path, mode: u32) -> io::Result<Self> {
        if !matches!(mode, 0o600 | 0o660) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket mode must be 0600 or 0660",
            ));
        }
        // Changing permissions and unlinking use the path. Only the Agent
        // may modify directory entries in the configured runtime directory.
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = fs::symlink_metadata(parent)?;
        if !directory.is_dir() || directory.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket directory must be a real directory writable only by its owner",
            ));
        }

        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        // Let bind reject all existing names, including abandoned sockets.
        socket.bind(&SockAddr::unix(path)?)?;
        let entry = fs::symlink_metadata(path)?;
        if !entry.file_type().is_socket() {
            return Err(io::Error::other("Agent socket path changed during bind"));
        }
        let guard = SocketPath {
            path: path.to_owned(),
            device: entry.dev(),
            inode: entry.ino(),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        socket.listen(1)?;
        Ok(Self {
            listener: UnixListener::from_std(socket.into())?,
            _path: guard,
        })
    }

    pub(crate) async fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn runtime_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
        dir
    }

    #[tokio::test]
    async fn listens_with_exact_permissions_and_removes_own_socket() {
        let dir = runtime_dir();
        let path = dir.path().join("agent.sock");
        for mode in [0o600, 0o660] {
            let listener = Listener::bind(&path, mode).unwrap();
            assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, mode);
            assert!(Listener::bind(&path, mode).is_err());
            let _client = UnixStream::connect(&path).await.unwrap();
            let _peer = listener.accept().await.unwrap();
            drop(listener);
            assert!(!path.try_exists().unwrap());
        }
    }

    #[tokio::test]
    async fn refuses_unsafe_modes_and_untrusted_directories() {
        let dir = runtime_dir();
        let path = dir.path().join("agent.sock");
        for mode in [0, 0o666, 0o1660] {
            assert!(Listener::bind(&path, mode).is_err());
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Listener::bind(&path, 0o660).is_err());
        assert!(!path.try_exists().unwrap());
    }

    #[tokio::test]
    async fn preserves_existing_and_replaced_entries() {
        let dir = runtime_dir();
        let path = dir.path().join("agent.sock");
        let file = dir.path().join("other");
        fs::write(&file, "keep").unwrap();
        symlink(&file, &path).unwrap();
        assert!(Listener::bind(&file, 0o600).is_err());
        assert!(Listener::bind(&path, 0o600).is_err());
        assert!(path.is_symlink());
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
        fs::remove_file(&path).unwrap();

        let first = Listener::bind(&path, 0o600).unwrap();
        fs::rename(&path, dir.path().join("original.sock")).unwrap();
        let replacement = Listener::bind(&path, 0o660).unwrap();
        drop(first);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        drop(replacement);
        assert!(!path.try_exists().unwrap());
    }
}
