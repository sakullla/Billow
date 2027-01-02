//! Let the active engine update its own memory maps and matcher caches.
//! Replacing the files first would make Mihomo skip the update (same bytes).
use super::{GEO_SPECS, GeoBatch, GeoSync, geo_files, target_geo_path};
use crate::{diagnostics, nodes::ControllerEndpoint};
use serde_yaml::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

struct Source {
    key: &'static str,
    live: PathBuf,
    download: Option<PathBuf>,
    backup: PathBuf,
}

// Only the four fixed paths are readable, only on loopback, and only for the
// duration of POST /configs/geo. Never proxy a URL supplied by the request.
fn serve(
    mut socket: TcpStream,
    prefix: &str,
    sources: &[Source],
    rollback: bool,
) -> io::Result<&'static str> {
    // Accepted sockets inherit the listener's nonblocking mode on Windows.
    // The request may still be in flight and full databases need multiple writes.
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut input = BufReader::new((&socket).take(8192));
    let mut line = String::new();
    input.read_line(&mut line)?;
    let path = line
        .strip_prefix("GET ")
        .and_then(|s| s.strip_prefix(prefix))
        .and_then(|s| s.split_once(' '))
        .map(|(key, _)| key);
    let Some(source) = sources.iter().find(|source| Some(source.key) == path) else {
        socket.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")?;
        return Err(io::ErrorKind::InvalidInput.into());
    };
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
    }
    let path = match &source.download {
        None => &source.live,
        Some(_) if rollback => &source.backup,
        Some(path) => path,
    };
    let mut data = fs::File::open(path)?;
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        data.metadata()?.len()
    )?;
    io::copy(&mut data, &mut socket)?;
    Ok(source.key)
}

impl GeoBatch {
    /// Run under the same session lock as profile switches. Only the local
    /// handoff is serialized; external downloads have already completed.
    pub(crate) fn install(
        &mut self,
        home: &Path,
        staged: &Path,
        endpoint: Option<&ControllerEndpoint>,
        mut put: impl FnMut(Option<Value>) -> Result<(), String>,
    ) {
        let sources: Vec<_> = GEO_SPECS
            .into_iter()
            .map(|(key, _, canonical, candidates)| {
                let download = self
                    .results
                    .iter()
                    .find(|row| row.file.key == key && row.error.is_none())
                    .map(|row| staged.join(&row.file.file));
                Source {
                    key,
                    live: target_geo_path(home, canonical, candidates),
                    download,
                    backup: staged.join(format!("previous-{key}")),
                }
            })
            .collect();
        let mut served = BTreeSet::new();
        let mut rolled_back = false;
        if let Some(endpoint) = endpoint
            && sources.iter().any(|s| s.download.is_some())
        {
            let prepared = (|| -> io::Result<_> {
                for source in &sources {
                    if source.download.is_some() && source.live.try_exists()? {
                        fs::copy(&source.live, &source.backup)?;
                    }
                }
                let listener = TcpListener::bind(("127.0.0.1", 0))?;
                listener.set_nonblocking(true)?;
                Ok((listener.local_addr()?, listener))
            })();
            if let Ok((address, listener)) = prepared {
                let prefix = format!("/{:032x}/", rand::random::<u128>());
                let mut urls = serde_yaml::Mapping::new();
                for source in &sources {
                    urls.insert(
                        source.key.into(),
                        format!("http://{address}{prefix}{}", source.key).into(),
                    );
                }
                let rollback = AtomicBool::new(false);
                std::thread::scope(|scope| {
                    // Closing the sender also ends the worker on unwinding.
                    let (stop, stopped) = std::sync::mpsc::channel::<()>();
                    let (rollback, served, sources) = (&rollback, &mut served, &sources);
                    scope.spawn(move || {
                        while stopped.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
                            match listener.accept() {
                                Ok((socket, _)) => {
                                    // A failed transfer also fails the engine's POST.
                                    if let Ok(key) =
                                        serve(socket, &prefix, sources, rollback.load(Ordering::Acquire))
                                    {
                                        served.insert(key);
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(5))
                                }
                                Err(_) => break,
                            }
                        }
                    });
                    if put(Some(Value::Mapping(urls))).is_err() {
                        rolled_back = true;
                        self.activation_failed = put(None).is_err();
                    } else if diagnostics::upgrade_geo(endpoint).is_err() || put(None).is_err() {
                        // A partial update can have changed some databases even
                        // when the final rules reference a now-missing category.
                        rollback.store(true, Ordering::Release);
                        rolled_back = true;
                        let restored = diagnostics::upgrade_geo(endpoint);
                        self.activation_failed = put(None).is_err() || restored.is_err();
                    }
                    drop(stop);
                });
            } else {
                rolled_back = true;
            }
        }
        for row in &mut self.results {
            let source = sources.iter().find(|s| s.key == row.file.key).unwrap();
            if let Some(download) = &source.download {
                if self.activation_failed {
                    // A dead controller cannot roll back its own files. Keep
                    // the old database available for the next kernel launch.
                    if served.contains(source.key)
                        && source.backup.is_file()
                        && fs::rename(&source.backup, &source.live).is_err()
                    {
                        row.error = Some("write".into());
                    } else {
                        row.sync = Some(GeoSync::Failed);
                    }
                } else if rolled_back {
                    row.error = Some("rollback".into());
                } else if !served.contains(source.key) && fs::rename(download, &source.live).is_err() {
                    // Unused libraries are never requested by /configs/geo.
                    row.error = Some("write".into());
                } else {
                    row.sync = endpoint.map(|_| GeoSync::Synced);
                }
            }
        }
        self.files = geo_files(Some(home));
        for row in &mut self.results {
            row.file = self
                .files
                .iter()
                .find(|file| file.key == row.file.key)
                .unwrap()
                .clone();
        }
        diagnostics::geo_match::invalidate();
    }
}
