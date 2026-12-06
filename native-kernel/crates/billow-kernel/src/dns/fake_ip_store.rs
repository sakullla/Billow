use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use super::SavedFakeIp;

const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 512 * 1024;
const MAX_RECORDS: usize = 256;

#[derive(serde::Deserialize, serde::Serialize)]
pub(super) struct Lease<H = String> {
    pub ip: IpAddr,
    pub host: H,
    pub cycle: bool,
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evicted: Option<IpAddr>,
}

#[derive(Debug)]
pub(super) struct Store {
    path: PathBuf,
    _lock: File,
    epoch: Option<u64>,
    journal: Option<Journal>,
    buffer: Vec<u8>,
}

#[derive(Debug)]
struct Journal {
    file: File,
    records: usize,
}

impl Store {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Fake-IP cache is busy",
                ));
            }
        }
        Ok(Self {
            path,
            _lock: lock,
            epoch: None,
            journal: None,
            buffer: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn recover(&self) -> io::Result<Option<(SavedFakeIp, Vec<Lease>)>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if file.metadata()?.len() > MAX_SNAPSHOT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized Fake-IP snapshot",
            ));
        }
        let state: SavedFakeIp = serde_json::from_reader(BufReader::new(file))?;
        let mut records = Vec::new();
        if let Some(id) = state.journal_id {
            match read_bounded(&self.path.with_extension("journal")) {
                Ok(bytes) => {
                    // Stop at the last complete line. A killed writer can
                    // leave an unfinished frame, which issued no DNS answer.
                    let mut lines = bytes.split_inclusive(|byte| *byte == b'\n');
                    let header = lines
                        .next()
                        .map(complete_json::<u64>)
                        .transpose()?
                        .flatten();
                    if header == Some(id) {
                        for line in lines {
                            let Some(lease) = complete_json(line)? else {
                                break;
                            };
                            if records.len() == MAX_RECORDS {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "oversized Fake-IP journal",
                                ));
                            }
                            records.push(lease);
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        Ok(Some((state, records)))
    }

    pub fn needs_checkpoint(&self) -> bool {
        self.epoch.is_none()
            || self
                .journal
                .as_ref()
                .is_some_and(|log| log.records >= MAX_RECORDS)
    }

    pub fn checkpoint(&mut self, mut state: SavedFakeIp) -> io::Result<()> {
        // If anything below fails, block further appends until another
        // checkpoint succeeds. The old file pair remains recoverable.
        self.epoch = None;
        self.journal = None;
        let id = rand::random::<u64>();
        state.journal_id = Some(id);
        write_snapshot(&self.path, &state)?;
        self.epoch = Some(id);
        Ok(())
    }

    pub fn append(&mut self, lease: &Lease<&str>) -> io::Result<()> {
        if self.journal.is_none() {
            let id = self
                .epoch
                .ok_or_else(|| io::Error::other("Fake-IP checkpoint required"))?;
            // Only replace the old journal after the new snapshot was
            // published. An older journal cannot match its ID.
            let mut file = private_options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(self.path.with_extension("journal"))?;
            writeln!(file, "{id}")?;
            self.journal = Some(Journal { file, records: 0 });
        }
        let journal = self.journal.as_mut().expect("opened above");
        self.buffer.clear();
        serde_json::to_writer(&mut self.buffer, lease)?;
        self.buffer.push(b'\n');
        // File writes reach the OS before the caller publishes the address.
        // Filesystem sync belongs to checkpointing, not each DNS response.
        if let Err(error) = journal.file.write_all(&self.buffer) {
            self.epoch = None;
            self.journal = None;
            return Err(error);
        }
        journal.records += 1;
        Ok(())
    }
}

fn complete_json<T: serde::de::DeserializeOwned>(line: &[u8]) -> io::Result<Option<T>> {
    if line.last() != Some(&b'\n') {
        return Ok(None);
    }
    serde_json::from_slice(line)
        .map(Some)
        .map_err(io::Error::other)
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Fake-IP cache",
        ));
    }
    Ok(bytes)
}

fn write_snapshot(path: &Path, state: &SavedFakeIp) -> io::Result<()> {
    let temp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
    let result = (|| {
        let file = private_options().create_new(true).write(true).open(&temp)?;
        let mut output = BufWriter::new(file);
        serde_json::to_writer(&mut output, state)?;
        output.flush()?;
        output.get_ref().sync_all()?;
        drop(output);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}
