//! Offline controllers are independent of the live kernel and of each other.
//! A file lock distinguishes an active owner from an interrupted invocation.
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;

// Closing the registry serializes exit with the last possible spawn.
static ACTIVE: Mutex<Option<BTreeSet<PathBuf>>> = Mutex::new(Some(BTreeSet::new()));

// No executable path starts with NUL. Never infer staging from an empty
// file: another owner may still be between create_new and lock.
const STAGING: &[u8] = b"\0staged";

pub struct Record {
    marker: PathBuf,
    file: File,
}

impl Record {
    pub fn create(dir: &Path) -> io::Result<Self> {
        let mut nonce = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let marker = dir.join(format!("probe-{:032x}.pid", u128::from_ne_bytes(nonce)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)?;
        file.lock()?;
        file.write_all(STAGING)?;
        file.rewind()?; // spawn overwrites the marker before forking.
        Ok(Self { marker, file })
    }

    pub fn config(&self) -> PathBuf {
        self.marker.with_extension("yaml")
    }

    #[cfg(target_os = "linux")]
    pub fn copy_executable(&self, source: &Path) -> io::Result<PathBuf> {
        // Executing a TUN-authorized image can hide /proc/<pid>/exe from its
        // owner. A fresh inode receives bytes only, never security.capability.
        let path = self.marker.with_extension("bin");
        let mut input = File::open(source)?;
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        io::copy(&mut input, &mut output)?;
        output.set_permissions(fs::Permissions::from_mode(0o700))?;
        Ok(path)
    }

    pub fn spawn(&mut self, command: &mut Command) -> io::Result<Child> {
        let mut registry = ACTIVE.lock().unwrap();
        let active = registry
            .as_mut()
            .ok_or_else(|| io::Error::other("Billow exiting"))?;
        let executable = fs::canonicalize(command.get_program())?;
        self.file.write_all(executable.as_os_str().as_bytes())?;
        self.file.write_all(&[0])?;
        self.file.write_all(self.config().as_os_str().as_bytes())?;
        self.file.write_all(&[0])?;
        let file = self.file.try_clone()?;
        // Record the PID before exec, even if the host dies during spawn. Only
        // async-signal-safe syscalls are permitted in this post-fork closure.
        unsafe {
            command.pre_exec(move || {
                let pid = libc::getpid().to_ne_bytes();
                if libc::write(file.as_raw_fd(), pid.as_ptr().cast(), pid.len())
                    != pid.len() as isize
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        active.insert(self.marker.clone());
        Ok(child)
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        if let Some(active) = ACTIVE.lock().unwrap().as_mut() {
            active.remove(&self.marker);
        }
        cleanup(&self.marker);
    }
}

fn cleanup(marker: &Path) {
    #[cfg(target_os = "linux")]
    remove(&marker.with_extension("bin"));
    remove(&marker.with_extension("yaml"));
    remove(marker);
}

fn remove(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!("Billow probe cleanup {}: {err}", path.display());
    }
}

#[cfg(target_os = "linux")]
fn identity(pid: i32) -> io::Result<(PathBuf, Vec<u8>)> {
    Ok((
        fs::read_link(format!("/proc/{pid}/exe"))?,
        fs::read(format!("/proc/{pid}/cmdline"))?,
    ))
}

#[cfg(target_os = "macos")]
fn identity(pid: i32) -> io::Result<(PathBuf, Vec<u8>)> {
    use std::ffi::OsStr;
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let max = unsafe { libc::sysconf(libc::_SC_ARG_MAX) };
    if max <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut args = vec![0u8; max as usize];
    let mut size = args.len();
    // proc_pidpath returns the actual image, KERN_PROCARGS2 preserves argument boundaries.
    let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if len <= 0
        || unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                args.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } != 0
    {
        return Err(io::Error::last_os_error());
    }
    args.truncate(size);
    let invalid = || io::Error::other("invalid KERN_PROCARGS2");
    let (count, data) = args.split_first_chunk::<4>().ok_or_else(invalid)?;
    let count = u32::from_ne_bytes(*count) as usize;
    let end = data.iter().position(|&b| b == 0).ok_or_else(invalid)?;
    let start = data[end..]
        .iter()
        .position(|&b| b != 0)
        .ok_or_else(invalid)?
        + end;
    let argv = &data[start..];
    let last = argv
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == 0)
        .nth(count.checked_sub(1).ok_or_else(invalid)?)
        .ok_or_else(invalid)?
        .0;
    Ok((
        PathBuf::from(OsStr::from_bytes(&path[..len as usize])),
        argv[..=last].to_vec(),
    ))
}

fn terminate(marker: &Path) -> io::Result<()> {
    let data = fs::read(marker)?;
    if data == STAGING {
        return Ok(());
    }
    let mut fields = data.splitn(3, |&b| b == 0);
    let invalid = || io::Error::other("unverified probe identity");
    let exe = fields.next().ok_or_else(invalid)?;
    let config = fields.next().ok_or_else(invalid)?;
    let pid = i32::from_ne_bytes(
        fields
            .next()
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?,
    );
    if pid <= 1
        || pid == std::process::id() as i32
        || config != marker.with_extension("yaml").as_os_str().as_bytes()
    {
        return Err(invalid());
    }
    let group = unsafe { libc::getpgid(pid) };
    if group == -1 {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(err)
        };
    }
    let (actual, argv) = identity(pid)?;
    let args: Vec<_> = argv.split(|&b| b == 0).collect();
    let matches = match args.as_slice() {
        [_, path, b"--geosite-dir", _, b""] | [_, b"-d", _, b"-f", path, b""] => *path == config,
        _ => false,
    };
    if group != pid || actual.as_os_str().as_bytes() != exe || !matches {
        return Err(invalid());
    }
    if unsafe { libc::killpg(pid, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn shutdown() {
    let mut registry = ACTIVE.lock().unwrap();
    for marker in registry.take().into_iter().flatten() {
        if let Err(err) = terminate(&marker) {
            eprintln!("Billow probe exit {}: {err}", marker.display());
        }
    }
}

pub fn reap(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let marker = entry?.path();
        let Some(nonce) = marker
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("probe-")?.strip_suffix(".pid"))
        else {
            continue;
        };
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let owner = match File::open(&marker) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        match owner.try_lock() {
            Err(fs::TryLockError::WouldBlock) => continue,
            Err(fs::TryLockError::Error(err)) => return Err(err),
            Ok(()) => {}
        }
        match terminate(&marker) {
            Ok(()) => cleanup(&marker),
            Err(err) => eprintln!("Billow probe recovery {}: {err}", marker.display()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn only_unlocked_staging_records_are_discarded_before_spawn() {
        let dir = std::env::temp_dir().join(format!("billow staging {}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let record = Record::create(&dir).unwrap();
        fs::write(record.config(), "staging").unwrap();
        reap(&dir).unwrap();
        assert!(record.config().is_file());
        let marker = record.marker.clone();
        let config = record.config();
        drop(record);
        fs::write(&config, "interrupted").unwrap();
        for bytes in [&b""[..], b"/partial", STAGING] {
            fs::write(&marker, bytes).unwrap();
            reap(&dir).unwrap();
            assert_eq!(marker.exists(), bytes != STAGING);
            assert_eq!(config.exists(), bytes != STAGING);
        }
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_copies_only_bytes_and_owns_its_executable() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("billow images {}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("kernel");
        fs::write(&source, b"test kernel").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o6755)).unwrap();
        let first = Record::create(&dir).unwrap();
        let second = Record::create(&dir).unwrap();
        let a = first.copy_executable(&source).unwrap();
        let b = second.copy_executable(&source).unwrap();
        assert_ne!(
            a.metadata().unwrap().ino(),
            source.metadata().unwrap().ino()
        );
        assert_ne!(a.metadata().unwrap().ino(), b.metadata().unwrap().ino());
        assert_eq!(a.metadata().unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::read(&a).unwrap(), b"test kernel");
        drop(first);
        assert!(!a.exists() && b.is_file());
        drop(second);
        assert!(!b.exists() && source.is_file());
        fs::remove_file(source).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn active_lock_wrong_image_nonce_and_group_prevent_reaping() {
        let dir = std::env::temp_dir().join(format!("billow probe {}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut record = Record::create(&dir).unwrap();
        let config = record.config();
        fs::write(&config, "read input\n").unwrap();
        #[cfg(target_os = "linux")]
        let program = record.copy_executable(Path::new("/bin/sh")).unwrap();
        #[cfg(target_os = "macos")]
        let program = Path::new("/bin/sh");
        let mut child = record
            .spawn(
                Command::new(&program)
                    .arg(&config)
                    .arg("--geosite-dir")
                    .arg(&dir)
                    .stdin(Stdio::piped())
                    .process_group(0),
            )
            .unwrap();
        reap(&dir).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        let data = fs::read(&record.marker).unwrap();
        let other = Record::create(&dir).unwrap();
        fs::write(&other.marker, &data).unwrap();
        assert!(terminate(&other.marker).is_err());
        let mut wrong = data.clone();
        wrong[1] ^= 1;
        fs::write(&record.marker, wrong).unwrap();
        assert!(terminate(&record.marker).is_err());
        fs::write(&record.marker, &data).unwrap();
        let mut unrelated = Command::new(&program)
            .arg(&config)
            .arg("--geosite-dir")
            .arg(&dir)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut wrong_group = data.clone();
        wrong_group[data.len() - 4..].copy_from_slice(&unrelated.id().to_ne_bytes());
        fs::write(&record.marker, wrong_group).unwrap();
        assert!(terminate(&record.marker).is_err());
        assert!(unrelated.try_wait().unwrap().is_none());
        drop(unrelated.stdin.take());
        unrelated.wait().unwrap();
        fs::write(&record.marker, data).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        terminate(&record.marker).unwrap();
        assert!(!child.wait().unwrap().success());
        drop((record, other));
        fs::remove_dir(dir).unwrap();
    }
}
