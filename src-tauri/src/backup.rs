//! Backup files and manual WebDAV storage (R38).
//!
//! A backup is one versioned UTF-8 JSON document. Restoring it is a whole-state
//! replacement with rollback (see `ProfileBook::restore_backup`). WebDAV is only
//! touched when the user presses a button: nothing uploads or downloads on its
//! own, and there is no automatic-sync setting anywhere (R45).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::i18n::{self, Key};
use crate::profile::{ProfileBackup, ProfileBackupEntry, ProfileKind};
use crate::shell::{ShellBackup, ShellState};
use crate::visual_rules::VisualRuleScope;

pub const FORMAT: &str = "billow-backup";
pub const VERSION: u32 = 1;
pub const ENCRYPTED_VERSION: u32 = 2;
pub const CIPHER: &str = "age-scrypt-v1";
/// Scrypt work factor (`N = 2^15`, ~32 MiB peak memory) so mobile and
/// low-memory devices can encrypt and decrypt safely without 256 MiB spikes.
pub const SCRYPT_WORK_FACTOR: u8 = 15;
/// Upper bound accepted when decrypting a v2 backup (~256 MiB peak memory),
/// compatible with standard age passphrase files while blocking DoS inputs.
const SCRYPT_MAX_WORK_FACTOR: u8 = 18;
/// Remote folder inside the user's WebDAV space; created on demand.
pub const REMOTE_DIR: &str = "billow";
/// Refuse a listing or download larger than this; a real backup stays far below.
const MAX_BODY: u64 = 64 * 1024 * 1024;
const NAME_PREFIX: &str = "billow-backup-";
const ENCRYPTED_NAME_PREFIX: &str = "billow-backup-enc-";

/// The whole backup document. Missing required fields make `serde` fail, which
/// the restore path reports as a damaged file instead of a partial restore.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupFile {
    pub format: String,
    pub version: u32,
    pub app_version: String,
    pub platform: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub created_ms: u64,
    pub profiles: ProfileBackup,
    pub shell: ShellBackup,
}

/// Version 2 encrypted backup envelope. Non-sensitive metadata stays readable
/// at the outer layer so WebDAV inspection does not require the passphrase,
/// while the serialized `BackupFile` lives inside an ASCII-armored `age`
/// scrypt ciphertext in `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    pub format: String,
    pub version: u32,
    pub encrypted: bool,
    pub cipher: String,
    pub app_version: String,
    pub platform: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub created_ms: u64,
    pub payload: String,
}

enum ParsedEnvelope {
    Plain(BackupFile),
    Encrypted(EncryptedBackupEnvelope),
}

/// Build the document from live state.
pub fn compose(
    profiles: ProfileBackup,
    shell: &ShellState,
    app_version: &str,
    platform: &str,
    device: &str,
    now_ms: u64,
) -> BackupFile {
    BackupFile {
        format: FORMAT.to_string(),
        version: VERSION,
        app_version: app_version.to_string(),
        platform: platform.to_string(),
        device: device.to_string(),
        created_ms: now_ms,
        profiles,
        shell: ShellBackup::of(shell),
    }
}

pub fn to_text(file: &BackupFile) -> Result<String, String> {
    serde_json::to_string_pretty(file).map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())
}

/// Encrypt a backup into a version 2 JSON envelope using `age` scrypt with
/// `SCRYPT_WORK_FACTOR` (15, ~32 MiB peak memory). Outer metadata stays
/// readable without exposing subscription URLs, configs, or age keys.
pub fn to_encrypted_text(file: &BackupFile, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err(empty_passphrase_error());
    }
    let plaintext =
        serde_json::to_vec(file).map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
    let payload = encrypt_payload(&plaintext, passphrase)?;
    let envelope = EncryptedBackupEnvelope {
        format: FORMAT.to_string(),
        version: ENCRYPTED_VERSION,
        encrypted: true,
        cipher: CIPHER.to_string(),
        app_version: file.app_version.clone(),
        platform: file.platform.clone(),
        device: file.device.clone(),
        created_ms: file.created_ms,
        payload,
    };
    serde_json::to_string_pretty(&envelope)
        .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())
}

/// Serialize a backup as v1 plaintext when `passphrase` is `None` or empty, or
/// as a v2 encrypted JSON envelope when a non-empty passphrase is provided.
pub fn to_text_with_passphrase(
    file: &BackupFile,
    passphrase: Option<&str>,
) -> Result<String, String> {
    match passphrase.filter(|secret| !secret.is_empty()) {
        Some(secret) => to_encrypted_text(file, secret),
        None => to_text(file),
    }
}

fn encrypt_payload(plaintext: &[u8], passphrase: &str) -> Result<String, String> {
    let mut recipient = age::scrypt::Recipient::new(age::secrecy::SecretString::from(
        passphrase.to_owned(),
    ));
    recipient.set_work_factor(SCRYPT_WORK_FACTOR);
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
    let mut armored_bytes = Vec::new();
    {
        let armor = age::armor::ArmoredWriter::wrap_output(
            &mut armored_bytes,
            age::armor::Format::AsciiArmor,
        )
        .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
        let mut writer = encryptor
            .wrap_output(armor)
            .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
        writer
            .write_all(plaintext)
            .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
        writer
            .finish()
            .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?
            .finish()
            .map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())?;
    }
    String::from_utf8(armored_bytes).map_err(|_| i18n::tr(Key::BackupExportFailed).to_string())
}

fn normalize_armored(armored: &str) -> Result<String, String> {
    let trimmed = armored.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(i18n::tr(Key::BackupDamaged).to_string());
    }
    let mut normalized = trimmed.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    Ok(normalized)
}

fn open_scrypt_decryptor(
    normalized: &[u8],
) -> Result<age::Decryptor<age::armor::ArmoredReader<std::io::BufReader<&[u8]>>>, String> {
    let reader = age::armor::ArmoredReader::new(normalized);
    let decryptor =
        age::Decryptor::new(reader).map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
    if !decryptor.is_scrypt() {
        return Err(i18n::tr(Key::BackupDamaged).to_string());
    }
    Ok(decryptor)
}

fn decrypt_payload(armored: &str, passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() {
        return Err(passphrase_required_error());
    }
    let normalized = normalize_armored(armored)?;
    let decryptor = open_scrypt_decryptor(normalized.as_bytes())?;
    let mut identity =
        age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(SCRYPT_MAX_WORK_FACTOR);
    let mut stream = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|error| match error {
            age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
                wrong_passphrase_error()
            }
            _ => i18n::tr(Key::BackupDamaged).to_string(),
        })?;
    let mut plain = Vec::new();
    (&mut stream)
        .take(MAX_BODY + 1)
        .read_to_end(&mut plain)
        .map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
    if plain.len() as u64 > MAX_BODY {
        return Err(i18n::tr(Key::BackupDamaged).to_string());
    }
    Ok(plain)
}

fn parse_envelope(text: &str) -> Result<ParsedEnvelope, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| i18n::tr(Key::BackupUnknown))?;
    let Some(object) = value.as_object() else {
        return Err(i18n::tr(Key::BackupUnknown).to_string());
    };
    if object.get("format").and_then(|format| format.as_str()) != Some(FORMAT) {
        return Err(i18n::tr(Key::BackupUnknown).to_string());
    }
    let version = object.get("version").and_then(|version| version.as_u64()).unwrap_or(0);
    let app_version = object
        .get("app_version")
        .and_then(|version| version.as_str())
        .unwrap_or_default();
    if version > u64::from(ENCRYPTED_VERSION) {
        let reported = if app_version.is_empty() {
            version.to_string()
        } else {
            app_version.to_string()
        };
        return Err(newer_version(&reported));
    }
    if version == u64::from(VERSION) {
        let file = serde_json::from_value::<BackupFile>(value)
            .map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
        return Ok(ParsedEnvelope::Plain(file));
    }
    if version == u64::from(ENCRYPTED_VERSION) {
        let envelope = serde_json::from_value::<EncryptedBackupEnvelope>(value)
            .map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
        if !envelope.encrypted || envelope.cipher != CIPHER {
            return Err(i18n::tr(Key::BackupDamaged).to_string());
        }
        let normalized = normalize_armored(&envelope.payload)?;
        let _ = open_scrypt_decryptor(normalized.as_bytes())?;
        return Ok(ParsedEnvelope::Encrypted(envelope));
    }
    Err(i18n::tr(Key::BackupDamaged).to_string())
}

fn decrypt_envelope(
    envelope: &EncryptedBackupEnvelope,
    passphrase: &str,
) -> Result<BackupFile, String> {
    let plain = decrypt_payload(&envelope.payload, passphrase)?;
    let inner_text =
        String::from_utf8(plain).map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
    let inner_value: serde_json::Value =
        serde_json::from_str(&inner_text).map_err(|_| i18n::tr(Key::BackupDamaged).to_string())?;
    let Some(object) = inner_value.as_object() else {
        return Err(i18n::tr(Key::BackupDamaged).to_string());
    };
    if object.get("format").and_then(|format| format.as_str()) != Some(FORMAT)
        || object.get("version").and_then(|version| version.as_u64()) != Some(u64::from(VERSION))
    {
        return Err(i18n::tr(Key::BackupDamaged).to_string());
    }
    serde_json::from_value::<BackupFile>(inner_value)
        .map_err(|_| i18n::tr(Key::BackupDamaged).to_string())
}

/// Check whether a valid backup text is a passphrase-encrypted v2 envelope.
#[allow(dead_code)]
pub fn is_encrypted(text: &str) -> Result<bool, String> {
    Ok(matches!(parse_envelope(text)?, ParsedEnvelope::Encrypted(_)))
}

/// Read and validate a backup. Every rejection happens before any state
/// changes. The backup schema version controls compatibility; the exporting
/// app version is metadata.
pub fn parse(text: &str) -> Result<BackupFile, String> {
    parse_with_passphrase(text, None)
}

/// Read and validate either a v1 plaintext backup or a v2 passphrase-encrypted
/// backup. Rejects encrypted backups without a passphrase, distinguishes wrong
/// passphrases from tampered or malformed files, and keeps v1 100% compatible.
pub fn parse_with_passphrase(
    text: &str,
    passphrase: Option<&str>,
) -> Result<BackupFile, String> {
    match parse_envelope(text)? {
        ParsedEnvelope::Plain(file) => Ok(file),
        ParsedEnvelope::Encrypted(envelope) => {
            let secret = passphrase
                .filter(|value| !value.is_empty())
                .ok_or_else(passphrase_required_error)?;
            decrypt_envelope(&envelope, secret)
        }
    }
}

fn newer_version(version: &str) -> String {
    i18n::tr_args(Key::BackupNewer, &[("version", version)])
}

fn empty_passphrase_error() -> String {
    match i18n::locale() {
        i18n::Locale::En => "Enter a passphrase before encrypting the backup".to_string(),
        i18n::Locale::ZhCn => "请输入备份口令后再加密".to_string(),
    }
}

fn passphrase_required_error() -> String {
    match i18n::locale() {
        i18n::Locale::En => "This backup is encrypted; enter the backup passphrase".to_string(),
        i18n::Locale::ZhCn => "这份备份已加密，请输入备份口令".to_string(),
    }
}

fn wrong_passphrase_error() -> String {
    match i18n::locale() {
        i18n::Locale::En => "Incorrect backup passphrase; check it and try again".to_string(),
        i18n::Locale::ZhCn => "备份口令不正确，无法解密，请重新输入".to_string(),
    }
}

/// Write a backup next to the other exports and return its full path.
pub fn export(directory: &Path, file: &BackupFile, now_ms: u64) -> Result<PathBuf, String> {
    export_with_passphrase(directory, file, now_ms, None)
}

/// Write a v1 plaintext or v2 passphrase-encrypted backup next to the other
/// exports and return its full path.
pub fn export_with_passphrase(
    directory: &Path,
    file: &BackupFile,
    now_ms: u64,
    passphrase: Option<&str>,
) -> Result<PathBuf, String> {
    let text = to_text_with_passphrase(file, passphrase)?;
    let write_error = |_| i18n::tr(Key::BackupExportFailed).to_string();
    fs::create_dir_all(directory).map_err(write_error)?;
    let path = directory.join(local_file_name(now_ms));
    let mut temporary = tempfile::NamedTempFile::new_in(directory).map_err(write_error)?;
    {
        let mut writer = BufWriter::new(temporary.as_file_mut());
        writer.write_all(text.as_bytes()).map_err(write_error)?;
        writer.flush().map_err(write_error)?;
    }
    temporary.persist(&path).map_err(|err| write_error(err.error))?;
    Ok(path)
}

/// `billow-backup-20261120-153000.json` (UTC, like the log exports).
pub fn local_file_name(now_ms: u64) -> String {
    format!("{NAME_PREFIX}{}.json", stamp(now_ms))
}

/// `billow-backup-<device>-20261120-153000.json`, so the cloud list can name the
/// device that uploaded each file.
#[allow(dead_code)]
pub fn remote_file_name(device: &str, now_ms: u64) -> String {
    remote_file_name_for(device, now_ms, false)
}

/// `billow-backup-enc-<device>-20261120-153000.json` for encrypted backups, or
/// `billow-backup-<device>-20261120-153000.json` for plaintext backups.
pub fn remote_file_name_for(device: &str, now_ms: u64, encrypted: bool) -> String {
    let prefix = if encrypted {
        ENCRYPTED_NAME_PREFIX
    } else {
        NAME_PREFIX
    };
    format!("{prefix}{}-{}.json", sanitize_device(device), stamp(now_ms))
}

/// `YYYYMMDD-HHMMSS` in UTC.
fn stamp(now_ms: u64) -> String {
    let seconds = now_ms / 1000;
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

pub(crate) fn utc_stamp(now_ms: u64) -> String {
    stamp(now_ms)
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => {
            out.extend_from_slice(if *b { b"true" } else { b"false" })
        }
        serde_json::Value::Number(n) => {
            out.extend_from_slice(n.to_string().as_bytes());
        }
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.extend_from_slice(encoded.as_bytes());
            }
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            out.push(b'{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    out.extend_from_slice(encoded.as_bytes());
                }
                out.push(b':');
                if let Some(val) = map.get(key) {
                    write_canonical_json(val, out);
                }
            }
            out.push(b'}');
        }
    }
}

/// Computes a deterministic SHA-256 content fingerprint of a `BackupFile`
/// excluding volatile metadata (`created_ms`, `device`, `app_version`,
/// `platform`) so automatic cloud sync can reliably detect real state changes.
pub fn canonical_content_hash(file: &BackupFile) -> String {
    use sha2::{Digest, Sha256};

    let mut value = serde_json::to_value(file).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = value.as_object_mut() {
        obj.remove("created_ms");
        obj.remove("device");
        obj.remove("app_version");
        obj.remove("platform");
    }
    let mut canonical = Vec::new();
    write_canonical_json(&value, &mut canonical);
    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// File names stay inside a conservative ASCII set so no XML escaping or URL
/// encoding is needed anywhere in the WebDAV path.
pub fn sanitize_device(raw: &str) -> String {
    let mut name: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while name.contains("--") {
        name = name.replace("--", "-");
    }
    let name = name.trim_matches('-').chars().take(32).collect::<String>();
    if name.is_empty() { "billow".to_string() } else { name }
}

/// This machine's name, used in the uploaded file name.
pub fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .map(|name| sanitize_device(&name))
        .unwrap_or_else(|_| sanitize_device(std::env::consts::OS))
}

/// Keep this machine's platform-only settings when the backup came from the
/// other platform (R38): desktop TUN / system proxy / tray settings and Android
/// app rules do not travel, and the restore must still succeed without error.
pub fn merge_platform(
    backup: &mut BackupFile,
    current_platform: &str,
    local_profiles: &ProfileBackup,
    local_shell: &ShellState,
) -> bool {
    if backup.platform == current_platform {
        return false;
    }
    backup.profiles.settings.tun = local_profiles.settings.tun.clone();
    backup.profiles.settings.system_proxy = local_profiles.settings.system_proxy.clone();
    backup.profiles.settings.desktop_app_split = local_profiles.settings.desktop_app_split.clone();
    backup.profiles.tun_wanted = local_profiles.tun_wanted;
    backup.profiles.excluded_packages = local_profiles.excluded_packages.clone();
    backup.profiles.included_packages = local_profiles.included_packages.clone();
    backup.profiles.app_mode = local_profiles.app_mode.clone();
    backup.shell.close_to_tray = local_shell.close_to_tray;
    backup.shell.silent_start = local_shell.silent_start;
    // Lightweight mode is a desktop window behaviour like the tray flags, so an
    // Android backup must not switch it on or off here (R44).
    backup.shell.release_ui_on_close = local_shell.release_ui_on_close;
    // Menu bar speed display is a desktop-only tray preference (R3).
    backup.shell.show_tray_speed = local_shell.show_tray_speed;
    // Global shortcuts belong to this keyboard and this desktop's other apps,
    // so a restore from the other platform keeps the local bindings (R39).
    backup.shell.hotkeys = local_shell.hotkeys.clone();
    backup.platform = current_platform.to_string();
    true
}

// ─────────────────────────── WebDAV ───────────────────────────

/// WebDAV account. Stored in `shell-state.json` and never written to a backup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavAccount {
    pub url: String,
    pub username: String,
    pub password: String,
}

impl WebDavAccount {
    pub fn from_state(state: &ShellState) -> Self {
        Self {
            url: state.webdav_url.clone(),
            username: state.webdav_user.clone(),
            password: state.webdav_password.clone(),
        }
    }

    /// `<server>/billow/`; the folder is created on demand by
    /// [`test_connection`] and [`upload`].
    pub fn directory(&self) -> Result<String, String> {
        let raw = self.url.trim();
        if raw.is_empty() {
            return Err(i18n::tr(Key::WebdavNoServer).to_string());
        }
        let lower = raw.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(i18n::tr(Key::WebdavInvalidServer).to_string());
        }
        let mut base = raw.trim_end_matches('/').to_string();
        if !base.to_ascii_lowercase().ends_with(&format!("/{REMOTE_DIR}")) {
            base.push('/');
            base.push_str(REMOTE_DIR);
        }
        base.push('/');
        Ok(base)
    }

    fn authorization(&self) -> Option<String> {
        if self.username.is_empty() && self.password.is_empty() {
            return None;
        }
        let raw = format!("{}:{}", self.username, self.password);
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        ))
    }
}

/// One backup file found in the cloud folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBackup {
    /// File name inside the folder, used to fetch it again.
    pub name: String,
    /// Device name recovered from the file name.
    pub device: String,
    /// Server `getlastmodified` text, shown as is.
    pub modified: Option<String>,
    pub size: Option<u64>,
    /// Whether the remote file name indicates an encrypted v2 backup.
    #[serde(default)]
    pub encrypted: bool,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .redirects(3)
        // A WebDAV server is reached directly; an environment proxy would hide
        // the real authentication failure behind a local error.
        .try_proxy_from_env(false)
        // A handful of calls per user action: a fresh connection each time is
        // cheaper than handling servers that close idle sockets between them.
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .build()
}

fn request(agent: &ureq::Agent, method: &str, url: &str, account: &WebDavAccount) -> ureq::Request {
    let request = agent.request(method, url).set("User-Agent", "Billow");
    match account.authorization() {
        Some(value) => request.set("Authorization", &value),
        None => request,
    }
}

fn status_error(status: u16) -> String {
    if status == 401 || status == 403 {
        i18n::tr_args(Key::WebdavAuthFailed, &[("status", &status.to_string())])
    } else {
        i18n::tr_args(Key::WebdavRequestFailed, &[("status", &status.to_string())])
    }
}

fn network_error(error: ureq::Transport) -> String {
    i18n::tr_args(Key::WebdavUnreachable, &[("reason", &error.to_string())])
}

fn transport(error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(status, _) => status_error(status),
        ureq::Error::Transport(error) => network_error(error),
    }
}

/// Make sure the folder exists. A server that refuses MKCOL because the folder
/// is already there (405) or because it is not allowed to create it is fine: the
/// PROPFIND that follows decides whether the folder is usable.
fn ensure_directory(agent: &ureq::Agent, directory: &str, account: &WebDavAccount) -> Result<(), String> {
    match request(agent, "MKCOL", directory, account).call() {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(status, _)) if status == 401 || status == 403 => {
            Err(status_error(status))
        }
        Err(ureq::Error::Transport(error)) => Err(network_error(error)),
        // 404 / 409: the parent path does not exist, so the folder cannot be made.
        Err(ureq::Error::Status(status, _)) if status == 404 || status == 409 => Err(
            i18n::tr_args(Key::WebdavDirectoryFailed, &[("status", &status.to_string())]),
        ),
        // 405 means it is already there; any other refusal is left to PROPFIND.
        Err(ureq::Error::Status(_, _)) => Ok(()),
    }
}

/// "Test connection": create the folder when needed, then read it with
/// PROPFIND. Only a success here marks WebDAV as usable in the UI.
pub fn test_connection(account: &WebDavAccount) -> Result<(), String> {
    let directory = account.directory()?;
    let agent = agent();
    ensure_directory(&agent, &directory, account)?;
    request(&agent, "PROPFIND", &directory, account)
        .set("Depth", "0")
        .set("Content-Type", "application/xml; charset=utf-8")
        .send_string(PROPFIND_BODY)
        .map_err(transport)?;
    Ok(())
}

/// Upload one backup file. Returns the file name now in the folder.
/// Automatically uses the `billow-backup-enc-` prefix for encrypted v2 envelopes.
#[allow(dead_code)]
pub fn upload(account: &WebDavAccount, text: &str, now_ms: u64) -> Result<String, String> {
    let encrypted = is_encrypted(text).unwrap_or(false);
    upload_with_encryption(account, text, now_ms, encrypted)
}

/// Upload one backup file with an explicit encryption flag for the remote file name.
pub fn upload_with_encryption(
    account: &WebDavAccount,
    text: &str,
    now_ms: u64,
    encrypted: bool,
) -> Result<String, String> {
    let directory = account.directory()?;
    let agent = agent();
    ensure_directory(&agent, &directory, account)?;
    let name = remote_file_name_for(&device_name(), now_ms, encrypted);
    let url = format!("{directory}{name}");
    request(&agent, "PUT", &url, account)
        .set("Content-Type", "application/json; charset=utf-8")
        .send_string(text)
        .map_err(transport)?;
    Ok(name)
}

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getlastmodified/><d:getcontentlength/></d:prop></d:propfind>"#;

/// List the backups in the folder, newest first.
pub fn list(account: &WebDavAccount) -> Result<Vec<RemoteBackup>, String> {
    let directory = account.directory()?;
    let agent = agent();
    ensure_directory(&agent, &directory, account)?;
    let response = request(&agent, "PROPFIND", &directory, account)
        .set("Depth", "1")
        .set("Content-Type", "application/xml; charset=utf-8")
        .send_string(PROPFIND_BODY)
        .map_err(transport)?;
    let mut body = String::new();
    response
        .into_reader()
        .take(MAX_BODY)
        .read_to_string(&mut body)
        .map_err(|_| i18n::tr(Key::WebdavRequestFailed))?;
    let mut items = parse_listing(&body);
    // Newest first: the name ends with `-YYYYMMDD-HHMMSS.json`, so its tail
    // compares chronologically even across devices.
    items.sort_by(|a, b| stamp_of(&b.name).cmp(stamp_of(&a.name)).then_with(|| a.name.cmp(&b.name)));
    Ok(items)
}

/// The `YYYYMMDD-HHMMSS` tail of a backup file name, byte-safe.
fn stamp_of(name: &str) -> &str {
    let cut = name.len().saturating_sub(20);
    name.get(cut..).unwrap_or(name)
}

/// The full URL of one backup in the folder. Only plain Billow backup names are
/// accepted, so no request can reach a path outside the folder or another file.
fn backup_url(account: &WebDavAccount, name: &str) -> Result<String, String> {
    let directory = account.directory()?;
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.starts_with(NAME_PREFIX)
        || !name.ends_with(".json")
    {
        return Err(i18n::tr(Key::WebdavUnknownBackup).to_string());
    }
    let mut url = url::Url::parse(&directory)
        .map_err(|_| i18n::tr(Key::WebdavInvalidServer).to_string())?;
    url.path_segments_mut()
        .map_err(|_| i18n::tr(Key::WebdavInvalidServer).to_string())?
        .pop_if_empty()
        .push(name);
    Ok(url.into())
}

/// Download one backup by the file name the listing returned.
pub fn download(account: &WebDavAccount, name: &str) -> Result<String, String> {
    let url = backup_url(account, name)?;
    let agent = agent();
    match request(&agent, "GET", &url, account).call() {
        Ok(response) => {
            let mut text = String::new();
            response
                .into_reader()
                .take(MAX_BODY)
                .read_to_string(&mut text)
                .map_err(|_| i18n::tr(Key::WebdavRequestFailed))?;
            Ok(text)
        }
        Err(ureq::Error::Status(404, _)) => Err(i18n::tr(Key::WebdavUnknownBackup).to_string()),
        Err(error) => Err(transport(error)),
    }
}

/// Delete one backup from the folder. Only a user action deletes anything (R45);
/// a file that is already gone counts as deleted.
pub fn delete(account: &WebDavAccount, name: &str) -> Result<(), String> {
    let url = backup_url(account, name)?;
    let agent = agent();
    match request(&agent, "DELETE", &url, account).call() {
        Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
        Err(error) => Err(transport(error)),
    }
}

/// Delete every Billow backup in the folder and return how many were removed.
/// Other files in the folder are never touched. Stops at the first failure so
/// the reason reaches the user; files deleted before it stay deleted.
pub fn delete_all(account: &WebDavAccount) -> Result<usize, String> {
    let items = list(account)?;
    for item in &items {
        delete(account, &item.name)?;
    }
    Ok(items.len())
}

/// One configuration a backup holds, as the detail view lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupProfileSummary {
    pub name: String,
    pub kind: ProfileKind,
    /// It was the active configuration when the backup was made.
    pub active: bool,
}

/// Top-level backup/sync data categories for diff preview, selective restore,
/// and per-category conflict merge (R7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupCategory {
    Profiles,
    OverrideLibrary,
    VisualRules,
    CustomNodes,
    AppSettings,
}

impl BackupCategory {
    pub const ALL: [BackupCategory; 5] = [
        Self::Profiles,
        Self::OverrideLibrary,
        Self::VisualRules,
        Self::CustomNodes,
        Self::AppSettings,
    ];
}

/// Which side wins for a category during conflict merge (R7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategorySource {
    Local,
    Remote,
}

/// How to handle same-name profile conflicts when merging or selectively
/// restoring the `Profiles` category (R7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileNameConflictPolicy {
    /// Incoming/remote profiles replace the local profiles category.
    #[default]
    Overwrite,
    /// Keep local profiles and save differing incoming profiles as separate copies.
    KeepCopy,
}

/// Sanitized diff for one [`BackupCategory`] between local state and an
/// incoming/remote backup. Never exposes subscription URLs, credentials, age
/// keys, script bodies, or raw node YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryDiff {
    pub category: BackupCategory,
    pub changed: bool,
    pub local_count: usize,
    pub remote_count: usize,
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub modified: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
    /// Profile names present on both sides with different content.
    #[serde(default)]
    pub name_conflicts: Vec<String>,
}

/// Structured, sanitized local-vs-incoming backup diff summary (R7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupDiffSummary {
    pub has_changes: bool,
    pub categories: Vec<CategoryDiff>,
}

fn profile_semantically_equal(a: &ProfileBackupEntry, b: &ProfileBackupEntry) -> bool {
    a.name == b.name
        && a.kind == b.kind
        && a.source == b.source
        && a.user_agent == b.user_agent
        && a.content == b.content
        && a.override_text == b.override_text
        && a.applied_override == b.applied_override
        && a.override_ids == b.override_ids
        && a.selected == b.selected
        && a.fixed == b.fixed
        && a.interval_hours == b.interval_hours
        && a.age_key == b.age_key
        && a.auto_test == b.auto_test
        && a.auto_hide_timeouts == b.auto_hide_timeouts
        && a.hide_threshold == b.hide_threshold
        && a.composite == b.composite
}

fn override_item_semantically_equal(
    a: &crate::override_library::OverrideItem,
    b: &crate::override_library::OverrideItem,
) -> bool {
    a.name == b.name
        && a.source_kind == b.source_kind
        && a.global == b.global
        && a.enabled == b.enabled
        && a.content == b.content
        && a.url == b.url
        && a.user_agent == b.user_agent
        && a.interval_hours == b.interval_hours
}

fn active_profile_name(backup: &ProfileBackup) -> Option<&str> {
    let active = backup.active_id.as_deref()?;
    backup
        .profiles
        .iter()
        .find(|p| p.id == active)
        .map(|p| p.name.as_str())
        .or(Some(active))
}

fn diff_profiles_category(local: &ProfileBackup, incoming: &ProfileBackup) -> CategoryDiff {
    let mut local_by_name: BTreeMap<String, Vec<&ProfileBackupEntry>> = BTreeMap::new();
    for entry in &local.profiles {
        local_by_name
            .entry(entry.name.clone())
            .or_default()
            .push(entry);
    }
    let mut incoming_by_name: BTreeMap<String, Vec<&ProfileBackupEntry>> = BTreeMap::new();
    for entry in &incoming.profiles {
        incoming_by_name
            .entry(entry.name.clone())
            .or_default()
            .push(entry);
    }

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();
    let mut name_conflicts = Vec::new();

    for (name, inc_list) in &incoming_by_name {
        match local_by_name.get(name) {
            None => added.push(name.clone()),
            Some(loc_list) => {
                let same = loc_list.len() == inc_list.len()
                    && loc_list
                        .iter()
                        .zip(inc_list.iter())
                        .all(|(l, r)| profile_semantically_equal(l, r));
                if !same {
                    modified.push(name.clone());
                    name_conflicts.push(name.clone());
                }
            }
        }
    }
    for name in local_by_name.keys() {
        if !incoming_by_name.contains_key(name) {
            removed.push(name.clone());
        }
    }

    let active_changed = active_profile_name(local) != active_profile_name(incoming);
    let changed = !added.is_empty() || !modified.is_empty() || !removed.is_empty() || active_changed;

    CategoryDiff {
        category: BackupCategory::Profiles,
        changed,
        local_count: local.profiles.len(),
        remote_count: incoming.profiles.len(),
        added,
        modified,
        removed,
        name_conflicts,
    }
}

fn diff_override_library_category(local: &ProfileBackup, incoming: &ProfileBackup) -> CategoryDiff {
    let local_map: BTreeMap<&str, &crate::override_library::OverrideItem> = local
        .override_library
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let incoming_map: BTreeMap<&str, &crate::override_library::OverrideItem> = incoming
        .override_library
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();

    let label_of = |item: &crate::override_library::OverrideItem| {
        let trimmed = item.name.trim();
        if trimmed.is_empty() {
            item.id.clone()
        } else {
            trimmed.to_string()
        }
    };

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (id, inc) in &incoming_map {
        match local_map.get(id) {
            None => added.push(label_of(inc)),
            Some(loc) => {
                if !override_item_semantically_equal(loc, inc) {
                    modified.push(label_of(inc));
                }
            }
        }
    }
    for (id, loc) in &local_map {
        if !incoming_map.contains_key(id) {
            removed.push(label_of(loc));
        }
    }

    let changed = !added.is_empty() || !modified.is_empty() || !removed.is_empty();
    CategoryDiff {
        category: BackupCategory::OverrideLibrary,
        changed,
        local_count: local.override_library.items.len(),
        remote_count: incoming.override_library.items.len(),
        added,
        modified,
        removed,
        name_conflicts: Vec::new(),
    }
}

fn diff_visual_rules_category(local: &ProfileBackup, incoming: &ProfileBackup) -> CategoryDiff {
    let local_map: BTreeMap<&str, &crate::visual_rules::VisualRule> = local
        .visual_rules
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let incoming_map: BTreeMap<&str, &crate::visual_rules::VisualRule> = incoming
        .visual_rules
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (id, inc) in &incoming_map {
        match local_map.get(id) {
            None => added.push(inc.format_rule_line()),
            Some(loc) => {
                if *loc != *inc {
                    modified.push(inc.format_rule_line());
                }
            }
        }
    }
    for (id, loc) in &local_map {
        if !incoming_map.contains_key(id) {
            removed.push(loc.format_rule_line());
        }
    }

    let order_changed = !added.is_empty()
        || !modified.is_empty()
        || !removed.is_empty()
        || local.visual_rules.rules != incoming.visual_rules.rules;
    CategoryDiff {
        category: BackupCategory::VisualRules,
        changed: order_changed,
        local_count: local.visual_rules.rules.len(),
        remote_count: incoming.visual_rules.rules.len(),
        added,
        modified,
        removed,
        name_conflicts: Vec::new(),
    }
}

fn diff_custom_nodes_category(local: &ProfileBackup, incoming: &ProfileBackup) -> CategoryDiff {
    let local_map: BTreeMap<&str, &crate::custom_nodes::CustomNode> = local
        .custom_nodes
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let incoming_map: BTreeMap<&str, &crate::custom_nodes::CustomNode> = incoming
        .custom_nodes
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    let label_of = |node: &crate::custom_nodes::CustomNode| {
        let trimmed = node.name.trim();
        if trimmed.is_empty() {
            node.id.clone()
        } else {
            trimmed.to_string()
        }
    };

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (id, inc) in &incoming_map {
        match local_map.get(id) {
            None => added.push(label_of(inc)),
            Some(loc) => {
                if *loc != *inc {
                    modified.push(label_of(inc));
                }
            }
        }
    }
    for (id, loc) in &local_map {
        if !incoming_map.contains_key(id) {
            removed.push(label_of(loc));
        }
    }

    let meta_changed = local.custom_nodes.overlay_enabled != incoming.custom_nodes.overlay_enabled
        || local.custom_nodes.rules_enabled != incoming.custom_nodes.rules_enabled
        || local.custom_nodes.rules != incoming.custom_nodes.rules
        || local.custom_selected != incoming.custom_selected
        || local.custom_fixed != incoming.custom_fixed;

    if meta_changed && added.is_empty() && modified.is_empty() && removed.is_empty() {
        modified.push("routing_rules".to_string());
    }

    let changed = !added.is_empty() || !modified.is_empty() || !removed.is_empty() || meta_changed;
    CategoryDiff {
        category: BackupCategory::CustomNodes,
        changed,
        local_count: local.custom_nodes.nodes.len(),
        remote_count: incoming.custom_nodes.nodes.len(),
        added,
        modified,
        removed,
        name_conflicts: Vec::new(),
    }
}

fn diff_app_settings_category(local: &BackupFile, incoming: &BackupFile) -> CategoryDiff {
    let mut modified = Vec::new();
    let lp = &local.profiles;
    let rp = &incoming.profiles;
    let ls = &local.shell;
    let rs = &incoming.shell;

    if lp.settings.dns != rp.settings.dns {
        modified.push("dns".to_string());
    }
    if lp.settings.tun != rp.settings.tun || lp.tun_wanted != rp.tun_wanted {
        modified.push("tun".to_string());
    }
    if lp.settings.system_proxy != rp.settings.system_proxy {
        modified.push("system_proxy".to_string());
    }
    if lp.excluded_packages != rp.excluded_packages
        || lp.included_packages != rp.included_packages
        || lp.app_mode != rp.app_mode
        || lp.settings.desktop_app_split != rp.settings.desktop_app_split
    {
        modified.push("app_routing".to_string());
    }
    if lp.chosen_mode != rp.chosen_mode {
        modified.push("outbound_mode".to_string());
    }
    // Check remaining kernel settings by comparing serialized values after ignoring already-checked sub-objects.
    let mut lk = serde_json::to_value(&lp.settings).unwrap_or(serde_json::Value::Null);
    let mut rk = serde_json::to_value(&rp.settings).unwrap_or(serde_json::Value::Null);
    for key in ["dns", "tun", "system_proxy", "desktop_app_split"] {
        if let Some(map) = lk.as_object_mut() {
            map.remove(key);
        }
        if let Some(map) = rk.as_object_mut() {
            map.remove(key);
        }
    }
    if lk != rk {
        modified.push("kernel_general".to_string());
    }

    if ls.theme != rs.theme || ls.palette != rs.palette || ls.language != rs.language {
        modified.push("appearance".to_string());
    }
    if ls.close_to_tray != rs.close_to_tray
        || ls.silent_start != rs.silent_start
        || ls.release_ui_on_close != rs.release_ui_on_close
        || ls.show_tray_speed != rs.show_tray_speed
    {
        modified.push("tray_and_window".to_string());
    }
    if ls.hotkeys != rs.hotkeys {
        modified.push("hotkeys".to_string());
    }
    if ls.favorite_nodes != rs.favorite_nodes || ls.home_pinned_groups != rs.home_pinned_groups {
        modified.push("favorites_and_home".to_string());
    }
    if ls.wifi_scene != rs.wifi_scene {
        modified.push("wifi_scene".to_string());
    }
    if ls.auto_exit_ip != rs.auto_exit_ip
        || ls.traffic_history != rs.traffic_history
        || ls.exit_ip_details != rs.exit_ip_details
        || ls.insecure_node_marks != rs.insecure_node_marks
        || ls.traffic_insights != rs.traffic_insights
        || ls.home_today_usage != rs.home_today_usage
    {
        modified.push("privacy_and_stats".to_string());
    }

    let changed = !modified.is_empty();
    let count = modified.len();
    CategoryDiff {
        category: BackupCategory::AppSettings,
        changed,
        local_count: count,
        remote_count: count,
        added: Vec::new(),
        modified,
        removed: Vec::new(),
        name_conflicts: Vec::new(),
    }
}

/// Computes a structured, strictly sanitized diff summary between `local` and
/// `incoming` across all five [`BackupCategory`] domains (R7).
pub fn diff_backups(local: &BackupFile, incoming: &BackupFile) -> BackupDiffSummary {
    let categories = vec![
        diff_profiles_category(&local.profiles, &incoming.profiles),
        diff_override_library_category(&local.profiles, &incoming.profiles),
        diff_visual_rules_category(&local.profiles, &incoming.profiles),
        diff_custom_nodes_category(&local.profiles, &incoming.profiles),
        diff_app_settings_category(local, incoming),
    ];
    let has_changes = categories.iter().any(|c| c.changed);
    BackupDiffSummary {
        has_changes,
        categories,
    }
}

fn align_platform_with_backup(incoming: &mut BackupFile, local: &BackupFile) -> bool {
    if incoming.platform == local.platform {
        return false;
    }
    incoming.profiles.settings.tun = local.profiles.settings.tun.clone();
    incoming.profiles.settings.system_proxy = local.profiles.settings.system_proxy.clone();
    incoming.profiles.settings.desktop_app_split = local.profiles.settings.desktop_app_split.clone();
    incoming.profiles.tun_wanted = local.profiles.tun_wanted;
    incoming.profiles.excluded_packages = local.profiles.excluded_packages.clone();
    incoming.profiles.included_packages = local.profiles.included_packages.clone();
    incoming.profiles.app_mode = local.profiles.app_mode.clone();
    incoming.shell.close_to_tray = local.shell.close_to_tray;
    incoming.shell.silent_start = local.shell.silent_start;
    incoming.shell.release_ui_on_close = local.shell.release_ui_on_close;
    incoming.shell.show_tray_speed = local.shell.show_tray_speed;
    incoming.shell.hotkeys = local.shell.hotkeys.clone();
    incoming.platform = local.platform.clone();
    true
}

fn max_profile_numeric_id(profiles: &[ProfileBackupEntry]) -> u64 {
    profiles
        .iter()
        .filter_map(|p| p.id.strip_prefix('p')?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

fn alloc_profile_id(next_id: &mut u64, existing: &mut HashSet<String>) -> String {
    let mut n = (*next_id).max(1);
    loop {
        let candidate = format!("p{n}");
        n += 1;
        if existing.insert(candidate.clone()) {
            *next_id = n;
            return candidate;
        }
    }
}

fn unique_copy_profile_name(base: &str, existing_names: &mut HashSet<String>) -> String {
    let trimmed = base.trim();
    let root = if trimmed.is_empty() { "Profile" } else { trimmed };
    let first = format!("{root} (copy)");
    if existing_names.insert(first.clone()) {
        return first;
    }
    let mut index = 2usize;
    loop {
        let candidate = format!("{root} (copy {index})");
        if existing_names.insert(candidate.clone()) {
            return candidate;
        }
        index += 1;
    }
}

/// Applies only the selected `categories` from `incoming` onto `local`, keeping
/// every unselected category intact. When `incoming` originated from a different
/// platform, platform-only settings are preserved from `local` automatically.
pub fn apply_selected_categories(
    local: &BackupFile,
    incoming: &BackupFile,
    categories: &[BackupCategory],
    profile_conflict: ProfileNameConflictPolicy,
) -> BackupFile {
    let selected: BTreeSet<BackupCategory> = categories.iter().copied().collect();
    let mut aligned_incoming = incoming.clone();
    align_platform_with_backup(&mut aligned_incoming, local);

    let mut merged = local.clone();
    let mut remapped_profile_ids: HashMap<String, String> = HashMap::new();

    if selected.contains(&BackupCategory::Profiles) {
        match profile_conflict {
            ProfileNameConflictPolicy::Overwrite => {
                merged.profiles.profiles = aligned_incoming.profiles.profiles.clone();
                merged.profiles.active_id = aligned_incoming.profiles.active_id.clone();
                merged.profiles.next_id = aligned_incoming
                    .profiles
                    .next_id
                    .max(max_profile_numeric_id(&merged.profiles.profiles) + 1);
            }
            ProfileNameConflictPolicy::KeepCopy => {
                let mut existing_ids: HashSet<String> = merged
                    .profiles
                    .profiles
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let mut existing_names: HashSet<String> = merged
                    .profiles
                    .profiles
                    .iter()
                    .map(|p| p.name.clone())
                    .collect();
                let mut next_id = merged
                    .profiles
                    .next_id
                    .max(aligned_incoming.profiles.next_id)
                    .max(max_profile_numeric_id(&merged.profiles.profiles) + 1);
                let incoming_start = merged.profiles.profiles.len();

                for inc in &aligned_incoming.profiles.profiles {
                    // Skip exact semantic duplicate already present locally under the same name,
                    // while remapping inc.id -> existing.id so incoming profile-scoped visual
                    // rules still bind to the deduplicated local profile.
                    if let Some(existing) = merged
                        .profiles
                        .profiles
                        .iter()
                        .find(|loc| profile_semantically_equal(loc, inc))
                    {
                        if existing.id != inc.id {
                            remapped_profile_ids.insert(inc.id.clone(), existing.id.clone());
                        }
                        continue;
                    }
                    let mut entry = inc.clone();
                    let old_id = entry.id.clone();
                    if existing_names.contains(&entry.name) {
                        entry.name = unique_copy_profile_name(&entry.name, &mut existing_names);
                        entry.id = alloc_profile_id(&mut next_id, &mut existing_ids);
                    } else {
                        existing_names.insert(entry.name.clone());
                        if !existing_ids.insert(entry.id.clone()) {
                            entry.id = alloc_profile_id(&mut next_id, &mut existing_ids);
                        }
                    }
                    if entry.id != old_id {
                        remapped_profile_ids.insert(old_id, entry.id.clone());
                    }
                    merged.profiles.profiles.push(entry);
                }

                if !remapped_profile_ids.is_empty() {
                    for profile in &mut merged.profiles.profiles[incoming_start..] {
                        if let Some(ref mut composite) = profile.composite {
                            for member_id in &mut composite.member_ids {
                                if let Some(new_id) = remapped_profile_ids.get(member_id) {
                                    *member_id = new_id.clone();
                                }
                            }
                        }
                    }
                }

                merged.profiles.next_id =
                    next_id.max(max_profile_numeric_id(&merged.profiles.profiles) + 1);
                if merged.profiles.active_id.is_none() {
                    if let Some(ref inc_active) = aligned_incoming.profiles.active_id {
                        let mapped = remapped_profile_ids
                            .get(inc_active)
                            .cloned()
                            .unwrap_or_else(|| inc_active.clone());
                        if merged.profiles.profiles.iter().any(|p| p.id == mapped) {
                            merged.profiles.active_id = Some(mapped);
                        }
                    }
                }
            }
        }
    }

    if selected.contains(&BackupCategory::OverrideLibrary) {
        merged.profiles.override_library = aligned_incoming.profiles.override_library.clone();
    }

    if selected.contains(&BackupCategory::VisualRules) {
        let mut vr = aligned_incoming.profiles.visual_rules.clone();
        if !remapped_profile_ids.is_empty() {
            for rule in &mut vr.rules {
                if let VisualRuleScope::Profile { ref mut profile_id } = rule.scope {
                    if let Some(new_id) = remapped_profile_ids.get(profile_id) {
                        *profile_id = new_id.clone();
                    }
                }
            }
        }
        merged.profiles.visual_rules = vr;
    }

    if selected.contains(&BackupCategory::CustomNodes) {
        merged.profiles.custom_nodes = aligned_incoming.profiles.custom_nodes.clone();
        merged.profiles.custom_selected = aligned_incoming.profiles.custom_selected.clone();
        merged.profiles.custom_fixed = aligned_incoming.profiles.custom_fixed.clone();
    }

    if selected.contains(&BackupCategory::AppSettings) {
        merged.profiles.settings = aligned_incoming.profiles.settings.clone();
        merged.profiles.tun_wanted = aligned_incoming.profiles.tun_wanted;
        merged.profiles.excluded_packages = aligned_incoming.profiles.excluded_packages.clone();
        merged.profiles.included_packages = aligned_incoming.profiles.included_packages.clone();
        merged.profiles.app_mode = aligned_incoming.profiles.app_mode.clone();
        merged.profiles.chosen_mode = aligned_incoming.profiles.chosen_mode.clone();
        merged.shell = aligned_incoming.shell.clone();
    }

    // Ensure active_id stays valid unless it references the virtual custom-nodes profile.
    if let Some(ref active) = merged.profiles.active_id {
        let is_custom = active == crate::custom_nodes::CUSTOM_PROFILE_ID;
        if !is_custom && !merged.profiles.profiles.iter().any(|p| &p.id == active) {
            merged.profiles.active_id = merged.profiles.profiles.first().map(|p| p.id.clone());
        }
    }

    merged
}

/// Merges a conflicted local and remote backup according to per-category source
/// choices (categories omitted from `choices` default to [`CategorySource::Local`]).
pub fn merge_conflict_backups(
    local: &BackupFile,
    remote: &BackupFile,
    choices: &BTreeMap<BackupCategory, CategorySource>,
    profile_conflict: ProfileNameConflictPolicy,
) -> BackupFile {
    let remote_categories: Vec<BackupCategory> = BackupCategory::ALL
        .into_iter()
        .filter(|cat| choices.get(cat).copied() == Some(CategorySource::Remote))
        .collect();
    apply_selected_categories(local, remote, &remote_categories, profile_conflict)
}

/// What a backup holds, read without restoring anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupDetail {
    pub name: String,
    pub encrypted: bool,
    pub app_version: String,
    pub platform: String,
    pub device: String,
    /// `0` when the exporting version did not record it.
    pub created_ms: u64,
    pub size: u64,
    pub profiles: Vec<BackupProfileSummary>,
    #[serde(default)]
    pub override_count: usize,
    #[serde(default)]
    pub visual_rule_count: usize,
    #[serde(default)]
    pub custom_node_count: usize,
}

fn detail_of_file(name: &str, size: u64, encrypted: bool, file: BackupFile) -> BackupDetail {
    let active = file.profiles.active_id.as_deref();
    let override_count = file.profiles.override_library.items.len();
    let visual_rule_count = file.profiles.visual_rules.rules.len();
    let custom_node_count = file.profiles.custom_nodes.nodes.len();
    BackupDetail {
        name: name.to_string(),
        encrypted,
        app_version: file.app_version,
        platform: file.platform,
        device: file.device,
        created_ms: file.created_ms,
        size,
        profiles: file
            .profiles
            .profiles
            .iter()
            .map(|entry| BackupProfileSummary {
                name: entry.name.clone(),
                kind: entry.kind,
                active: active == Some(entry.id.as_str()),
            })
            .collect(),
        override_count,
        visual_rule_count,
        custom_node_count,
    }
}

/// Validate a backup text and summarise it; secrets such as subscription links
/// and age identities stay out of the summary. Encrypted v2 backups return
/// their outer non-sensitive metadata with an empty `profiles` list so no
/// passphrase is required to inspect them.
#[allow(dead_code)]
pub fn describe(name: &str, text: &str) -> Result<BackupDetail, String> {
    describe_with_passphrase(name, text, None)
}

/// Validate a backup text and summarise it, optionally decrypting an encrypted
/// v2 backup when a passphrase is supplied.
pub fn describe_with_passphrase(
    name: &str,
    text: &str,
    passphrase: Option<&str>,
) -> Result<BackupDetail, String> {
    let size = text.len() as u64;
    match parse_envelope(text)? {
        ParsedEnvelope::Plain(file) => Ok(detail_of_file(name, size, false, file)),
        ParsedEnvelope::Encrypted(envelope) => match passphrase.filter(|value| !value.is_empty()) {
            Some(secret) => {
                let file = decrypt_envelope(&envelope, secret)?;
                Ok(detail_of_file(name, size, true, file))
            }
            None => Ok(BackupDetail {
                name: name.to_string(),
                encrypted: true,
                app_version: envelope.app_version,
                platform: envelope.platform,
                device: envelope.device,
                created_ms: envelope.created_ms,
                size,
                profiles: Vec::new(),
                override_count: 0,
                visual_rule_count: 0,
                custom_node_count: 0,
            }),
        },
    }
}

/// Download one backup and summarise it without restoring it.
pub fn inspect(account: &WebDavAccount, name: &str) -> Result<BackupDetail, String> {
    inspect_with_passphrase(account, name, None)
}

/// Download one backup and summarise it, optionally decrypting an encrypted v2
/// backup when a passphrase is provided.
pub fn inspect_with_passphrase(
    account: &WebDavAccount,
    name: &str,
    passphrase: Option<&str>,
) -> Result<BackupDetail, String> {
    let text = download(account, name)?;
    describe_with_passphrase(name, &text, passphrase)
}

/// Collect `response` blocks from a `multistatus` answer, keeping only Billow
/// backup file names. `local_name` ignores the server's namespace prefixes.
pub fn parse_listing(body: &str) -> Vec<RemoteBackup> {
    parse_listing_with_prefix(body, NAME_PREFIX)
        .into_iter()
        .map(|entry| {
            let (device, encrypted) = parse_remote_name(&entry.name);
            RemoteBackup {
                device,
                name: entry.name,
                modified: entry.modified,
                size: entry.size,
                encrypted,
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WebDavEntry {
    pub name: String,
    pub modified: Option<String>,
    pub size: Option<u64>,
}

pub(crate) fn parse_listing_with_prefix(body: &str, prefix: &str) -> Vec<WebDavEntry> {
    struct Block {
        collection: bool,
        href: String,
        modified: Option<String>,
        size: Option<u64>,
    }
    let mut reader = Reader::from_str(body);
    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<Block> = None;
    let mut capture: Option<&'static str> = None;
    let mut text = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(event) | Event::Empty(event)) if event.local_name().as_ref() == "collection" => {
                if let Some(block) = current.as_mut() { block.collection = true; }
            }
            Ok(Event::Start(event)) => match event.local_name().as_ref() {
                "response" => current = Some(Block { collection: false, href: String::new(), modified: None, size: None }),
                "href" => {
                    capture = Some("href");
                    text.clear();
                }
                "getlastmodified" => {
                    capture = Some("modified");
                    text.clear();
                }
                "getcontentlength" => {
                    capture = Some("size");
                    text.clear();
                }
                _ => {}
            },
            Ok(Event::Text(event)) => {
                if capture.is_some() {
                    text.push_str(event.as_ref());
                }
            }
            Ok(Event::End(event)) => match event.local_name().as_ref() {
                "href" | "getlastmodified" | "getcontentlength" => {
                    if let (Some(field), Some(block)) = (capture.take(), current.as_mut()) {
                        let value = quick_xml::escape::unescape(&text)
                            .map(|text| text.into_owned())
                            .unwrap_or_else(|_| text.clone());
                        match field {
                            "href" => block.href = value,
                            "modified" => block.modified = Some(value.trim().to_string()),
                            _ => block.size = value.trim().parse().ok(),
                        }
                    }
                    text.clear();
                }
                "response" => {
                    if let Some(block) = current.take()
                        && !block.collection
                        && let Some(name) = file_name_with_prefix(&block.href, prefix)
                    {
                        blocks.push(Block { href: name, ..block });
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }
    blocks
        .into_iter()
        .map(|block| WebDavEntry {
            name: block.href,
            modified: block.modified,
            size: block.size,
        })
        .collect()
}

/// Keep the last path segment of an `href` and undo percent-encoding.
fn file_name_with_prefix(href: &str, prefix: &str) -> Option<String> {
    let path = href.split(['?', '#']).next().unwrap_or(href);
    let segment = path.rsplit('/').next()?;
    let name = percent_decode(segment);
    let name = name.trim();
    if !name.starts_with(prefix) || !name.ends_with(".json") || name.len() <= prefix.len() {
        return None;
    }
    Some(name.to_string())
}

const SYNC_NAME_PREFIX: &str = "billow-sync-";

fn sync_file_url(account: &WebDavAccount, name: &str) -> Result<String, String> {
    let directory = account.directory()?;
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.starts_with(SYNC_NAME_PREFIX)
        || !name.ends_with(".json")
    {
        return Err(i18n::tr(Key::WebdavUnknownBackup).to_string());
    }
    let mut url = url::Url::parse(&directory)
        .map_err(|_| i18n::tr(Key::WebdavInvalidServer).to_string())?;
    url.path_segments_mut()
        .map_err(|_| i18n::tr(Key::WebdavInvalidServer).to_string())?
        .pop_if_empty()
        .push(name);
    Ok(url.into())
}

pub(crate) fn webdav_put_sync_file(
    account: &WebDavAccount,
    name: &str,
    text: &str,
) -> Result<(), String> {
    let directory = account.directory()?;
    let url = sync_file_url(account, name)?;
    let agent = agent();
    ensure_directory(&agent, &directory, account)?;
    request(&agent, "PUT", &url, account)
        .set("Content-Type", "application/json; charset=utf-8")
        .send_string(text)
        .map_err(transport)?;
    Ok(())
}

pub(crate) fn webdav_get_sync_file(
    account: &WebDavAccount,
    name: &str,
) -> Result<Option<String>, String> {
    let url = sync_file_url(account, name)?;
    let agent = agent();
    match request(&agent, "GET", &url, account).call() {
        Ok(response) => {
            let mut text = String::new();
            response
                .into_reader()
                .take(MAX_BODY)
                .read_to_string(&mut text)
                .map_err(|_| i18n::tr(Key::WebdavRequestFailed))?;
            Ok(Some(text))
        }
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(error) => Err(transport(error)),
    }
}

pub(crate) fn webdav_delete_sync_file(
    account: &WebDavAccount,
    name: &str,
) -> Result<(), String> {
    let url = sync_file_url(account, name)?;
    let agent = agent();
    match request(&agent, "DELETE", &url, account).call() {
        Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
        Err(error) => Err(transport(error)),
    }
}

pub(crate) fn webdav_list_sync_files(account: &WebDavAccount) -> Result<Vec<WebDavEntry>, String> {
    let directory = account.directory()?;
    let agent = agent();
    ensure_directory(&agent, &directory, account)?;
    let response = request(&agent, "PROPFIND", &directory, account)
        .set("Depth", "1")
        .set("Content-Type", "application/xml; charset=utf-8")
        .send_string(PROPFIND_BODY)
        .map_err(transport)?;
    let mut body = String::new();
    response
        .into_reader()
        .take(MAX_BODY)
        .read_to_string(&mut body)
        .map_err(|_| i18n::tr(Key::WebdavRequestFailed))?;
    Ok(parse_listing_with_prefix(&body, SYNC_NAME_PREFIX))
}

fn parse_remote_name(name: &str) -> (String, bool) {
    let Some(tail) = name
        .strip_prefix(NAME_PREFIX)
        .and_then(|tail| tail.strip_suffix(".json"))
    else {
        return (String::new(), false);
    };
    // `<device>-YYYYMMDD-HHMMSS` or `enc-<device>-YYYYMMDD-HHMMSS`:
    // the stamp is always the last 15 ASCII bytes.
    if tail.len() <= 15 {
        return (String::new(), false);
    }
    let cut = tail.len() - 15;
    if !tail.is_char_boundary(cut) {
        return (String::new(), false);
    }
    let prefix = tail[..cut].trim_end_matches('-');
    if let Some(device) = prefix.strip_prefix("enc-") {
        (device.to_string(), true)
    } else {
        (prefix.to_string(), false)
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ─────────────────────────── Tests ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn sample_profile_backup() -> ProfileBackup {
        let file = r#"{
          "next_id": 3,
          "active_id": "p1",
          "profiles": [
            {
              "id": "p1",
              "name": "机场 A",
              "kind": "subscription",
              "source": "https://example.com/sub",
              "user_agent": "clash.meta",
              "content": "mixed-port: 7890\nproxies: []\n",
              "override_text": "rules:\n  - MATCH,DIRECT\n",
              "applied_override": "",
              "selected": {"G": "香港 01"},
              "interval_hours": 12,
              "age_key": "AGE-SECRET-KEY-1EXAMPLE"
            }
          ],
          "settings": {"mixed_port": 7890, "test_url": "https://example.com"},
          "tun_wanted": true,
          "excluded_packages": ["com.example.app"],
          "included_packages": [],
          "app_mode": "exclude",
          "chosen_mode": "rule"
        }"#;
        serde_json::from_str(file).unwrap()
    }

    fn sample_shell() -> ShellState {
        ShellState {
            theme: "dark".to_string(),
            close_to_tray: false,
            silent_start: true,
            release_ui_on_close: true,
            language: "en".to_string(),
            auto_exit_ip: true,
            hotkeys: [("proxy".to_string(), "Ctrl+Alt+P".to_string())].into_iter().collect(),
            traffic_history: true,
            ..ShellState::default()
        }
    }

    fn sample_file() -> BackupFile {
        compose(
            sample_profile_backup(),
            &sample_shell(),
            "0.1.33",
            "desktop",
            "test-pc",
            1_700_000_000_000,
        )
    }

    #[test]
    fn an_older_backup_loads_with_the_new_preferences_off_and_new_ones_round_trip() {
        // `sample_profile_backup` and `sample_shell` predate R1–R7: every new
        // field must take its default without failing the restore.
        let old = sample_file();
        let entry = &old.profiles.profiles[0];
        assert!(!entry.auto_test && !entry.auto_hide_timeouts);
        assert_eq!(entry.hide_threshold, crate::profile::DEFAULT_HIDE_THRESHOLD);
        assert!(entry.timeout_streaks.is_empty());
        assert!(!old.profiles.settings.node_probe && !old.profiles.settings.kill_switch);
        assert!(!old.shell.exit_ip_details && !old.shell.insecure_node_marks);
        assert!(!old.shell.traffic_insights && !old.shell.home_today_usage);
        let text = to_text(&old).unwrap();
        assert_eq!(parse(&text).unwrap(), old, "an old file is read back unchanged");

        let mut profiles = sample_profile_backup();
        profiles.profiles[0].auto_test = true;
        profiles.profiles[0].auto_hide_timeouts = true;
        profiles.profiles[0].hide_threshold = 5;
        profiles.profiles[0].timeout_streaks.insert("香港 01".into(), 2);
        let shell = ShellState {
            exit_ip_details: true,
            insecure_node_marks: true,
            traffic_insights: true,
            home_today_usage: true,
            ..sample_shell()
        };
        let file = compose(profiles, &shell, "0.1.75", "desktop", "test-pc", 1_700_000_000_000);
        let text = to_text(&file).unwrap();
        // Device-local switches and insight rows never enter a backup.
        assert!(!text.contains("node_probe") && !text.contains("kill_switch"), "{text}");
        assert!(!text.contains("traffic-insights"), "{text}");
        assert!(!text.contains("traffic-links") && !text.contains("\"days\""), "{text}");
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed, file);
        assert_eq!(parsed.profiles.profiles[0].hide_threshold, 5);
        assert!(parsed.shell.exit_ip_details && parsed.shell.traffic_insights);
    }

    #[test]
    fn a_backup_round_trips_and_leaves_sensitive_or_runtime_data_out() {
        let text = to_text(&sample_file()).unwrap();
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed, sample_file());
        assert_eq!(parsed.profiles.profiles[0].source, "https://example.com/sub");
        assert!(parsed.profiles.profiles[0].content.contains("mixed-port"));
        assert_eq!(parsed.profiles.profiles[0].age_key, "AGE-SECRET-KEY-1EXAMPLE");
        assert_eq!(parsed.profiles.settings.mixed_port, Some(7890));
        assert_eq!(parsed.shell.theme, "dark");
        assert!(!parsed.shell.close_to_tray);
        // Every behaviour switch travels with the file (R38, R40, R43, R44).
        assert!(parsed.shell.release_ui_on_close);
        assert!(parsed.shell.auto_exit_ip);
        assert!(parsed.shell.traffic_history, "the recording switch is an app setting (R43)");
        // Global shortcuts travel too, so a cleared restore brings them back
        // (R39); only a cross-platform restore keeps this machine's.
        assert_eq!(parsed.shell.hotkeys.get("proxy").map(String::as_str), Some("Ctrl+Alt+P"));
        // WebDAV credentials, window size, traffic history rows and the current
        // page are not part of a backup.
        let mut state = sample_shell();
        state.webdav_url = "https://dav.example.com/billow/".to_string();
        state.webdav_password = "dav-secret".to_string();
        let with_dav = compose(
            sample_profile_backup(),
            &state,
            "0.1.33",
            "desktop",
            "test-pc",
            1_700_000_000_000,
        );
        let text = to_text(&with_dav).unwrap();
        for absent in [
            "dav-secret",
            "dav.example.com",
            "\"width\"",
            "\"height\"",
            "\"last_entry\"",
            "traffic-history",
            "traffic-links",
            "\"entries\"",
        ] {
            assert!(!text.contains(absent), "{absent} must not be in a backup:\n{text}");
        }
        assert_eq!(with_dav.shell, ShellBackup::of(&sample_shell()));
    }

    #[test]
    fn newer_damaged_and_unrecognised_files_are_rejected_with_a_reason() {
        let text = to_text(&sample_file()).unwrap();

        let unknown = parse("not json at all").unwrap_err();
        assert!(unknown.contains("无法识别"), "{unknown}");
        let wrong_format = parse(r#"{"format":"something-else","version":1}"#).unwrap_err();
        assert!(wrong_format.contains("无法识别"), "{wrong_format}");
        let array = parse("[1,2,3]").unwrap_err();
        assert!(array.contains("无法识别"), "{array}");

        let newer = text.replace("\"version\": 1", "\"version\": 3");
        let reason = parse(&newer).unwrap_err();
        assert!(reason.contains("更新的版本"), "{reason}");

        // Plaintext v1 content marked as version 2 lacks the encrypted v2 envelope fields.
        let malformed_v2 = text.replace("\"version\": 1", "\"version\": 2");
        let reason = parse(&malformed_v2).unwrap_err();
        assert!(reason.contains("损坏"), "{reason}");

        let newer_app = text.replace("\"app_version\": \"0.1.33\"", "\"app_version\": \"0.2.0\"");
        let accepted = parse(&newer_app).unwrap();
        assert_eq!(accepted.app_version, "0.2.0");

        let same_app = text.replace("\"app_version\": \"0.1.33\"", "\"app_version\": \"0.1.33-beta.1\"");
        assert!(parse(&same_app).is_ok(), "a pre-release of this version is not newer");

        // A missing block or a wrong type is a damaged file, never a partial restore.
        let no_profiles = r#"{"format":"billow-backup","version":1,"app_version":"0.1.33","platform":"desktop","shell":{}}"#;
        let reason = parse(no_profiles).unwrap_err();
        assert!(reason.contains("损坏"), "{reason}");
        let broken_entry = text.replace("\"kind\": \"subscription\"", "\"kind\": \"mystery\"");
        let reason = parse(&broken_entry).unwrap_err();
        assert!(reason.contains("损坏"), "{reason}");
        let broken_content = text.replace(
            "\"content\": \"mixed-port: 7890\\nproxies: []\\n\",",
            "\"content\": 42,",
        );
        assert_ne!(broken_content, text, "the sample keeps content in the test");
        let reason = parse(&broken_content).unwrap_err();
        assert!(reason.contains("损坏"), "{reason}");
    }

    #[test]
    fn restoring_another_platform_keeps_this_machines_platform_settings() {
        let mut file = sample_file();
        file.platform = "android".to_string();
        file.shell.show_tray_speed = true;
        let mut local = sample_profile_backup();
        local.settings.tun.mtu = 1420;
        local.settings.tun.device = "BillowTest".to_string();
        local.settings.system_proxy.mode = "pac".to_string();
        local.excluded_packages = vec!["com.local.app".to_string()];
        local.included_packages = vec!["com.local.only".to_string()];
        local.app_mode = "include".to_string();
        local.tun_wanted = false;
        let local_shell = ShellState {
            close_to_tray: true,
            silent_start: false,
            release_ui_on_close: false,
            show_tray_speed: false,
            auto_exit_ip: false,
            hotkeys: [("tun".to_string(), "Ctrl+Alt+T".to_string())].into_iter().collect(),
            ..sample_shell()
        };

        assert!(merge_platform(&mut file, "desktop", &local, &local_shell));
        assert_eq!(file.profiles.settings.tun, local.settings.tun);
        assert_eq!(file.profiles.settings.system_proxy, local.settings.system_proxy);
        assert!(!file.profiles.tun_wanted);
        assert_eq!(file.profiles.excluded_packages, ["com.local.app"]);
        assert_eq!(file.profiles.included_packages, ["com.local.only"]);
        assert_eq!(file.profiles.app_mode, "include");
        assert!(file.shell.close_to_tray);
        assert!(!file.shell.silent_start);
        // Lightweight mode is a desktop window behaviour and stays this machine's.
        assert!(!file.shell.release_ui_on_close);
        // Menu bar speed display is desktop-only and stays this machine's.
        assert!(!file.shell.show_tray_speed);
        // Auto-query is a plain preference, so the backup keeps its value.
        assert!(file.shell.auto_exit_ip);
        // Shortcuts are this machine's, so the file's binding is replaced (R39).
        assert_eq!(file.shell.hotkeys, local_shell.hotkeys);
        assert!(file.shell.hotkeys.get("proxy").is_none());
        // The recording switch is a plain app setting, so it still travels (R43).
        assert!(file.shell.traffic_history);
        // Configuration and 覆写 still come from the backup.
        assert_eq!(file.profiles.profiles[0].name, "机场 A");
        assert_eq!(file.platform, "desktop");

        // The same platform restores everything as written.
        let mut same = sample_file();
        let before = same.clone();
        assert!(!merge_platform(&mut same, "desktop", &local, &local_shell));
        assert_eq!(same, before);
    }

    #[test]
    fn file_names_carry_the_stamp_and_the_device() {
        let now = 1_700_000_000_000; // 2023-11-14T22:13:20Z
        assert_eq!(local_file_name(now), "billow-backup-20231114-221320.json");
        assert_eq!(remote_file_name("My PC", now), "billow-backup-my-pc-20231114-221320.json");
        assert_eq!(remote_file_name("  ", now), "billow-backup-billow-20231114-221320.json");
        assert_eq!(sanitize_device("DESKTOP-告示牌"), "desktop");
        assert_eq!(sanitize_device("a_b.c"), "a_b.c");
    }

    #[test]
    fn a_listing_keeps_backup_files_and_ignores_everything_else() {
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/dav/billow/</d:href><d:propstat><d:prop><d:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</d:getlastmodified></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-my%20pc-20231114-221320.json</d:href>
    <d:propstat><d:prop><d:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</d:getlastmodified>
    <d:getcontentlength>2048</d:getcontentlength></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/notes.txt</d:href><d:propstat><d:prop/></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-%E8%AE%BE%E5%A4%87-20230101-000000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>10</d:getcontentlength></d:prop></d:propstat></d:response>
</d:multistatus>"#;
        let mut items = parse_listing(body);
        // Newest first, even when a device name is not ASCII.
        items.sort_by(|a, b| stamp_of(&b.name).cmp(stamp_of(&a.name)));
        assert_eq!(items.len(), 2, "{items:?}");
        assert_eq!(items[0].name, "billow-backup-my pc-20231114-221320.json");
        assert_eq!(items[0].device, "my pc");
        assert_eq!(items[0].size, Some(2048));
        assert_eq!(items[0].modified.as_deref(), Some("Tue, 14 Nov 2023 22:13:20 GMT"));
        assert_eq!(items[1].name, "billow-backup-设备-20230101-000000.json");
        assert_eq!(items[1].device, "设备");
        assert_eq!(items[1].size, Some(10));
    }

    // ── Local mock WebDAV server: MKCOL, PUT, PROPFIND and GET ──

    #[derive(Default)]
    struct DavState {
        folder: bool,
        files: BTreeMap<String, Vec<u8>>,
        require: Option<String>,
        requests: Vec<String>,
    }

    struct MockDav {
        url: String,
        state: Arc<Mutex<DavState>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockDav {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let state = Arc::new(Mutex::new(DavState::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_state = Arc::clone(&state);
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // Windows accepts inherit the listener's non-blocking mode; a
                            // non-blocking read here closes the socket before the client
                            // finishes sending and surfaces as a sporadic reset.
                            let _ = stream.set_nonblocking(false);
                            serve(stream, &thread_state);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self { url, state, stop, handle: Some(handle) }
        }

        fn methods(&self) -> Vec<String> {
            self.state.lock().unwrap().requests.clone()
        }
    }

    impl Drop for MockDav {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve(mut stream: TcpStream, state: &Arc<Mutex<DavState>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut raw = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    raw.extend_from_slice(&buffer[..count]);
                    if let Some(head) = header_end(&raw) {
                        let head_len = head;
                        let header = String::from_utf8_lossy(&raw[..head_len]).to_string();
                        let length = header
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                if name.eq_ignore_ascii_case("content-length") {
                                    value.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if raw.len() >= head_len + 4 + length {
                            respond(&mut stream, &header, &raw[head_len + 4..], state);
                            return;
                        }
                    }
                }
                Err(_) => return,
            }
        }
    }

    fn header_end(raw: &[u8]) -> Option<usize> {
        raw.windows(4).position(|window| window == b"\r\n\r\n")
    }

    fn respond(stream: &mut TcpStream, header: &str, body: &[u8], state: &Arc<Mutex<DavState>>) {
        let mut lines = header.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or_default().to_ascii_uppercase();
        let path = parts.next().unwrap_or_default().to_string();
        let authorization = lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("authorization") {
                Some(value.trim().to_string())
            } else {
                None
            }
        });
        let mut state = state.lock().unwrap();
        state.requests.push(format!("{method} {path}"));
        if let Some(required) = state.require.clone()
            && authorization.as_deref() != Some(required.as_str())
        {
            let _ = write!(
                stream,
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"billow\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        let name = path.rsplit('/').next().unwrap_or_default().to_string();
        let (status, reason, payload, content_type) = match method.as_str() {
            "MKCOL" => {
                if state.folder {
                    ("405", "Method Not Allowed", Vec::new(), "text/plain")
                } else {
                    state.folder = true;
                    ("201", "Created", Vec::new(), "text/plain")
                }
            }
            "PUT" => {
                if !state.folder {
                    ("409", "Conflict", Vec::new(), "text/plain")
                } else {
                    state.files.insert(name, body.to_vec());
                    ("201", "Created", Vec::new(), "text/plain")
                }
            }
            "DELETE" => match state.files.remove(&name) {
                Some(_) => ("204", "No Content", Vec::new(), "text/plain"),
                None => ("404", "Not Found", Vec::new(), "text/plain"),
            },
            "GET" => match state.files.get(&name) {
                Some(content) => ("200", "OK", content.clone(), "application/json"),
                None => ("404", "Not Found", Vec::new(), "text/plain"),
            },
            "PROPFIND" => {
                if !state.folder {
                    ("404", "Not Found", Vec::new(), "text/plain")
                } else {
                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\">",
                    );
                    xml.push_str("<d:response><d:href>/billow/</d:href><d:propstat><d:prop><d:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</d:getlastmodified></d:prop></d:propstat></d:response>");
                    for (file, content) in &state.files {
                        xml.push_str(&format!(
                            "<d:response><d:href>/billow/{file}</d:href><d:propstat><d:prop><d:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</d:getlastmodified><d:getcontentlength>{}</d:getcontentlength></d:prop></d:propstat></d:response>",
                            content.len()
                        ));
                    }
                    xml.push_str("</d:multistatus>");
                    ("207", "Multi-Status", xml.into_bytes(), "application/xml")
                }
            }
            _ => ("405", "Method Not Allowed", Vec::new(), "text/plain"),
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&payload);
        let _ = stream.flush();
    }

    fn account(server: &MockDav, password: &str) -> WebDavAccount {
        WebDavAccount {
            url: server.url.clone(),
            username: "me".to_string(),
            password: password.to_string(),
        }
    }

    fn expected_auth() -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("me:pw")
        )
    }

    #[test]
    fn webdav_tests_uploads_lists_and_downloads_through_a_real_http_exchange() {
        let server = MockDav::start();
        let account = account(&server, "pw");

        test_connection(&account).unwrap();
        let methods = server.methods();
        assert!(methods.iter().any(|entry| entry.starts_with("MKCOL")), "{methods:?}");
        assert!(methods.iter().any(|entry| entry.starts_with("PROPFIND")), "{methods:?}");

        let text = to_text(&sample_file()).unwrap();
        let name = upload(&account, &text, 1_700_000_000_000).unwrap();
        assert!(name.starts_with("billow-backup-") && name.ends_with("-20231114-221320.json"), "{name}");
        assert!(server.methods().iter().any(|entry| entry.starts_with("PUT")), "{:?}", server.methods());

        let items = list(&account).unwrap();
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].name, name);
        assert_eq!(items[0].size, Some(text.len() as u64));
        assert!(items[0].modified.is_some());

        let downloaded = download(&account, &name).unwrap();
        assert_eq!(downloaded, text);
        assert_eq!(parse(&downloaded).unwrap(), sample_file());
        assert!(server.methods().iter().any(|entry| entry.starts_with("GET")), "{:?}", server.methods());
    }

    #[test]
    fn webdav_inspects_and_deletes_a_cloud_backup_without_leaking_secrets() {
        let server = MockDav::start();
        let account = account(&server, "pw");
        test_connection(&account).unwrap();
        let text = to_text(&sample_file()).unwrap();
        let name = upload(&account, &text, 1_700_000_000_000).unwrap();

        let detail = inspect(&account, &name).unwrap();
        assert_eq!(detail.name, name);
        assert!(!detail.encrypted);
        assert_eq!(detail.app_version, "0.1.33");
        assert_eq!(detail.platform, "desktop");
        assert_eq!(detail.device, "test-pc");
        assert_eq!(detail.created_ms, 1_700_000_000_000);
        assert_eq!(detail.size, text.len() as u64);
        assert_eq!(
            detail.profiles,
            [BackupProfileSummary { name: "机场 A".to_string(), kind: ProfileKind::Subscription, active: true }]
        );
        let json = serde_json::to_string(&detail).unwrap();
        for absent in ["example.com/sub", "AGE-SECRET-KEY", "mixed-port"] {
            assert!(!json.contains(absent), "{absent} must not be in a detail: {json}");
        }

        delete(&account, &name).unwrap();
        assert!(server.methods().iter().any(|entry| entry.starts_with("DELETE")), "{:?}", server.methods());
        assert!(list(&account).unwrap().is_empty());
        // Deleting again is not an error: the file is gone either way.
        delete(&account, &name).unwrap();
        // Only Billow backups inside the folder can be deleted.
        let requests = server.methods().len();
        for name in ["../secrets.json", "notes.txt", "billow-backup-a/b.json", ""] {
            assert!(delete(&account, name).unwrap_err().contains("云端没有"), "{name}");
        }
        assert_eq!(server.methods().len(), requests, "a refused name sends no request");
    }

    #[test]
    fn listing_skips_collections_and_file_requests_encode_one_path_segment() {
        let xml = r#"<d:multistatus xmlns:d="DAV:">
          <d:response><d:href>/billow/billow-backup-a.json/</d:href></d:response>
          <d:response><d:href>/billow/billow-backup-b.json</d:href>
          <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
          <d:response><d:href>/billow/billow-backup-%23%252F.json</d:href></d:response>
        </d:multistatus>"#;
        let files = parse_listing(xml);
        assert_eq!(files.len(), 1);
        let account = WebDavAccount { url: "https://example.org".into(), ..Default::default() };
        assert_eq!(backup_url(&account, &files[0].name).unwrap(), "https://example.org/billow/billow-backup-%23%252F.json");
    }

    #[test]
    fn deleting_every_cloud_backup_leaves_other_files_alone() {
        let server = MockDav::start();
        let account = account(&server, "pw");
        test_connection(&account).unwrap();
        upload(&account, "{}", 1_700_000_000_000).unwrap();
        upload(&account, "{}", 1_700_000_100_000).unwrap();
        server.state.lock().unwrap().files.insert("notes.txt".to_string(), b"keep".to_vec());

        assert_eq!(delete_all(&account).unwrap(), 2);
        assert!(list(&account).unwrap().is_empty());
        let files = server.state.lock().unwrap().files.keys().cloned().collect::<Vec<_>>();
        assert_eq!(files, ["notes.txt"]);
        assert_eq!(delete_all(&account).unwrap(), 0);

        server.state.lock().unwrap().require = Some(expected_auth());
        assert!(delete_all(&WebDavAccount { password: "nope".to_string(), ..account }).unwrap_err().contains("401"));
    }

    #[test]
    fn a_wrong_password_reports_the_authentication_failure_with_its_status_code() {
        let server = MockDav::start();
        server.state.lock().unwrap().require = Some(expected_auth());
        let wrong = account(&server, "nope");
        let error = test_connection(&wrong).unwrap_err();
        assert!(error.contains("认证失败"), "{error}");
        assert!(error.contains("401"), "{error}");
        // The same reason reaches the upload and list paths.
        assert!(upload(&wrong, "{}", 0).unwrap_err().contains("401"));
        assert!(list(&wrong).unwrap_err().contains("401"));
        assert!(!server.methods().is_empty());

        let right = account(&server, "pw");
        test_connection(&right).unwrap();
    }

    #[test]
    fn a_missing_or_unusable_address_is_named_before_any_request() {
        let empty = WebDavAccount::default();
        assert!(test_connection(&empty).unwrap_err().contains("服务器地址"));
        let bad = WebDavAccount { url: "dav.example.com".to_string(), ..WebDavAccount::default() };
        assert!(test_connection(&bad).unwrap_err().contains("http://"));
        assert_eq!(
            WebDavAccount { url: "https://dav.example.com/remote.php/dav/files/me/".to_string(), ..WebDavAccount::default() }
                .directory()
                .unwrap(),
            "https://dav.example.com/remote.php/dav/files/me/billow/"
        );
        assert_eq!(
            WebDavAccount { url: "https://dav.example.com/billow".to_string(), ..WebDavAccount::default() }
                .directory()
                .unwrap(),
            "https://dav.example.com/billow/"
        );

        // A name outside the backup namespace is never fetched.
        let server = MockDav::start();
        let account = account(&server, "pw");
        assert!(download(&account, "../secrets.json").unwrap_err().contains("云端没有"));
        assert!(download(&account, "billow-backup-missing-20231114-221320.json")
            .unwrap_err()
            .contains("云端没有"));
    }

    #[test]
    fn an_unreachable_server_is_reported_not_silently_ignored() {
        // Bind and drop to get a port nothing listens on.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let account = WebDavAccount {
            url: format!("http://127.0.0.1:{port}"),
            username: "me".to_string(),
            password: "pw".to_string(),
        };
        let error = test_connection(&account).unwrap_err();
        assert!(error.contains("连不上"), "{error}");
    }

    #[test]
    fn only_this_machines_settings_survive_a_cross_platform_parse() {
        // The merge runs after validation, so the file still parses as written.
        let mut file = parse(&to_text(&sample_file()).unwrap()).unwrap();
        assert!(merge_platform(&mut file, "android", &sample_profile_backup(), &sample_shell()));
        let text = to_text(&file).unwrap();
        assert_eq!(parse(&text).unwrap().platform, "android");
    }

    #[test]
    fn a_backup_writes_next_to_the_exports_and_reports_its_path() {
        let directory = std::env::temp_dir().join(format!(
            "billow-backup-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = sample_file();
        let path = export(&directory, &file, 1_700_000_000_000).unwrap();
        assert!(path.ends_with("billow-backup-20231114-221320.json"), "{}", path.display());
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text, to_text(&file).unwrap());
        assert_eq!(parse(&text).unwrap().profiles.profiles.len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    fn decode_armored_bytes(armored: &str) -> Vec<u8> {
        let mut reader = age::armor::ArmoredReader::new(armored.as_bytes());
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn rearmor_bytes(bytes: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut writer = age::armor::ArmoredWriter::wrap_output(
                &mut out,
                age::armor::Format::AsciiArmor,
            )
            .unwrap();
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap();
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn encrypted_backup_exports_v2_envelope_with_capped_work_factor_and_round_trips() {
        let file = sample_file();
        let passphrase = "correct horse battery staple";
        let encrypted_text = to_encrypted_text(&file, passphrase).unwrap();

        assert!(is_encrypted(&encrypted_text).unwrap());
        assert!(!is_encrypted(&to_text(&file).unwrap()).unwrap());

        let envelope: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        assert_eq!(envelope.format, FORMAT);
        assert_eq!(envelope.version, ENCRYPTED_VERSION);
        assert!(envelope.encrypted);
        assert_eq!(envelope.cipher, CIPHER);
        assert_eq!(envelope.app_version, "0.1.33");
        assert_eq!(envelope.platform, "desktop");
        assert_eq!(envelope.device, "test-pc");
        assert_eq!(envelope.created_ms, 1_700_000_000_000);
        assert!(envelope.payload.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));

        // Ciphertext JSON must not expose subscription links, config YAML, age keys,
        // profile names, or hotkeys in plaintext.
        for secret in [
            "example.com/sub",
            "AGE-SECRET-KEY",
            "mixed-port",
            "机场 A",
            "香港 01",
            "Ctrl+Alt+P",
            "MATCH,DIRECT",
        ] {
            assert!(
                !encrypted_text.contains(secret),
                "{secret} must not appear in plaintext inside encrypted backup"
            );
        }

        // Verify the age scrypt header explicitly uses the capped work_factor=15 (~32 MiB).
        let raw_age = decode_armored_bytes(&envelope.payload);
        let header_end = raw_age
            .windows(4)
            .position(|window| window == b"\n---")
            .expect("age header MAC separator");
        let header_text = String::from_utf8_lossy(&raw_age[..header_end]);
        let scrypt_line = header_text
            .lines()
            .find(|line| line.starts_with("-> scrypt "))
            .expect("scrypt stanza");
        assert!(
            scrypt_line.ends_with(&format!(" {SCRYPT_WORK_FACTOR}")),
            "expected work factor {SCRYPT_WORK_FACTOR}, got: {scrypt_line}"
        );

        // Correct passphrase restores the exact BackupFile.
        let restored = parse_with_passphrase(&encrypted_text, Some(passphrase)).unwrap();
        assert_eq!(restored, file);

        // Local file export with passphrase writes an encrypted v2 file atomically.
        let directory = std::env::temp_dir().join(format!(
            "billow-backup-encrypted-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = export_with_passphrase(&directory, &file, 1_700_000_000_000, Some(passphrase))
            .unwrap();
        let disk_text = fs::read_to_string(&path).unwrap();
        assert!(is_encrypted(&disk_text).unwrap());
        assert_eq!(parse_with_passphrase(&disk_text, Some(passphrase)).unwrap(), file);
        let _ = fs::remove_dir_all(&directory);

        // Empty passphrase is rejected by to_encrypted_text, while optional None/Some("") stays v1.
        assert!(to_encrypted_text(&file, "").is_err());
        assert!(!is_encrypted(&to_text_with_passphrase(&file, None).unwrap()).unwrap());
        assert!(!is_encrypted(&to_text_with_passphrase(&file, Some("")).unwrap()).unwrap());
    }

    #[test]
    fn encrypted_backup_distinguishes_missing_passphrase_wrong_passphrase_and_tampering() {
        let file = sample_file();
        let passphrase = "right-passphrase-123";
        let encrypted_text = to_encrypted_text(&file, passphrase).unwrap();

        // Missing or empty passphrase requests a passphrase rather than claiming corruption.
        let missing = parse(&encrypted_text).unwrap_err();
        assert!(missing.contains("口令"), "{missing}");
        assert!(!missing.contains("损坏"), "{missing}");
        assert!(!missing.contains("不正确"), "{missing}");
        assert_eq!(parse_with_passphrase(&encrypted_text, Some("")).unwrap_err(), missing);

        // Wrong passphrase is reported distinctly from file corruption.
        let wrong = parse_with_passphrase(&encrypted_text, Some("wrong-passphrase")).unwrap_err();
        assert!(wrong.contains("口令不正确"), "{wrong}");
        assert!(!wrong.contains("损坏"), "{wrong}");

        // Tampering with the encrypted ciphertext body is reported as damaged, not wrong passphrase.
        let mut envelope: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        let mut tampered_body = decode_armored_bytes(&envelope.payload);
        let last = tampered_body.len() - 1;
        tampered_body[last] ^= 0xFF;
        envelope.payload = rearmor_bytes(&tampered_body);
        let tampered_body_text = serde_json::to_string_pretty(&envelope).unwrap();
        let err = parse_with_passphrase(&tampered_body_text, Some(passphrase)).unwrap_err();
        assert!(err.contains("损坏"), "tampered body must report damaged: {err}");
        assert!(!err.contains("口令不正确"), "{err}");

        // Tampering with the header MAC is reported as damaged, not wrong passphrase.
        let mut envelope: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        let mut tampered_mac = decode_armored_bytes(&envelope.payload);
        let mac_pos = tampered_mac
            .windows(5)
            .position(|window| window == b"\n--- ")
            .unwrap()
            + 6;
        tampered_mac[mac_pos] = if tampered_mac[mac_pos] == b'A' { b'B' } else { b'A' };
        envelope.payload = rearmor_bytes(&tampered_mac);
        let tampered_mac_text = serde_json::to_string_pretty(&envelope).unwrap();
        let err = parse_with_passphrase(&tampered_mac_text, Some(passphrase)).unwrap_err();
        assert!(err.contains("损坏"), "tampered MAC must report damaged: {err}");
        assert!(!err.contains("口令不正确"), "{err}");

        // Truncated payload is rejected as damaged.
        let mut envelope: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        let mut truncated = decode_armored_bytes(&envelope.payload);
        truncated.truncate(truncated.len() - 10);
        envelope.payload = rearmor_bytes(&truncated);
        let truncated_text = serde_json::to_string_pretty(&envelope).unwrap();
        let err = parse_with_passphrase(&truncated_text, Some(passphrase)).unwrap_err();
        assert!(err.contains("损坏"), "truncated payload must report damaged: {err}");

        // Excessive scrypt work factor (>18) is rejected immediately as damaged without hanging.
        let mut envelope: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        let raw_age = decode_armored_bytes(&envelope.payload);
        let needle = format!(" {SCRYPT_WORK_FACTOR}\n");
        let idx = raw_age
            .windows(needle.len())
            .position(|window| window == needle.as_bytes())
            .unwrap();
        let mut high_wf_bytes = raw_age.clone();
        high_wf_bytes.splice(idx..idx + needle.len(), b" 22\n".iter().copied());
        envelope.payload = rearmor_bytes(&high_wf_bytes);
        let high_wf_text = serde_json::to_string_pretty(&envelope).unwrap();
        let err = parse_with_passphrase(&high_wf_text, Some(passphrase)).unwrap_err();
        assert!(err.contains("损坏"), "excessive work factor must report damaged: {err}");

        // Malformed envelope fields (wrong cipher, encrypted=false, garbage payload, non-scrypt age)
        // and invalid decrypted inner JSON are all rejected as damaged.
        let mut bad_cipher: EncryptedBackupEnvelope = serde_json::from_str(&encrypted_text).unwrap();
        bad_cipher.cipher = "aes-256-gcm".to_string();
        assert!(
            parse_with_passphrase(&serde_json::to_string(&bad_cipher).unwrap(), Some(passphrase))
                .unwrap_err()
                .contains("损坏")
        );

        let mut not_encrypted: EncryptedBackupEnvelope =
            serde_json::from_str(&encrypted_text).unwrap();
        not_encrypted.encrypted = false;
        assert!(
            parse_with_passphrase(
                &serde_json::to_string(&not_encrypted).unwrap(),
                Some(passphrase)
            )
            .unwrap_err()
            .contains("损坏")
        );

        let mut garbage_payload: EncryptedBackupEnvelope =
            serde_json::from_str(&encrypted_text).unwrap();
        garbage_payload.payload = "not-an-age-payload".to_string();
        assert!(
            describe("x.json", &serde_json::to_string(&garbage_payload).unwrap())
                .unwrap_err()
                .contains("损坏")
        );

        let identity = age::x25519::Identity::generate();
        let x25519_armored =
            age::encrypt_and_armor(&identity.to_public(), b"{}").unwrap();
        let mut wrong_stanza: EncryptedBackupEnvelope =
            serde_json::from_str(&encrypted_text).unwrap();
        wrong_stanza.payload = x25519_armored;
        assert!(
            describe("x.json", &serde_json::to_string(&wrong_stanza).unwrap())
                .unwrap_err()
                .contains("损坏")
        );

        let mut invalid_inner: EncryptedBackupEnvelope =
            serde_json::from_str(&encrypted_text).unwrap();
        invalid_inner.payload = encrypt_payload(br#"{"not":"a-backup"}"#, passphrase).unwrap();
        let err = parse_with_passphrase(
            &serde_json::to_string(&invalid_inner).unwrap(),
            Some(passphrase),
        )
        .unwrap_err();
        assert!(err.contains("损坏"), "invalid inner JSON must report damaged: {err}");
    }

    #[test]
    fn webdav_inspect_reads_encrypted_outer_metadata_without_passphrase_and_keeps_v1_compatible() {
        let server = MockDav::start();
        let account = account(&server, "pw");
        test_connection(&account).unwrap();

        let file = sample_file();
        let passphrase = "cloud-secret-passphrase";
        let encrypted_text = to_encrypted_text(&file, passphrase).unwrap();
        let encrypted_name = upload(&account, &encrypted_text, 1_700_000_000_000).unwrap();

        // Inspecting an encrypted remote backup works without a passphrase and reveals
        // only outer non-sensitive metadata (no profiles, no URLs, no keys).
        let outer = inspect(&account, &encrypted_name).unwrap();
        assert_eq!(outer.name, encrypted_name);
        assert!(outer.encrypted);
        assert_eq!(outer.app_version, "0.1.33");
        assert_eq!(outer.platform, "desktop");
        assert_eq!(outer.device, "test-pc");
        assert_eq!(outer.created_ms, 1_700_000_000_000);
        assert_eq!(outer.size, encrypted_text.len() as u64);
        assert!(outer.profiles.is_empty());
        let outer_json = serde_json::to_string(&outer).unwrap();
        for absent in ["机场 A", "example.com/sub", "AGE-SECRET-KEY", "mixed-port"] {
            assert!(!outer_json.contains(absent), "{absent} must not leak in outer inspect: {outer_json}");
        }

        // Supplying a wrong passphrase to inspect_with_passphrase fails cleanly.
        let wrong = inspect_with_passphrase(&account, &encrypted_name, Some("wrong")).unwrap_err();
        assert!(wrong.contains("口令不正确"), "{wrong}");

        // Supplying the right passphrase decrypts the profile summary while still keeping secrets out.
        let unlocked =
            inspect_with_passphrase(&account, &encrypted_name, Some(passphrase)).unwrap();
        assert!(unlocked.encrypted);
        assert_eq!(
            unlocked.profiles,
            [BackupProfileSummary {
                name: "机场 A".to_string(),
                kind: ProfileKind::Subscription,
                active: true,
            }]
        );
        let unlocked_json = serde_json::to_string(&unlocked).unwrap();
        for absent in ["example.com/sub", "AGE-SECRET-KEY", "mixed-port"] {
            assert!(!unlocked_json.contains(absent), "{absent} must not leak in detail: {unlocked_json}");
        }

        // Plaintext v1 backups remain 100% compatible with both parse/parse_with_passphrase and inspect.
        let plain_text = to_text(&file).unwrap();
        let plain_name = upload(&account, &plain_text, 1_700_000_100_000).unwrap();
        let plain_detail = inspect(&account, &plain_name).unwrap();
        assert!(!plain_detail.encrypted);
        assert_eq!(plain_detail.profiles.len(), 1);
        assert_eq!(parse(&plain_text).unwrap(), file);
        assert_eq!(parse_with_passphrase(&plain_text, None).unwrap(), file);
        assert_eq!(parse_with_passphrase(&plain_text, Some("unused")).unwrap(), file);
    }

    #[test]
    fn webdav_encrypted_filename_prefix_round_trips_and_stays_backward_compatible() {
        let now = 1_700_000_000_000; // 2023-11-14T22:13:20Z
        assert_eq!(
            remote_file_name_for("My PC", now, true),
            "billow-backup-enc-my-pc-20231114-221320.json"
        );
        assert_eq!(
            remote_file_name_for("My PC", now, false),
            "billow-backup-my-pc-20231114-221320.json"
        );
        assert_eq!(
            remote_file_name_for("  ", now, true),
            "billow-backup-enc-billow-20231114-221320.json"
        );

        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/dav/billow/billow-backup-enc-workstation-20261208-120000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>4096</d:getcontentlength></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-enc-%E8%AE%BE%E5%A4%87-20261208-110000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>3072</d:getcontentlength></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-laptop-20261208-100000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>2048</d:getcontentlength></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-enc-20261208-090000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>1024</d:getcontentlength></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/billow/billow-backup-enc-enc-20261208-080000.json</d:href>
    <d:propstat><d:prop><d:getcontentlength>1536</d:getcontentlength></d:prop></d:propstat></d:response>
</d:multistatus>"#;
        let mut items = parse_listing(xml);
        items.sort_by(|a, b| stamp_of(&b.name).cmp(stamp_of(&a.name)));
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].device, "workstation");
        assert!(items[0].encrypted);
        assert_eq!(items[1].device, "设备");
        assert!(items[1].encrypted);
        assert_eq!(items[2].device, "laptop");
        assert!(!items[2].encrypted);
        // A device literally named "enc" with plaintext prefix is not misclassified as encrypted.
        assert_eq!(items[3].device, "enc");
        assert!(!items[3].encrypted);
        // An encrypted backup from a device literally named "enc" keeps the clean device name.
        assert_eq!(items[4].device, "enc");
        assert!(items[4].encrypted);

        // End-to-end WebDAV upload/list/inspect/restore with new encrypted, plaintext, and legacy encrypted files.
        let server = MockDav::start();
        let account = account(&server, "pw");
        test_connection(&account).unwrap();

        let file = sample_file();
        let passphrase = "listing-passphrase";
        let encrypted_text = to_encrypted_text(&file, passphrase).unwrap();
        let plain_text = to_text(&file).unwrap();

        let enc_name = upload(&account, &encrypted_text, 1_700_000_200_000).unwrap();
        assert!(enc_name.starts_with(ENCRYPTED_NAME_PREFIX), "{enc_name}");
        let plain_name = upload(&account, &plain_text, 1_700_000_100_000).unwrap();
        assert!(plain_name.starts_with(NAME_PREFIX) && !plain_name.starts_with(ENCRYPTED_NAME_PREFIX), "{plain_name}");

        // Simulate a legacy encrypted backup uploaded without the `enc-` prefix.
        let legacy_name = "billow-backup-legacy-pc-20231114-221320.json".to_string();
        server
            .state
            .lock()
            .unwrap()
            .files
            .insert(legacy_name.clone(), encrypted_text.as_bytes().to_vec());

        let listed = list(&account).unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].name, enc_name);
        assert!(listed[0].encrypted);
        assert!(!listed[0].device.starts_with("enc-"), "{}", listed[0].device);
        assert_eq!(listed[1].name, plain_name);
        assert!(!listed[1].encrypted);
        assert_eq!(listed[2].name, legacy_name);
        assert!(!listed[2].encrypted);
        assert_eq!(listed[2].device, "legacy-pc");

        // Legacy encrypted backup still inspects as encrypted and decrypts cleanly.
        let legacy_detail = inspect(&account, &legacy_name).unwrap();
        assert!(legacy_detail.encrypted);
        let legacy_raw = download(&account, &legacy_name).unwrap();
        assert_eq!(parse_with_passphrase(&legacy_raw, Some(passphrase)).unwrap(), file);
    }

    #[test]
    fn canonical_content_hash_ignores_volatile_metadata_and_sync_listing_is_isolated() {
        let mut a = sample_file();
        let mut b = sample_file();
        b.created_ms += 999_999;
        b.device = "other-machine".to_string();
        b.app_version = "0.9.99".to_string();
        b.platform = "android".to_string();
        assert_eq!(canonical_content_hash(&a), canonical_content_hash(&b));

        b.shell.theme = "light".to_string();
        assert_ne!(canonical_content_hash(&a), canonical_content_hash(&b));
        a.shell.theme = "light".to_string();
        assert_eq!(canonical_content_hash(&a), canonical_content_hash(&b));

        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <d:multistatus xmlns:d="DAV:">
          <d:response><d:href>/billow/billow-backup-pc-20261209-100000.json</d:href></d:response>
          <d:response><d:href>/billow/billow-sync-meta.json</d:href></d:response>
          <d:response><d:href>/billow/billow-sync-r000001-pc-20261209-100000.json</d:href></d:response>
          <d:response><d:href>/billow/billow-sync-enc-r000002-mac-20261209-100500.json</d:href></d:response>
        </d:multistatus>"#;
        let manual = parse_listing(xml);
        assert_eq!(manual.len(), 1);
        assert_eq!(manual[0].name, "billow-backup-pc-20261209-100000.json");

        let sync_files = parse_listing_with_prefix(xml, SYNC_NAME_PREFIX);
        assert_eq!(sync_files.len(), 3);
        assert!(sync_files.iter().all(|entry| entry.name.starts_with(SYNC_NAME_PREFIX)));
    }

    #[test]
    fn diff_backups_reports_all_five_categories_without_leaking_secrets() {
        let mut local = sample_file();
        local.profiles.profiles[0].source = "https://secret.example.com/sub?token=LOCAL_SECRET".to_string();
        local.profiles.profiles[0].age_key = "AGE-SECRET-KEY-LOCAL-PRIVATE".to_string();
        local.profiles.override_library.items.push(crate::override_library::OverrideItem {
            id: "ov1".into(),
            name: "Local Script".into(),
            url: "https://secret.example.com/ov.js?token=OV_SECRET".into(),
            content: "function main(c) { return c; }".into(),
            ..Default::default()
        });
        local.profiles.visual_rules.rules.push(crate::visual_rules::VisualRule {
            id: "vr1".into(),
            rule_type: crate::visual_rules::VisualRuleType::DomainSuffix,
            value: "local.test".into(),
            policy: "DIRECT".into(),
            ..Default::default()
        });
        local.profiles.custom_nodes.nodes.push(crate::custom_nodes::CustomNode {
            id: "cn1".into(),
            name: "Home Relay".into(),
            protocol: "vless".into(),
            raw_yaml: "type: vless\nserver: 1.2.3.4\nuuid: SECRET-UUID-LOCAL".into(),
            ..Default::default()
        });

        let mut remote = local.clone();
        // Identical backups have no changes.
        let same = diff_backups(&local, &remote);
        assert!(!same.has_changes);
        assert!(same.categories.iter().all(|c| !c.changed));

        // Modify profile A, add profile B; add remote override; replace visual rule; modify custom node; change theme.
        remote.profiles.profiles[0].content = "mixed-port: 7891\nproxies: []\n".to_string();
        remote.profiles.profiles[0].source = "https://secret.example.com/sub?token=REMOTE_SECRET".to_string();
        let mut extra_profile = remote.profiles.profiles[0].clone();
        extra_profile.id = "p2".into();
        extra_profile.name = "机场 B".into();
        remote.profiles.profiles.push(extra_profile);

        remote.profiles.override_library.items.push(crate::override_library::OverrideItem {
            id: "ov2".into(),
            name: "Remote DNS Override".into(),
            content: "dns:\n  enable: true\n".into(),
            ..Default::default()
        });
        remote.profiles.visual_rules.rules.clear();
        remote.profiles.visual_rules.rules.push(crate::visual_rules::VisualRule {
            id: "vr2".into(),
            rule_type: crate::visual_rules::VisualRuleType::Domain,
            value: "ads.example.com".into(),
            policy: "REJECT".into(),
            ..Default::default()
        });
        remote.profiles.custom_nodes.nodes[0].raw_yaml =
            "type: vless\nserver: 5.6.7.8\nuuid: SECRET-UUID-REMOTE".into();
        remote.shell.theme = "light".to_string();

        let diff = diff_backups(&local, &remote);
        assert!(diff.has_changes);
        assert_eq!(diff.categories.len(), 5);

        let profiles = diff.categories.iter().find(|c| c.category == BackupCategory::Profiles).unwrap();
        assert!(profiles.changed);
        assert_eq!(profiles.added, vec!["机场 B"]);
        assert_eq!(profiles.modified, vec!["机场 A"]);
        assert_eq!(profiles.name_conflicts, vec!["机场 A"]);

        let overrides = diff.categories.iter().find(|c| c.category == BackupCategory::OverrideLibrary).unwrap();
        assert!(overrides.changed);
        assert_eq!(overrides.added, vec!["Remote DNS Override"]);

        let vrules = diff.categories.iter().find(|c| c.category == BackupCategory::VisualRules).unwrap();
        assert!(vrules.changed);
        assert_eq!(vrules.added, vec!["DOMAIN,ads.example.com,REJECT"]);
        assert_eq!(vrules.removed, vec!["DOMAIN-SUFFIX,local.test,DIRECT"]);

        let nodes = diff.categories.iter().find(|c| c.category == BackupCategory::CustomNodes).unwrap();
        assert!(nodes.changed);
        assert_eq!(nodes.modified, vec!["Home Relay"]);

        let settings = diff.categories.iter().find(|c| c.category == BackupCategory::AppSettings).unwrap();
        assert!(settings.changed);
        assert!(settings.modified.contains(&"appearance".to_string()));

        // Strict sanitization check: serialized diff must never expose tokens, age keys, or node UUIDs.
        let serialized = serde_json::to_string(&diff).unwrap();
        for secret in [
            "LOCAL_SECRET",
            "REMOTE_SECRET",
            "AGE-SECRET-KEY",
            "OV_SECRET",
            "SECRET-UUID-LOCAL",
            "SECRET-UUID-REMOTE",
            "function main",
        ] {
            assert!(!serialized.contains(secret), "diff leaked secret {secret}: {serialized}");
        }
    }

    #[test]
    fn selective_category_restore_and_conflict_merge_preserve_unselected_and_handle_name_conflicts() {
        let mut local = sample_file();
        local.shell.theme = "dark".to_string();
        local.profiles.visual_rules.rules.push(crate::visual_rules::VisualRule {
            id: "vr1".into(),
            rule_type: crate::visual_rules::VisualRuleType::DomainSuffix,
            value: "keep-local.example".into(),
            policy: "DIRECT".into(),
            ..Default::default()
        });
        local.profiles.override_library.items.push(crate::override_library::OverrideItem {
            id: "ov1".into(),
            name: "Local Override".into(),
            ..Default::default()
        });

        let mut remote = sample_file();
        remote.platform = "android".to_string();
        remote.shell.theme = "light".to_string();
        remote.shell.close_to_tray = true; // cross-platform desktop-only field must stay local
        remote.profiles.profiles[0].content = "mixed-port: 9999\nproxies: []\n".to_string();
        remote.profiles.visual_rules.rules.push(crate::visual_rules::VisualRule {
            id: "vr2".into(),
            scope: crate::visual_rules::VisualRuleScope::Profile {
                profile_id: "p1".into(),
            },
            rule_type: crate::visual_rules::VisualRuleType::Domain,
            value: "remote-only.example".into(),
            policy: "REJECT".into(),
            ..Default::default()
        });
        remote.profiles.override_library.items.push(crate::override_library::OverrideItem {
            id: "ov2".into(),
            name: "Remote Override".into(),
            ..Default::default()
        });

        // 1) Selective restore of VisualRules only: profiles, overrides, and settings stay local.
        let only_vr = apply_selected_categories(
            &local,
            &remote,
            &[BackupCategory::VisualRules],
            ProfileNameConflictPolicy::Overwrite,
        );
        assert_eq!(only_vr.profiles.visual_rules.rules.len(), 1);
        assert_eq!(only_vr.profiles.visual_rules.rules[0].value, "remote-only.example");
        assert_eq!(only_vr.profiles.profiles, local.profiles.profiles);
        assert_eq!(only_vr.profiles.override_library, local.profiles.override_library);
        assert_eq!(only_vr.shell, local.shell);

        // 2) Conflict merge: keep local Profiles, take remote OverrideLibrary + AppSettings.
        //    Cross-platform AppSettings keeps local desktop `close_to_tray = false` while taking `theme = "light"`.
        let mut choices = BTreeMap::new();
        choices.insert(BackupCategory::Profiles, CategorySource::Local);
        choices.insert(BackupCategory::OverrideLibrary, CategorySource::Remote);
        choices.insert(BackupCategory::AppSettings, CategorySource::Remote);
        let merged = merge_conflict_backups(
            &local,
            &remote,
            &choices,
            ProfileNameConflictPolicy::Overwrite,
        );
        assert_eq!(merged.profiles.profiles[0].content, local.profiles.profiles[0].content);
        assert_eq!(merged.profiles.override_library.items[0].name, "Remote Override");
        assert_eq!(merged.shell.theme, "light");
        assert!(!merged.shell.close_to_tray, "cross-platform merge keeps local desktop tray setting");

        // 3) Same-name profile conflict with KeepCopy saves remote profile as a separate copy
        //    and remaps profile-scoped visual rules taken from remote.
        let mut copy_choices = BTreeMap::new();
        copy_choices.insert(BackupCategory::Profiles, CategorySource::Remote);
        copy_choices.insert(BackupCategory::VisualRules, CategorySource::Remote);
        let kept_copy = merge_conflict_backups(
            &local,
            &remote,
            &copy_choices,
            ProfileNameConflictPolicy::KeepCopy,
        );
        assert_eq!(kept_copy.profiles.profiles.len(), 2);
        assert_eq!(kept_copy.profiles.profiles[0].name, "机场 A");
        assert_eq!(kept_copy.profiles.profiles[0].content, local.profiles.profiles[0].content);
        assert_eq!(kept_copy.profiles.profiles[1].name, "机场 A (copy)");
        assert_eq!(kept_copy.profiles.profiles[1].content, remote.profiles.profiles[0].content);
        let copy_id = kept_copy.profiles.profiles[1].id.clone();
        assert_ne!(copy_id, "p1");
        assert_eq!(
            kept_copy.profiles.visual_rules.rules[0].scope,
            crate::visual_rules::VisualRuleScope::Profile {
                profile_id: copy_id
            }
        );

        // BackupDetail exposes category counts.
        let detail = describe("test.json", &to_text(&local).unwrap()).unwrap();
        assert_eq!(detail.override_count, 1);
        assert_eq!(detail.visual_rule_count, 1);
        assert_eq!(detail.custom_node_count, 0);
    }

    #[test]
    fn keep_copy_remaps_visual_rules_for_cross_id_deduplicated_profiles() {
        let mut local = sample_file();
        local.profiles.profiles[0].id = "p1".into();
        local.profiles.profiles[0].name = "Work VPN".into();
        local.profiles.profiles[0].content = "mixed-port: 7890\n# work\n".into();
        let mut shared_local = local.profiles.profiles[0].clone();
        shared_local.id = "p2".into();
        shared_local.name = "Shared Sub".into();
        shared_local.source = "https://example.com/shared.yaml".into();
        shared_local.content = "mixed-port: 7890\n# shared\n".into();
        local.profiles.profiles.push(shared_local.clone());
        local.profiles.active_id = None;
        local.profiles.next_id = 3;

        let mut remote = sample_file();
        remote.profiles.profiles.clear();
        // Remote stores the exact same semantic profile "Shared Sub" under id "p1".
        let mut shared_remote = shared_local.clone();
        shared_remote.id = "p1".into();
        remote.profiles.profiles.push(shared_remote);
        // Also add a second distinct remote profile whose id "p2" collides with local "p2".
        let mut travel_remote = shared_local;
        travel_remote.id = "p2".into();
        travel_remote.name = "Travel Sub".into();
        travel_remote.source = "https://example.com/travel.yaml".into();
        travel_remote.content = "mixed-port: 7890\n# travel\n".into();
        remote.profiles.profiles.push(travel_remote);
        remote.profiles.active_id = Some("p1".into());
        remote.profiles.next_id = 3;

        remote.profiles.visual_rules.rules = vec![
            crate::visual_rules::VisualRule {
                id: "vr_shared".into(),
                scope: crate::visual_rules::VisualRuleScope::Profile {
                    profile_id: "p1".into(),
                },
                rule_type: crate::visual_rules::VisualRuleType::Domain,
                value: "shared.example".into(),
                policy: "DIRECT".into(),
                ..Default::default()
            },
            crate::visual_rules::VisualRule {
                id: "vr_travel".into(),
                scope: crate::visual_rules::VisualRuleScope::Profile {
                    profile_id: "p2".into(),
                },
                rule_type: crate::visual_rules::VisualRuleType::Domain,
                value: "travel.example".into(),
                policy: "PROXY".into(),
                ..Default::default()
            },
        ];

        let merged = apply_selected_categories(
            &local,
            &remote,
            &[BackupCategory::Profiles, BackupCategory::VisualRules],
            ProfileNameConflictPolicy::KeepCopy,
        );

        // Profiles: local p1 (Work VPN), local p2 (Shared Sub, deduplicated), new p3 (Travel Sub).
        assert_eq!(merged.profiles.profiles.len(), 3);
        assert_eq!(merged.profiles.profiles[0].id, "p1");
        assert_eq!(merged.profiles.profiles[0].name, "Work VPN");
        assert_eq!(merged.profiles.profiles[1].id, "p2");
        assert_eq!(merged.profiles.profiles[1].name, "Shared Sub");
        assert_eq!(merged.profiles.profiles[2].id, "p3");
        assert_eq!(merged.profiles.profiles[2].name, "Travel Sub");
        // Remote active_id ("p1") remaps cleanly to deduplicated local "p2".
        assert_eq!(merged.profiles.active_id.as_deref(), Some("p2"));

        // Remote rule bound to "p1" (Shared Sub) must remap to "p2", NOT bind to local "p1" (Work VPN).
        // Remote rule bound to "p2" (Travel Sub) must remap to "p3" without double-remapping.
        assert_eq!(
            merged.profiles.visual_rules.rules[0].scope,
            crate::visual_rules::VisualRuleScope::Profile {
                profile_id: "p2".into()
            }
        );
        assert_eq!(
            merged.profiles.visual_rules.rules[1].scope,
            crate::visual_rules::VisualRuleScope::Profile {
                profile_id: "p3".into()
            }
        );
    }

    #[test]
    fn composite_metadata_diff_keep_copy_member_remap_and_cross_platform_desktop_split() {
        use crate::profile::{
            CompositeConfig, CompositeDedupStrategy, DesktopAppSplit, DesktopAppSplitMode,
            ProfileKind,
        };

        // 1) Composite metadata-only edit (same YAML content) is detected in diff_backups.
        let mut local = sample_file();
        local.platform = "desktop".into();
        local.profiles.profiles[0].id = "p1".into();
        local.profiles.profiles[0].name = "Sub A".into();
        local.profiles.profiles[0].content = "mixed-port: 7890\n# local-a\n".into();
        let mut local_combo = local.profiles.profiles[0].clone();
        local_combo.id = "p2".into();
        local_combo.name = "Local Combo".into();
        local_combo.kind = ProfileKind::Composite;
        local_combo.source.clear();
        local_combo.content = "mixed-port: 7890\n# combo\n".into();
        local_combo.composite = Some(CompositeConfig {
            member_ids: vec!["p1".into()],
            include_custom_nodes: false,
            include_keywords: vec!["HK".into()],
            exclude_keywords: Vec::new(),
            dedup: CompositeDedupStrategy::PrefixSource,
            auto_resync: false,
            missing_members: Vec::new(),
        });
        let mut shared_local = local.profiles.profiles[0].clone();
        shared_local.id = "p3".into();
        shared_local.name = "Shared Sub".into();
        shared_local.source = "https://example.com/shared.yaml".into();
        shared_local.content = "mixed-port: 7890\n# shared\n".into();
        local.profiles.profiles.push(local_combo.clone());
        local.profiles.profiles.push(shared_local.clone());
        local.profiles.next_id = 4;

        let mut meta_changed = local.clone();
        meta_changed.profiles.profiles[1]
            .composite
            .as_mut()
            .unwrap()
            .auto_resync = true;
        let meta_diff = diff_backups(&local, &meta_changed);
        let prof_diff = meta_diff
            .categories
            .iter()
            .find(|c| c.category == BackupCategory::Profiles)
            .unwrap();
        assert!(prof_diff.changed, "composite metadata edit must appear in diff");
        assert!(prof_diff.modified.contains(&"Local Combo".to_string()));
        assert!(prof_diff.name_conflicts.contains(&"Local Combo".to_string()));

        // 2) KeepCopy remaps incoming composite.member_ids (even when composite precedes its
        //    members in the incoming list) while keeping local composite member_ids intact.
        let mut incoming = sample_file();
        incoming.platform = "desktop".into();
        incoming.profiles.profiles.clear();
        let mut remote_combo = local_combo.clone();
        remote_combo.id = "p4".into();
        remote_combo.name = "Remote Combo".into();
        remote_combo.composite = Some(CompositeConfig {
            member_ids: vec!["p1".into(), "p2".into(), "p9".into()],
            include_custom_nodes: true,
            include_keywords: Vec::new(),
            exclude_keywords: Vec::new(),
            dedup: CompositeDedupStrategy::AppendIndex,
            auto_resync: true,
            missing_members: Vec::new(),
        });
        let mut remote_sub_a = local.profiles.profiles[0].clone();
        remote_sub_a.id = "p1".into();
        remote_sub_a.name = "Sub A".into();
        remote_sub_a.content = "mixed-port: 7890\n# remote-a-modified\n".into();
        let mut remote_sub_b = local.profiles.profiles[0].clone();
        remote_sub_b.id = "p2".into();
        remote_sub_b.name = "Sub B".into();
        remote_sub_b.content = "mixed-port: 7890\n# remote-b\n".into();
        let mut remote_shared = shared_local.clone();
        remote_shared.id = "p9".into();

        // Put Remote Combo BEFORE its members to verify order-independent remapping.
        incoming.profiles.profiles.push(remote_combo);
        incoming.profiles.profiles.push(remote_sub_a);
        incoming.profiles.profiles.push(remote_sub_b);
        incoming.profiles.profiles.push(remote_shared);
        incoming.profiles.next_id = 10;

        let merged = apply_selected_categories(
            &local,
            &incoming,
            &[BackupCategory::Profiles],
            ProfileNameConflictPolicy::KeepCopy,
        );
        let sub_a_copy_id = merged
            .profiles
            .profiles
            .iter()
            .find(|p| p.name == "Sub A (copy)")
            .expect("Sub A (copy) created")
            .id
            .clone();
        let sub_b_id = merged
            .profiles
            .profiles
            .iter()
            .find(|p| p.name == "Sub B")
            .expect("Sub B imported")
            .id
            .clone();
        let local_combo_after = merged
            .profiles
            .profiles
            .iter()
            .find(|p| p.name == "Local Combo")
            .unwrap();
        assert_eq!(
            local_combo_after.composite.as_ref().unwrap().member_ids,
            vec!["p1".to_string()],
            "local composite member_ids must remain bound to local p1"
        );
        let remote_combo_after = merged
            .profiles
            .profiles
            .iter()
            .find(|p| p.name == "Remote Combo")
            .unwrap();
        assert_eq!(
            remote_combo_after.composite.as_ref().unwrap().member_ids,
            vec![sub_a_copy_id, sub_b_id, "p3".to_string()],
            "incoming composite member_ids must remap to merged member IDs"
        );

        // 3) Cross-platform restore from Android/iOS onto Desktop preserves local desktop_app_split
        //    in both merge_platform and apply_selected_categories.
        local.profiles.settings.desktop_app_split = DesktopAppSplit {
            enabled: true,
            mode: DesktopAppSplitMode::Exclude,
            processes: vec!["firefox".into(), "curl".into()],
        };
        let mut mobile = sample_file();
        mobile.platform = "android".into();
        mobile.profiles.settings.desktop_app_split = DesktopAppSplit::default();

        let local_shell = local.shell.apply(&ShellState::default());
        let mut merged_full = mobile.clone();
        assert!(merge_platform(
            &mut merged_full,
            "desktop",
            &local.profiles,
            &local_shell
        ));
        assert_eq!(
            merged_full.profiles.settings.desktop_app_split,
            local.profiles.settings.desktop_app_split
        );

        let merged_partial = apply_selected_categories(
            &local,
            &mobile,
            &[BackupCategory::AppSettings],
            ProfileNameConflictPolicy::Overwrite,
        );
        assert_eq!(
            merged_partial.profiles.settings.desktop_app_split,
            local.profiles.settings.desktop_app_split
        );

        // Same-platform diff reports desktop_app_split under app_routing (not kernel_general).
        let mut desktop_other = local.clone();
        desktop_other.profiles.settings.desktop_app_split.processes.push("ssh".into());
        let split_diff = diff_backups(&local, &desktop_other);
        let app_diff = split_diff
            .categories
            .iter()
            .find(|c| c.category == BackupCategory::AppSettings)
            .unwrap();
        assert!(app_diff.changed);
        assert!(app_diff.modified.contains(&"app_routing".to_string()));
        assert!(!app_diff.modified.contains(&"kernel_general".to_string()));
    }

    #[test]
    fn tailscale_routing_round_trips_cross_platform_and_keeps_legacy_backups_compatible() {
        let mut local = sample_file();
        local.platform = "desktop".into();
        let mut remote = sample_file();
        remote.platform = "android".into();
        remote.profiles.settings.tailscale_routing = crate::profile::TailscaleRoutingSettings {
            enabled: true,
            node_name: "Office".into(),
            scope: "custom".into(),
            routes: vec!["10.20.0.0/16".into()],
            magic_dns: true,
            tailnet_domain: "tail1234.ts.net".into(),
        };

        // Cross-platform restore carries portable tailscale_routing while preserving local system_proxy.
        local.profiles.settings.system_proxy.tailscale_bypass = "network".into();
        let mut merged = remote.clone();
        let local_shell = ShellState::default();
        assert!(merge_platform(&mut merged, "desktop", &local.profiles, &local_shell));
        assert_eq!(merged.profiles.settings.tailscale_routing, remote.profiles.settings.tailscale_routing);
        assert_eq!(merged.profiles.settings.system_proxy.tailscale_bypass, "network");

        // Legacy backup JSON without `tailscale_routing` parses cleanly to defaults.
        let mut json_val = serde_json::to_value(&local).unwrap();
        json_val["profiles"]["settings"]
            .as_object_mut()
            .unwrap()
            .remove("tailscale_routing");
        let parsed: BackupFile = serde_json::from_value(json_val).unwrap();
        assert!(!parsed.profiles.settings.tailscale_routing.enabled);
        assert_eq!(parsed.profiles.settings.tailscale_routing.scope, "network");
        assert!(parsed.profiles.settings.tailscale_routing.magic_dns);

        // Diff detects tailscale_routing changes.
        let diff = diff_backups(&local, &merged);
        let app_diff = diff
            .categories
            .iter()
            .find(|c| c.category == BackupCategory::AppSettings)
            .unwrap();
        assert!(app_diff.changed);
    }
}
