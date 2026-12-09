//! OS-native secure credential store abstraction (R6).
//!
//! Stores sensitive secrets (such as the WebDAV encrypted auto-sync passphrase)
//! exclusively in the operating system's credential store:
//! - macOS: `Security.framework` Keychain (`SecItemAdd` / `SecItemCopyMatching` / `SecItemDelete`)
//! - iOS: `Security.framework` Keychain via `BillowMobileBridge.swift`
//! - Windows: Credential Manager (`advapi32` `CredWriteW` / `CredReadW` / `CredDeleteW`)
//! - Android: `AndroidKeyStore` AES-256-GCM via `BillowSecretStore.kt` JNI bridge
//! - Linux: D-Bus Secret Service via `secret-tool`
//!
//! When no secure credential store is available (for example headless Linux
//! without D-Bus Secret Service), this module strictly refuses to persist
//! secrets in plaintext and returns [`SecretStoreError::Unavailable`].

#![allow(dead_code)]

use serde::{Deserialize, Serialize};

use crate::i18n::{self, Key};

pub const DEFAULT_SERVICE: &str = "app.billow.client";
pub const WEBDAV_SYNC_PASSPHRASE_KEY: &str = "webdav-sync-passphrase";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretStoreStatus {
    pub available: bool,
    pub backend: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretStoreError {
    Unavailable(String),
    InvalidKey(String),
    Backend(String),
}

impl std::fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(msg) | Self::InvalidKey(msg) | Self::Backend(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for SecretStoreError {}

impl From<SecretStoreError> for String {
    fn from(value: SecretStoreError) -> Self {
        value.to_string()
    }
}

pub trait SecretBackend: Send + Sync {
    fn status(&self) -> SecretStoreStatus;
    fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError>;
    fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError>;
    fn delete(&self, key: &str) -> Result<bool, SecretStoreError>;
}

pub struct PlatformSecretStore;

impl SecretBackend for PlatformSecretStore {
    fn status(&self) -> SecretStoreStatus {
        status()
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        get(key)
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        set(key, value)
    }

    fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
        delete(key)
    }
}

fn validate_key(key: &str) -> Result<&str, SecretStoreError> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(SecretStoreError::InvalidKey(
            "凭据键名无效".to_string(),
        ));
    }
    Ok(trimmed)
}

pub fn status() -> SecretStoreStatus {
    platform::status()
}

pub fn get(key: &str) -> Result<Option<String>, SecretStoreError> {
    let key = validate_key(key)?;
    platform::get(DEFAULT_SERVICE, key)
}

pub fn set(key: &str, value: &str) -> Result<(), SecretStoreError> {
    let key = validate_key(key)?;
    if value.is_empty() {
        return Err(SecretStoreError::InvalidKey(
            "凭据内容不能为空".to_string(),
        ));
    }
    let st = platform::status();
    if !st.available {
        return Err(SecretStoreError::Unavailable(
            st.reason
                .unwrap_or_else(|| i18n::tr(Key::SecretStoreUnavailable).to_string()),
        ));
    }
    platform::set(DEFAULT_SERVICE, key, value)
}

pub fn delete(key: &str) -> Result<bool, SecretStoreError> {
    let key = validate_key(key)?;
    platform::delete(DEFAULT_SERVICE, key)
}

pub fn has(key: &str) -> Result<bool, SecretStoreError> {
    Ok(get(key)?.is_some())
}

// ─────────────────────────── macOS Keychain ───────────────────────────

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::c_void;

    use super::{SecretStoreError, SecretStoreStatus};

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type OSStatus = i32;

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        static kCFBooleanTrue: CFBooleanRef;

        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFDataGetLength(data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemUpdate(
            query: CFDictionaryRef,
            attributes_to_update: CFDictionaryRef,
        ) -> OSStatus;
        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
    }

    struct CFGuard(CFTypeRef);

    impl Drop for CFGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(text: &str) -> Result<CFGuard, SecretStoreError> {
        let ptr = unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                text.as_ptr(),
                text.len() as isize,
                CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        if ptr.is_null() {
            return Err(SecretStoreError::Backend(
                "Keychain CFString allocation failed".to_string(),
            ));
        }
        Ok(CFGuard(ptr))
    }

    fn cf_data(bytes: &[u8]) -> Result<CFGuard, SecretStoreError> {
        let ptr = unsafe { CFDataCreate(std::ptr::null(), bytes.as_ptr(), bytes.len() as isize) };
        if ptr.is_null() {
            return Err(SecretStoreError::Backend(
                "Keychain CFData allocation failed".to_string(),
            ));
        }
        Ok(CFGuard(ptr))
    }

    fn cf_dict(keys: &[CFTypeRef], values: &[CFTypeRef]) -> Result<CFGuard, SecretStoreError> {
        debug_assert_eq!(keys.len(), values.len());
        let ptr = unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks as *const c_void,
                &kCFTypeDictionaryValueCallBacks as *const c_void,
            )
        };
        if ptr.is_null() {
            return Err(SecretStoreError::Backend(
                "Keychain CFDictionary allocation failed".to_string(),
            ));
        }
        Ok(CFGuard(ptr))
    }

    pub fn status() -> SecretStoreStatus {
        SecretStoreStatus {
            available: true,
            backend: "macos_keychain".to_string(),
            reason: None,
        }
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>, SecretStoreError> {
        let svc = cf_string(service)?;
        let acct = cf_string(account)?;
        let query = unsafe {
            cf_dict(
                &[
                    kSecClass,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecReturnData,
                    kSecMatchLimit,
                ],
                &[
                    kSecClassGenericPassword,
                    svc.0,
                    acct.0,
                    kCFBooleanTrue,
                    kSecMatchLimitOne,
                ],
            )?
        };
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(query.0, &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(SecretStoreError::Backend(format!(
                "macOS Keychain read failed (OSStatus {status})"
            )));
        }
        let _result_guard = CFGuard(result);
        if result.is_null() {
            return Ok(None);
        }
        let len = unsafe { CFDataGetLength(result) };
        if len <= 0 {
            return Ok(Some(String::new()));
        }
        let ptr = unsafe { CFDataGetBytePtr(result) };
        if ptr.is_null() {
            return Err(SecretStoreError::Backend(
                "macOS Keychain returned empty buffer".to_string(),
            ));
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        String::from_utf8(slice.to_vec())
            .map(Some)
            .map_err(|_| SecretStoreError::Backend("Keychain entry is not valid UTF-8".to_string()))
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<(), SecretStoreError> {
        let svc = cf_string(service)?;
        let acct = cf_string(account)?;
        let data = cf_data(value.as_bytes())?;
        let add_query = unsafe {
            cf_dict(
                &[kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData],
                &[kSecClassGenericPassword, svc.0, acct.0, data.0],
            )?
        };
        let mut status = unsafe { SecItemAdd(add_query.0, std::ptr::null_mut()) };
        if status == ERR_SEC_DUPLICATE_ITEM {
            let match_query = unsafe {
                cf_dict(
                    &[kSecClass, kSecAttrService, kSecAttrAccount],
                    &[kSecClassGenericPassword, svc.0, acct.0],
                )?
            };
            let update_attrs = unsafe { cf_dict(&[kSecValueData], &[data.0])? };
            status = unsafe { SecItemUpdate(match_query.0, update_attrs.0) };
        }
        if status != ERR_SEC_SUCCESS {
            return Err(SecretStoreError::Backend(format!(
                "macOS Keychain write failed (OSStatus {status})"
            )));
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> Result<bool, SecretStoreError> {
        let svc = cf_string(service)?;
        let acct = cf_string(account)?;
        let query = unsafe {
            cf_dict(
                &[kSecClass, kSecAttrService, kSecAttrAccount],
                &[kSecClassGenericPassword, svc.0, acct.0],
            )?
        };
        let status = unsafe { SecItemDelete(query.0) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(false);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(SecretStoreError::Backend(format!(
                "macOS Keychain delete failed (OSStatus {status})"
            )));
        }
        Ok(true)
    }
}

// ─────────────────────────── iOS Keychain Bridge ───────────────────────────

#[cfg(target_os = "ios")]
mod platform {
    use super::{SecretStoreError, SecretStoreStatus};

    pub fn status() -> SecretStoreStatus {
        SecretStoreStatus {
            available: true,
            backend: "ios_keychain".to_string(),
            reason: None,
        }
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>, SecretStoreError> {
        crate::ios_vpn::secret_get(service, account)
            .map_err(|err| SecretStoreError::Backend(err.to_string()))
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<(), SecretStoreError> {
        crate::ios_vpn::secret_set(service, account, value)
            .map_err(|err| SecretStoreError::Backend(err.to_string()))
    }

    pub fn delete(service: &str, account: &str) -> Result<bool, SecretStoreError> {
        crate::ios_vpn::secret_delete(service, account)
            .map_err(|err| SecretStoreError::Backend(err.to_string()))
    }
}

// ─────────────────────────── Windows Credential Manager ───────────────────────────

#[cfg(target_os = "windows")]
mod platform {
    use std::ffi::c_void;
    use std::io;

    use super::{SecretStoreError, SecretStoreStatus};

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: i32 = 1168;

    #[repr(C)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
    }

    fn target_name(service: &str, account: &str) -> Vec<u16> {
        format!("Billow:{service}:{account}")
            .encode_utf16()
            .chain(Some(0))
            .collect()
    }

    pub fn status() -> SecretStoreStatus {
        SecretStoreStatus {
            available: true,
            backend: "windows_credential_manager".to_string(),
            reason: None,
        }
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>, SecretStoreError> {
        let target = target_name(service, account);
        let mut ptr: *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(None);
            }
            return Err(SecretStoreError::Backend(format!(
                "Windows Credential Manager read failed: {err}"
            )));
        }
        if ptr.is_null() {
            return Ok(None);
        }
        let value = unsafe {
            let cred = &*ptr;
            let bytes = if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize)
                    .to_vec()
            };
            CredFree(ptr.cast());
            bytes
        };
        String::from_utf8(value)
            .map(Some)
            .map_err(|_| SecretStoreError::Backend("Stored credential is not valid UTF-8".into()))
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<(), SecretStoreError> {
        let mut target = target_name(service, account);
        let mut user: Vec<u16> = account.encode_utf16().chain(Some(0)).collect();
        let mut bytes = value.as_bytes().to_vec();
        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            credential_blob_size: bytes.len() as u32,
            credential_blob: bytes.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        bytes.fill(0);
        if ok == 0 {
            return Err(SecretStoreError::Backend(format!(
                "Windows Credential Manager write failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> Result<bool, SecretStoreError> {
        let target = target_name(service, account);
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(false);
            }
            return Err(SecretStoreError::Backend(format!(
                "Windows Credential Manager delete failed: {err}"
            )));
        }
        Ok(true)
    }
}

// ─────────────────────────── Android KeyStore JNI ───────────────────────────

#[cfg(target_os = "android")]
mod platform {
    use jni::objects::{JClass, JObject, JString, JValue};

    use super::{SecretStoreError, SecretStoreStatus};
    use crate::i18n::{self, Key};

    const CLASS_NAME: &str = "app.billow.client.BillowSecretStore";

    fn with_store_class<T>(
        call: impl FnOnce(&mut jni::JNIEnv<'_>, &JClass<'_>, &JObject<'_>) -> Result<T, String>,
    ) -> Result<T, SecretStoreError> {
        let ctx = ndk_context::android_context();
        let vm = unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|_| SecretStoreError::Unavailable(i18n::tr(Key::SecretStoreUnavailable).to_string()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|err| SecretStoreError::Backend(format!("JNI attach failed: {err}")))?;
        let activity = unsafe { JObject::from_raw(ctx.context().cast()) };
        let class = env
            .with_local_frame(16, |env| -> jni::errors::Result<Result<T, String>> {
                let loader = env
                    .call_method(&activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                    .l()?;
                let name = env.new_string(CLASS_NAME)?;
                let loaded = env
                    .call_method(
                        &loader,
                        "loadClass",
                        "(Ljava/lang/String;)Ljava/lang/Class;",
                        &[JValue::Object(&name)],
                    )?
                    .l()?;
                let class = JClass::from(loaded);
                Ok(call(env, &class, &activity))
            })
            .map_err(|err| SecretStoreError::Backend(format!("Android KeyStore JNI error: {err}")))?;
        class.map_err(SecretStoreError::Backend)
    }

    pub fn status() -> SecretStoreStatus {
        let available = with_store_class(|env, class, ctx| {
            env.call_static_method(
                class,
                "isAvailable",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(ctx)],
            )
            .and_then(|v| v.z())
            .map_err(|err| err.to_string())
        })
        .unwrap_or(false);
        SecretStoreStatus {
            available,
            backend: "android_keystore".to_string(),
            reason: (!available).then(|| i18n::tr(Key::SecretStoreUnavailable).to_string()),
        }
    }

    pub fn get(_service: &str, account: &str) -> Result<Option<String>, SecretStoreError> {
        with_store_class(|env, class, ctx| {
            let key = env.new_string(account).map_err(|e| e.to_string())?;
            let result = env
                .call_static_method(
                    class,
                    "get",
                    "(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(ctx), JValue::Object(&key)],
                )
                .and_then(|v| v.l())
                .map_err(|e| e.to_string())?;
            if result.is_null() {
                return Ok(None);
            }
            let text: String = env
                .get_string(&JString::from(result))
                .map_err(|e| e.to_string())?
                .into();
            Ok(Some(text))
        })
    }

    pub fn set(_service: &str, account: &str, value: &str) -> Result<(), SecretStoreError> {
        let ok = with_store_class(|env, class, ctx| {
            let key = env.new_string(account).map_err(|e| e.to_string())?;
            let secret = env.new_string(value).map_err(|e| e.to_string())?;
            env.call_static_method(
                class,
                "set",
                "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z",
                &[
                    JValue::Object(ctx),
                    JValue::Object(&key),
                    JValue::Object(&secret),
                ],
            )
            .and_then(|v| v.z())
            .map_err(|e| e.to_string())
        })?;
        if !ok {
            return Err(SecretStoreError::Backend(
                "AndroidKeyStore 写入凭据失败".to_string(),
            ));
        }
        Ok(())
    }

    pub fn delete(_service: &str, account: &str) -> Result<bool, SecretStoreError> {
        with_store_class(|env, class, ctx| {
            let key = env.new_string(account).map_err(|e| e.to_string())?;
            env.call_static_method(
                class,
                "delete",
                "(Landroid/content/Context;Ljava/lang/String;)Z",
                &[JValue::Object(ctx), JValue::Object(&key)],
            )
            .and_then(|v| v.z())
            .map_err(|e| e.to_string())
        })
    }
}

// ─────────────────────────── Linux Secret Service ───────────────────────────

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::{SecretStoreError, SecretStoreStatus};
    use crate::i18n::{self, Key};

    fn probe_secret_tool() -> Result<(), String> {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            .filter(|v| !v.is_empty())
            .is_none()
        {
            return Err(i18n::tr(Key::SecretStoreUnavailable).to_string());
        }
        let output = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                super::DEFAULT_SERVICE,
                "account",
                "__billow_probe__",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| i18n::tr(Key::SecretStoreUnavailable).to_string())?;
        // `secret-tool lookup` exits 0 when found and 1 when not found on a healthy
        // Secret Service; stderr contains a D-Bus error when no daemon is running.
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.success() || (output.status.code() == Some(1) && stderr.is_empty()) {
            Ok(())
        } else {
            Err(i18n::tr(Key::SecretStoreUnavailable).to_string())
        }
    }

    pub fn status() -> SecretStoreStatus {
        match probe_secret_tool() {
            Ok(()) => SecretStoreStatus {
                available: true,
                backend: "linux_secret_service".to_string(),
                reason: None,
            },
            Err(reason) => SecretStoreStatus {
                available: false,
                backend: "linux_secret_service".to_string(),
                reason: Some(reason),
            },
        }
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>, SecretStoreError> {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", service, "account", account])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| {
                SecretStoreError::Unavailable(i18n::tr(Key::SecretStoreUnavailable).to_string())
            })?;
        if output.status.success() {
            let value = String::from_utf8(output.stdout).map_err(|_| {
                SecretStoreError::Backend("Secret Service entry is not valid UTF-8".to_string())
            })?;
            return Ok(Some(value));
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.code() == Some(1) && stderr.is_empty() {
            return Ok(None);
        }
        Err(SecretStoreError::Unavailable(if stderr.is_empty() {
            i18n::tr(Key::SecretStoreUnavailable).to_string()
        } else {
            stderr
        }))
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<(), SecretStoreError> {
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=Billow Sync Passphrase",
                "service",
                service,
                "account",
                account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| {
                SecretStoreError::Unavailable(i18n::tr(Key::SecretStoreUnavailable).to_string())
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value.as_bytes())
                .map_err(|err| SecretStoreError::Backend(err.to_string()))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|err| SecretStoreError::Backend(err.to_string()))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(SecretStoreError::Backend(if stderr.is_empty() {
                i18n::tr(Key::SecretStoreUnavailable).to_string()
            } else {
                stderr
            }))
        }
    }

    pub fn delete(service: &str, account: &str) -> Result<bool, SecretStoreError> {
        let output = Command::new("secret-tool")
            .args(["clear", "service", service, "account", account])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| {
                SecretStoreError::Unavailable(i18n::tr(Key::SecretStoreUnavailable).to_string())
            })?;
        Ok(output.status.success())
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "windows",
    target_os = "android",
    target_os = "linux"
)))]
mod platform {
    use super::{SecretStoreError, SecretStoreStatus};
    use crate::i18n::{self, Key};

    pub fn status() -> SecretStoreStatus {
        SecretStoreStatus {
            available: false,
            backend: "unavailable".to_string(),
            reason: Some(i18n::tr(Key::SecretStoreUnavailable).to_string()),
        }
    }

    pub fn get(_service: &str, _account: &str) -> Result<Option<String>, SecretStoreError> {
        Err(SecretStoreError::Unavailable(
            i18n::tr(Key::SecretStoreUnavailable).to_string(),
        ))
    }

    pub fn set(_service: &str, _account: &str, _value: &str) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::Unavailable(
            i18n::tr(Key::SecretStoreUnavailable).to_string(),
        ))
    }

    pub fn delete(_service: &str, _account: &str) -> Result<bool, SecretStoreError> {
        Err(SecretStoreError::Unavailable(
            i18n::tr(Key::SecretStoreUnavailable).to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MemorySecretBackend {
        available: bool,
        entries: Mutex<HashMap<String, String>>,
    }

    impl MemorySecretBackend {
        fn new(available: bool) -> Self {
            Self {
                available,
                entries: Mutex::new(HashMap::new()),
            }
        }
    }

    impl SecretBackend for MemorySecretBackend {
        fn status(&self) -> SecretStoreStatus {
            SecretStoreStatus {
                available: self.available,
                backend: if self.available {
                    "memory_test".to_string()
                } else {
                    "unavailable".to_string()
                },
                reason: (!self.available)
                    .then(|| i18n::tr(Key::SecretStoreUnavailable).to_string()),
            }
        }

        fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
            if !self.available {
                return Err(SecretStoreError::Unavailable(
                    i18n::tr(Key::SecretStoreUnavailable).to_string(),
                ));
            }
            let key = validate_key(key)?;
            Ok(self.entries.lock().unwrap().get(key).cloned())
        }

        fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
            if !self.available {
                return Err(SecretStoreError::Unavailable(
                    i18n::tr(Key::SecretStoreUnavailable).to_string(),
                ));
            }
            let key = validate_key(key)?;
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
            if !self.available {
                return Err(SecretStoreError::Unavailable(
                    i18n::tr(Key::SecretStoreUnavailable).to_string(),
                ));
            }
            let key = validate_key(key)?;
            Ok(self.entries.lock().unwrap().remove(key).is_some())
        }
    }

    #[test]
    fn key_validation_rejects_empty_and_control_characters() {
        assert!(validate_key("").is_err());
        assert!(validate_key("   ").is_err());
        assert!(validate_key("bad\nkey").is_err());
        assert!(validate_key("bad\0key").is_err());
        assert_eq!(validate_key("  webdav-sync-passphrase ").unwrap(), WEBDAV_SYNC_PASSPHRASE_KEY);
    }

    #[test]
    fn unavailable_secret_store_refuses_plaintext_fallback() {
        let store = MemorySecretBackend::new(false);
        assert!(!store.status().available);
        let err = store.set(WEBDAV_SYNC_PASSPHRASE_KEY, "secret-123").unwrap_err();
        assert!(matches!(err, SecretStoreError::Unavailable(_)));
        assert!(store.get(WEBDAV_SYNC_PASSPHRASE_KEY).is_err());
    }

    #[test]
    fn available_secret_store_round_trips_and_deletes() {
        let store = MemorySecretBackend::new(true);
        assert!(store.status().available);
        assert_eq!(store.get(WEBDAV_SYNC_PASSPHRASE_KEY).unwrap(), None);
        store.set(WEBDAV_SYNC_PASSPHRASE_KEY, "pass phrase!").unwrap();
        assert_eq!(
            store.get(WEBDAV_SYNC_PASSPHRASE_KEY).unwrap().as_deref(),
            Some("pass phrase!")
        );
        assert!(store.delete(WEBDAV_SYNC_PASSPHRASE_KEY).unwrap());
        assert!(!store.delete(WEBDAV_SYNC_PASSPHRASE_KEY).unwrap());
        assert_eq!(store.get(WEBDAV_SYNC_PASSPHRASE_KEY).unwrap(), None);
    }

    #[test]
    fn platform_status_reports_expected_backend_name() {
        let st = status();
        #[cfg(target_os = "macos")]
        {
            assert!(st.available);
            assert_eq!(st.backend, "macos_keychain");
        }
        #[cfg(target_os = "windows")]
        {
            assert!(st.available);
            assert_eq!(st.backend, "windows_credential_manager");
        }
        #[cfg(target_os = "ios")]
        {
            assert!(st.available);
            assert_eq!(st.backend, "ios_keychain");
        }
    }
}
