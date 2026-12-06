use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use notify::{EventKind, RecursiveMode, Watcher};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoClientAuth, ParsedCertificate, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

use crate::config::ClientAuthMode;
use sha2::{Digest, Sha256};

pub(crate) struct ClientPolicy {
    pub verifier: Arc<dyn ClientCertVerifier>,
    pub mode: ClientAuthMode,
    roots_digest: [u8; 32],
}

pub(crate) fn client_policy(
    mode: ClientAuthMode,
    cert: &str,
    base: &Path,
    provider: Arc<CryptoProvider>,
) -> Result<ClientPolicy, String> {
    let mode = match mode {
        ClientAuthMode::None if !cert.is_empty() => ClientAuthMode::RequireAndVerify,
        mode => mode,
    };
    let mut roots_digest = [0; 32];
    let verifier: Arc<dyn ClientCertVerifier> = match mode {
        ClientAuthMode::None => Arc::new(NoClientAuth),
        ClientAuthMode::Request | ClientAuthMode::RequireAny => Arc::new(AnyClientCertificate {
            provider,
            mandatory: mode == ClientAuthMode::RequireAny,
        }),
        ClientAuthMode::VerifyIfGiven | ClientAuthMode::RequireAndVerify => {
            let (roots, digest) = load_roots(base, cert)?;
            roots_digest = digest;
            let mut verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if mode == ClientAuthMode::VerifyIfGiven {
                verifier = verifier.allow_unauthenticated();
            }
            verifier.build().map_err(|error| error.to_string())?
        }
    };
    Ok(ClientPolicy {
        verifier,
        mode,
        roots_digest,
    })
}

fn load_roots(base: &Path, value: &str) -> Result<(RootCertStore, [u8; 32]), String> {
    const OPTION: &str = "tls.client-auth-cert";
    if value.is_empty() {
        return Err(format!(
            "{OPTION} is required to verify client certificates"
        ));
    }
    let file;
    let mut pem = if value.contains("-----BEGIN") {
        value.as_bytes()
    } else {
        let path = crate::provider::resolve_profile_path(base, Path::new(value), OPTION)?;
        file = std::fs::read(&path)
            .map_err(|error| format!("{OPTION} {}: {error}", path.display()))?;
        file.as_slice()
    };
    let digest = Sha256::digest(pem).into();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_pemfile::certs(&mut pem).filter_map(Result::ok));
    if roots.is_empty() {
        return Err(format!("{OPTION} has no usable PEM certificates"));
    }
    Ok((roots, digest))
}

pub(crate) struct InboundTls {
    pub config: Arc<rustls::ServerConfig>,
    pub requires_client_certificate: bool,
    digest: [u8; 32],
    files: Option<WatchedIdentity>,
}

impl std::fmt::Debug for InboundTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundTls")
            .field(
                "requires_client_certificate",
                &self.requires_client_certificate,
            )
            .finish_non_exhaustive()
    }
}

impl PartialEq for InboundTls {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl Eq for InboundTls {}

impl InboundTls {
    pub(crate) fn new(
        base: &Path,
        cert: &str,
        key: &str,
        mode: ClientAuthMode,
        ca: &str,
    ) -> Result<Self, String> {
        let (cert_pem, cert_path) = load_pem(base, cert, "certificate")?;
        let (key_pem, key_path) = load_pem(base, key, "private-key")?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let policy = client_policy(mode, ca, base, provider.clone())?;
        let identity = load_identity(&cert_pem, &key_pem, &provider)?;
        let resolver = Arc::new(ServerIdentity(RwLock::new(identity)));
        let config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(policy.verifier)
            .with_cert_resolver(resolver.clone());
        let files = cert_path
            .zip(key_path)
            .map(|(certificate, key)| WatchedIdentity {
                certificate,
                key,
                provider,
                resolver,
                refresh_lock: Arc::new(Mutex::new(())),
            });
        let mut digest = Sha256::new();
        digest.update(Sha256::digest(&cert_pem));
        digest.update(Sha256::digest(&key_pem));
        digest.update([policy.mode as u8]);
        digest.update(policy.roots_digest);
        Ok(Self {
            config: Arc::new(config),
            requires_client_certificate: matches!(
                policy.mode,
                ClientAuthMode::RequireAny | ClientAuthMode::RequireAndVerify
            ),
            digest: digest.finalize().into(),
            files,
        })
    }
}

fn load_pem<'a>(
    base: &Path,
    value: &'a str,
    field: &str,
) -> Result<(Cow<'a, [u8]>, Option<PathBuf>), String> {
    if value.contains("-----BEGIN") {
        return Ok((Cow::Borrowed(value.as_bytes()), None));
    }
    let path = crate::provider::resolve_profile_path(base, Path::new(value), field)?;
    let payload =
        std::fs::read(&path).map_err(|error| format!("{field} {}: {error}", path.display()))?;
    Ok((Cow::Owned(payload), Some(path)))
}

fn load_identity(
    mut cert_pem: &[u8],
    mut key_pem: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, String> {
    let certs = rustls_pemfile::certs(&mut cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate: {e}"))?;
    if certs.is_empty() {
        return Err("certificate has no usable PEM certificate".into());
    }
    let key = rustls_pemfile::private_key(&mut key_pem)
        .map_err(|e| format!("private-key: {e}"))?
        .ok_or("private-key has no usable PEM key")?;
    CertifiedKey::from_der(certs, key, provider)
        .map(Arc::new)
        .map_err(|e| format!("TLS identity: {e}"))
}

struct ServerIdentity(RwLock<Arc<CertifiedKey>>);

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerIdentity").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ServerIdentity {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.0
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
        )
    }
}

#[derive(Clone)]
struct WatchedIdentity {
    certificate: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    resolver: Arc<ServerIdentity>,
    refresh_lock: Arc<Mutex<()>>,
}

impl WatchedIdentity {
    fn refresh(&self) {
        // Hold the current key until both files parse as a matching pair.
        let _refresh = self
            .refresh_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Ok(cert) = std::fs::read(&self.certificate) else {
            return;
        };
        let Ok(key) = std::fs::read(&self.key) else {
            return;
        };
        if let Ok(identity) = load_identity(&cert, &key, &self.provider) {
            *self
                .resolver
                .0
                .write()
                .unwrap_or_else(|error| error.into_inner()) = identity;
        }
    }
}

pub(crate) fn watch_identities<'a>(
    identities: impl Iterator<Item = &'a Arc<InboundTls>>,
) -> Option<notify::RecommendedWatcher> {
    let mut seen = BTreeSet::new();
    let mut watch_paths = BTreeSet::new();
    let watched: Vec<_> = identities
        .filter(|tls| seen.insert(Arc::as_ptr(tls)))
        .filter_map(|tls| tls.files.clone())
        .map(|identity| {
            let mut aliases = BTreeSet::new();
            for path in [&identity.certificate, &identity.key] {
                aliases.insert(path.clone());
                if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                    if let Ok(parent) = parent.canonicalize() {
                        aliases.insert(parent.join(name));
                    }
                }
                if let Ok(canonical) = path.canonicalize() {
                    aliases.insert(canonical);
                }
            }
            let directories: Vec<_> = aliases
                .iter()
                .filter_map(|alias| alias.parent())
                .map(Path::to_owned)
                .collect();
            watch_paths.extend(directories.iter().cloned());
            #[cfg(target_os = "ios")]
            {
                // kqueue directory watches pick up replacement entries, while
                // the file watches pick up writes to existing inodes.
                watch_paths.extend(aliases.iter().cloned());
                aliases.extend(directories);
            }
            (identity, aliases)
        })
        .collect();
    if watched.is_empty() {
        return None;
    }
    let initial: Vec<_> = watched
        .iter()
        .map(|(identity, _)| identity.clone())
        .collect();
    let mut watcher =
        match notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            let Ok(event) = event else { return };
            match event.kind {
                EventKind::Access(notify::event::AccessKind::Close(
                    notify::event::AccessMode::Write,
                )) => {}
                EventKind::Access(_)
                | EventKind::Modify(notify::event::ModifyKind::Metadata(
                    notify::event::MetadataKind::AccessTime,
                )) => return,
                _ => {}
            }
            for (identity, aliases) in &watched {
                if event.need_rescan() || event.paths.iter().any(|path| aliases.contains(path)) {
                    identity.refresh();
                }
            }
        }) {
            Ok(watcher) => watcher,
            Err(error) => {
                tracing::warn!(%error, "could not watch inbound TLS certificate files");
                return None;
            }
        };
    for target in watch_paths {
        if let Err(error) = watcher.watch(&target, RecursiveMode::NonRecursive) {
            tracing::warn!(%error, "could not watch inbound TLS certificate path");
        }
    }
    // Account for any file replacement between parsing and watch registration.
    for identity in initial {
        identity.refresh();
    }
    Some(watcher)
}

/// The request and require-any modes accept an arbitrary certificate chain,
/// but the handshake still verifies possession of the leaf's private key.
#[derive(Debug)]
struct AnyClientCertificate {
    provider: Arc<CryptoProvider>,
    mandatory: bool,
}

impl ClientCertVerifier for AnyClientCertificate {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        ParsedCertificate::try_from(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
