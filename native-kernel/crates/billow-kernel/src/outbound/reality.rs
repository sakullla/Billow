//! Client authentication for the X25519 REALITY transport used by VLESS.
//! The legacy TLS session ID carries the timestamp and short ID. The peer
//! proves possession of the derived key in its ephemeral certificate.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use der::asn1::{AnyRef, BitStringRef, ObjectIdentifier};
use der::{Decode, Reader, Tag, Tagged};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{jls, tls_io::TlsIo, Stream};
use crate::proxies::{RealitySettings, TlsSettings};

const CLIENT_COMPAT_VERSION: [u8; 3] = [26, 3, 27];
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

/// Build the session ID and the key used to authenticate the server. The raw
/// TLS handshake includes a 32-byte zero session ID in its authenticated data.
fn seal_session_id(
    hello: &[u8],
    secret: StaticSecret,
    settings: &RealitySettings,
    now: u32,
) -> Result<([u8; 32], [u8; 32]), String> {
    let random = hello
        .get(6..38)
        .ok_or("REALITY: truncated ClientHello random")?;
    let shared = secret.diffie_hellman(&PublicKey::from(settings.public_key));
    if !shared.was_contributory() {
        return Err("REALITY: invalid X25519 public key".into());
    }
    let mut auth_key = [0; 32];
    Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut auth_key)
        .map_err(|_| "REALITY: could not derive the authentication key")?;
    let mut plain = [0u8; 16];
    plain[..3].copy_from_slice(&CLIENT_COMPAT_VERSION);
    plain[4..8].copy_from_slice(&now.to_be_bytes());
    plain[8..].copy_from_slice(&settings.short_id);
    let cipher = Aes256Gcm::new_from_slice(&auth_key).map_err(|_| "REALITY: invalid AES key")?;
    let sealed = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&random[20..]),
            Payload {
                msg: &plain,
                aad: hello,
            },
        )
        .map_err(|_| "REALITY: could not seal the session ID")?;
    let session_id = sealed
        .try_into()
        .map_err(|_| "REALITY: invalid session ID length")?;
    Ok((session_id, auth_key))
}

/// REALITY uses synthetic certificates (including validity dates before
/// 1970). Only the Ed25519 SPKI and the HMAC proof carry authentication data.
fn certificate_proof<'a>(cert: &'a [u8]) -> Option<([u8; 32], &'a [u8])> {
    let ed25519 = |algorithm: AnyRef<'_>| {
        algorithm
            .sequence(|reader| reader.decode::<ObjectIdentifier>())
            .ok()
            == Some(ED25519)
    };
    let certificate = AnyRef::from_der(cert).ok()?;
    let (tbs, algorithm, signature) = certificate
        .sequence(|reader| {
            Ok((
                reader.decode::<AnyRef<'_>>()?,
                reader.decode::<AnyRef<'_>>()?,
                reader.decode::<BitStringRef<'_>>()?,
            ))
        })
        .ok()?;
    if !ed25519(algorithm) {
        return None;
    }

    let spki = tbs
        .sequence(|reader| {
            // TBSCertificate: optional version, then serial, signature, issuer,
            // validity, subject and the subject's public key info.
            let first: AnyRef<'_> = reader.decode()?;
            let serial: AnyRef<'_> = if first.tag() == Tag::Integer {
                first
            } else {
                reader.decode()?
            };
            serial.tag().assert_eq(Tag::Integer)?;
            for _ in 0..4 {
                reader
                    .decode::<AnyRef<'_>>()?
                    .tag()
                    .assert_eq(Tag::Sequence)?;
            }
            let spki: AnyRef<'_> = reader.decode()?;
            while !reader.is_finished() {
                reader.decode::<AnyRef<'_>>()?;
            }
            Ok(spki)
        })
        .ok()?;
    let (algorithm, public) = spki
        .sequence(|reader| {
            Ok((
                reader.decode::<AnyRef<'_>>()?,
                reader.decode::<BitStringRef<'_>>()?,
            ))
        })
        .ok()?;
    if !ed25519(algorithm) {
        return None;
    }
    Some((public.as_bytes()?.try_into().ok()?, signature.as_bytes()?))
}

fn authenticated_key(cert: &CertificateDer<'_>, key: &[u8; 32]) -> Option<[u8; 32]> {
    let (public, tag) = certificate_proof(cert.as_ref())?;
    let mut proof = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    proof.update(&public);
    proof.verify_slice(tag).ok()?;
    Some(public)
}

struct VerifyPeer {
    provider: Arc<rustls::crypto::CryptoProvider>,
    key: Mutex<Option<[u8; 32]>>,
    peer_key: Mutex<Option<[u8; 32]>>,
}

impl fmt::Debug for VerifyPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityPeerVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for VerifyPeer {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let key = self.key.lock().ok().and_then(|mut key| key.take());
        if let Some(public) = key.and_then(|key| authenticated_key(cert, &key)) {
            *self
                .peer_key
                .lock()
                .map_err(|_| Error::General("REALITY: no peer key storage".into()))? = Some(public);
            Ok(ServerCertVerified::assertion())
        } else {
            // A normal CA-signed certificate from the fallback service does
            // not authenticate the proxy and must not receive VLESS bytes.
            Err(Error::General(
                "REALITY: server did not authenticate its certificate".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let failure = || Error::General("REALITY: invalid TLS handshake signature".into());
        let public = self
            .peer_key
            .lock()
            .map_err(|_| failure())?
            .ok_or_else(failure)?;
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(failure());
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
            .verify(message, signature.signature())
            .map_err(|_| failure())?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) async fn connect<S: Stream>(
    stream: S,
    server: &str,
    tls: &TlsSettings,
    settings: &RealitySettings,
) -> io::Result<TlsIo<S>> {
    let name = tls.sni.as_deref().unwrap_or(server);
    let name = ServerName::try_from(name.to_string())
        .map_err(|_| invalid("REALITY: invalid server name"))?;
    if !matches!(name, ServerName::DnsName(_)) {
        return Err(invalid("REALITY requires a DNS server name"));
    }
    let provider = jls::provider_with_hybrid(settings.support_x25519mlkem768);
    let verify = Arc::new(VerifyPeer {
        provider: provider.clone(),
        key: Mutex::new(None),
        peer_key: Mutex::new(None),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verify.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    // REALITY mirrors a TLS handshake with the cover server. The reference
    // browser handshake offers HTTP/2 and HTTP/1.1 even on a raw VLESS stream.
    config.alpn_protocols = if tls.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        tls.alpn.iter().map(|entry| entry.as_bytes().to_vec()).collect()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let now =
        u32::try_from(now).map_err(|_| invalid("REALITY: time is outside the protocol range"))?;
    let (connection, hello) =
        jls::tcp_client_with_session_id(&Arc::new(config), name, |hello, secret, _| {
            let secret = secret.ok_or("no recorded X25519 key share")?;
            let (id, key) = seal_session_id(hello, secret, settings, now)?;
            *verify
                .key
                .lock()
                .map_err(|_| "REALITY: key storage is unavailable")? = Some(key);
            Ok(id)
        })
        .map_err(invalid)?;
    let mut stream = TlsIo::start(connection, stream, Some(&hello), None, None).await?;
    stream.handshake().await?;
    Ok(stream)
}
