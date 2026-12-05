use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoClientAuth, ParsedCertificate, WebPkiClientVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

use crate::config::{ClientAuthMode, ControllerConfig};

pub(super) fn client_verifier(
    config: &ControllerConfig,
    base: &Path,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let cert = &config.client_auth_cert;
    let mode = match config.client_auth {
        ClientAuthMode::None if !cert.is_empty() => ClientAuthMode::RequireAndVerify,
        mode => mode,
    };
    match mode {
        ClientAuthMode::None => Ok(Arc::new(NoClientAuth)),
        ClientAuthMode::Request | ClientAuthMode::RequireAny => {
            Ok(Arc::new(AnyClientCertificate {
                provider,
                mandatory: mode == ClientAuthMode::RequireAny,
            }))
        }
        ClientAuthMode::VerifyIfGiven | ClientAuthMode::RequireAndVerify => {
            let mut verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(load_roots(base, cert)?),
                provider,
            );
            if mode == ClientAuthMode::VerifyIfGiven {
                verifier = verifier.allow_unauthenticated();
            }
            verifier.build().map_err(|error| error.to_string())
        }
    }
}

fn load_roots(base: &Path, value: &str) -> Result<RootCertStore, String> {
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
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_pemfile::certs(&mut pem).filter_map(Result::ok));
    if roots.is_empty() {
        return Err(format!("{OPTION} has no usable PEM certificates"));
    }
    Ok(roots)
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
