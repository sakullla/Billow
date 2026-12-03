//! rustls ECH backed by RFC 9180 HPKE. The TLS provider remains ring.
use std::{io, marker::PhantomData};

use hpke::{
    aead::{Aead, AeadCtxR, AeadCtxS, AesGcm128, AesGcm256, ChaCha20Poly1305},
    kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf},
    kem::{DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512, X25519HkdfSha256},
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use rustls::{
    client::{EchConfig, EchMode},
    crypto::hpke::{
        EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
    },
    internal::msgs::{
        enums::{HpkeAead, HpkeKdf, HpkeKem},
        handshake::HpkeSymmetricCipherSuite,
    },
    pki_types::EchConfigListBytes,
    Error,
};

use crate::proxies::EchSettings;

pub(crate) fn inline_mode(bytes: &[u8]) -> io::Result<EchMode> {
    EchConfig::new(EchConfigListBytes::from(bytes), SUITES)
        .map(EchMode::Enable)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub(super) async fn resolve_mode(options: &EchSettings, name: &str) -> io::Result<EchMode> {
    match options {
        EchSettings::Inline(bytes) => inline_mode(bytes),
        EchSettings::Dns(query_name) => {
            let query_name = query_name.as_deref().unwrap_or(name);
            let dns = super::PROXY_DNS.try_with(std::sync::Arc::clone).ok();
            let config = match dns {
                Some(dns) => dns.resolve_proxy_ech(query_name).await,
                None => crate::dns::resolve_system_ech(query_name).await,
            }
            .map_err(|error| io::Error::other(format!("ECH lookup for '{query_name}': {error}")))?;
            inline_mode(&config)
        }
    }
}

struct Suite<A, K, D>(PhantomData<(A, K, D)>);

impl<A, K, D> std::fmt::Debug for Suite<A, K, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RFC 9180 HPKE")
    }
}

fn hpke_error(error: hpke::HpkeError) -> Error {
    Error::General(format!("ECH HPKE: {error}"))
}

impl<A, K, D> Hpke for Suite<A, K, D>
where
    A: Aead + Send + Sync + 'static,
    K: Kdf + Send + Sync + 'static,
    D: Kem + Send + Sync + 'static,
    AeadCtxS<A, K, D>: Send + Sync,
    AeadCtxR<A, K, D>: Send + Sync,
{
    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::from(D::KEM_ID),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::from(K::KDF_ID),
                aead_id: HpkeAead::from(A::AEAD_ID),
            },
        }
    }

    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut sealer) = self.setup_sealer(info, key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
        let key = D::PublicKey::from_bytes(&key.0).map_err(hpke_error)?;
        let (enc, sealer) =
            hpke::setup_sender::<A, K, D, _>(&OpModeS::Base, &key, info, &mut rand::rngs::OsRng)
                .map_err(hpke_error)?;
        Ok((
            EncapsulatedSecret(enc.to_bytes().to_vec()),
            Box::new(Sealer(sealer)),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, key)?.open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener>, Error> {
        let key = D::PrivateKey::from_bytes(key.secret_bytes()).map_err(hpke_error)?;
        let enc = D::EncappedKey::from_bytes(&enc.0).map_err(hpke_error)?;
        let opener = hpke::setup_receiver::<A, K, D>(&OpModeR::Base, &key, &enc, info)
            .map_err(hpke_error)?;
        Ok(Box::new(Opener(opener)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let (private, public) = D::gen_keypair(&mut rand::rngs::OsRng);
        Ok((
            HpkePublicKey(public.to_bytes().to_vec()),
            private.to_bytes().to_vec().into(),
        ))
    }
}

struct Sealer<A: Aead, K: Kdf, D: Kem>(AeadCtxS<A, K, D>);
struct Opener<A: Aead, K: Kdf, D: Kem>(AeadCtxR<A, K, D>);

impl<A: Aead, K: Kdf, D: Kem> std::fmt::Debug for Sealer<A, K, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HPKE sealer")
    }
}

impl<A: Aead, K: Kdf, D: Kem> std::fmt::Debug for Opener<A, K, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HPKE opener")
    }
}

impl<A: Aead + 'static, K: Kdf + 'static, D: Kem + 'static> HpkeSealer for Sealer<A, K, D>
where
    AeadCtxS<A, K, D>: Send + Sync,
{
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(plaintext, aad).map_err(hpke_error)
    }
}

impl<A: Aead + 'static, K: Kdf + 'static, D: Kem + 'static> HpkeOpener for Opener<A, K, D>
where
    AeadCtxR<A, K, D>: Send + Sync,
{
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.open(ciphertext, aad).map_err(hpke_error)
    }
}

// The pinned Mihomo generator advertises HKDF-SHA256 with these three AEADs.
static SUITES: &[&dyn Hpke] = &[
    &Suite::<AesGcm128, HkdfSha256, X25519HkdfSha256>(PhantomData),
    &Suite::<AesGcm256, HkdfSha256, X25519HkdfSha256>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(PhantomData),
    &Suite::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(PhantomData),
    &Suite::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(PhantomData),
    &Suite::<AesGcm128, HkdfSha256, DhP384HkdfSha384>(PhantomData),
    &Suite::<AesGcm256, HkdfSha256, DhP384HkdfSha384>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha256, DhP384HkdfSha384>(PhantomData),
    &Suite::<AesGcm128, HkdfSha384, DhP384HkdfSha384>(PhantomData),
    &Suite::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha384, DhP384HkdfSha384>(PhantomData),
    &Suite::<AesGcm128, HkdfSha256, DhP521HkdfSha512>(PhantomData),
    &Suite::<AesGcm256, HkdfSha256, DhP521HkdfSha512>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha256, DhP521HkdfSha512>(PhantomData),
    &Suite::<AesGcm128, HkdfSha512, DhP521HkdfSha512>(PhantomData),
    &Suite::<AesGcm256, HkdfSha512, DhP521HkdfSha512>(PhantomData),
    &Suite::<ChaCha20Poly1305, HkdfSha512, DhP521HkdfSha512>(PhantomData),
];
