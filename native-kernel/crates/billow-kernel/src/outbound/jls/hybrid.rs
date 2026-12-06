//! TLS 1.3 X25519MLKEM768 (RFC 10024) over the recorded ClientHello RNG.

use ml_kem::{ml_kem_768::Ciphertext, Decapsulate, DecapsulationKey768, KeyExport, Seed};
use rustls::crypto::{ActiveKeyExchange, SecureRandom, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};
use zeroize::Zeroizing;

use super::{JlsX25519Exchange, THREAD_RANDOM};

#[derive(Debug)]
pub(super) struct X25519MlKem768;

pub(super) static X25519_ML_KEM_768: X25519MlKem768 = X25519MlKem768;

struct HybridExchange {
    classical: JlsX25519Exchange,
    kem: DecapsulationKey768,
    public: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = JlsX25519Exchange::start()?;
        let mut seed = Zeroizing::new(Seed::default());
        THREAD_RANDOM.fill(&mut seed[..])?;
        let kem = DecapsulationKey768::from_seed(*seed);
        let encapsulation_key = kem.encapsulation_key().to_bytes();
        let mut public = Vec::with_capacity(encapsulation_key.len() + classical.public.len());
        public.extend_from_slice(&encapsulation_key);
        public.extend_from_slice(&classical.public);
        Ok(Box::new(HybridExchange {
            classical,
            kem,
            public,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for HybridExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        const ML_KEM_CIPHERTEXT_BYTES: usize = 1088;
        let (ciphertext, classical) = peer
            .split_at_checked(ML_KEM_CIPHERTEXT_BYTES)
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let ciphertext =
            Ciphertext::try_from(ciphertext).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let classical = self.classical.exchange(classical)?;
        let kem = Zeroizing::new(self.kem.decapsulate(&ciphertext));
        let mut secret = Vec::with_capacity(kem.len() + classical.as_bytes().len());
        secret.extend_from_slice(&kem[..]);
        secret.extend_from_slice(classical.as_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        // REALITY authenticates the classical share. Offer the same share
        // independently so both server selections use that authenticated key.
        Some((NamedGroup::X25519, &self.classical.public))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let shared = self.classical.exchange(peer)?;
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
