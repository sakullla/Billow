use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::sync::Arc;

use age::secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

const ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

#[derive(Clone)]
pub(crate) struct AgeIdentities(Arc<Identities>);

struct Identities {
    keys: Vec<Box<dyn age::Identity + Send + Sync>>,
    digest: [u8; 32],
}

impl fmt::Debug for AgeIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgeIdentities([redacted])")
    }
}

impl PartialEq for AgeIdentities {
    fn eq(&self, other: &Self) -> bool {
        self.0.digest == other.0.digest
    }
}

impl AgeIdentities {
    pub(crate) fn parse(text: String) -> Result<Option<Self>, &'static str> {
        let secret: SecretString = text.into();
        let bytes = secret.expose_secret().as_bytes();
        if bytes.is_empty() {
            return Ok(None);
        }
        let keys = age::IdentityFile::from_buffer(bytes)
            .map_err(|_| "invalid age private key")?
            .into_identities()
            .map_err(|_| "invalid age private key")?;
        if keys.is_empty() {
            return Err("age private key list is empty");
        }
        Ok(Some(Self(Arc::new(Identities {
            keys,
            digest: Sha256::digest(bytes).into(),
        }))))
    }
}

pub(crate) fn decrypt_armored<'a>(
    bytes: &'a [u8],
    provider: Option<&AgeIdentities>,
) -> Result<Cow<'a, [u8]>, &'static str> {
    if !bytes.starts_with(ARMOR) {
        return Ok(Cow::Borrowed(bytes));
    }
    let shared = match std::env::var("CLASH_AGE_SECRET_KEY") {
        Ok(text) => AgeIdentities::parse(text).map_err(|_| "invalid CLASH_AGE_SECRET_KEY")?,
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err("invalid CLASH_AGE_SECRET_KEY"),
    };
    if provider.is_none() && shared.is_none() {
        return Err("age-encrypted content needs an age private key");
    }
    let keys = provider
        .into_iter()
        .chain(shared.as_ref())
        .flat_map(|source| &source.0.keys)
        .map(|key| key.as_ref() as &dyn age::Identity);
    let decoder = age::Decryptor::new_buffered(age::armor::ArmoredReader::new(bytes))
        .map_err(|_| "invalid age ciphertext")?;
    let reader = decoder.decrypt(keys).map_err(|error| match error {
        age::DecryptError::NoMatchingKeys => "no age private key matches this ciphertext",
        _ => "invalid age ciphertext",
    })?;
    let mut plaintext = Vec::new();
    reader
        .take((bytes.len() as u64).saturating_add(1))
        .read_to_end(&mut plaintext)
        .map_err(|_| "invalid or incomplete age ciphertext")?;
    if plaintext.len() > bytes.len() {
        return Err("age plaintext exceeds the input size");
    }
    Ok(Cow::Owned(plaintext))
}
