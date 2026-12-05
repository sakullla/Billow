//! TLS 1.2 cover handshake and bounded, per-outbound RFC 5077 ticket storage.

use std::cell::RefCell;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};

use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SupportedKxGroup, ring::kx_group};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore,
};
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;

use super::{
    BoxStream, CHANGE_CIPHER, CLIENT, Direction, HANDSHAKE, HEADER, Key, NONCE, SERVER, Script,
};
use super::{feed_tls, invalid, jls, read_record, start, tls};
use crate::proxies::TlsSettings;

const GROUPS: [&dyn SupportedKxGroup; 3] =
    [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
static PREPARED_GROUPS: [PreparedGroup; 3] = [PreparedGroup(0), PreparedGroup(1), PreparedGroup(2)];
type Keys = [Option<Box<dyn ActiveKeyExchange>>; 3];

thread_local! {
    static PREPARED_KEYS: RefCell<Option<Keys>> = const { RefCell::new(None) };
}

#[derive(Debug)]
struct PreparedGroup(usize);

impl SupportedKxGroup for PreparedGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        PREPARED_KEYS.with(|keys| match keys.borrow_mut().as_mut() {
            Some(keys) => keys[self.0].take().ok_or_else(|| {
                rustls::Error::General("ResTLS cover reused a TLS 1.2 key exchange".into())
            }),
            None if self.0 == 0 => jls::SESSION_ID_X25519.start(),
            None => GROUPS[self.0].start(),
        })
    }

    fn name(&self) -> NamedGroup {
        GROUPS[self.0].name()
    }
}

pub(in crate::outbound) fn tls12_groups(provider: &mut CryptoProvider) {
    provider.kx_groups = PREPARED_GROUPS
        .iter()
        .map(|group| group as &dyn SupportedKxGroup)
        .collect();
}

struct PreparedKeys<'a>(&'a mut Keys);

impl<'a> PreparedKeys<'a> {
    fn activate(keys: &'a mut Keys) -> Self {
        PREPARED_KEYS.with(|slot| {
            assert!(slot.replace(Some(std::mem::take(keys))).is_none());
        });
        Self(keys)
    }
}

impl Drop for PreparedKeys<'_> {
    fn drop(&mut self) {
        *self.0 = PREPARED_KEYS.with(|slot| slot.take().unwrap_or_default());
    }
}

type Ticket = Arc<Tls12ClientSessionValue>;

#[derive(Default)]
pub(crate) struct Tls12 {
    state: Mutex<Option<CachedConfig>>,
}

impl fmt::Debug for Tls12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12").finish_non_exhaustive()
    }
}

struct CachedConfig {
    trust: Arc<RootCertStore>,
    settings: TlsSettings,
    base: Arc<ClientConfig>,
    ticket: Arc<Mutex<Option<Ticket>>>,
}

impl Tls12 {
    fn config(&self, settings: &TlsSettings, tls: &tls::ClientTls) -> io::Result<HandshakeConfig> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("ResTLS cache unavailable"))?;
        if !state.as_ref().is_some_and(|cached| {
            Arc::ptr_eq(&cached.trust, tls.trust_store()) && &cached.settings == settings
        }) {
            *state = Some(CachedConfig {
                trust: tls.trust_store().clone(),
                settings: settings.clone(),
                base: tls::restls_tls12_config(settings, tls)?,
                ticket: Arc::default(),
            });
        }
        let cached = state.as_ref().expect("ResTLS config is initialized");
        let cached_ticket = cached
            .ticket
            .lock()
            .map_err(|_| io::Error::other("ResTLS ticket unavailable"))?
            .clone();
        // Rustls checks verifier identity on resumption. Keep its verifier and
        // credentials from the cached base, and give this handshake a snapshot
        // so a concurrent connection cannot alter the replayed ClientHello.
        let mut config = (*cached.base).clone();
        let tickets = Arc::new(HandshakeTickets(Mutex::new(TicketExchange {
            offered: cached_ticket,
            received: None,
        })));
        config.resumption = Resumption::store(tickets.clone());
        Ok(HandshakeConfig {
            config: Arc::new(config),
            tickets,
            cache: cached.ticket.clone(),
        })
    }

    pub(super) async fn connect(
        &self,
        mut stream: BoxStream,
        settings: &TlsSettings,
        tls: &tls::ClientTls,
        name: ServerName<'static>,
        key: Key,
        script: &Script,
    ) -> io::Result<BoxStream> {
        let cache = self.config(settings, tls)?;
        let result = handshake(&mut stream, cache.config.clone(), name, &key).await;
        cache.finish(result.as_ref().ok());
        let handshake = result?;
        let incoming = Direction::new(
            key.clone(),
            &handshake.random,
            SERVER,
            0,
            handshake.cover_counter,
        );
        let outgoing = Direction::new(key, &handshake.random, CLIENT, 0, handshake.gcm);
        Ok(Box::new(start(
            stream,
            handshake.cover,
            incoming,
            outgoing,
            handshake.finished,
            script.clone(),
        )))
    }
}

struct HandshakeConfig {
    config: Arc<ClientConfig>,
    cache: Arc<Mutex<Option<Ticket>>>,
    tickets: Arc<HandshakeTickets>,
}

impl HandshakeConfig {
    fn finish(&self, handshake: Option<&Handshake>) {
        let Ok(mut tickets) = self.tickets.0.lock() else {
            return;
        };
        // Rustls keeps the config for the lifetime of the stream. Clear the
        // handshake's ticket snapshot now that the transcript is settled.
        let TicketExchange { offered, received } = std::mem::take(&mut *tickets);
        drop(tickets);
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if handshake.is_some_and(|handshake| handshake.new_ticket) {
            if let Some(ticket) = received {
                *cache = Some(Arc::new(ticket));
                return;
            }
        }
        if !handshake.is_some_and(|handshake| {
            handshake.cover.handshake_kind() == Some(HandshakeKind::Resumed)
        }) && matches!((&*cache, &offered), (Some(saved), Some(offered)) if Arc::ptr_eq(saved, offered))
        {
            *cache = None;
        }
    }
}

#[derive(Default)]
struct TicketExchange {
    offered: Option<Ticket>,
    received: Option<Tls12ClientSessionValue>,
}

struct HandshakeTickets(Mutex<TicketExchange>);

impl fmt::Debug for HandshakeTickets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeTickets").finish_non_exhaustive()
    }
}

impl ClientSessionStore for HandshakeTickets {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
        if let Ok(mut tickets) = self.0.lock() {
            tickets.received = Some(value);
        }
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.0.lock().ok()?.offered.as_deref().cloned()
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: ServerName<'static>, _: Tls13ClientSessionValue) {}
    fn take_tls13_ticket(&self, _: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

fn sign_hello(hello: &[u8], key: &[u8; 32], exchanges: &Keys) -> Result<[u8; 32], String> {
    let body = hello.get(4..).ok_or("ResTLS ClientHello is incomplete")?;
    let (start, end) = jls::extensions(body).ok_or("ResTLS ClientHello is missing extensions")?;
    let mut extensions = &body[start..end];
    let mut ticket = &[][..];
    while let Some(header) = extensions.get(..4) {
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let (bytes, remaining) = extensions[4..]
            .split_at_checked(len)
            .ok_or("ResTLS ClientHello has a truncated extension")?;
        if header[..2] == [0, 35] {
            ticket = bytes;
            break;
        }
        extensions = remaining;
    }
    let layout = if ticket.is_empty() {
        &[0, 11, 22, 32][..]
    } else {
        &[0, 8, 16, 24, 32][..]
    };
    let mut id = [0; 32];
    let materials = exchanges
        .iter()
        .flatten()
        .map(|exchange| exchange.pub_key())
        .chain([ticket]);
    for (range, value) in layout.windows(2).zip(materials) {
        let bytes = &mut id[range[0]..range[1]];
        bytes.copy_from_slice(&blake3::keyed_hash(key, value).as_bytes()[..bytes.len()]);
    }
    Ok(id)
}

struct Handshake {
    cover: ClientConnection,
    random: [u8; 32],
    finished: Vec<u8>,
    gcm: bool,
    cover_counter: bool,
    new_ticket: bool,
}

async fn handshake(
    stream: &mut BoxStream,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    key: &[u8; 32],
) -> io::Result<Handshake> {
    let mut keys = [
        Some(GROUPS[0].start().map_err(io::Error::other)?),
        Some(GROUPS[1].start().map_err(io::Error::other)?),
        Some(GROUPS[2].start().map_err(io::Error::other)?),
    ];
    let (mut cover, greeting) =
        jls::tcp_client_with_session_id(&config, name, |hello, _, _| sign_hello(hello, key, &keys))
            .map_err(invalid)?;
    stream.write_all(&greeting).await?;
    stream.flush().await?;
    let mut record = Vec::new();
    let mut outbound = Vec::new();
    let mut finished = Vec::new();
    let mut random: Option<[u8; 32]> = None;
    let mut read_ccs = false;
    let mut wrote_ccs = false;
    let mut authenticated = false;
    let mut cover_counter = false;
    let mut new_ticket = false;
    let mut gcm = false;
    loop {
        if cover.wants_write() {
            outbound.clear();
            while cover.wants_write() {
                cover.write_tls(&mut outbound)?;
            }
            let mut records = outbound.as_slice();
            while !records.is_empty() {
                let size = HEADER + u16::from_be_bytes([records[3], records[4]]) as usize;
                let (record, rest) = records.split_at(size);
                if record[0] == CHANGE_CIPHER {
                    wrote_ccs = true;
                } else if authenticated && wrote_ccs && record[0] == HANDSHAKE {
                    finished.extend_from_slice(record);
                }
                records = rest;
            }
            stream.write_all(&outbound).await?;
            stream.flush().await?;
        }
        if !cover.is_handshaking() {
            break;
        }
        if !read_record(stream, &mut record).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if read_ccs && !authenticated {
            let random = random
                .as_ref()
                .ok_or_else(|| invalid("ResTLS ServerHello missing"))?;
            if record[0] != HANDSHAKE {
                return Err(invalid("ResTLS expected TLS 1.2 ServerFinished"));
            }
            cover_counter = gcm && record.get(HEADER..HEADER + NONCE) == Some(&[0; NONCE]);
            let offset = HEADER + if cover_counter { NONCE } else { 0 };
            let mask = blake3::keyed_hash(key, random);
            for (byte, mask) in record[offset..].iter_mut().zip(&mask.as_bytes()[..16]) {
                *byte ^= mask;
            }
            authenticated = true;
        } else if record[0] == CHANGE_CIPHER {
            read_ccs = true;
        } else if record[0] == HANDSHAKE {
            match record.get(HEADER) {
                Some(2) if random.is_none() => {
                    random = record.get(11..43).and_then(|bytes| bytes.try_into().ok());
                }
                Some(4) => {
                    // RFC 5077 allows a zero-length ticket, which signals
                    // successful negotiation without a resumable ticket.
                    new_ticket = record
                        .get(HEADER + 8..HEADER + 10)
                        .is_some_and(|size| size != [0, 0]);
                }
                _ => {}
            }
        }
        {
            let _keys = PreparedKeys::activate(&mut keys);
            feed_tls(&mut cover, &record)?;
        }
        if let Some(version) = cover.protocol_version() {
            if version != ProtocolVersion::TLSv1_2 {
                return Err(invalid(
                    "ResTLS version-hint tls12 requires a TLS 1.2 cover",
                ));
            }
            gcm = cover.negotiated_cipher_suite().is_some_and(|cipher| {
                matches!(
                    cipher.suite(),
                    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                )
            });
        }
    }
    let random = random
        .filter(|_| authenticated && wrote_ccs)
        .ok_or_else(|| invalid("ResTLS authenticated TLS 1.2 handshake did not finish"))?;
    let resumed = cover.handshake_kind() == Some(HandshakeKind::Resumed);
    if resumed == finished.is_empty() {
        return Err(invalid(
            "ResTLS TLS 1.2 client Finished was emitted out of order",
        ));
    }
    tracing::debug!(resumed, "ResTLS TLS 1.2 cover established");
    Ok(Handshake {
        cover,
        random,
        finished,
        gcm,
        cover_counter,
        new_ticket,
    })
}
