//! Shadowsocks AEAD 2017 (SIP004) TCP client stream and UDP packet codec.
//!
//! TCP, exactly as the pinned Mihomo's `transport/shadowsocks/shadowaead`
//! `Writer`/`Reader` lay it out: `salt || chunk || chunk ...`, where one chunk
//! is two sealed records under consecutive nonces -
//! `AEAD_seal(nonce, u16-BE length)` then `AEAD_seal(nonce + 1, payload)`,
//! AAD empty, nonce incremented little-endian (SIP004). The salt is `key_len`
//! bytes and the first payload chunk carries the target address, so the server
//! sees the destination before any tunneled bytes.
//! UDP: `salt || sealed(datagram)`; the datagram starts with the SOCKS5-style
//! target address, so a UDP association reuses [`SocksAddr`](super::SocksAddr).

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use aes::Aes192;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::AesGcm;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use rand::RngCore;
use ring::aead as ring_aead;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::keys::{evp_bytes_to_key, hkdf_sha1_with_salt};
use crate::proxies::{ShadowsocksCipher, ShadowsocksOutbound, SsCipher};

const TAG_LEN: usize = 16;
const MAX_PAYLOAD: usize = 0x3FFF;
const SEALED_LENGTH: usize = 2 + TAG_LEN;
const MAX_SEALED_PAYLOAD: usize = MAX_PAYLOAD + TAG_LEN;

/// aes-gcm 0.10 only aliases the 128/256-bit AES-GCM types; shadowsocks'
/// aes-192-gcm is the same construction with a 24-byte key.
type Aes192Gcm = AesGcm<Aes192, U12>;

enum Aead {
    // ring selects a hardware backend at runtime, including ARMv8 AES+PMULL.
    RingAes(Box<ring_aead::LessSafeKey>),
    Aes192(Box<Aes192Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
    Xchacha(Box<XChaCha20Poly1305>),
}

impl Aead {
    fn new(cipher: SsCipher, key: &[u8]) -> Aead {
        match cipher {
            SsCipher::Aes128Gcm => Self::ring_aes(&ring_aead::AES_128_GCM, key),
            SsCipher::Aes192Gcm => Aead::Aes192(Box::new(
                Aes192Gcm::new_from_slice(key).expect("24-byte key"),
            )),
            SsCipher::Aes256Gcm => Self::ring_aes(&ring_aead::AES_256_GCM, key),
            SsCipher::Chacha20IetfPoly1305 => Aead::Chacha(Box::new(
                ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            )),
            SsCipher::Xchacha20IetfPoly1305 => Aead::Xchacha(Box::new(
                XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            )),
        }
    }

    fn ring_aes(algorithm: &'static ring_aead::Algorithm, key: &[u8]) -> Self {
        let key = ring_aead::UnboundKey::new(algorithm, key).expect("AES-GCM key length");
        Self::RingAes(Box::new(ring_aead::LessSafeKey::new(key)))
    }

    /// Seal one record in place and return its tag separately so the stream
    /// writer can encrypt directly into its existing output queue.
    fn seal_detached(&self, nonce: &[u8], buffer: &mut [u8]) -> Result<[u8; TAG_LEN], io::Error> {
        let aad: &[u8] = &[];
        let failed = || io::Error::other("shadowsocks seal failed");
        let tag = match self {
            Aead::RingAes(key) => return key
                .seal_in_place_separate_tag(ring_nonce(nonce), ring_aead::Aad::empty(), buffer)
                .map(|tag| tag.as_ref().try_into().expect("AEAD tag length"))
                .map_err(|_| failed()),
            Aead::Aes192(c) => c
                .encrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer)
                .map_err(|_| failed())?,
            Aead::Chacha(c) => c
                .encrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer)
                .map_err(|_| failed())?,
            Aead::Xchacha(c) => c
                .encrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer)
                .map_err(|_| failed())?,
        };
        Ok(tag.into())
    }

    fn open(&self, nonce: &[u8], record: &mut [u8]) -> Result<usize, io::Error> {
        let aad: &[u8] = &[];
        let malformed = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks authentication failed (wrong password, cipher or tampering)",
            )
        };
        if record.len() < TAG_LEN {
            return Err(malformed());
        }
        let len = record.len() - TAG_LEN;
        let (buffer, tag) = record.split_at_mut(len);
        let tag: [u8; TAG_LEN] = tag.try_into().expect("tag length");
        match self {
            Aead::RingAes(key) => key
                .open_in_place_separate_tag(
                    ring_nonce(nonce), ring_aead::Aad::empty(), tag.into(), buffer, 0..,
                )
                .map(|_| ())
                .map_err(|_| malformed()),
            Aead::Aes192(c) => c
                .decrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer, (&tag).into())
                .map_err(|_| malformed()),
            Aead::Chacha(c) => c
                .decrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer, (&tag).into())
                .map_err(|_| malformed()),
            Aead::Xchacha(c) => c
                .decrypt_in_place_detached(GenericArray::from_slice(nonce), aad, buffer, (&tag).into())
                .map_err(|_| malformed()),
        }?;
        Ok(len)
    }
}

fn ring_nonce(nonce: &[u8]) -> ring_aead::Nonce {
    ring_aead::Nonce::assume_unique_for_key(nonce.try_into().expect("AES-GCM nonce length"))
}

fn increment(nonce: &mut [u8]) {
    // SIP004 increments the nonce little-endian (Go shadowaead: `increment`).
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

pub(super) fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

/// Derive the per-connection AEAD from password and salt.
fn session_aead(cipher: SsCipher, password: &str, salt: &[u8]) -> Aead {
    // Mihomo `core.Kdf(password)` derives the pre-shared key at the cipher's
    // fixed key size, and `shadowaead.metaCipher.Encrypter/Decrypter` run
    // HKDF-SHA1 with the connection salt and info "ss-subkey" to get the
    // session subkey.
    let psk = evp_bytes_to_key(password.as_bytes(), cipher.psk_len());
    let subkey = hkdf_sha1_with_salt(salt, &psk, cipher.key_len());
    Aead::new(cipher, &subkey)
}

/// Seal one datagram payload (length prefix included in the AEAD layout).
fn seal_datagram(cipher: SsCipher, password: &str, plaintext: &[u8]) -> Vec<u8> {
    let salt = random_bytes(cipher.key_len());
    let aead = session_aead(cipher, password, &salt);
    let salt_len = salt.len();
    let mut out = salt;
    out.reserve(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let nonce = vec![0u8; cipher.nonce_len()];
    let tag = aead.seal_detached(&nonce, &mut out[salt_len..]).expect("datagram seal");
    out.extend_from_slice(&tag);
    out
}

fn open_datagram(cipher: SsCipher, password: &str, packet: &[u8]) -> io::Result<Vec<u8>> {
    let key_len = cipher.key_len();
    if packet.len() < key_len + TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowsocks datagram too short",
        ));
    }
    let aead = session_aead(cipher, password, &packet[..key_len]);
    let mut body = packet[key_len..].to_vec();
    let nonce = vec![0u8; cipher.nonce_len()];
    let len = aead.open(&nonce, &mut body)?;
    body.truncate(len);
    Ok(body)
}

/// Length or address as the datagram prefix payload, used by the UDP tests.
pub fn datagram_plaintext(address_prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = address_prefix.to_vec();
    out.extend_from_slice(payload);
    out
}

pub struct SsDatagram {
    pub cipher: SsCipher,
    pub password: String,
}

impl SsDatagram {
    pub fn encode(&self, plaintext: &[u8]) -> Vec<u8> {
        seal_datagram(self.cipher, &self.password, plaintext)
    }

    pub fn decode(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        open_datagram(self.cipher, &self.password, packet)
    }
}

/// Client-side AEAD stream over an established TCP connection to the server.
///
/// The server answers with its own salt; the read cipher is derived from that
/// salt on the first read, independently from the write cipher (SIP004).
pub struct SsStream<S> {
    inner: S,
    cipher: SsCipher,
    psk: Vec<u8>,
    write_aead: Aead,
    read_aead: Option<Aead>,
    /// The server's salt is read incrementally; a poll may end midway.
    read_salt: Vec<u8>,
    read_salt_filled: usize,
    write_nonce: Vec<u8>,
    read_nonce: Vec<u8>,
    /// Bytes waiting to be sent. The first write can include the salt, target
    /// and payload.
    write_buf: Vec<u8>,
    write_pos: usize,
    write_state: WriteState,
    /// One buffer for the sealed length, sealed payload and remaining plaintext.
    read_buf: Vec<u8>,
    read_state: ReadState,
    read_pos: usize,
}

enum WriteState {
    Ready,
    DrainingPayload,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Length,
    Payload(usize),
    Plaintext(usize),
}

impl<S> SsStream<S> {
    /// Seal one chunk: `AEAD(u16-BE length)` and `AEAD(payload)` under
    /// consecutive nonces, as Mihomo's `shadowaead.Writer.Write` writes it.
    fn queue_chunk(&mut self, payload: &[u8]) {
        debug_assert!(payload.len() <= MAX_PAYLOAD);
        self.write_buf.reserve(SEALED_LENGTH + payload.len() + TAG_LEN);
        let mut length = (payload.len() as u16).to_be_bytes();
        let length_tag = self.write_aead
            .seal_detached(&self.write_nonce, &mut length)
            .expect("seal length record");
        increment(&mut self.write_nonce);
        self.write_buf.extend_from_slice(&length);
        self.write_buf.extend_from_slice(&length_tag);
        let start = self.write_buf.len();
        self.write_buf.extend_from_slice(payload);
        let body_tag = self.write_aead
            .seal_detached(&self.write_nonce, &mut self.write_buf[start..])
            .expect("seal payload record");
        increment(&mut self.write_nonce);
        self.write_buf.extend_from_slice(&body_tag);
    }

    /// Queue the target address as the first encrypted chunk.
    pub fn queue_address(&mut self, address: &[u8]) {
        self.queue_chunk(address);
    }
}

impl<S: AsyncWrite + Unpin> SsStream<S> {
    fn poll_write_queue(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.write_state, WriteState::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while self.write_pos < self.write_buf.len() {
            let result = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]));
            let error = match result {
                Ok(n) if n != 0 => {
                    self.write_pos += n;
                    continue;
                }
                Ok(_) => io::Error::new(io::ErrorKind::WriteZero, "shadowsocks peer closed"),
                Err(error) => error,
            };
            // A failed record may already be partially on the wire. Any
            // subsequent attempt must fail instead of sending it again.
            self.write_state = WriteState::Failed;
            return Poll::Ready(Err(error));
        }
        self.write_buf.clear();
        self.write_pos = 0;
        self.write_state = WriteState::Ready;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Drain the previously accepted payload before accepting another. A
        // queued opener can share the first record's write to the transport.
        if !matches!(this.write_state, WriteState::Ready) {
            ready!(this.poll_write_queue(cx))?;
        }
        let len = buf.len().min(MAX_PAYLOAD);
        this.queue_chunk(&buf[..len]);
        this.write_state = WriteState::DrainingPayload;
        if let Poll::Ready(Err(error)) = this.poll_write_queue(cx) {
            return Poll::Ready(Err(error));
        }
        // Once sealed, the bytes belong to the writer even if the transport
        // is blocked. Pending always leaves the current caller buffer untouched.
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_write_queue(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut *self).poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.read_aead.is_none() {
            if !ready!(read_exact_poll(
                &mut this.inner, cx, &mut this.read_salt, &mut this.read_salt_filled,
            ))? {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "shadowsocks server closed before its salt",
                )));
            }
            let key_len = this.cipher.key_len();
            let subkey = hkdf_sha1_with_salt(&this.read_salt, &std::mem::take(&mut this.psk), key_len);
            this.read_aead = Some(Aead::new(this.cipher, &subkey));
        }
        loop {
            let record_len = match this.read_state {
                ReadState::Length => SEALED_LENGTH,
                ReadState::Payload(len) => len + TAG_LEN,
                ReadState::Plaintext(len) => {
                    let n = buf.remaining().min(len - this.read_pos);
                    buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                    this.read_pos += n;
                    if this.read_pos == len {
                        this.read_state = ReadState::Length;
                        this.read_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
            };
            if this.read_buf.len() < record_len {
                // Grow geometrically up to one record. Keep it initialized
                // so the next record only overwrites bytes read from the wire.
                let len = (this.read_buf.len() * 2).max(record_len).min(MAX_SEALED_PAYLOAD);
                this.read_buf.reserve_exact(len - this.read_buf.len());
                this.read_buf.resize(len, 0);
            }
            let record = &mut this.read_buf[..record_len];
            if !ready!(read_exact_poll(
                &mut this.inner, cx, record, &mut this.read_pos,
            ))? {
                if this.read_state == ReadState::Length && this.read_pos == 0 {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "shadowsocks record ended before it was complete",
                )));
            }
            let plaintext_len = this.read_aead.as_ref().expect("derived above")
                .open(&this.read_nonce, record)?;
            increment(&mut this.read_nonce);
            this.read_pos = 0;
            if this.read_state == ReadState::Length {
                let declared = u16::from_be_bytes([this.read_buf[0], this.read_buf[1]]) as usize & MAX_PAYLOAD;
                if declared == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadowsocks zero-length chunk",
                    )));
                }
                this.read_state = ReadState::Payload(declared);
            } else {
                this.read_state = ReadState::Plaintext(plaintext_len);
            }
        }
    }
}

/// Fill one record across polls. A clean EOF is checked by the frame reader.
fn read_exact_poll<R: AsyncRead + Unpin>(
    reader: &mut R,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    filled: &mut usize,
) -> Poll<io::Result<bool>> {
    while *filled < buf.len() {
        let mut view = ReadBuf::new(&mut buf[*filled..]);
        ready!(Pin::new(&mut *reader).poll_read(cx, &mut view))?;
        if view.filled().is_empty() {
            return Poll::Ready(Ok(false));
        }
        *filled += view.filled().len();
    }
    Poll::Ready(Ok(true))
}

/// Dial the Shadowsocks server for `target`. The SIP004 opener is sent on the
/// first payload write or flush.
pub async fn dial(
    option: &ShadowsocksOutbound,
    target: &super::Target,
    tls: &super::tls::ClientTls,
) -> Result<super::Dialed, super::DialError> {
    let tcp = super::connect_tcp(&option.server, option.port).await?;
    let server = tcp.peer_addr().map_err(|e| super::handshake("ss", e))?;
    let stream = connect_outbound(tcp, option, target, tls)
        .await
        .map_err(|e| super::handshake("ss", e))?;
    Ok(super::Dialed { stream, server, setup: super::DialSetup::Fresh })
}

pub(super) async fn connect_outbound<S>(
    inner: S,
    option: &ShadowsocksOutbound,
    target: &super::Target,
    tls: &super::tls::ClientTls,
) -> io::Result<super::BoxStream>
where
    S: super::Stream + 'static,
{
    use crate::proxies::SsPlugin;

    let stream: super::BoxStream = match option.plugin.as_deref() {
        None => return connect_cipher(inner, option, target).await,
        Some(SsPlugin::ObfsHttp { host }) => {
            Box::new(super::simple_obfs::HttpObfs::with_host(inner, host, option.port))
        }
        Some(SsPlugin::ObfsTls { host }) => {
            Box::new(super::simple_obfs::TlsObfs::new(inner, host))
        }
        Some(SsPlugin::ShadowTls { tls: settings, password, version }) => {
            Box::pin(super::shadow_tls::wrap_configured(
                Box::new(inner), &option.server, settings, tls, password.expose(), *version,
            )).await?
        }
        Some(SsPlugin::Restls { tls: settings, security }) => {
            Box::pin(super::restls::connect(
                Box::new(inner), &option.server, settings, tls,
                security,
            )).await?
        }
        Some(SsPlugin::Jls { tls: settings, username, password }) => {
            let credentials = super::jls::JlsCredentials {
                username: username.expose().to_owned(),
                password: password.expose().to_owned(),
            };
            Box::new(Box::pin(super::tls_io::connect_jls(
                Box::new(inner), &option.server, settings, tls, &credentials,
            )).await?)
        }
        Some(SsPlugin::WebSocket(plugin)) => {
            Box::pin(super::ss_websocket::connect(
                Box::new(inner), &option.server, plugin, tls,
            )).await?
        }
    };
    connect_cipher(stream, option, target).await
}

async fn connect_cipher<S>(
    inner: S,
    option: &ShadowsocksOutbound,
    target: &super::Target,
) -> io::Result<super::BoxStream>
where
    S: AsyncWrite + AsyncRead + Send + Unpin + 'static,
{
    match option.cipher {
        ShadowsocksCipher::Aead2017(cipher) => Ok(Box::new(
            connect(inner, cipher, option.password.expose(), &super::SocksAddr::encode(target)).await?,
        )),
        ShadowsocksCipher::Aead2022(cipher) => {
            let config = ss2022_config(option, cipher)?;
            Ok(Box::new(shadowsocks::ProxyClientStream::from_stream(
                ss2022_context().clone(),
                inner,
                &config,
                ss2022_address(target),
            )))
        }
    }
}

fn ss2022_config(
    option: &ShadowsocksOutbound,
    cipher: shadowsocks::crypto::CipherKind,
) -> io::Result<shadowsocks::ServerConfig> {
    shadowsocks::ServerConfig::new(
        (option.server.clone(), option.port),
        option.password.expose(),
        cipher,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Shadowsocks 2022 key"))
}

fn ss2022_context() -> &'static shadowsocks::context::SharedContext {
    static CONTEXT: std::sync::OnceLock<shadowsocks::context::SharedContext> = std::sync::OnceLock::new();
    CONTEXT.get_or_init(|| {
        shadowsocks::context::Context::new_shared(shadowsocks::config::ServerType::Local)
    })
}

fn ss2022_address(target: &super::Target) -> shadowsocks::relay::socks5::Address {
    use shadowsocks::relay::socks5::Address;
    match target.host.parse::<std::net::IpAddr>() {
        Ok(ip) => Address::SocketAddress(std::net::SocketAddr::new(ip, target.port)),
        Err(_) => Address::DomainNameAddress(target.host.clone(), target.port),
    }
}

pub(super) struct Ss2022Datagram {
    server: shadowsocks::ServerConfig,
    control: shadowsocks::relay::udprelay::options::UdpSocketControlData,
    replies: std::collections::HashMap<u64, ReplyWindow>,
}

struct ReplyWindow {
    latest: u64,
    seen: u128,
    last_seen: std::time::Instant,
}

impl Ss2022Datagram {
    pub(super) fn new(option: &ShadowsocksOutbound, cipher: shadowsocks::crypto::CipherKind) -> io::Result<Self> {
        let mut control = shadowsocks::relay::udprelay::options::UdpSocketControlData::default();
        control.client_session_id = rand::random();
        Ok(Self {
            server: ss2022_config(option, cipher)?,
            control,
            replies: Default::default(),
        })
    }

    pub(super) fn encode(&mut self, target: &super::Target, payload: &[u8]) -> io::Result<bytes::BytesMut> {
        let mut packet = bytes::BytesMut::new();
        if payload.is_empty() {
            // The upstream codec leaves padding in reserved capacity for an
            // empty datagram. Initialize that capacity before any padding is sealed.
            packet.resize(2048, 0);
            packet.clear();
        }
        self.control.packet_id = self.control.packet_id.checked_add(1)
            .ok_or_else(|| io::Error::other("Shadowsocks 2022 UDP session exhausted"))?;
        shadowsocks::relay::udprelay::crypto_io::encrypt_client_payload(
            ss2022_context(),
            self.server.method(),
            self.server.key(),
            &ss2022_address(target),
            &self.control,
            self.server.identity_keys(),
            payload,
            &mut packet,
        );
        Ok(packet)
    }

    pub(super) fn decode(&mut self, packet: &mut [u8]) -> Option<(super::Target, usize)> {
        use shadowsocks::relay::socks5::Address;

        let (length, address, control) = shadowsocks::relay::udprelay::crypto_io::decrypt_server_payload(
            ss2022_context(),
            self.server.method(),
            self.server.key(),
            packet,
        ).ok()?;
        let control = control?;
        if control.client_session_id != self.control.client_session_id {
            return None;
        }

        // Replies have timestamps checked by the wire codec. Keep the packet
        // window for their full replay lifetime, including future clock skew.
        let now = std::time::Instant::now();
        self.replies.retain(|_, window| now.duration_since(window.last_seen) < std::time::Duration::from_secs(60));
        if self.replies.len() >= 8 && !self.replies.contains_key(&control.server_session_id) {
            return None;
        }
        let window = self.replies.entry(control.server_session_id)
            .or_insert(ReplyWindow { latest: control.packet_id, seen: 0, last_seen: now });
        if control.packet_id > window.latest {
            let shift = control.packet_id - window.latest;
            window.seen = if shift >= 128 { 0 } else { window.seen << shift };
            window.latest = control.packet_id;
        }
        let bit = 1u128.checked_shl((window.latest - control.packet_id).try_into().ok()?)?;
        if window.seen & bit != 0 {
            return None;
        }
        window.seen |= bit;
        window.last_seen = now;
        let (host, port) = match address {
            Address::SocketAddress(addr) => (addr.ip().to_string(), addr.port()),
            Address::DomainNameAddress(host, port) => (host, port),
        };
        Some((super::Target { host, port }, length))
    }
}

/// Wrap an established stream and queue the SIP004 salt and address together.
pub async fn connect<S>(
    inner: S,
    cipher: SsCipher,
    password: &str,
    address: &[u8],
) -> io::Result<SsStream<S>>
where
    S: AsyncWrite + AsyncRead + Unpin,
{
    connect_inner(inner, cipher, password, Some(address)).await
}

/// Wrap an established stream as a bare AEAD layer (no SOCKS target frame):
/// the first payload is whatever the caller writes next. Mihomo's
/// `core.Cipher.StreamConn` is used this way by trojan's `ss-opts`, where the
/// trojan header follows the salt as the first AEAD chunk.
pub async fn connect_layer<S>(
    inner: S,
    cipher: SsCipher,
    password: &str,
) -> io::Result<SsStream<S>>
where
    S: AsyncWrite + AsyncRead + Unpin,
{
    connect_inner(inner, cipher, password, None).await
}

async fn connect_inner<S>(
    inner: S,
    cipher: SsCipher,
    password: &str,
    address: Option<&[u8]>,
) -> io::Result<SsStream<S>>
where
    S: AsyncWrite + AsyncRead + Unpin,
{
    let salt = random_bytes(cipher.key_len());
    let mut stream = layer_with_salt(inner, cipher, password, &salt);
    if let Some(address) = address {
        // A dial may be abandoned or superseded before the relay is used.
        // Queue the whole opener for its first write or server-first flush.
        stream.write_buf = salt;
        stream.queue_address(address);
    } else {
        stream.inner.write_all(&salt).await?;
        stream.inner.flush().await?;
    }
    Ok(stream)
}

/// Initialize the AEAD layer with a salt sent by the carrier or queued by the caller.
pub(super) fn layer_with_salt<S>(
    inner: S,
    cipher: SsCipher,
    password: &str,
    salt: &[u8],
) -> SsStream<S> {
    let psk = evp_bytes_to_key(password.as_bytes(), cipher.psk_len());
    let write_subkey = hkdf_sha1_with_salt(salt, &psk, cipher.key_len());
    SsStream {
        inner,
        cipher,
        write_aead: Aead::new(cipher, &write_subkey),
        psk,
        read_aead: None,
        read_salt: vec![0u8; cipher.key_len()],
        read_salt_filled: 0,
        write_nonce: vec![0u8; cipher.nonce_len()],
        read_nonce: vec![0u8; cipher.nonce_len()],
        write_buf: Vec::new(),
        write_pos: 0,
        write_state: WriteState::Ready,
        read_buf: Vec::new(),
        read_state: ReadState::Length,
        read_pos: 0,
    }
}

/// Read helper for the tests: consume one `AsyncRead` fully.
pub async fn read_to_end<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn target_opener_is_sent_on_first_write_or_flush() {
        let cipher = SsCipher::Aes128Gcm;
        let password = "fixture";
        let address = b"\x01\x7f\x00\x00\x01\x01\xbb";
        for payload in [b"".as_slice(), b"first request"] {
            let (client, mut peer) = tokio::io::duplex(256);
            let mut stream = connect(client, cipher, password, address).await.unwrap();
            let mut first_byte = [0; 1];
            assert!(peer.read_exact(&mut first_byte).now_or_never().is_none());

            if payload.is_empty() {
                stream.flush().await.unwrap();
            } else {
                stream.write_all(payload).await.unwrap();
            }

            let mut peer = layer_with_salt(peer, cipher, password, &[0; 16]);
            let mut received = vec![0; address.len() + payload.len()];
            tokio::time::timeout(std::time::Duration::from_secs(1), peer.read_exact(&mut received))
                .await.unwrap().unwrap();
            assert_eq!(&received[..address.len()], address);
            assert_eq!(&received[address.len()..], payload);
        }
    }

    #[tokio::test]
    async fn cancelled_write_does_not_send_or_replace_the_next_payload() {
        let cipher = SsCipher::Aes128Gcm;
        let password = "fixture";
        let address = b"\x01\x7f\x00\x00\x01\x01\xbb";
        let (client, peer) = tokio::io::duplex(1);
        let mut stream = connect(client, cipher, password, address).await.unwrap();
        let mut expected = address.to_vec();
        if let Some(accepted) = stream.write(b"sent").now_or_never() {
            assert_eq!(accepted.unwrap(), 4);
            expected.extend_from_slice(b"sent");
        }
        assert!(stream.write(b"drop").now_or_never().is_none());
        expected.extend_from_slice(b"next");

        let mut peer = layer_with_salt(peer, cipher, password, &[0; 16]);
        let received = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let ((), bytes) = tokio::join!(async {
                stream.write_all(b"next").await.unwrap();
                stream.shutdown().await.unwrap();
            }, read_to_end(&mut peer));
            bytes.unwrap()
        }).await.unwrap();
        assert_eq!(received, expected);
    }

    /// Server side of the bare AEAD layer: read the client salt, derive the
    /// read cipher, then open one chunk. Proves `connect_layer` emits no
    /// address frame: the first plaintext chunk is exactly what the caller
    /// wrote.
    #[tokio::test]
    async fn connect_layer_seals_the_first_payload_without_an_address_frame() {
        // The small transport buffer splits both encrypted record types across polls.
        let (client, server) = tokio::io::duplex(7);
        let password = "layer-pw";
        let cipher = SsCipher::Aes128Gcm;
        let expected = b"\x01\x02header-after-salt".to_vec();
        let reply: Vec<u8> = (0..(2 * MAX_PAYLOAD + 41)).map(|index| index as u8).collect();
        let response = reply.clone();
        let server_task = tokio::spawn(async move {
            let mut server = server;
            let mut salt = vec![0u8; cipher.key_len()];
            server.read_exact(&mut salt).await.expect("salt");
            let aead = session_aead(cipher, password, &salt);
            let mut nonce = vec![0u8; cipher.nonce_len()];
            let mut sealed_len = vec![0u8; 2 + TAG_LEN];
            server.read_exact(&mut sealed_len).await.expect("length");
            aead.open(&nonce, &mut sealed_len).expect("open length");
            increment(&mut nonce);
            let declared = u16::from_be_bytes([sealed_len[0], sealed_len[1]]) as usize;
            let mut sealed = vec![0u8; declared + TAG_LEN];
            server.read_exact(&mut sealed).await.expect("payload");
            let len = aead.open(&nonce, &mut sealed).expect("open payload");
            sealed.truncate(len);
            let salt = [0x42; 16];
            server.write_all(&salt).await.expect("server salt");
            let mut server = layer_with_salt(server, cipher, password, &salt);
            // A near-maximum first chunk followed by full-size chunks must
            // not make the receiver keep an oversized per-connection buffer.
            let (first, rest) = response.split_at(12 * 1024);
            server.write_all(first).await.expect("first response chunk");
            server.write_all(rest).await.expect("fragmented response");
            server.shutdown().await.expect("server EOF");
            sealed
        });
        let mut stream = connect_layer(client, cipher, password)
            .await
            .expect("layer");
        stream.write_all(&expected).await.expect("write");
        stream.flush().await.expect("flush");
        assert_eq!(read_to_end(&mut stream).await.expect("read response"), reply);
        assert_eq!(server_task.await.expect("server"), expected);
        assert!(stream.read_buf.capacity() <= MAX_SEALED_PAYLOAD,
            "receive capacity was {} bytes", stream.read_buf.capacity());
    }

    /// Every implemented cipher (including aes-192-gcm's 24-byte key and
    /// XChaCha20-Poly1305's 24-byte nonce) seals/opens the bare layer with the
    /// cipher's own key and nonce sizes, as `core.PickCipher` selects them.
    #[tokio::test]
    async fn connect_layer_roundtrips_every_implemented_cipher() {
        for cipher in [
            SsCipher::Aes128Gcm,
            SsCipher::Aes192Gcm,
            SsCipher::Aes256Gcm,
            SsCipher::Chacha20IetfPoly1305,
            SsCipher::Xchacha20IetfPoly1305,
        ] {
            let (client, server) = tokio::io::duplex(4096);
            let password = "layer-pw";
            let expected = b"header-after-salt".to_vec();
            let server_task = tokio::spawn(async move {
                let mut server = server;
                let mut salt = vec![0u8; cipher.key_len()];
                server.read_exact(&mut salt).await.expect("salt");
                let aead = session_aead(cipher, password, &salt);
                let mut nonce = vec![0u8; cipher.nonce_len()];
                let mut sealed_len = vec![0u8; 2 + TAG_LEN];
                server.read_exact(&mut sealed_len).await.expect("length");
                aead.open(&nonce, &mut sealed_len).expect("open length");
                increment(&mut nonce);
                let declared = u16::from_be_bytes([sealed_len[0], sealed_len[1]]) as usize;
                let mut sealed = vec![0u8; declared + TAG_LEN];
                server.read_exact(&mut sealed).await.expect("payload");
                let len = aead.open(&nonce, &mut sealed).expect("open payload");
                sealed.truncate(len);
                sealed
            });
            let mut stream = connect_layer(client, cipher, password)
                .await
                .expect("layer");
            stream.write_all(&expected).await.expect("write");
            stream.flush().await.expect("flush");
            assert_eq!(server_task.await.expect("server"), expected, "{cipher:?}");
        }
    }

    /// The UDP datagram codec follows the same cipher selection; a wrong
    /// password must still fail authentication.
    #[tokio::test]
    async fn datagram_codec_roundtrips_every_implemented_cipher() {
        for cipher in [
            SsCipher::Aes128Gcm,
            SsCipher::Aes192Gcm,
            SsCipher::Aes256Gcm,
            SsCipher::Chacha20IetfPoly1305,
            SsCipher::Xchacha20IetfPoly1305,
        ] {
            let payload = b"datagram";
            let sealed = seal_datagram(cipher, "pw", payload);
            assert_eq!(
                sealed.len(),
                cipher.key_len() + payload.len() + TAG_LEN,
                "{cipher:?}"
            );
            assert_eq!(
                open_datagram(cipher, "pw", &sealed).expect("open"),
                payload,
                "{cipher:?}"
            );
            assert!(
                open_datagram(cipher, "other", &sealed).is_err(),
                "{cipher:?}"
            );
        }
    }
}
