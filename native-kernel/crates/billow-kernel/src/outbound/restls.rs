//! ResTLS over a TLS cover connection. Rustls validates the TLS transcript
//! and cover identity before the authenticated application records start.
mod legacy;
mod script;

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rand::{Rng, RngCore};
use subtle::ConstantTimeEq;
use tokio::io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use super::{BoxStream, jls, tls};
use crate::proxies::{RestlsSettings, TlsSettings};

pub(crate) use legacy::Tls12;
pub(super) use legacy::tls12_groups;
pub(crate) use script::Script;

const HEADER: usize = 5;
const HANDSHAKE: u8 = 22;
const CHANGE_CIPHER: u8 = 20;
const DATA: u8 = 23;
const ALERT: u8 = 21;
const AUTH: usize = 8;
const OVERHEAD: usize = AUTH + 4;
const NONCE: usize = 8;
const LIMIT: usize = 16_384;
const PIPE_CAPACITY: usize = 32 * 1024;
const SERVER: &[u8] = b"server-to-client";
const CLIENT: &[u8] = b"client-to-server";

type Key = Arc<Zeroizing<[u8; 32]>>;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn sign_hello(message: &[u8], key: &[u8; 32], mut id: [u8; 32]) -> Result<[u8; 32], String> {
    let body = message.get(4..).ok_or("ResTLS ClientHello is incomplete")?;
    let (start, end) = jls::extensions(body).ok_or("ResTLS ClientHello is missing extensions")?;
    let mut extensions = &body[start..end];
    while let Some(header) = extensions.get(..4) {
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        let (data, remaining) = extensions[4..]
            .split_at_checked(length)
            .ok_or("ResTLS ClientHello has a truncated extension")?;
        if header[..2] == [0, 51] {
            let mut shares = data
                .get(2..)
                .filter(|shares| !shares.is_empty())
                .ok_or("ResTLS ClientHello has no key shares")?;
            let mut auth = blake3::Hasher::new_keyed(key);
            while !shares.is_empty() {
                let entry = shares
                    .get(..4)
                    .ok_or("ResTLS ClientHello has a truncated key share")?;
                let size = u16::from_be_bytes([entry[2], entry[3]]) as usize;
                let (public, remaining) = shares[4..]
                    .split_at_checked(size)
                    .ok_or("ResTLS ClientHello has a truncated key share")?;
                auth.update(&entry[..2]);
                auth.update(public);
                shares = remaining;
            }
            id[..16].copy_from_slice(&auth.finalize().as_bytes()[..16]);
            return Ok(id);
        }
        extensions = remaining;
    }
    Err("ResTLS ClientHello is missing key shares".into())
}

async fn read_record(
    stream: &mut (impl AsyncRead + Unpin),
    record: &mut Vec<u8>,
) -> io::Result<bool> {
    record.resize(HEADER, 0);
    let read = stream.read(record).await?;
    if read == 0 {
        return Ok(false);
    }
    if read < HEADER {
        stream.read_exact(&mut record[read..]).await?;
    }
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if len > LIMIT + 256 {
        return Err(invalid("ResTLS record exceeds the TLS 1.3 limit"));
    }
    record.resize(HEADER + len, 0);
    stream.read_exact(&mut record[HEADER..]).await?;
    Ok(true)
}

fn feed_tls(
    connection: &mut rustls::ClientConnection,
    mut record: &[u8],
) -> io::Result<rustls::IoState> {
    loop {
        connection.read_tls(&mut record)?;
        let state = connection
            .process_new_packets()
            .map_err(|error| invalid(format!("ResTLS cover TLS: {error}")))?;
        if record.is_empty() {
            return Ok(state);
        }
    }
}

pub(super) async fn connect(
    mut stream: BoxStream,
    server: &str,
    settings: &TlsSettings,
    tls: &tls::ClientTls,
    security: &RestlsSettings,
) -> io::Result<BoxStream> {
    let host = settings.sni.as_deref().unwrap_or(server);
    let name = if host.is_empty() {
        if !settings.skip_cert_verify
            && settings.name_cert_verify.is_none()
            && settings.fingerprint.is_none()
        {
            return Err(invalid(
                "ResTLS needs a host or an explicit certificate verification option",
            ));
        }
        // An explicit empty plugin host omits SNI. Rustls never sends SNI
        // for an IP and the configured verifier does not use this address.
        rustls_pki_types::ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into())
    } else {
        rustls_pki_types::ServerName::try_from(host.to_owned())
            .map_err(|error| invalid(format!("ResTLS server name: {error}")))?
    };
    let key = Arc::new(Zeroizing::new(blake3::derive_key(
        "restls-traffic-key",
        security.password.expose().as_bytes(),
    )));
    if let Some(legacy) = &security.tls12 {
        return Box::pin(legacy.connect(stream, settings, tls, name, key, &security.script)).await;
    }
    let config = tls::restls_client_config(settings, tls)?;
    let (mut connection, greeting) =
        jls::tcp_client_with_session_id(&config, name, |hello, _, id| sign_hello(hello, &key, id))
            .map_err(invalid)?;
    stream.write_all(&greeting).await?;
    stream.flush().await?;
    let mut record = Vec::new();
    let mut random = None;
    let mut encrypted_from_server = 0u64;
    let mut finished = Vec::new();
    let mut encrypted_from_client = 0u64;
    let mut outbound = Vec::new();
    loop {
        if connection.wants_write() {
            outbound.clear();
            while connection.wants_write() {
                connection.write_tls(&mut outbound)?;
            }
            let mut records = outbound.as_slice();
            while !records.is_empty() {
                let size = HEADER + u16::from_be_bytes([records[3], records[4]]) as usize;
                let (record, rest) = records.split_at(size);
                if record[0] == DATA {
                    finished.clear();
                    finished.extend_from_slice(record);
                    encrypted_from_client += 1;
                }
                records = rest;
            }
            stream.write_all(&outbound).await?;
            stream.flush().await?;
        }
        if !connection.is_handshaking() {
            break;
        }
        if !read_record(&mut stream, &mut record).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if record[0] == HANDSHAKE && record.get(HEADER) == Some(&2) && random.is_none() {
            random = record.get(11..43).and_then(|bytes| bytes.try_into().ok());
        }
        if record[0] == DATA {
            if encrypted_from_server == 0 {
                let random: &[u8; 32] = random
                    .as_ref()
                    .ok_or_else(|| invalid("ResTLS ServerHello missing"))?;
                let mask = blake3::keyed_hash(&key, random);
                for (byte, mask) in record[HEADER..].iter_mut().zip(&mask.as_bytes()[..16]) {
                    *byte ^= mask;
                }
            }
            encrypted_from_server += 1;
        }
        feed_tls(&mut connection, &record)?;
    }
    let random = random
        .filter(|_| encrypted_from_server > 0 && !finished.is_empty())
        .ok_or_else(|| invalid("ResTLS authenticated handshake did not finish"))?;
    // The pinned listener includes extra encrypted cover records seen before
    // its first application frame in the server-to-client record counter.
    let expected = if encrypted_from_client > 1 { 5 } else { 4 };
    let incoming = Direction::new(
        key.clone(),
        &random,
        SERVER,
        encrypted_from_server.saturating_sub(expected),
        false,
    );
    let outgoing = Direction::new(key, &random, CLIENT, 0, false);
    Ok(Box::new(start(
        stream,
        connection,
        incoming,
        outgoing,
        finished,
        security.script.clone(),
    )))
}

struct Direction {
    seed: blake3::Hasher,
    next: u64,
    explicit_nonce: bool,
}

impl Direction {
    fn new(key: Key, random: &[u8; 32], direction: &[u8], next: u64, explicit_nonce: bool) -> Self {
        let mut seed = blake3::Hasher::new_keyed(&key);
        seed.update(random);
        seed.update(direction);
        Self {
            seed,
            next,
            explicit_nonce,
        }
    }

    fn header(&self) -> usize {
        HEADER + if self.explicit_nonce { NONCE } else { 0 }
    }

    fn max_data(&self) -> usize {
        LIMIT + HEADER - self.header() - OVERHEAD
    }

    fn hash(&self) -> blake3::Hasher {
        let mut hash = self.seed.clone();
        hash.update(&self.next.to_be_bytes());
        hash
    }

    fn decode(&self, record: &mut [u8]) -> io::Result<Option<(usize, u8)>> {
        let header = self.header();
        let fields = header + AUTH;
        let body = header + OVERHEAD;
        if record.len() < body || record[..3] != [DATA, 3, 3] {
            return Ok(None);
        }
        if self.explicit_nonce && record[HEADER..header] != (self.next + 1).to_be_bytes() {
            return Ok(None);
        }
        let base = self.hash();
        let mut auth = base.clone();
        auth.update(&record[..header]);
        auth.update(&record[fields..]);
        if !bool::from(auth.finalize().as_bytes()[..AUTH].ct_eq(&record[header..fields])) {
            return Ok(None);
        }
        let mut mask = base;
        mask.update(&record[body..][..(record.len() - body).min(32)]);
        for (byte, mask) in record[fields..body]
            .iter_mut()
            .zip(mask.finalize().as_bytes())
        {
            *byte ^= mask;
        }
        let fields = &record[fields..body];
        let n = u16::from_be_bytes([fields[0], fields[1]]) as usize;
        let responses = match fields[2] {
            0 => 0,
            1 => fields[3],
            _ => return Err(invalid("ResTLS peer sent an unknown response command")),
        };
        if n > record.len() - body {
            return Err(invalid("ResTLS payload length exceeds the record"));
        }
        Ok(Some((n, responses)))
    }

    fn encode(
        &self,
        output: &mut Vec<u8>,
        data: &[u8],
        length: usize,
        response: Option<u8>,
        finished: &[u8],
    ) {
        let header = self.header();
        let fields = header + AUTH;
        let body = header + OVERHEAD;
        let length = length.min(self.max_data());
        let payload_len = body - HEADER + length;
        output.clear();
        output.extend_from_slice(&[DATA, 3, 3]);
        output.extend_from_slice(&(payload_len as u16).to_be_bytes());
        if self.explicit_nonce {
            output.extend_from_slice(&(self.next + 1).to_be_bytes());
        }
        output.resize(body, 0);
        output[fields..fields + 2].copy_from_slice(&(data.len() as u16).to_be_bytes());
        if let Some(response) = response {
            output[body - 2..body].copy_from_slice(&[1, response]);
        }
        output.extend_from_slice(data);
        let end = output.len();
        if end < body + length {
            output.resize(body + length, 0);
            rand::thread_rng().fill_bytes(&mut output[end..]);
        }
        let base = self.hash();
        let mut mask = base.clone();
        mask.update(&output[body..][..length.min(32)]);
        for (byte, mask) in output[fields..body]
            .iter_mut()
            .zip(mask.finalize().as_bytes())
        {
            *byte ^= mask;
        }
        let mut auth = base;
        auth.update(finished);
        auth.update(&output[..header]);
        auth.update(&output[fields..]);
        output[header..fields].copy_from_slice(&auth.finalize().as_bytes()[..AUTH]);
    }
}

#[derive(Clone, Copy, Default)]
struct Control {
    received: u64,
    responses: u64,
}

async fn receive(
    mut wire: impl AsyncRead + Unpin,
    app: &mut (impl AsyncWrite + Unpin),
    commands: watch::Sender<Control>,
    mut cover: rustls::ClientConnection,
    mut direction: Direction,
) -> io::Result<()> {
    let mut record = Vec::new();
    let body = direction.header() + OVERHEAD;
    let mut cover_nonce = 0u64;
    while read_record(&mut wire, &mut record).await? {
        if record[0] == ALERT {
            break;
        }
        let packet = direction.decode(&mut record)?;
        direction.next += 1;
        if let Some((n, response)) = packet {
            // Control cannot backpressure the peer's data or stall a
            // full-duplex transfer while the physical writer is busy.
            commands.send_modify(|control| {
                control.received += 1;
                control.responses += u64::from(response);
            });
            app.write_all(&record[body..body + n]).await?;
        } else {
            if direction.explicit_nonce && record.len() >= HEADER + NONCE {
                cover_nonce += 1;
                record[HEADER..HEADER + NONCE].copy_from_slice(&cover_nonce.to_be_bytes());
            }
            let state = feed_tls(&mut cover, &record)?;
            if state.peer_has_closed() {
                break;
            }
            // A genuine carrier ticket or application record is covered by
            // TLS authentication and advances the counter. Its payload stays
            // on the cover connection.
            io::copy(&mut cover.reader(), &mut io::sink()).or_else(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    Ok(0)
                } else {
                    Err(error)
                }
            })?;
        }
    }
    Ok(())
}

async fn send(
    mut app: impl AsyncRead + Unpin,
    mut wire: impl AsyncWrite + Unpin,
    mut commands: watch::Receiver<Control>,
    mut direction: Direction,
    mut finished: Vec<u8>,
    script: Script,
) -> io::Result<()> {
    let mut input = vec![0; direction.max_data()];
    let mut output = Vec::new();
    let (mut pending, mut end) = (0, 0);
    let mut wait_after = None;
    let mut observed = Control::default();
    let mut responses = 0usize;
    let mut commands_open = true;
    loop {
        let control = *commands.borrow_and_update();
        let requested = (control.responses - observed.responses).min(255) as usize;
        responses = (responses + requested).min(255);
        observed = control;
        if let Some(after) = wait_after {
            if control.received == after {
                commands
                    .changed()
                    .await
                    .map_err(|_| io::ErrorKind::UnexpectedEof)?;
                continue;
            }
            wait_after = None;
        }

        if pending == end && responses == 0 {
            tokio::select! {
                biased;
                change = commands.changed(), if commands_open => {
                    commands_open = change.is_ok();
                    continue;
                }
                read = app.read(&mut input) => {
                    end = read?;
                    pending = 0;
                    if end == 0 {
                        break;
                    }
                }
            }
        }
        let step = script.step(direction.next);
        let target = step.map_or(end - pending, |step| step.length());
        let available = if pending == end { 0 } else { end - pending };
        let n = target.min(available).min(input.len());
        let length = if target == 0 {
            rand::thread_rng().gen_range(19..119)
        } else {
            target
        };
        let response = step.and_then(|step| step.respond);
        let fake = responses > 0;
        direction.encode(
            &mut output,
            &input[pending..pending + n],
            length,
            response,
            &finished,
        );
        if !fake && response.is_some_and(|count| count > 0) {
            wait_after = Some(commands.borrow().received);
        }
        wire.write_all(&output).await?;
        wire.flush().await?;
        finished.clear();
        direction.next += 1;
        pending += n;
        responses = responses.saturating_sub(1);
    }
    wire.shutdown().await
}

struct RestlsStream {
    io: aio::DuplexStream,
    received: oneshot::Receiver<io::Result<()>>,
    read_done: bool,
    sent: oneshot::Receiver<io::Result<()>>,
    send_done: bool,
    task: tokio::task::JoinHandle<()>,
}

fn start(
    stream: BoxStream,
    cover: rustls::ClientConnection,
    incoming: Direction,
    outgoing: Direction,
    finished: Vec<u8>,
    script: Script,
) -> RestlsStream {
    let (io, driver) = aio::duplex(PIPE_CAPACITY);
    let (app_read, mut app_write) = aio::split(driver);
    let (wire_read, wire_write) = aio::split(stream);
    let (commands, responses) = watch::channel(Control::default());
    let (received, read_result) = oneshot::channel();
    let (sent, send_result) = oneshot::channel();
    let task = tokio::spawn(async move {
        let work = async {
            let read = async move {
                let result = receive(wire_read, &mut app_write, commands, cover, incoming).await;
                report(received, &result);
                app_write.shutdown().await?;
                result
            };
            let write = async {
                let result =
                    send(app_read, wire_write, responses, outgoing, finished, script).await;
                report(sent, &result);
                result
            };
            tokio::try_join!(read, write)
        };
        if let Err(error) = work.await {
            tracing::debug!(%error, "ResTLS carrier stopped");
        }
    });
    RestlsStream {
        io,
        received: read_result,
        read_done: false,
        sent: send_result,
        send_done: false,
        task,
    }
}

fn report(sender: oneshot::Sender<io::Result<()>>, result: &io::Result<()>) {
    let _ = sender.send(
        result
            .as_ref()
            .map(|()| ())
            .map_err(|error| io::Error::new(error.kind(), error.to_string())),
    );
}

impl Drop for RestlsStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for RestlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_done || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() != before {
            return Poll::Ready(Ok(()));
        }
        let done = ready!(Pin::new(&mut self.received).poll(cx));
        self.read_done = true;
        Poll::Ready(done.unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into())))
    }
}

impl AsyncWrite for RestlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.io).poll_shutdown(cx))?;
        if self.send_done {
            return Poll::Ready(Ok(()));
        }
        let done = ready!(Pin::new(&mut self.sent).poll(cx));
        self.send_done = true;
        Poll::Ready(done.unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into())))
    }
}
