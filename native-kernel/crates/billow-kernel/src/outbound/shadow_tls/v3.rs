use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use hmac::Mac;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{APPLICATION_DATA, MAX_PLAINTEXT, RECORD_HEADER, io_error};
use crate::outbound::tls_io::{ReadHash, TlsIo};
use crate::outbound::{BoxStream, jls};

const TAG_LEN: usize = 4;
const TAGGED_HEADER: usize = RECORD_HEADER + TAG_LEN;
const MAX_RECORD_PAYLOAD: usize = MAX_PLAINTEXT + 2048 + TAG_LEN;
const SERVER_RANDOM: Range<usize> = 11..43;

pub(super) async fn connect(
    stream: BoxStream,
    config: &Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    password: &str,
) -> io::Result<BoxStream> {
    let mac = ReadHash::new_from_slice(password.as_bytes()).expect("HMAC accepts any key");
    let (connection, hello) =
        jls::tcp_client_with_session_id(config, name, |message, _, mut id| {
            const ID_START: usize = 39;
            let mut signing = mac.clone();
            let tag = id.len() - TAG_LEN;
            id[tag..].fill(0);
            signing.update(&message[..ID_START]);
            signing.update(&id);
            signing.update(&message[ID_START + id.len()..]);
            id[tag..].copy_from_slice(&signing.finalize().into_bytes()[..TAG_LEN]);
            Ok(id)
        })
        .map_err(|reason| io::Error::other(format!("shadow-tls v3: {reason}")))?;
    let mut key = Sha256::new();
    key.update(password.as_bytes());
    let transport = Transport {
        inner: stream,
        phase: Phase::Handshake(Handshake {
            mac,
            key,
            server: None,
        }),
        input: Vec::new(),
        read_at: 0,
        payload: 0..0,
        output: Vec::new(),
        write_at: 0,
    };
    let mut tls = TlsIo::start(connection, transport, Some(&hello), None, None).await?;
    tls.handshake()
        .await
        .map_err(|error| io_error("shadow-tls v3 handshake", error))?;
    let require_proof = tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let (mut transport, _) = tls.into_parts();
    let Phase::Handshake(handshake) = &transport.phase else {
        unreachable!("TLS handshake uses the handshake phase");
    };
    let server = handshake
        .server
        .as_ref()
        .ok_or_else(|| invalid("missing ServerHello"))?;
    if require_proof && !server.authenticated {
        return Err(invalid("server did not authenticate the TLS handshake"));
    }
    let chain = |direction: &[u8]| {
        let mut hash = ReadHash::new_from_slice(password.as_bytes()).expect("HMAC accepts any key");
        hash.update(&server.random);
        hash.update(direction);
        hash
    };
    transport.phase = Phase::Established {
        late_handshake: Some(handshake.mac.clone()),
        read_mac: chain(b"S"),
        write_mac: chain(b"C"),
    };
    Ok(Box::new(transport))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("shadow-tls v3: {message}"),
    )
}

struct ServerHello {
    random: [u8; 32],
    key: [u8; 32],
    authenticated: bool,
}

struct Handshake {
    mac: ReadHash,
    key: Sha256,
    server: Option<ServerHello>,
}

impl Handshake {
    fn decode(&mut self, record: &mut [u8]) -> io::Result<Range<usize>> {
        if record[0] == 22 && record.get(RECORD_HEADER) == Some(&2) && self.server.is_none() {
            let random: [u8; 32] = record
                .get(SERVER_RANDOM)
                .ok_or_else(|| invalid("truncated ServerHello"))?
                .try_into()
                .expect("32-byte random");
            // The first ServerHello also seeds the chain when it is a TLS
            // 1.3 HelloRetryRequest.
            self.mac.update(&random);
            let mut key = self.key.clone();
            key.update(random);
            self.server = Some(ServerHello {
                random,
                key: key.finalize().into(),
                authenticated: false,
            });
        }
        if record[0] != APPLICATION_DATA {
            return Ok(0..record.len());
        }
        let server = self
            .server
            .as_mut()
            .ok_or_else(|| invalid("data before ServerHello"))?;
        if !verify(&mut self.mac, record, false) {
            return Err(invalid("handshake record authentication failed"));
        }
        for (byte, key) in record[TAGGED_HEADER..]
            .iter_mut()
            .zip(server.key.iter().cycle())
        {
            *byte ^= key;
        }
        let length = record.len() - TAGGED_HEADER;
        record.copy_within(..RECORD_HEADER, TAG_LEN);
        record[TAG_LEN + 3..TAGGED_HEADER].copy_from_slice(&(length as u16).to_be_bytes());
        server.authenticated = true;
        Ok(TAG_LEN..record.len())
    }
}

fn verify(mac: &mut ReadHash, record: &[u8], chain_tag: bool) -> bool {
    if record.len() < TAGGED_HEADER || record[..3] != [APPLICATION_DATA, 3, 3] {
        return false;
    }
    mac.update(&record[TAGGED_HEADER..]);
    let tag = &record[RECORD_HEADER..TAGGED_HEADER];
    let valid = mac.clone().verify_truncated_left(tag).is_ok();
    if valid && chain_tag {
        mac.update(tag);
    }
    valid
}

enum Phase {
    Handshake(Handshake),
    Established {
        late_handshake: Option<ReadHash>,
        read_mac: ReadHash,
        write_mac: ReadHash,
    },
    Failed,
}

struct Transport {
    inner: BoxStream,
    phase: Phase,
    input: Vec<u8>,
    read_at: usize,
    payload: Range<usize>,
    output: Vec<u8>,
    write_at: usize,
}

impl Transport {
    fn poll_fill(&mut self, cx: &mut Context<'_>, end: usize) -> Poll<io::Result<bool>> {
        while self.read_at < end {
            let mut read = ReadBuf::new(&mut self.input[self.read_at..end]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(if self.read_at == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.read_at += read.filled().len();
        }
        Poll::Ready(Ok(true))
    }

    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.read_at < RECORD_HEADER {
            self.input.resize(RECORD_HEADER, 0);
            if !ready!(self.poll_fill(cx, RECORD_HEADER))? {
                return Poll::Ready(Ok(false));
            }
        }
        let length = usize::from(u16::from_be_bytes([self.input[3], self.input[4]]));
        if length > MAX_RECORD_PAYLOAD {
            return Poll::Ready(Err(invalid("oversized TLS record")));
        }
        let end = RECORD_HEADER + length;
        self.input.resize(end, 0);
        ready!(self.poll_fill(cx, end))?;
        self.read_at = 0;
        Poll::Ready(Ok(true))
    }

    fn decode(&mut self) -> io::Result<Range<usize>> {
        match &mut self.phase {
            Phase::Handshake(handshake) => handshake.decode(&mut self.input),
            Phase::Established {
                late_handshake,
                read_mac,
                ..
            } => {
                if self.input[0] == 21 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "shadow-tls v3: peer alert",
                    ));
                }
                // A TLS ticket may still be in flight when the peer starts
                // forwarding. Verify the old chain until the first data frame.
                if let Some(mac) = late_handshake.as_mut() {
                    if verify(mac, &self.input, false) {
                        return Ok(0..0);
                    }
                    *late_handshake = None;
                }
                if !verify(read_mac, &self.input, true) {
                    return Err(invalid("application record authentication failed"));
                }
                Ok(TAGGED_HEADER..self.input.len())
            }
            Phase::Failed => Err(invalid("authentication failed")),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_at < self.output.len() {
            let n =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.output[self.write_at..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_at += n;
        }
        self.output.clear();
        self.write_at = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if matches!(self.phase, Phase::Failed) {
            return Poll::Ready(Err(invalid("authentication failed")));
        }
        // A peer can have several tickets buffered. Bound the work per poll.
        for _ in 0..16 {
            if !self.payload.is_empty() {
                let n = self.payload.len().min(buf.remaining());
                let start = self.payload.start;
                buf.put_slice(&self.input[start..start + n]);
                self.payload.start += n;
                return Poll::Ready(Ok(()));
            }
            if !ready!(self.poll_record(cx))? {
                return Poll::Ready(Ok(()));
            }
            self.payload = match self.decode() {
                Ok(payload) => payload,
                Err(error) => {
                    self.output.clear();
                    self.write_at = 0;
                    self.phase = Phase::Failed;
                    return Poll::Ready(Err(error));
                }
            };
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        let Phase::Established { write_mac, .. } = &mut this.phase else {
            return match this.phase {
                Phase::Handshake(_) => Pin::new(&mut this.inner).poll_write(cx, buf),
                _ => Poll::Ready(Err(invalid("authentication failed"))),
            };
        };
        let n = buf.len().min(MAX_PLAINTEXT);
        let payload = &buf[..n];
        write_mac.update(payload);
        let tag = write_mac.clone().finalize().into_bytes();
        let tag = &tag[..TAG_LEN];
        write_mac.update(tag);
        this.output.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        this.output
            .extend_from_slice(&((TAG_LEN + n) as u16).to_be_bytes());
        this.output.extend_from_slice(tag);
        this.output.extend_from_slice(payload);
        if let Poll::Ready(result) = this.poll_drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
