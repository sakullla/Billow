//! DNS wire relay for the named `dns` outbound.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::task::AbortHandle;

use super::{
    encode_message, parse_query, read_dns_stream_with_limit, write_dns_stream, DnsService,
    Message, DNS_MAX_MESSAGE, DNS_TIMEOUT,
};

pub(crate) const UDP_LIMIT: usize = 2048;
const TCP_LIMIT: usize = 16 * 1024;

pub(crate) async fn answer(dns: Option<&DnsService>, raw: &[u8], udp: bool) -> Option<Vec<u8>> {
    if udp && raw.len() > UDP_LIMIT {
        return None;
    }
    let mut query = parse_query(raw).ok()?;
    query.udp_size = query.udp_size.min(UDP_LIMIT);
    if let Some(dns) = dns {
        if let Ok(answer) = tokio::time::timeout(DNS_TIMEOUT, dns.answer_parsed_query(query, udp)).await {
            return Some(answer);
        }
        query = parse_query(raw).ok()?;
    }
    let question = query.question?;
    let failure = Message::rcode_answer(query.id, &question, 2);
    let limit = if udp { query.udp_size.min(UDP_LIMIT) } else { DNS_MAX_MESSAGE };
    Some(encode_message(&failure, &question, query.flags, limit))
}

pub(crate) fn open(provider: impl Fn() -> Option<Arc<DnsService>> + Send + 'static) -> Stream {
    let (client, mut server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        while let Ok(raw) = read_dns_stream_with_limit(&mut server, TCP_LIMIT).await {
            let Some(reply) = answer(provider().as_deref(), &raw, false).await else { break };
            if write_dns_stream(&mut server, &reply).await.is_err() {
                break;
            }
        }
    });
    Stream { client, relay: task.abort_handle() }
}

pub(crate) struct Stream {
    client: DuplexStream,
    relay: AbortHandle,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

impl AsyncRead for Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}
