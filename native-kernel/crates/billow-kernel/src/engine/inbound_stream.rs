use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio_rustls::server::TlsStream;

type Tls = Box<TlsStream<TcpStream>>;

pub(super) enum InboundStream {
    Tcp(TcpStream),
    Tls(Tls),
}

impl InboundStream {
    pub fn socket(&self) -> &TcpStream {
        match self {
            Self::Tcp(stream) => stream,
            Self::Tls(stream) => stream.get_ref().0,
        }
    }

    pub fn into_split(self) -> (InboundRead, InboundWrite) {
        match self {
            Self::Tcp(stream) => {
                let (rx, tx) = stream.into_split();
                (InboundRead::Tcp(rx), InboundWrite::Tcp(tx))
            }
            Self::Tls(stream) => {
                let (rx, tx) = tokio::io::split(stream);
                (InboundRead::Tls(rx), InboundWrite::Tls(tx))
            }
        }
    }
}

pub(super) enum InboundRead {
    Tcp(OwnedReadHalf),
    Tls(ReadHalf<Tls>),
}

pub(super) enum InboundWrite {
    Tcp(OwnedWriteHalf),
    Tls(WriteHalf<Tls>),
}

macro_rules! dispatch {
    ($self:expr, $method:ident, $($args:expr),+ $(,)?) => {
        match $self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).$method($($args),+),
            Self::Tls(stream) => Pin::new(stream).$method($($args),+),
        }
    };
}

macro_rules! impl_read {
    ($ty:ty) => {
        impl AsyncRead for $ty {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                dispatch!(self, poll_read, cx, buf)
            }
        }
    };
}

macro_rules! impl_write {
    ($ty:ty) => {
        impl AsyncWrite for $ty {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                dispatch!(self, poll_write, cx, data)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                dispatch!(self, poll_flush, cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                dispatch!(self, poll_shutdown, cx)
            }
        }
    };
}

impl_read!(InboundStream);
impl_read!(InboundRead);
impl_write!(InboundStream);
impl_write!(InboundWrite);
