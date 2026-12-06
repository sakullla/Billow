use std::future::Future;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::watch;

use super::{remaining_time, transfer_timed_out, Transfer, Url};
use crate::engine::ProviderRouting;
use crate::outbound::{self, BoxStream};

#[derive(Debug)]
pub(crate) struct Router {
    routing: ProviderRouting,
    handle: Handle,
    stop: watch::Receiver<bool>,
}

pub(super) fn blocking<T: Send>(
    task: impl FnOnce() -> Result<T, String> + Send,
) -> Result<T, String> {
    // The sync library API may be called inside an unrelated Tokio runtime.
    // Never nest Handle::block_on on that thread.
    if Handle::try_current().is_ok() {
        return std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("provider-route".into())
                .spawn_scoped(scope, task)
                .map_err(|error| format!("start provider fetch worker: {error}"))?
                .join()
                .map_err(|_| "provider fetch worker stopped".to_owned())?
        });
    }
    task()
}

impl Router {
    pub(crate) fn new(runtime: &crate::engine::RuntimeSnapshot, handle: Handle, stop: watch::Receiver<bool>) -> Self {
        Self { routing: runtime.provider_routing(), handle, stop }
    }

    pub(super) fn connect(
        &self,
        proxy: Option<&str>,
        url: &Url,
        tls: &outbound::tls::ClientTls,
        transfer: Option<&Transfer>,
        deadline: Option<Instant>,
    ) -> Result<RoutedStream, String> {
        let action = proxy.map(|proxy| self.routing.config.outbound_name(proxy)
            .ok_or_else(|| format!("provider route '{proxy}' not found"))).transpose()?;
        let mut stop = self.stop.clone();
        let mut cancel = transfer.map(Transfer::subscribe);
        let dial = async {
            let stream = self.routing
                .connect(action, url.host(), url.port())
                .await
                .map_err(io::Error::other)?;
            if url.https() {
                let settings = crate::proxies::TlsSettings::default();
                let stream = outbound::tls::wrap_stream(stream, url.host(), &settings, tls).await?;
                Ok(Box::new(stream) as BoxStream)
            } else {
                Ok(stream)
            }
        };
        let stream = self
            .handle
            .block_on(operation(&mut stop, &mut cancel, deadline, dial))
            .map_err(|error| format!("connect provider via {}: {error}", proxy.unwrap_or("routing rules")))?;
        Ok(RoutedStream {
            stream,
            handle: self.handle.clone(),
            stop,
            cancel,
            deadline,
        })
    }
}

async fn operation<T>(
    stop: &mut watch::Receiver<bool>,
    cancel: &mut Option<watch::Receiver<bool>>,
    deadline: Option<Instant>,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let cancelled = async {
        match cancel {
            Some(cancel) => {
                let _ = cancel.wait_for(|value| *value).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        _ = stop.wait_for(|value| *value) => Err(io::Error::other("provider route stopped")),
        _ = cancelled => Err(io::Error::other("provider refresh cancelled")),
        result = async {
            remaining_time(deadline)?;
            let deadline = deadline.map(tokio::time::Instant::from_std)
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(30));
            tokio::time::timeout_at(deadline, work).await.map_err(|_| transfer_timed_out())?
        } => result,
    }
}

pub(super) struct RoutedStream {
    stream: BoxStream,
    handle: Handle,
    stop: watch::Receiver<bool>,
    cancel: Option<watch::Receiver<bool>>,
    deadline: Option<Instant>,
}

impl Read for RoutedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.deadline,
            self.stream.read(buffer),
        ))
    }
}

impl Write for RoutedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.deadline,
            self.stream.write(buffer),
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.deadline,
            self.stream.flush(),
        ))
    }
}
