use std::future::Future;
use std::io::{self, Read, Write};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::watch;

use super::{Transfer, Url};
use crate::config::{Action, Config};
use crate::groups::GroupRegistry;
use crate::outbound::{self, BoxStream};

#[derive(Debug)]
pub(super) struct Router {
    pub(super) config: Arc<Config>,
    pub(super) groups: Weak<GroupRegistry>,
    pub(super) handle: Handle,
    pub(super) stop: watch::Receiver<bool>,
}

pub(super) fn action(config: &Config, name: &str) -> Option<Action> {
    match name {
        "DIRECT" | "COMPATIBLE" => Some(Action::Direct),
        "REJECT" => Some(Action::Reject),
        "REJECT-DROP" => Some(Action::RejectDrop),
        _ => config.outbound_name(name),
    }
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
    pub(super) fn connect(
        &self,
        proxy: &str,
        url: &Url,
        tls: &outbound::tls::ClientTls,
        transfer: Option<&Transfer>,
    ) -> Result<RoutedStream, String> {
        let action = action(&self.config, proxy)
            .ok_or_else(|| format!("provider route '{proxy}' not found"))?;
        let groups = self
            .groups
            .upgrade()
            .ok_or_else(|| "provider route stopped".to_owned())?;
        let mut stop = self.stop.clone();
        let mut cancel = transfer.map(Transfer::subscribe);
        let dial = async {
            let stream = groups
                .connect_provider(action, &url.host, url.port)
                .await
                .map_err(io::Error::other)?;
            if url.https {
                let settings = crate::proxies::TlsSettings::default();
                let stream = outbound::tls::wrap_stream(stream, &url.host, &settings, tls).await?;
                Ok(Box::new(stream) as BoxStream)
            } else {
                Ok(stream)
            }
        };
        let stream = self
            .handle
            .block_on(operation(&mut stop, &mut cancel, dial))
            .map_err(|error| format!("connect provider via '{proxy}': {error}"))?;
        Ok(RoutedStream {
            stream,
            handle: self.handle.clone(),
            stop,
            cancel,
        })
    }
}

async fn operation<T>(
    stop: &mut watch::Receiver<bool>,
    cancel: &mut Option<watch::Receiver<bool>>,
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
        result = async { tokio::time::timeout(Duration::from_secs(30), work).await } => {
            result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "provider transfer timed out"))?
        }
    }
}

pub(super) struct RoutedStream {
    stream: BoxStream,
    handle: Handle,
    stop: watch::Receiver<bool>,
    cancel: Option<watch::Receiver<bool>>,
}

impl Read for RoutedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.stream.read(buffer),
        ))
    }
}

impl Write for RoutedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.stream.write(buffer),
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.handle.block_on(operation(
            &mut self.stop,
            &mut self.cancel,
            self.stream.flush(),
        ))
    }
}
