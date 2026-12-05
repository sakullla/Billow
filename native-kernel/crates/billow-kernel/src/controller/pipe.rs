use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::{serve_connection, ControlState};

const MAX_CONNECTIONS: usize = 64;

pub(super) fn spawn(
    name: String,
    state: Arc<ControlState>,
) -> io::Result<(watch::Sender<bool>, JoinHandle<()>)> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let thread = std::thread::Builder::new()
        .name("billow-controller-pipe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .and_then(|runtime| runtime.block_on(accept_pipe(&name, &state, stop_rx)));
            if let Err(error) = result {
                let message = format!("External controller pipe error at {name}: {error}");
                tracing::error!("{message}");
                state.core.log_bus.publish("error", message);
            }
        })?;
    Ok((stop_tx, thread))
}

async fn accept_pipe(
    name: &str,
    state: &Arc<ControlState>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    // Windows' default DACL controls local access.
    let mut options = ServerOptions::new();
    options.reject_remote_clients(true);
    let mut listener = options.first_pipe_instance(true).create(name)?;
    options.first_pipe_instance(false);
    state.core.log_bus.publish("info", format!("RESTful API pipe listening at: {name}"));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return Ok(()),
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.connect(), if connections.len() < MAX_CONNECTIONS => {
                let next = options.create(name)?;
                let connection = std::mem::replace(&mut listener, next);
                match accepted {
                    Ok(()) => {
                        let state = state.clone();
                        connections.spawn(serve_connection(Box::new(connection), state, false, true));
                    }
                    Err(error) => tracing::debug!("controller pipe connection failed: {error}"),
                }
            }
        }
    }
}
