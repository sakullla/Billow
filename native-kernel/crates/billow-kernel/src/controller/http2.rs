use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Builder, SendResponse};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, Semaphore, SemaphorePermit};
use tokio::task::JoinSet;

use super::{
    common_headers, dispatch, log_record_json, memory_sample, split_target, traffic_sample,
    ControlState, Dispatch, Request, Response, StreamKind, MAX_REQUEST_BODY_BYTES,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DATA_CHUNK_BYTES: usize = 16 * 1024;

pub(super) async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    state: Arc<ControlState>,
    local: bool,
) {
    let handshake = Builder::new()
        .max_concurrent_streams(32)
        .max_header_list_size(64 * 1024)
        .handshake(io);
    let Ok(Ok(mut connection)) = tokio::time::timeout(REQUEST_TIMEOUT, handshake).await else {
        return;
    };
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = streams.join_next(), if !streams.is_empty() => {}
            request = connection.accept() => {
                let Some(Ok((request, sender))) = request else { break };
                streams.spawn(serve_stream(request, sender, state.clone(), local));
            }
        }
    }
}

async fn serve_stream(
    request: http::Request<RecvStream>,
    mut sender: SendResponse<Bytes>,
    state: Arc<ControlState>,
    local: bool,
) {
    let (head, body) = request.into_parts();
    let target = head
        .uri
        .path_and_query()
        .map_or("/", |target| target.as_str());
    let (path, query) = split_target(target);
    let mut request = Request {
        method: head.method.to_string(),
        path,
        query,
        headers: head
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
    };
    let declared = request
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok());
    let mut reservation = state
        .h2_request_bytes
        .try_acquire_many(0)
        .expect("open request budget");
    let action = match tokio::time::timeout(
        REQUEST_TIMEOUT,
        read_body(body, declared, &state.h2_request_bytes, &mut reservation),
    )
    .await
    {
        Ok(Ok(body)) => {
            request.body = body;
            tokio::select! {
                _ = poll_fn(|cx| sender.poll_reset(cx)) => return,
                action = dispatch(&request, &state, true, local) => action,
            }
        }
        Ok(Err(response)) => Dispatch::Reply(response),
        Err(_) => {
            sender.send_reset(h2::Reason::CANCEL);
            return;
        }
    };

    let headers = common_headers(&request, &state);
    let structured = request.query("format") == Some("structured");
    let send_body = request.method != "HEAD";
    drop(request);
    drop(reservation);
    match action {
        Dispatch::Reply(mut response) => {
            response.headers.extend(headers);
            let length = (!matches!(response.status, 204 | 304)).then_some(response.body.len());
            let head = response_head(
                response.status,
                response.content_type,
                response.headers,
                length,
            );
            let end = !send_body || response.body.is_empty();
            if let Ok(mut stream) = sender.send_response(head, end) {
                if !end {
                    let _ = send_bytes(&mut stream, response.body.into(), true).await;
                }
            }
        }
        Dispatch::Stream(kind) => serve_events(sender, kind, headers, structured, &state).await,
    }
}

async fn read_body<'a>(
    mut stream: RecvStream,
    declared: Option<usize>,
    budget: &'a Semaphore,
    reservation: &mut SemaphorePermit<'a>,
) -> Result<Vec<u8>, Response> {
    let too_large = || Response::text(413, "Content Too Large", "request body too large");
    if declared.is_some_and(|length| length > MAX_REQUEST_BODY_BYTES) {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk =
            chunk.map_err(|_| Response::text(400, "Bad Request", "invalid request body"))?;
        if bytes.len() + chunk.len() > MAX_REQUEST_BODY_BYTES {
            return Err(too_large());
        }
        reservation.merge(budget.try_acquire_many(chunk.len() as u32).map_err(|_| {
            Response::text(503, "Service Unavailable", "request body budget is busy")
        })?);
        bytes.extend_from_slice(&chunk);
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| Response::text(400, "Bad Request", "invalid request body"))?;
    }
    Ok(bytes)
}

fn response_head(
    status: u16,
    content_type: Option<&str>,
    headers: Vec<(String, String)>,
    length: Option<usize>,
) -> http::Response<()> {
    let mut head = http::Response::builder()
        .status(status)
        .version(http::Version::HTTP_2);
    if let Some(value) = content_type {
        head = head.header(http::header::CONTENT_TYPE, value);
    }
    if let Some(length) = length {
        head = head.header(http::header::CONTENT_LENGTH, length);
    }
    for (name, value) in headers {
        head = head.header(name, value);
    }
    head.body(()).unwrap_or_else(|_| {
        http::Response::builder()
            .status(500)
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap()
    })
}

async fn serve_events(
    mut sender: SendResponse<Bytes>,
    kind: StreamKind,
    headers: Vec<(String, String)>,
    structured: bool,
    state: &ControlState,
) {
    let head = response_head(200, Some("application/json"), headers, None);
    if let StreamKind::Logs(level) = kind {
        let mut subscription = state.core.log_bus.subscribe(level);
        let Ok(mut sent) = sender.send_response(head, false) else {
            return;
        };
        loop {
            let bytes = tokio::select! {
                _ = poll_fn(|cx| sent.poll_reset(cx)) => break,
                record = subscription.records.recv() => match record {
                    Ok(record) if level.includes_record(record.level) => log_record_json(&record, structured),
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            };
            if send_bytes(&mut sent, bytes.into(), false).await.is_none() {
                break;
            }
        }
        return;
    }

    let mut sample = match kind {
        StreamKind::Traffic => {
            let counters = &state.core.counters;
            let last = counters.snapshot();
            Some((counters, last))
        }
        StreamKind::Memory => None,
        // This route requests an HTTP/1.1 upgrade. HTTP/2 does not use that
        // handshake, and the h2 listener leaves extended CONNECT disabled.
        StreamKind::Connections { .. } | StreamKind::Logs(_) => return,
    };
    let Ok(mut sent) = sender.send_response(head, false) else {
        return;
    };
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = poll_fn(|cx| sent.poll_reset(cx)) => break,
            _ = ticker.tick() => {}
        }
        let value = if let Some((counters, last)) = &mut sample {
            traffic_sample(counters, last)
        } else {
            memory_sample()
        };
        let mut bytes = serde_json::to_vec(&value).unwrap_or_default();
        bytes.push(b'\n');
        if send_bytes(&mut sent, bytes.into(), false).await.is_none() {
            break;
        }
    }
}

async fn send_bytes(stream: &mut SendStream<Bytes>, mut bytes: Bytes, end: bool) -> Option<()> {
    while !bytes.is_empty() {
        // Reserve before queueing DATA so a client with a closed receive
        // window cannot accumulate unsent responses or streaming records.
        let desired = bytes.len().min(DATA_CHUNK_BYTES);
        stream.reserve_capacity(desired);
        let capacity = match tokio::time::timeout(
            RESPONSE_IDLE_TIMEOUT,
            poll_fn(|cx| stream.poll_capacity(cx)),
        )
        .await
        {
            Ok(result) => result?.ok()?,
            Err(_) => {
                stream.send_reset(h2::Reason::CANCEL);
                return None;
            }
        };
        let chunk = bytes.split_to(capacity.min(desired));
        stream.send_data(chunk, end && bytes.is_empty()).ok()?;
    }
    Some(())
}
