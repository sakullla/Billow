use std::io;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::BoxStream;

pub(crate) struct Measurement {
    pub status: u16,
    pub delay: u16,
    pub received: u64,
}

pub(crate) async fn measure(
    stream: BoxStream,
    host: &str,
    port: u16,
    https: bool,
    path: &str,
    unified: bool,
    started: Instant,
    timeout: Duration,
) -> io::Result<Measurement> {
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let authority = if port == if https { 443 } else { 80 } {
        authority
    } else {
        format!("{authority}:{port}")
    };
    let connection = if unified { "keep-alive" } else { "close" };
    let request = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: {connection}\r\nUser-Agent: billow-kernel-health\r\n\r\n",
    );
    let mut stream = BufReader::with_capacity(2048, stream);
    let (mut status, mut received, reuse) = head(&mut stream, &request).await?;
    let mut elapsed = started.elapsed();
    if unified && reuse {
        let second = Instant::now();
        let remaining = timeout.saturating_sub(elapsed);
        if let Ok(Ok((next_status, len, _))) =
            tokio::time::timeout(remaining, head(&mut stream, &request)).await
        {
            status = next_status;
            received += len;
            elapsed = second.elapsed();
        }
    }
    Ok(Measurement {
        status,
        delay: elapsed.as_millis().clamp(1, u16::MAX as u128) as u16,
        received,
    })
}

async fn head(stream: &mut BufReader<BoxStream>, request: &str) -> io::Result<(u16, u64, bool)> {
    stream.get_mut().write_all(request.as_bytes()).await?;
    stream.get_mut().flush().await?;
    let mut line = Vec::with_capacity(256);
    let mut input = stream.take(8 * 1024);
    let mut received = 0;
    loop {
        line.clear();
        received += input.read_until(b'\n', &mut line).await? as u64;
        let first = std::str::from_utf8(&line).map_err(io::Error::other)?;
        let mut fields = first.split_whitespace();
        let version = fields.next();
        let supports_reuse = matches!(version, Some("HTTP/1.0" | "HTTP/1.1"));
        let mut keep_alive = version == Some("HTTP/1.1");
        let mut close = false;
        let status = fields
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| io::Error::other("invalid HTTP status"))?;

        loop {
            line.clear();
            let len = input.read_until(b'\n', &mut line).await?;
            if len == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            received += len as u64;
            if line == b"\r\n" || line == b"\n" {
                break;
            }
            if let Some((key, value)) = String::from_utf8_lossy(&line).split_once(':') {
                if key.eq_ignore_ascii_case("Connection") {
                    for token in value.split(',').map(str::trim) {
                        close |= token.eq_ignore_ascii_case("close");
                        keep_alive |= token.eq_ignore_ascii_case("keep-alive");
                    }
                }
            }
        }
        // Interim headers such as 103 Early Hints precede the actual HEAD
        // response. A 101 is terminal and leaves no reusable HTTP stream.
        if status == 101 {
            return Ok((status, received, false));
        }
        if !(100..200).contains(&status) {
            return Ok((status, received, supports_reuse && keep_alive && !close));
        }
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[tokio::test]
    async fn unified_delay_uses_second_head_on_the_same_stream() {
        const HINTS: &str = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n";
        for (version, connection, hints, requests) in [
            ("HTTP/1.1", "", HINTS, 2),
            ("HTTP/1.0", "CoNnEcTiOn: KeEp-AlIvE\r\n", "", 2),
            ("HTTP/1.0", "Connection: keep-alive, close\r\n", "", 1),
        ] {
            let (client, server) = tokio::io::duplex(1024);
            let server = tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut bytes = 0;
                for status in [204, 202].into_iter().take(requests) {
                    loop {
                        let mut line = Vec::new();
                        assert!(server.read_until(b'\n', &mut line).await.unwrap() > 0);
                        if line == b"\r\n" {
                            break;
                        }
                    }
                    let header = format!("{hints}{version} {status} Test\r\n{connection}Content-Length: 0\r\n\r\n");
                    server.get_mut().write_all(header.as_bytes()).await.unwrap();
                    bytes += header.len() as u64;
                }
                if requests == 1 {
                    assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
                }
                bytes
            });
            let result = measure(
                Box::new(client),
                "example.test",
                80,
                false,
                "/",
                true,
                Instant::now(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert_eq!(result.status, if requests == 2 { 202 } else { 204 });
            assert_eq!(result.received, server.await.unwrap());
        }
    }
}
