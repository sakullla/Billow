//! Trojan outbound over TLS (optional WebSocket transport).
//!
//! Wire format (trojan-gfw), as implemented by Mihomo's `listener/trojan`:
//! `hex(sha224(password)) CRLF cmd CRLF SOCKS-addr CRLF [CRLF] payload`.
//! `cmd` is `1` for CONNECT; a server closes the TLS connection when the hash,
//! command or address is rejected, which the caller observes as EOF/error.

use std::io;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::{connect_tcp, grpc, h2_stream::ClientSecurity, handshake, tls, ws, BoxStream, DialError, DialSetup, Dialed, SocksAddr, Target};
use crate::keys::trojan_password_key;
use crate::proxies::{GrpcSettings, Proxy, TlsSecurity, TrojanNetwork, TrojanOutbound};

use super::tls::ClientTls;

pub async fn dial(
    option: &TrojanOutbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    dial_via(option, target, &[], Duration::from_secs(10), tls).await
}

pub(super) async fn dial_via(
    option: &TrojanOutbound,
    target: &Target,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    if let TrojanNetwork::Grpc(settings) = &option.network {
        return dial_grpc(option, settings, target, 1, hops, timeout, tls).await;
    }
    super::refuse_chain(hops, "trojan")?;
    let tcp = connect_tcp(&option.server, option.port).await?;
    let server = tcp.peer_addr().map_err(|e| handshake("trojan", e))?;
    let stream = start(Box::new(tcp), option, target, 1, tls).await?;
    Ok(Dialed {
        stream,
        server,
        setup: DialSetup::Fresh,
    })
}

pub(super) async fn start(
    stream: BoxStream,
    option: &TrojanOutbound,
    target: &Target,
    command: u8,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    if let TrojanNetwork::Grpc(settings) = &option.network {
        let address = Target {
            host: option.server.clone(),
            port: option.port,
        };
        let security = ClientSecurity::new(Some(&option.tls_settings), option.reality.as_ref())
            .with_camouflage(&option.security);
        let stream = grpc::over_stream(settings, &address, security, stream, tls).await?;
        return start_grpc(stream, option, target, command).await;
    }
    let stream = wrap_security(stream, option, tls).await?;
    let header = request_command(option.password.expose(), target, command);
    let stream: BoxStream = if let TrojanNetwork::Ws(settings) = &option.network {
        let host = option.tls_settings.sni.as_deref().unwrap_or(&option.server);
        if let Some(ss) = &option.ss_opts {
            // The WS carrier sees the SS salt first. Keep the Trojan
            // command inside the AEAD layer even when the salt is early.
            let salt = super::shadowsocks::random_bytes(ss.cipher.key_len());
            let tunnel = ws::connect_with_prefix(stream, host, settings, &salt)
                .await
                .map_err(|e| handshake("trojan ws", e))?;
            Box::new(super::shadowsocks::layer_with_sent_salt(
                tunnel,
                ss.cipher,
                ss.password.expose(),
                &salt,
            ))
        } else {
            let tunnel = ws::connect_with_prefix(stream, host, settings, &header)
                .await
                .map_err(|e| handshake("trojan ws", e))?;
            return Ok(Box::new(tunnel));
        }
    } else {
        wrap_ss(stream, option).await?
    };
    send_header(stream, &header).await
}

pub(super) async fn dial_grpc(
    option: &TrojanOutbound,
    settings: &GrpcSettings,
    target: &Target,
    command: u8,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    let address = Target {
        host: option.server.clone(),
        port: option.port,
    };
    let security = ClientSecurity::new(Some(&option.tls_settings), option.reality.as_ref())
        .with_camouflage(&option.security);
    let (stream, server, setup) = grpc::dial(settings, &address, security, hops, timeout, tls).await?;
    let stream = start_grpc(stream, option, target, command).await?;
    Ok(Dialed {
        stream,
        server,
        setup,
    })
}

async fn start_grpc(
    stream: BoxStream,
    option: &TrojanOutbound,
    target: &Target,
    command: u8,
) -> Result<BoxStream, DialError> {
    let stream = wrap_ss(stream, option).await?;
    send_header(
        stream,
        &request_command(option.password.expose(), target, command),
    )
    .await
}

async fn send_header(mut stream: BoxStream, header: &[u8]) -> Result<BoxStream, DialError> {
    stream
        .write_all(header)
        .await
        .map_err(|e| handshake("trojan", e))?;
    stream.flush().await.map_err(|e| handshake("trojan", e))?;
    Ok(stream)
}

/// The TLS layer of the pinned `Trojan.StreamConnContext`: a plain rustls
/// handshake or the configured REALITY, ShadowTLS or JLS layer. The TCP
/// and UDP command headers travel in the resulting stream. The WebSocket
/// transport also uses this wrapper for its supported security modes.
pub async fn wrap_security(
    stream: BoxStream,
    option: &TrojanOutbound,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    if let Some(reality) = &option.reality {
        let stream = super::reality::connect(stream, &option.server, &option.tls_settings, reality)
            .await
            .map_err(|error| handshake("trojan reality", error))?;
        return Ok(Box::new(stream));
    }
    match &option.security {
        TlsSecurity::None => Ok(Box::new(
            tls::wrap_stream(stream, &option.server, &option.tls_settings, tls)
                .await
                .map_err(|e| handshake("trojan tls", e))?,
        )),
        TlsSecurity::ShadowTls { password, version } => Ok(Box::new(
            super::shadow_tls::wrap(
                stream,
                &option.server,
                &option.tls_settings,
                tls,
                password.expose(),
                *version,
            )
            .await
            .map_err(|e| handshake("trojan shadow-tls", e))?,
        )),
        TlsSecurity::Restls(security) => {
            let settings = if matches!(option.network, TrojanNetwork::Ws(_)) {
                let mut settings = option.tls_settings.clone();
                settings.alpn = vec!["http/1.1".into()];
                std::borrow::Cow::Owned(settings)
            } else {
                std::borrow::Cow::Borrowed(&option.tls_settings)
            };
            Box::pin(super::restls::connect(
                stream, &option.server, &settings, tls,
                security.password.expose(), &security.script,
            )).await.map_err(|e| handshake("trojan restls", e))
        }
        TlsSecurity::Jls { username, password } => {
            let credentials = super::jls::JlsCredentials {
                username: username.expose().to_string(),
                password: password.expose().to_string(),
            };
            Ok(Box::new(
                super::tls_io::connect_jls(
                    stream,
                    &option.server,
                    &option.tls_settings,
                    tls,
                    &credentials,
                )
                .await
                .map_err(|e| handshake("trojan jls", e))?,
            ))
        }
    }
}

/// Wrap the stream in trojan's optional `ss-opts` Shadowsocks AEAD layer.
/// The pinned `StreamConnContext` applies `core.Cipher.StreamConn` after TLS/WS
/// and before the trojan header, so the header and everything after it are
/// sealed chunks.
pub async fn wrap_ss(
    stream: BoxStream,
    option: &TrojanOutbound,
) -> Result<BoxStream, DialError> {
    let Some(ss) = &option.ss_opts else {
        return Ok(stream);
    };
    let wrapped = super::shadowsocks::connect_layer(
        stream,
        ss.cipher,
        ss.password.expose(),
    )
    .await
    .map_err(|e| handshake("trojan ss-opts", e))?;
    Ok(Box::new(wrapped))
}

/// `CRLF cmd SOCKS5-addr CRLF`, exactly as Mihomo's `transport/trojan.WriteHeader`
/// writes it (the address uses the RFC 1928 ATYP forms, not `host:port` text).
fn request_command(password: &str, target: &Target, command: u8) -> Vec<u8> {
    let mut header = trojan_password_key(password);
    header.extend_from_slice(b"\r\n");
    header.push(command);
    header.extend_from_slice(&SocksAddr::encode(target));
    header.extend_from_slice(b"\r\n");
    header
}

/// The exact request prefix for `target`, exposed for tests and diagnostics.
pub fn request_header(password: &str, target: &Target) -> Vec<u8> {
    request_command(password, target, 1)
}

/// Split one Trojan header the way the server does; used by the loopback
/// server in the tests to prove the client's bytes.
pub fn parse_header(raw: &[u8]) -> io::Result<(Vec<u8>, String)> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 trojan header"))?;
    let mut parts = text.split("\r\n");
    let key = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty trojan header"))?;
    let cmd = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing cmd"))?;
    if cmd != "\x01" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported trojan cmd",
        ));
    }
    let addr = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing address"))?;
    Ok((key.as_bytes().to_vec(), addr.to_string()))
}
