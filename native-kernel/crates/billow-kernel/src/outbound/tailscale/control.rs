//! One authenticated HTTP/2 connection per device. Only public node keys are sent
//! on the map stream. Authentication keys are used for initial registration only.
use super::{open_transport, TailscaleControl, TailscaleError};
use crate::outbound::tls::ClientTls;
use crate::proxies::{Proxy, TailscaleOutbound};
use bytes::{Buf, Bytes, BytesMut};
use serde_json::{json, Value};
use std::{io, net::SocketAddr, time::Duration};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio_util::task::AbortOnDropHandle;
use x25519_dalek::{PublicKey, StaticSecret};

const VERSION: u16 = 113;
pub(super) const DEFAULT_URL: &str = "https://controlplane.tailscale.com";
pub(super) type Key = [u8; 32];

pub(super) fn public(secret: Key) -> Key {
    PublicKey::from(&StaticSecret::from(secret)).to_bytes()
}

pub(super) fn random_key() -> Key {
    StaticSecret::random_from_rng(rand::rngs::OsRng).to_bytes()
}

pub(super) fn key(value: &Value, prefix: &str) -> io::Result<Key> {
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .unwrap_or_default();
    let mut result = [0; 32];
    hex::decode_to_slice(text, &mut result)
        .map_err(|_| io::Error::other("invalid Tailscale key"))?;
    if result == [0; 32] {
        return Err(io::Error::other("empty Tailscale key"));
    }
    Ok(result)
}

pub(super) struct Http2 {
    host: String,
    sender: h2::client::SendRequest<Bytes>,
    _connection: AbortOnDropHandle<Result<(), h2::Error>>,
}

impl Http2 {
    pub(super) async fn new(control: TailscaleControl) -> io::Result<Self> {
        let (sender, connection) = h2::client::handshake(control.stream)
            .await
            .map_err(io::Error::other)?;
        Ok(Self {
            host: control.host,
            sender,
            _connection: AbortOnDropHandle::new(tokio::spawn(connection)),
        })
    }

    pub(super) async fn post(
        &mut self,
        path: &str,
        body: &str,
    ) -> io::Result<(u16, h2::RecvStream)> {
        let request = http::Request::post(format!("https://{}{path}", self.host))
            .header("content-type", "application/json")
            .body(())
            .map_err(io::Error::other)?;
        std::future::poll_fn(|cx| self.sender.poll_ready(cx))
            .await
            .map_err(io::Error::other)?;
        let (response, mut send) = self
            .sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        send.send_data(Bytes::copy_from_slice(body.as_bytes()), true)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        Ok((response.status().as_u16(), response.into_body()))
    }

    async fn request(&mut self, path: &str, value: Value) -> io::Result<h2::RecvStream> {
        let (status, body) = self.post(path, &value.to_string()).await?;
        if status != 200 {
            return Err(io::Error::other(format!("Tailscale {path} HTTP {status}")));
        }
        Ok(body)
    }
}

async fn chunk(stream: &mut h2::RecvStream) -> io::Result<Option<Bytes>> {
    let data = stream.data().await.transpose().map_err(io::Error::other)?;
    if let Some(bytes) = &data {
        stream
            .flow_control()
            .release_capacity(bytes.len())
            .map_err(io::Error::other)?;
    }
    Ok(data)
}

pub(super) async fn collect(mut stream: h2::RecvStream) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(bytes) = chunk(&mut stream).await? {
        if body.len() + bytes.len() > 1 << 20 {
            return Err(io::Error::other("oversized control response"));
        }
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}

async fn discover(
    url: &str,
    hops: &[Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> io::Result<Key> {
    let uri: http::Uri = url
        .parse()
        .map_err(|_| io::Error::other(TailscaleError::Url))?;
    let secure = uri.scheme_str() == Some("https");
    let host = uri
        .host()
        .ok_or_else(|| io::Error::other(TailscaleError::Url))?;
    let mut conn = tokio::time::timeout(
        timeout,
        open_transport(
            host,
            uri.port_u16().unwrap_or(if secure { 443 } else { 80 }),
            secure,
            hops,
            timeout,
            tls,
        ),
    )
    .await
    .map_err(|_| io::Error::other(TailscaleError::Timeout))??;
    let authority = uri.authority().unwrap();
    conn.write_all(
        format!("GET /key?v={VERSION} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    conn.flush().await?;
    let (body, _) = crate::dns::read_http1_body(BufReader::new(conn))
        .await
        .map_err(|_| io::Error::other("invalid Tailscale control key response"))?;
    let response: Value = serde_json::from_slice(&body)?;
    key(&response["publicKey"], "mkey:")
}

pub(super) struct Map {
    http: Http2,
    request: Value,
    body: h2::RecvStream,
    buffer: BytesMut,
}

pub(super) enum Registration {
    Authorized(Http2, Value, Key),
    Pending(String),
}

// AuthURL is a capability. Never log it, accept credentials in the authority,
// or let a subscription redirect an official sign-in to a different site.
fn valid_login(control: &str, link: &str) -> bool {
    if link.len() > 4096
        || link.contains(['\\', '#'])
        || link.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Ok(url) = url::Url::parse(link) else {
        return false;
    };
    let origin = url.origin().ascii_serialization();
    let allowed = if control == DEFAULT_URL {
        origin == "https://login.tailscale.com"
    } else {
        origin == control
            && (url.scheme() == "https"
                || (url.scheme() == "http"
                    && url.host_str().is_some_and(|h| {
                        h.trim_matches(['[', ']'])
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                    })))
    };
    allowed
        && link
            .strip_prefix(&origin)
            .is_some_and(|path| path.starts_with('/'))
}

pub(super) async fn register(
    option: &TailscaleOutbound,
    hops: &[Proxy],
    identity: [Key; 2],
    fresh: bool,
    followup: Option<&str>,
    tls: &ClientTls,
    timeout: Duration,
) -> io::Result<Registration> {
    let [machine, node] = identity;
    let url = option.control_url.as_deref().unwrap_or(DEFAULT_URL);
    let server = discover(url, hops, timeout, tls).await?;
    let control = TailscaleControl::connect_via(url, machine, server, VERSION, hops, timeout, tls)
        .await
        .map_err(io::Error::other)?;
    let mut http = Http2::new(control).await?;
    // Stable per machine. This identifies the backend to control without
    // enabling remote log uploads or sharing the private identity.
    let backend = blake3::hash(&public(machine)).to_hex().to_string();
    let host = json!({
        "Hostname": option.hostname.as_deref().unwrap_or("billow"),
        "OS": std::env::consts::OS,
        "IPNVersion": concat!("Billow-", env!("CARGO_PKG_VERSION")),
        "App": "billow", "BackendLogID": backend, "NoLogsNoSupport": true,
    });
    let node_key = format!("nodekey:{}", hex::encode(public(node)));
    let mut register = json!({
        "Version": VERSION, "NodeKey": node_key,
        "Hostinfo": host, "Ephemeral": option.ephemeral,
    });
    if let Some(link) = followup {
        register["Followup"] = link.into();
    } else if let Some(auth) = option.auth_key.as_ref().filter(|_| fresh) {
        register["Auth"] = json!({"AuthKey":auth.expose()});
    }
    let body = http.request("/machine/register", register).await?;
    let reply: Value = serde_json::from_slice(&collect(body).await?)?;
    let denied = || {
        io::Error::other(
            "Tailscale registration denied: check device approval, credentials and key expiry",
        )
    };
    if reply["NodeKeyExpired"] == true {
        return Err(io::Error::other(
            "Tailscale registration denied: node key expired",
        ));
    }
    if reply["Error"].as_str().is_some_and(|e| !e.is_empty()) {
        return Err(denied());
    }
    if let Some(link) = reply["AuthURL"].as_str().filter(|s| !s.is_empty()) {
        if option.auth_key.is_some() || !valid_login(url, link) {
            return Err(denied());
        }
        return Ok(Registration::Pending(link.into()));
    }
    if reply["MachineAuthorized"] != true {
        return Err(denied());
    }
    let disco = random_key();
    let request = json!({"Version":VERSION,"NodeKey":node_key,"Hostinfo":host,
            "DiscoKey":format!("discokey:{}",hex::encode(public(disco)))});
    Ok(Registration::Authorized(http, request, disco))
}

impl Map {
    pub(super) async fn start((mut http, mut request): (Http2, Value)) -> io::Result<Self> {
        let mut poll = request.clone();
        poll["Stream"] = true.into();
        poll["KeepAlive"] = true.into();
        request["OmitPeers"] = true.into();
        let body = http.request("/machine/map", poll).await?;
        Ok(Self {
            http,
            request,
            body,
            buffer: BytesMut::new(),
        })
    }

    // Streaming map requests are read-only for modern capability versions.
    pub(super) async fn update_endpoints(
        &mut self,
        region: Option<u64>,
        endpoints: Option<&[SocketAddr]>,
    ) -> io::Result<()> {
        if let Some(region) = region {
            self.request["Hostinfo"]["NetInfo"] = json!({"PreferredDERP": region});
        }
        if let Some(endpoints) = endpoints {
            let list: Vec<String> = endpoints.iter().map(SocketAddr::to_string).collect();
            self.request["Endpoints"] = json!(list);
        }
        let body = self
            .http
            .request("/machine/map", self.request.clone())
            .await?;
        collect(body).await?;
        Ok(())
    }

    pub(super) async fn next(&mut self) -> io::Result<Value> {
        loop {
            if self.buffer.len() >= 4 {
                let n = u32::from_le_bytes(self.buffer[..4].try_into().unwrap()) as usize;
                if n == 0 || n > 16 << 20 {
                    return Err(io::Error::other("invalid Tailscale network map length"));
                }
                if self.buffer.len() >= n + 4 {
                    self.buffer.advance(4);
                    return Ok(serde_json::from_slice(&self.buffer.split_to(n))?);
                }
            }
            let data = chunk(&mut self.body)
                .await?
                .ok_or_else(|| io::Error::other("Tailscale control disconnected"))?;
            self.buffer.extend_from_slice(&data);
        }
    }
}

#[cfg(test)]
mod login_tests {
    use super::*;

    #[test]
    fn login_urls_are_bound_to_the_control_origin() {
        assert!(valid_login(
            DEFAULT_URL,
            "https://login.tailscale.com/a/abc"
        ));
        for link in [
            "https://login.tailscale.com.attacker.test/a",
            "https://login.tailscale.com@attacker.test/a",
            "https://user@login.tailscale.com/a",
            "https://login.tailscale.com:8000/a",
            "https://login.tailscale.com/\na",
            "http://login.tailscale.com/a",
            "javascript:alert(1)",
        ] {
            assert!(!valid_login(DEFAULT_URL, link));
        }
        let custom = "https://headscale.example:9090";
        assert!(valid_login(
            custom,
            "https://headscale.example:9090/register/device"
        ));
        assert!(!valid_login(custom, "https://login.tailscale.com/a/device"));
        assert!(!valid_login(
            custom,
            "https://headscale.example/register/device"
        ));
        assert!(!valid_login(
            "http://headscale.example",
            "http://headscale.example/a"
        ));
    }
}
