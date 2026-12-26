use std::io::Read;
use std::time::Duration;

use semver::Version;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct MobileUpdate {
    version: String,
    body: String,
    url: String,
}

fn parse_mobile_manifest(
    value: &Value,
    current: &str,
    extension: &str,
    edition: &str,
) -> Result<Option<MobileUpdate>, String> {
    let version = Version::parse(value["version"].as_str().ok_or("版本信息缺少版本号")?)
        .map_err(|_| "版本号格式无效")?;
    let current = Version::parse(current).map_err(|_| "当前版本号格式无效")?;
    if version <= current || !version.pre.is_empty() {
        return Ok(None);
    }
    let platform = if extension == "ipa" { "ios" } else { "android" };
    let (tag, product) = if edition == "rust" {
        (format!("rust-v{version}"), "Billow-Rust")
    } else {
        (format!("v{version}"), "Billow")
    };
    let url = format!(
        "https://github.com/sakullla/Billow/releases/download/{tag}/{product}_{version}_arm64.{extension}"
    );
    if value["mobile"][platform].as_str() != Some(url.as_str()) {
        return Err("新版发布中没有可用的 ARM64 安装包".to_string());
    }
    Ok(Some(MobileUpdate {
        version: version.to_string(),
        body: value["notes"].as_str().unwrap_or("").to_string(),
        url,
    }))
}

#[tauri::command]
pub async fn check_mobile_app_update(app: tauri::AppHandle) -> Result<Option<MobileUpdate>, String> {
    let version = app.package_info().version.to_string();
    let extension = if cfg!(target_os = "ios") { "ipa" } else { "apk" };
    let rust = crate::engine::Engine::packaged() == Some(crate::engine::Engine::Rust);
    // Unauthenticated api.github.com is limited to 60 requests per hour per IP.
    // Shared proxy exits trip that limit while connected, so read the release
    // manifest that the release workflow publishes instead (the desktop updater
    // uses the very same latest.json asset).
    let (endpoint, edition) = if rust {
        ("https://raw.githubusercontent.com/sakullla/Billow/release-feeds/latest-rust.json", "rust")
    } else {
        ("https://github.com/sakullla/Billow/releases/latest/download/latest.json", "mihomo")
    };
    // Android excludes Billow's UID from VpnService because the kernel's
    // upstream sockets share it. Send the app's update request to the live
    // mixed listener explicitly. On iOS the system routes host app traffic.
    #[cfg(target_os = "android")]
    let proxy_port = crate::with_profile(&app, |session| session.book.connected_mixed_port());
    #[cfg(not(target_os = "android"))]
    let proxy_port = None;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(value) = fetch_mobile_feed(endpoint, proxy_port)? else { return Ok(None); };
        parse_mobile_manifest(&value, &version, extension, edition)
    }).await.map_err(|error| error.to_string())?
}

fn fetch_mobile_feed(endpoint: &str, proxy_port: Option<u16>) -> Result<Option<Value>, String> {
    let mut agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15));
    if let Some(port) = proxy_port {
        let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
            .map_err(|error| format!("无法检查更新：{error}"))?;
        agent = agent.proxy(proxy);
    }
    let response = match agent.build().get(endpoint)
        .set("User-Agent", "Billow")
        .set("Accept", "application/json")
        .call()
    {
        Ok(response) => response,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(error) => return Err(format!("无法检查更新：{error}")),
    };
    let mut body = String::new();
    response.into_reader().take(2 * 1024 * 1024).read_to_string(&mut body)
        .map_err(|error| error.to_string())?;
    serde_json::from_str(&body).map(Some).map_err(|error| format!("版本信息无效：{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(version: &str, edition: &str) -> Value {
        let (tag, product) = if edition == "rust" {
            (format!("rust-v{version}"), "Billow-Rust")
        } else {
            (format!("v{version}"), "Billow")
        };
        let base = "https://github.com/sakullla/Billow/releases/download";
        serde_json::json!({
            "version": version, "notes": "Updates",
            "mobile": {
                "android": format!("{base}/{tag}/{product}_{version}_arm64.apk"),
                "ios": format!("{base}/{tag}/{product}_{version}_arm64.ipa")
            }
        })
    }

    #[test]
    fn mobile_feed_uses_the_connected_mixed_port() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let response = manifest("0.2.0", "mihomo").to_string();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = proxy.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "GET http://updates.invalid/latest.json HTTP/1.1\r\n");
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" { break; }
            }
            let response = response.clone();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        });
        let feed = fetch_mobile_feed("http://updates.invalid/latest.json", Some(port)).unwrap().unwrap();
        assert_eq!(feed["version"], "0.2.0");
        peer.join().unwrap();
    }

    #[test]
    fn android_updates_only_offer_newer_stable_releases() {
        let value = manifest("0.2.0", "mihomo");
        assert_eq!(parse_mobile_manifest(&value, "0.1.0", "apk", "mihomo").unwrap().unwrap().version, "0.2.0");
        assert!(parse_mobile_manifest(&value, "0.2.0", "apk", "mihomo").unwrap().is_none());
        assert!(parse_mobile_manifest(&value, "0.10.0", "apk", "mihomo").unwrap().is_none());
        let preview = manifest("0.2.0-beta.1", "mihomo");
        assert!(parse_mobile_manifest(&preview, "0.1.0", "apk", "mihomo").unwrap().is_none());
    }

    #[test]
    fn android_updates_reject_missing_and_external_assets() {
        let mut value = manifest("0.2.0", "mihomo");
        value["mobile"]["android"] = "https://example.com/update.apk".into();
        assert!(parse_mobile_manifest(&value, "0.1.0", "apk", "mihomo").is_err());
        value["mobile"] = serde_json::json!({});
        assert!(parse_mobile_manifest(&value, "0.1.0", "apk", "mihomo").is_err());
    }

    #[test]
    fn mobile_update_uses_the_installed_edition_and_platform() {
        let mihomo = manifest("0.2.0", "mihomo");
        let ipa = parse_mobile_manifest(&mihomo, "0.1.0", "ipa", "mihomo").unwrap().unwrap();
        assert!(ipa.url.ends_with("/Billow_0.2.0_arm64.ipa"));
        assert!(parse_mobile_manifest(&mihomo, "0.1.0", "apk", "rust").is_err());
        let rust = manifest("0.1.1", "rust");
        assert_eq!(parse_mobile_manifest(&rust, "0.1.0", "apk", "rust").unwrap().unwrap().version, "0.1.1");
        assert!(parse_mobile_manifest(&rust, "0.1.1", "apk", "rust").unwrap().is_none());
        assert!(parse_mobile_manifest(&rust, "0.1.0", "ipa", "rust").unwrap().unwrap().url.ends_with(".ipa"));
        let mut wrong = rust.clone();
        wrong["mobile"]["ios"] = mihomo["mobile"]["ios"].clone();
        assert!(parse_mobile_manifest(&wrong, "0.1.0", "ipa", "rust").is_err());
    }
}
