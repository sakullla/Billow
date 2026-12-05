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

fn parse_release(value: &Value, current: &str, extension: &str) -> Result<Option<MobileUpdate>, String> {
    if value["draft"].as_bool() != Some(false) || value["prerelease"].as_bool() != Some(false) {
        return Ok(None);
    }
    let tag = value["tag_name"].as_str().ok_or("版本信息缺少版本号")?;
    let version = Version::parse(tag.strip_prefix('v').ok_or("版本号格式无效")?).map_err(|_| "版本号格式无效")?;
    let current = Version::parse(current).map_err(|_| "当前版本号格式无效")?;
    if version <= current || !version.pre.is_empty() {
        return Ok(None);
    }
    let name = format!("Billow_{version}_arm64.{extension}");
    let expected = format!("https://github.com/sakullla/Billow/releases/download/{tag}/{name}");
    let asset = value["assets"].as_array().and_then(|assets| assets.iter().find(|asset| {
        asset["name"].as_str() == Some(name.as_str())
            && asset["browser_download_url"].as_str() == Some(expected.as_str())
            && asset["size"].as_u64().unwrap_or(0) > 0
    }));
    if asset.is_none() {
        return Err("新版发布中没有可用的 ARM64 安装包".to_string());
    }
    Ok(Some(MobileUpdate {
        version: version.to_string(),
        body: value["body"].as_str().unwrap_or("").to_string(),
        url: expected,
    }))
}

fn parse_rust_feed(value: &Value, current: &str, extension: &str) -> Result<Option<MobileUpdate>, String> {
    let version = Version::parse(value["version"].as_str().ok_or("版本信息缺少版本号")?)
        .map_err(|_| "版本号格式无效")?;
    let current = Version::parse(current).map_err(|_| "当前版本号格式无效")?;
    if version <= current || !version.pre.is_empty() {
        return Ok(None);
    }
    let platform = if extension == "ipa" { "ios" } else { "android" };
    let url = format!("https://github.com/sakullla/Billow/releases/download/rust-v{version}/Billow-Rust_{version}_arm64.{extension}");
    if value["mobile"][platform].as_str() != Some(url.as_str()) {
        return Err("新版发布中没有可用的 ARM64 安装包".to_string());
    }
    Ok(Some(MobileUpdate { version: version.to_string(), body: value["notes"].as_str().unwrap_or("").to_string(), url }))
}

#[tauri::command]
pub async fn check_mobile_app_update(app: tauri::AppHandle) -> Result<Option<MobileUpdate>, String> {
    let version = app.package_info().version.to_string();
    let extension = if cfg!(target_os = "ios") { "ipa" } else { "apk" };
    let rust = crate::engine::Engine::packaged() == Some(crate::engine::Engine::Rust);
    let endpoint = if rust {
        "https://raw.githubusercontent.com/sakullla/Billow/release-feeds/latest-rust.json"
    } else {
        "https://api.github.com/repos/sakullla/Billow/releases/latest"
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
        if rust { parse_rust_feed(&value, &version, extension) } else { parse_release(&value, &version, extension) }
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
        .set("Accept", "application/vnd.github+json")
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

    fn release() -> Value {
        serde_json::json!({
            "tag_name": "v0.2.0", "draft": false, "prerelease": false,
            "body": "Updates", "assets": [{
                "name": "Billow_0.2.0_arm64.apk", "size": 100,
                "browser_download_url": "https://github.com/sakullla/Billow/releases/download/v0.2.0/Billow_0.2.0_arm64.apk"
            }]
        })
    }

    #[test]
    fn mobile_feed_uses_the_connected_mixed_port() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let response = release().to_string();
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
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        });
        let feed = fetch_mobile_feed("http://updates.invalid/latest.json", Some(port)).unwrap().unwrap();
        assert_eq!(feed, release());
        peer.join().unwrap();
    }

    #[test]
    fn android_updates_only_offer_newer_stable_releases() {
        let value = release();
        assert_eq!(parse_release(&value, "0.1.0", "apk").unwrap().unwrap().version, "0.2.0");
        assert!(parse_release(&value, "0.2.0", "apk").unwrap().is_none());
        assert!(parse_release(&value, "0.10.0", "apk").unwrap().is_none());
        let mut draft = value.clone();
        draft["draft"] = true.into();
        assert!(parse_release(&draft, "0.1.0", "apk").unwrap().is_none());
        let mut preview = value;
        preview["prerelease"] = true.into();
        assert!(parse_release(&preview, "0.1.0", "apk").unwrap().is_none());
    }

    #[test]
    fn android_updates_reject_missing_and_external_assets() {
        let mut value = release();
        value["assets"][0]["browser_download_url"] = "https://example.com/update.apk".into();
        assert!(parse_release(&value, "0.1.0", "apk").is_err());
        value["assets"] = serde_json::json!([]);
        assert!(parse_release(&value, "0.1.0", "apk").is_err());
    }

    #[test]
    fn mobile_update_uses_the_installed_edition_and_platform() {
        let mut mihomo = release();
        assert!(parse_release(&mihomo, "0.1.0", "ipa").is_err());
        mihomo["assets"].as_array_mut().unwrap().push(serde_json::json!({
            "name": "Billow_0.2.0_arm64.ipa", "size": 100,
            "browser_download_url": "https://github.com/sakullla/Billow/releases/download/v0.2.0/Billow_0.2.0_arm64.ipa"
        }));
        let ipa = parse_release(&mihomo, "0.1.0", "ipa").unwrap().unwrap();
        assert!(ipa.url.ends_with("/Billow_0.2.0_arm64.ipa"));
        let mut rust = serde_json::json!({ "version": "0.1.1", "mobile": {
            "android": "https://github.com/sakullla/Billow/releases/download/rust-v0.1.1/Billow-Rust_0.1.1_arm64.apk",
            "ios": "https://github.com/sakullla/Billow/releases/download/rust-v0.1.1/Billow-Rust_0.1.1_arm64.ipa"
        }});
        assert_eq!(parse_rust_feed(&rust, "0.1.0", "apk").unwrap().unwrap().version, "0.1.1");
        assert!(parse_rust_feed(&rust, "0.1.1", "apk").unwrap().is_none());
        assert!(parse_rust_feed(&rust, "0.1.0", "ipa").unwrap().unwrap().url.ends_with(".ipa"));
        rust["mobile"]["ios"] = ipa.url.into();
        assert!(parse_rust_feed(&rust, "0.1.0", "ipa").is_err());
    }
}
