//! Runs the Packet Tunnel C entry point twice in one process, as the extension
//! can do after a disconnect. A separate test binary owns the tracing subscriber.
#![cfg(all(feature = "ios-vpn", any(target_os = "ios", target_os = "macos")))]

use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::ptr;
use std::time::{Duration, Instant};

use billow_kernel::ios_vpn::{billow_ios_vpn_free_error, billow_ios_vpn_start, billow_ios_vpn_stop};

#[test]
fn packet_tunnel_log_interest_tracks_readers_across_stop_and_restart() {
    let home = std::env::temp_dir().join(format!("billow-logs-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&home).unwrap();
    let path = CString::new(home.to_str().unwrap()).unwrap();
    for level in ["silent", "warning"] {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let controller = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = controller.local_addr().unwrap();
        let mixed = proxy.local_addr().unwrap().port();
        drop((controller, proxy));
        std::fs::write(home.join("config.yaml"), format!(
            "mixed-port: {mixed}\nexternal-controller: {addr}\nlog-level: {level}\nrules: ['MATCH,DIRECT']"
        )).unwrap();
        let mut error = ptr::null_mut();
        let code = unsafe { billow_ios_vpn_start(ptr::null_mut(), ptr::null_mut(), path.as_ptr().cast_mut(), &mut error) };
        if !error.is_null() {
            let message = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
            unsafe { billow_ios_vpn_free_error(error) };
            panic!("{message}");
        }
        assert_eq!(code, 0);
        // The mobile logger has no console sink. A silent or disconnected UI
        // should incur no tracing field formatting at this previously seen site.
        let active = || tracing::enabled!(tracing::Level::DEBUG);
        assert!(!active());
        let mut socket = TcpStream::connect(addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socket.write_all(b"GET /logs?level=debug HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" { break }
        }
        assert!(active());
        tracing::debug!("apple extension log probe {level}");
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line.contains(&format!("apple extension log probe {level}")) { break }
        }
        drop(reader);
        let deadline = Instant::now() + Duration::from_secs(3);
        while active() && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(10)); }
        assert!(!active(), "debug interest remained after the reader disconnected");
        billow_ios_vpn_stop();
    }
    std::fs::remove_dir_all(home).unwrap();
}
