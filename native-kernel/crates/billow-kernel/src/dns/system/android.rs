use libloading::Library;
use std::io;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::OnceLock;
use tokio::io::unix::AsyncFd;

// android/multinetwork.h, API 29. The application also runs on API 24–28.
struct AndroidResolver {
    send: unsafe extern "C" fn(u64, *const u8, usize, u32) -> i32,
    result: ReadResult,
    _library: Library,
}

impl AndroidResolver {
    fn load() -> Option<Self> {
        // Retain the library alongside its two typed NDK entry points.
        unsafe {
            let library = Library::new("libandroid.so").ok()?;
            Some(Self {
                send: *library.get(b"android_res_nsend\0").ok()?,
                result: *library.get(b"android_res_nresult\0").ok()?,
                _library: library,
            })
        }
    }
}

/// Android selects the resolver for this UID's current default network and
/// applies Private DNS. Billow's VPN excludes its own UID from the tunnel.
pub(in crate::dns) async fn exchange(query: &[u8]) -> Option<Result<Vec<u8>, String>> {
    static API: OnceLock<Option<AndroidResolver>> = OnceLock::new();
    let api = API.get_or_init(AndroidResolver::load).as_ref()?;
    const NETWORK_UNSPECIFIED: u64 = 0;
    const ANDROID_RESOLV_NO_CACHE_STORE: u32 = 1 << 1;
    let query = query.to_vec();
    let exchange = async {
        let fd = tokio::task::spawn_blocking(move || {
            let fd = unsafe {
                (api.send)(
                    NETWORK_UNSPECIFIED,
                    query.as_ptr(),
                    query.len(),
                    ANDROID_RESOLV_NO_CACHE_STORE,
                )
            };
            if fd < 0 {
                return Err(io::Error::from_raw_os_error(-fd));
            }
            // nsend transfers ownership. A cancelled task drops this fd even
            // if the local IPC submission completes after the DNS deadline.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        })
        .await??;
        read_reply(api.result, fd).await
    };
    Some(
        exchange
            .await
            .map_err(|e| format!("Android system DNS: {e}")),
    )
}

type ReadResult = unsafe extern "C" fn(i32, *mut i32, *mut u8, usize) -> i32;

async fn read_reply(result: ReadResult, fd: OwnedFd) -> io::Result<Vec<u8>> {
    // OwnedFd stays exclusively owned until deregistration via into_inner().
    let fd = unsafe { AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }?;
    drop(fd.readable().await?);
    let fd = fd.into_inner();
    // nresult consumes the descriptor even on error. The local resolver may
    // still be writing the body after signalling that its header is readable.
    tokio::task::spawn_blocking(move || {
        let mut reply = vec![0; crate::dns::DNS_MAX_MESSAGE];
        let mut rcode = 0;
        let length = unsafe {
            result(
                fd.into_raw_fd(),
                &mut rcode,
                reply.as_mut_ptr(),
                reply.len(),
            )
        };
        if length < 0 {
            return Err(io::Error::from_raw_os_error(-length));
        }
        reply.truncate(length as usize);
        Ok(reply)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    unsafe extern "C" fn read_error(fd: i32, _: *mut i32, _: *mut u8, _: usize) -> i32 {
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        -libc::ECONNRESET
    }

    #[tokio::test]
    async fn timeout_closes_the_pending_request() {
        let (request, mut peer) = UnixStream::pair().unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            read_reply(read_error, request.into())
        )
        .await
        .is_err());
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[tokio::test]
    async fn resolver_errors_propagate_after_the_api_consumes_the_fd() {
        let (request, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&[1]).unwrap();
        let err = read_reply(read_error, request.into()).await.unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }
}
