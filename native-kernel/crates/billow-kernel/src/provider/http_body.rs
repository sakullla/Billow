//! Stream framed HTTP bodies into the provider buffer or a staged GEO file.
use std::io::{Read, Write};

use super::{read_line, Conn};
use flate2::write::MultiGzDecoder;

pub(super) const DEFAULT_BODY_BUDGET: u64 = 64 * 1024 * 1024;

pub(super) fn copy(
    conn: &mut Conn,
    destination: &mut dyn Write,
    addr: &str,
    chunked: bool,
    length: Option<&str>,
    wire_limit: Option<u64>,
    decode_gzip: bool,
) -> Result<(), String> {
    let check_wire = |len: u64| {
        if decode_gzip && len > DEFAULT_BODY_BUDGET {
            return Err(format!(
                "{addr}: gzip transfer exceeds {DEFAULT_BODY_BUDGET} bytes"
            ));
        }
        if let Some(limit) = wire_limit {
            if len > limit {
                return Err(format!("payload is {len} bytes, above size-limit {limit}"));
            }
        }
        Ok(())
    };
    let copy = |conn: &mut Conn, writer: &mut dyn Write, length: u64| {
        std::io::copy(&mut conn.take(length), writer).map_err(|e| format!("{addr}: body: {e}"))
    };
    if chunked {
        let mut total = 0u64;
        loop {
            let line = read_line(conn, addr)?;
            let size = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|e| format!("{addr}: chunk size {line:?}: {e}"))?;
            if size == 0 {
                while !read_line(conn, addr)?.is_empty() {}
                break;
            }
            total = total
                .checked_add(size)
                .ok_or_else(|| format!("{addr}: invalid chunk size"))?;
            check_wire(total)?;
            if copy(conn, destination, size)? != size {
                return Err(format!("{addr}: chunk body: truncated response"));
            }
            let mut crlf = [0; 2];
            conn.read_exact(&mut crlf)
                .map_err(|e| format!("{addr}: chunk terminator: {e}"))?;
            if crlf != *b"\r\n" {
                return Err(format!("{addr}: invalid chunk terminator"));
            }
        }
    } else if let Some(length) = length {
        let length = length
            .parse::<u64>()
            .map_err(|e| format!("{addr}: content-length {length:?}: {e}"))?;
        check_wire(length)?;
        if copy(conn, destination, length)? != length {
            return Err(format!("{addr}: body: truncated response"));
        }
    } else {
        let budget = wire_limit.unwrap_or(DEFAULT_BODY_BUDGET);
        let received = copy(conn, destination, budget.saturating_add(1))?;
        if received > budget {
            return Err(format!(
                "payload is {received} bytes, above size-limit {budget}"
            ));
        }
    }
    Ok(())
}

pub(super) fn gzip_writer(output: &mut dyn Write, limit: u64) -> MultiGzDecoder<LimitedWriter<'_>> {
    MultiGzDecoder::new(LimitedWriter {
        output,
        written: 0,
        limit,
    })
}

pub(super) struct LimitedWriter<'a> {
    output: &'a mut dyn Write,
    written: u64,
    limit: u64,
}

impl Write for LimitedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.limit - self.written {
            return Err(std::io::Error::other(format!(
                "decoded payload above size-limit {}",
                self.limit
            )));
        }
        let n = self.output.write(bytes)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}
