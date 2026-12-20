// SPDX-License-Identifier: MIT
//! The small HTTPS surface sapd needs: a plain client for the SAP setup
//! handshake and a ranged HTTP file reader for Apple's update package.
//!
//! Built directly on rustls + webpki-roots (pure Rust, cross-compiles to iOS).
//! The host's IPv6 is broken (no happy-eyeballs in a minimal client), so
//! connects prefer IPv4 addresses; the ranged reader mirrors `howett.net/
//! ranger`'s `HTTPRanger` — each read issues a `Range` request, so only the
//! bytes the SAP engine needs are downloaded.

use anyhow::{bail, Context};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const USER_AGENT: &str = crate::DEFAULT_USER_AGENT;
/// How much of a ranged resource to pull per request (the payload's bzip2
/// stream is read in small chunks; buffering keeps the request count low).
const READ_AHEAD: u64 = 4 << 20;
const MAX_ATTEMPTS: usize = 3;

fn root_store() -> rustls::RootCertStore {
    let mut root = rustls::RootCertStore::empty();
    for ta in webpki_roots::TLS_SERVER_ROOTS.0.iter() {
        let anchor =
            rustls::OwnedTrustAnchor::from_subject_spki_name_constraints(ta.subject, ta.spki, ta.name_constraints);
        root.add_server_trust_anchors(std::iter::once(anchor));
    }
    root
}

fn client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        Arc::new(
            rustls::ClientConfig::builder()
                .with_safe_default_cipher_suites()
                .with_safe_default_kx_groups()
                .with_safe_default_protocol_versions()
                .expect("rustls protocol versions")
                .with_root_certificates(root_store())
                .with_no_client_auth(),
        )
    }))
}

/// Connect to `host:port`, preferring IPv4 (the host's IPv6 is unreachable and
/// a plain client has no happy-eyeballs fallback). A short per-address timeout
/// keeps a dead family from stalling the whole request.
fn connect(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no address for host"));
    }
    let mut v4: Vec<&SocketAddr> = addrs.iter().filter(|a| a.is_ipv4()).collect();
    let mut v6: Vec<&SocketAddr> = addrs.iter().filter(|a| a.is_ipv6()).collect();
    if v4.is_empty() {
        v4.append(&mut v6);
    }
    let mut last = None;
    for addr in v4 {
        match TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(120)))?;
                s.set_write_timeout(Some(Duration::from_secs(60)))?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "connect failed")))
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// One HTTPS request (HTTP/1.1, `Connection: close`); returns status + body.
fn request(method: &str, url: &str, extra: &[(&str, &str)], body: &[u8]) -> crate::Result<Response> {
    let parsed = url::Url::parse(url).context("parse URL")?;
    let host = parsed.host_str().ok_or_else(|| anyhow::anyhow!("{url}: no host"))?.to_string();
    let port = parsed.port().unwrap_or(443);
    if parsed.scheme() != "https" {
        bail!("{url}: only https is supported");
    }
    let path = if parsed.path().is_empty() { "/".to_string() } else { parsed.path().to_string() };
    let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();

    let server_name =
        rustls::ServerName::try_from(host.as_str()).map_err(|_| anyhow::anyhow!("{url}: invalid server name"))?;
    let mut tcp = connect(&host, port)?;
    let mut conn =
        rustls::ClientConnection::new(client_config(), server_name).map_err(|e| anyhow::anyhow!("TLS config: {e}"))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

    let mut head =
        format!("{method} {path}{query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n");
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    tls.write_all(head.as_bytes()).map_err(|e| anyhow::anyhow!("send request: {e}"))?;
    if !body.is_empty() {
        tls.write_all(body).map_err(|e| anyhow::anyhow!("send body: {e}"))?;
    }
    tls.flush().ok();

    // Read the response: status line + headers, then the body per Transfer-Encoding: chunked,
    // Content-Length, or until EOF.
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    let mut header_end: Option<usize> = None;
    while header_end.is_none() {
        let n = tls.read(&mut buf).map_err(|e| anyhow::anyhow!("read response headers: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
        }
    }
    let Some(end) = header_end else {
        bail!("no response headers from {url}");
    };
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("{url}: bad status line {status_line:?}"))?;
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    let mut resp = Response { status, headers, body: Vec::new() };

    let is_chunked = resp
        .header("transfer-encoding")
        .map(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")))
        .unwrap_or(false);
    let initial = &raw[end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(initial, &mut tls).with_context(|| format!("{url}: decode chunked response"))?
    } else if let Some(len) = resp.header("content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
        let mut body_bytes = initial.to_vec();
        while body_bytes.len() < len {
            let n = tls.read(&mut buf)?;
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&buf[..n]);
        }
        body_bytes.truncate(len);
        body_bytes
    } else {
        // no length: read until EOF
        let mut body_bytes = initial.to_vec();
        loop {
            let n = tls.read(&mut buf)?;
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&buf[..n]);
        }
        body_bytes
    };

    resp.body = body_bytes;
    Ok(resp)
}

const MAX_CHUNKED_BODY: usize = 64 << 20;

fn decode_chunked_body<R: Read>(initial: &[u8], reader: &mut R) -> crate::Result<Vec<u8>> {
    let mut buf = initial.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 16384];

    let fill_until = |buf: &mut Vec<u8>, pos: usize, need: usize, reader: &mut R, tmp: &mut [u8; 16384]| -> crate::Result<bool> {
        while buf.len() - pos < need {
            let n = reader.read(tmp)?;
            if n == 0 {
                return Ok(false);
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() - pos > MAX_CHUNKED_BODY {
                bail!("chunked buffer exceeds {} bytes", MAX_CHUNKED_BODY);
            }
        }
        Ok(true)
    };

    let read_line_crlf = |buf: &mut Vec<u8>, pos: &mut usize, reader: &mut R, tmp: &mut [u8; 16384]| -> crate::Result<String> {
        loop {
            if let Some(rel) = buf[*pos..].windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&buf[*pos..*pos + rel]).into_owned();
                *pos += rel + 2;
                return Ok(line);
            }
            let n = reader.read(tmp)?;
            if n == 0 {
                bail!("unexpected EOF in chunk header/trailer");
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() - *pos > MAX_CHUNKED_BODY {
                bail!("chunk line exceeds {} bytes", MAX_CHUNKED_BODY);
            }
        }
    };

    loop {
        let size_line = read_line_crlf(&mut buf, &mut pos, reader, &mut tmp)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow::anyhow!("invalid chunk size {size_line:?}"))?;
        if chunk_len == 0 {
            loop {
                let trailer = read_line_crlf(&mut buf, &mut pos, reader, &mut tmp)?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > MAX_CHUNKED_BODY {
            bail!("chunked body exceeds {} bytes", MAX_CHUNKED_BODY);
        }
        if !fill_until(&mut buf, pos, chunk_len + 2, reader, &mut tmp)? {
            bail!("unexpected EOF inside {chunk_len}-byte chunk");
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        pos += chunk_len;
        if &buf[pos..pos + 2] != b"\r\n" {
            bail!("missing CRLF after chunk payload");
        }
        pos += 2;
        if pos > 65536 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

/// A GET with the caller's headers; returns the status and the body.
pub fn get(url: &str, extra: &[(&str, &str)]) -> crate::Result<(u16, Vec<u8>)> {
    let mut last = None;
    for _attempt in 0..MAX_ATTEMPTS {
        match request("GET", url, extra, &[]) {
            Ok(resp) => return Ok((resp.status, resp.body)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("GET {url} failed")))
}
/// A POST of `body` with the given content type; returns status and body.
pub fn post(url: &str, content_type: &str, body: &[u8]) -> crate::Result<(u16, Vec<u8>)> {
    let mut last = None;
    for _attempt in 0..MAX_ATTEMPTS {
        match request("POST", url, &[("Content-Type", content_type)], body) {
            Ok(resp) => return Ok((resp.status, resp.body)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("POST {url} failed")))
}

/// A seekable, read-only view of a URL that fetches by byte range, buffered so
/// sequential reads coalesce into a few large requests.
pub struct RangedFile {
    url: String,
    length: u64,
    position: u64,
    /// Bytes already fetched from `buffer_start`, kept for `read`.
    buffer_start: u64,
    buffer: Vec<u8>,
}

impl RangedFile {
    /// Measure the resource (a `Range: bytes=0-0` request) and open it.
    pub fn new(url: &str) -> crate::Result<RangedFile> {
        let resp = request("GET", url, &[("Range", "bytes=0-0")], &[])?;
        let length = resp
            .header("content-range")
            .and_then(|cr| cr.rsplit('/').next())
            .and_then(|total| total.trim().parse::<u64>().ok())
            .or_else(|| resp.header("content-length").and_then(|v| v.trim().parse().ok()))
            .ok_or_else(|| anyhow::anyhow!("{url}: no content length in range probe"))?;
        Ok(RangedFile { url: url.to_string(), length, position: 0, buffer_start: 0, buffer: Vec::new() })
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    fn fetch(&mut self, start: u64, end: u64) -> std::io::Result<Vec<u8>> {
        let range = format!("bytes={start}-{end}");
        let resp = request("GET", &self.url, &[("Range", &range)], &[])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("{e}")))?;
        if resp.body.len() as u64 != end - start + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("short range fetch at {start}"),
            ));
        }
        Ok(resp.body)
    }

    /// Make sure the buffer covers [position, position+want).
    fn fill(&mut self, want: u64) -> std::io::Result<()> {
        if self.position >= self.buffer_start && self.position + want <= self.buffer_start + self.buffer.len() as u64 {
            return Ok(());
        }
        let chunk = READ_AHEAD.min(self.length.saturating_sub(self.position)).max(1);
        let end = (self.position + chunk - 1).min(self.length - 1);
        let data = self.fetch(self.position, end)?;
        self.buffer_start = self.position;
        self.buffer = data;
        Ok(())
    }
}

impl Read for RangedFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.position >= self.length {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.length - self.position);
        self.fill(want)?;
        let off = (self.position - self.buffer_start) as usize;
        if off >= self.buffer.len() {
            return Ok(0);
        }
        let n = (self.buffer.len() - off).min(want as usize);
        buf[..n].copy_from_slice(&self.buffer[off..off + n]);
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for RangedFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => {
                if d < 0 {
                    let d = (-d) as u64;
                    if self.position < d {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
                    }
                    self.position - d
                } else {
                    self.position.saturating_add(d as u64)
                }
            }
            SeekFrom::End(d) => {
                if d < 0 {
                    let d = (-d) as u64;
                    if self.length < d {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
                    }
                    self.length - d
                } else {
                    self.length.saturating_add(d as u64)
                }
            }
        };
        self.position = new;
        Ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_set() {
        assert!(!USER_AGENT.is_empty());
    }

    struct TrickleReader<'a>(&'a [u8]);
    impl<'a> Read for TrickleReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            let n = self.0.len().min(buf.len()).min(2);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn decode_chunked_handles_single_and_split_chunks_with_trailers() {
        let mut r = TrickleReader(b"orld!\r\n0\r\nX-Trailer: 1\r\n\r\n");
        let out = decode_chunked_body(b"6;ext=abc\r\nHello \r\n6\r\nw", &mut r).unwrap();
        assert_eq!(out, b"Hello world!");
    }

    #[test]
    fn decode_chunked_rejects_truncated_stream() {
        let mut r = TrickleReader(b"hel");
        let err = decode_chunked_body(b"5\r\n", &mut r).unwrap_err();
        assert!(err.to_string().contains("EOF"), "unexpected err: {err}");
    }

    #[test]
    #[ignore]
    fn swcdn_range_probe() {
        let url = "https://swcdn.apple.com/content/downloads/27/34/041-98128-A_SYPWICN3KH/5dqkl4rqgbsr18yzy61yeie9g3cmjc5hiv/OSXUpd10.9.pkg";
        match request("GET", url, &[("Range", "bytes=0-0")], &[]) {
            Ok(resp) => {
                eprintln!("OK status={} cr={:?}", resp.status, resp.header("Content-Range"));
            }
            Err(e) => eprintln!("ERR: {e:#}"),
        }
    }

    #[test]
    #[ignore]
    fn bench_httpc_client_config() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITERS: u64 = 100;
        let t0 = Instant::now();
        let mut acc = 0usize;
        for _ in 0..ITERS {
            let cfg = client_config();
            acc = acc.wrapping_add(Arc::strong_count(&cfg));
            black_box(&cfg);
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        black_box(acc);
        println!("BENCH sapd_httpc_client_config_100: {:.2} ms ({:.0} calls/s)", ms, (ITERS as f64) / (ms / 1000.0));
    }
}
