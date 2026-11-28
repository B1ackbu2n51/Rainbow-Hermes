//! Shared test helper (test builds only): a minimal in-process HTTP/1.1 mirror
//! with full Range support (206 + Content-Range) and an ETag — enough for the
//! downloader's probe/ranged/resume paths and for install tests that pin
//! artifacts to locally served archives. One connection per request
//! (Connection: close). The accept loop runs on its own thread; dropping the
//! mirror closes the listener so the thread exits.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct MockMirror {
    port: u16,
    pub requests: Arc<AtomicUsize>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockMirror {
    /// Serve `body` for every path. Returns the mirror with a bound loopback port.
    pub fn start(body: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let thread_body = body.clone();
        let thread_requests = Arc::clone(&requests);
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if let Ok(stream) = stream {
                    let _ = handle_one(stream, &thread_body, &thread_requests);
                }
            }
        });
        Self {
            port,
            requests,
            handle: Some(handle),
        }
    }

    /// A URL for the served body (any path works; this one is conventional —
    /// with a .zip suffix so extension-based extraction dispatches like real
    /// lockfile URLs do).
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/artifact.zip", self.port)
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for MockMirror {
    fn drop(&mut self) {
        // Detach, don't join: the accept loop owns the listener (moved into the
        // thread), so it cannot be signalled to stop — joining would deadlock.
        // The idle threads are harmless and exit with the test process.
        let _ = self.handle.take();
    }
}

fn handle_one(mut stream: TcpStream, body: &[u8], requests: &AtomicUsize) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    requests.fetch_add(1, Ordering::SeqCst);
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let range = headers
        .iter()
        .find(|(k, _)| k == "range")
        .map(|(_, v)| v.clone());

    let (status, start, end) = match &range {
        Some(r) if r.starts_with("bytes=") => {
            let bounds = r.trim_start_matches("bytes=");
            let mut parts = bounds.split('-');
            let first: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let last: u64 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(body.len() as u64 - 1)
                .min(body.len() as u64 - 1);
            ("206 Partial Content", first, last)
        }
        _ => ("200 OK", 0u64, (body.len() as u64).saturating_sub(1)),
    };

    let total = body.len();
    let etag = format!("\"mock-{}\"", total);
    let length = end.saturating_sub(start) + 1;
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nETag: {etag}\r\nConnection: close\r\n"
    );
    if status == "206 Partial Content" {
        response.push_str(&format!("Content-Range: bytes {start}-{end}/{total}\r\n"));
    } else {
        response.push_str(&format!("Content-Length: {length}\r\n"));
    }
    response.push_str("\r\n");

    stream.write_all(response.as_bytes())?;
    if status == "206 Partial Content" {
        stream.write_all(&body[start as usize..=end as usize])?;
    } else {
        stream.write_all(body)?;
    }
    Ok(())
}
