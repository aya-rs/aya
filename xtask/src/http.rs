#![allow(clippy::print_stdout, reason = "xtask is a CLI tool")]
#![allow(clippy::use_debug, reason = "debug output aids troubleshooting")]

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail};
use reqwest::{StatusCode, header};
use tokio::time::{error::Elapsed, timeout};

const USER_AGENT: &str = "aya-xtask";

pub(crate) struct HttpClient {
    client: reqwest::Client,
    /// Bounds connecting and receiving headers, and reading metadata bodies.
    response_timeout: Duration,
    /// Bounds connecting and receiving headers when a cached copy can stand in
    /// for the response.
    revalidate_timeout: Duration,
}

impl HttpClient {
    pub(crate) fn new() -> Result<Self> {
        // The client's timeout bounds the entire request, including reading a
        // download's body; metadata requests are bounded more tightly below.
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_mins(15))
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            client,
            response_timeout: Duration::from_secs(30),
            revalidate_timeout: Duration::from_secs(5),
        })
    }

    /// Sends `request`, waiting at most `limit` for the response headers, and
    /// treats error statuses as errors.
    async fn send(request: reqwest::RequestBuilder, limit: Duration) -> Result<reqwest::Response> {
        Ok(timeout(limit, request.send()).await??.error_for_status()?)
    }

    pub(crate) async fn get_text(&self, url: &str) -> Result<String> {
        for attempt in 1..3 {
            let error = match self.get_text_once(url).await {
                Ok(text) => return Ok(text),
                Err(error) => error,
            };
            let delay = if error.is::<Elapsed>() {
                Duration::ZERO
            } else if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                == Some(StatusCode::SERVICE_UNAVAILABLE)
            {
                Duration::from_secs(1)
            } else {
                return Err(error);
            };
            println!("{error:#}; retrying in {delay:?} (attempt {attempt}/3 failed)");
            tokio::time::sleep(delay).await;
        }
        self.get_text_once(url).await
    }

    async fn get_text_once(&self, url: &str) -> Result<String> {
        let start = Instant::now();
        let response = Self::send(self.client.get(url), self.response_timeout)
            .await
            .with_context(|| format!("GET {url} failed after {:?}", start.elapsed()))?;
        println!(
            "GET {url}: received headers in {:?} ({})",
            start.elapsed(),
            response.status()
        );
        let start = Instant::now();
        let text = timeout(self.response_timeout, response.text())
            .await
            .map_err(anyhow::Error::from)
            .and_then(|text| Ok(text?))
            .with_context(|| {
                format!(
                    "read response body from {url} failed after {:?}",
                    start.elapsed()
                )
            })?;
        println!(
            "GET {url}: read {} bytes in {:?}",
            text.len(),
            start.elapsed()
        );
        Ok(text)
    }

    pub(crate) async fn download_to_dir(&self, url: &str, output_dir: &Path) -> Result<PathBuf> {
        let file_name = url_file_name(url)?;
        let dest_path = output_dir.join(file_name);
        let etag_path = output_dir.join(format!("{file_name}.etag"));
        self.download_to_path(url, &dest_path, &etag_path).await?;
        Ok(dest_path)
    }

    pub(crate) async fn download_to_path(
        &self,
        url: &str,
        dest_path: &Path,
        etag_path: &Path,
    ) -> Result<()> {
        let dest_path_exists = dest_path
            .try_exists()
            .with_context(|| format!("failed to check existence of {}", dest_path.display()))?;
        let etag_path_exists = etag_path
            .try_exists()
            .with_context(|| format!("failed to check existence of {}", etag_path.display()))?;
        // Treat cache/ETag mismatches as recoverable. A cached artifact without
        // an ETag can still be useful when the network is temporarily
        // unavailable, while a stale ETag without the artifact is ignored and
        // replaced by the next successful download. If a later successful
        // response omits ETag, the old ETag is removed below.
        if dest_path_exists != etag_path_exists {
            println!(
                "({}).exists()={} != ({})={} (mismatch)",
                dest_path.display(),
                dest_path_exists,
                etag_path.display(),
                etag_path_exists,
            )
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }

        // Large packages are bounded by the client's overall timeout rather
        // than the metadata limit.
        let mut request = self.client.get(url);
        if dest_path_exists {
            let etag = fs::read_to_string(etag_path).ok();
            if let Some(etag) = etag
                .as_deref()
                .map(str::trim)
                .filter(|etag| !etag.is_empty())
            {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
        }

        // The cached copy is used if revalidation fails, so a stalled server
        // shouldn't hold it up for the full metadata timeout.
        let limit = if dest_path_exists {
            self.revalidate_timeout
        } else {
            self.response_timeout
        };
        let mut response = match Self::send(request, limit).await {
            Ok(response) => response,
            Err(error) => {
                if dest_path_exists {
                    // Keep cached artifacts usable when a later ETag
                    // revalidation hits a transient network failure.
                    println!(
                        "GET {url} failed ({error:#}); using cached {}",
                        dest_path.display()
                    );
                    return Ok(());
                }
                return Err(error).with_context(|| format!("GET {url} failed"));
            }
        };

        let status = response.status();
        if status == StatusCode::NOT_MODIFIED {
            if dest_path_exists {
                println!(
                    "GET {url} returned 304; using cached {}",
                    dest_path.display()
                );
                return Ok(());
            }
            bail!(
                "GET {url} returned 304 but {} is missing",
                dest_path.display()
            );
        }
        if !status.is_success() {
            bail!("GET {url} returned HTTP status {status}");
        }

        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|etag| etag.to_str().ok())
            .map(ToOwned::to_owned);
        let tmp_path = {
            let file_name = dest_path.file_name().ok_or_else(|| {
                anyhow!(
                    "destination path {} is missing filename",
                    dest_path.display()
                )
            })?;
            let mut tmp_file_name = OsString::from(file_name);
            tmp_file_name.push(format!(".tmp-{}", std::process::id()));
            dest_path.with_file_name(tmp_file_name)
        };
        {
            let tmp = File::create(&tmp_path)
                .with_context(|| format!("failed to create {}", tmp_path.display()))?;
            let mut tmp = io::BufWriter::new(tmp);
            while let Some(chunk) = response
                .chunk()
                .await
                .with_context(|| format!("failed to download {url} to {}", tmp_path.display()))?
            {
                tmp.write_all(&chunk)
                    .with_context(|| format!("failed to write {}", tmp_path.display()))?;
            }
            tmp.flush()
                .with_context(|| format!("failed to flush {}", tmp_path.display()))?;
        }
        fs::rename(&tmp_path, dest_path).with_context(|| {
            format!(
                "failed to rename {} to {}",
                tmp_path.display(),
                dest_path.display()
            )
        })?;
        if let Some(etag) = etag {
            fs::write(etag_path, etag)
                .with_context(|| format!("failed to write {}", etag_path.display()))?;
        } else if let Err(error) = fs::remove_file(etag_path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error).with_context(|| format!("failed to remove {}", etag_path.display()));
        }

        Ok(())
    }
}

pub(crate) fn url_file_name(url: &str) -> Result<&str> {
    url.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|file_name| !file_name.is_empty())
        .ok_or_else(|| anyhow!("URL has no filename: {url}"))
}

#[cfg(test)]
mod tests {
    use std::{
        io::BufRead as _,
        net::{TcpListener, TcpStream},
        thread,
    };

    use rstest::rstest;

    use super::*;

    fn client(response_timeout: Duration, overall_timeout: Duration) -> Result<HttpClient> {
        Ok(HttpClient {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(overall_timeout)
                .build()?,
            response_timeout,
            revalidate_timeout: response_timeout,
        })
    }

    fn read_request(listener: &TcpListener) -> Result<TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error) => {
                    if error.kind() != io::ErrorKind::WouldBlock {
                        return Err(error.into());
                    }
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for the request");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut request = io::BufReader::new(&mut stream);
        loop {
            let mut line = String::new();
            if request.read_line(&mut line)? == 0 {
                bail!("request ended before its headers");
            }
            if line == "\r\n" {
                break;
            }
        }
        Ok(stream)
    }

    fn assert_no_more_requests(listener: &TcpListener) {
        assert_eq!(
            listener
                .accept()
                .expect_err("unexpected extra request")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn get_text_retries_timeouts() -> Result<()> {
        for prefix in [
            b"".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\na",
        ] {
            for recover in [true, false] {
                let listener = TcpListener::bind("127.0.0.1:0")?;
                listener.set_nonblocking(true)?;
                let url = format!("http://{}/", listener.local_addr()?);
                let client = client(Duration::from_millis(250), Duration::from_secs(5))?;
                // The server returns the stalled connections rather than
                // dropping them, so they stay open until the client finishes
                // and only its timeouts, not server-side disconnects, trigger
                // retries.
                let server = thread::spawn(move || -> Result<_> {
                    let mut stalled = Vec::new();
                    for attempt in 1..=3 {
                        let mut stream = read_request(&listener)?;
                        if recover && attempt == 3 {
                            stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )?;
                        } else {
                            stream.write_all(prefix)?;
                            stalled.push(stream);
                        }
                    }
                    Ok((listener, stalled))
                });
                let result = client.get_text(&url).await;
                let (listener, stalled) = server.join().expect("server panicked")?;
                drop(stalled);
                if recover {
                    assert_eq!(result?, "ok");
                } else {
                    let error = result.expect_err("three stalled requests must fail");
                    assert!(error.is::<Elapsed>(), "{error:#}");
                }
                assert_no_more_requests(&listener);
            }
        }
        Ok(())
    }

    #[rstest]
    #[case::not_found(&[404], Err(404))]
    #[case::retry_succeeds(&[503, 200], Ok("ok"))]
    #[case::retries_exhausted(&[503, 503, 503], Err(503))]
    #[cfg_attr(miri, ignore = "requires networking")]
    #[tokio::test]
    async fn get_text_http_statuses(
        #[case] statuses: &'static [u16],
        #[case] expected: Result<&str, u16>,
    ) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = format!("http://{}/", listener.local_addr()?);
        let server = thread::spawn(move || -> Result<_> {
            for status in statuses {
                let mut stream = read_request(&listener)?;
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )?;
            }
            Ok(listener)
        });
        let result = client(Duration::from_secs(1), Duration::from_secs(1))?
            .get_text(&url)
            .await;
        let listener = server.join().expect("server panicked")?;
        match expected {
            Ok(text) => assert_eq!(result?, text),
            Err(status) => {
                let error = result.expect_err("HTTP error must fail");
                let actual = error
                    .downcast_ref::<reqwest::Error>()
                    .and_then(reqwest::Error::status);
                assert_eq!(
                    actual.map(|actual| actual.as_u16()),
                    Some(status),
                    "{error:#}"
                );
            }
        }
        assert_no_more_requests(&listener);
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn download_outlives_metadata_timeouts() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = format!("http://{}/kernel.deb", listener.local_addr()?);
        let server = thread::spawn(move || -> Result<()> {
            let mut stream = read_request(&listener)?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\na")?;
            // Headers arrive promptly, but the body takes longer than the
            // metadata response limit without exceeding the overall timeout.
            thread::sleep(Duration::from_secs(1));
            stream.write_all(b"b")?;
            Ok(())
        });

        let client = client(Duration::from_millis(250), Duration::from_secs(15))?;
        let output = tempfile::tempdir()?;
        let result = client.download_to_dir(&url, output.path()).await;
        let server_result = server.join().expect("server panicked");
        let path = result?;
        server_result?;
        assert_eq!(fs::read(path)?, b"ab");
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn download_uses_cache_when_revalidation_stalls() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = format!("http://{}/kernel.deb", listener.local_addr()?);
        let output = tempfile::tempdir()?;
        fs::write(output.path().join("kernel.deb"), b"cached")?;
        fs::write(output.path().join("kernel.deb.etag"), "\"etag\"")?;
        // The server returns the connection without responding, so it stays
        // open until the client gives up.
        let server = thread::spawn(move || read_request(&listener));

        let client = HttpClient {
            revalidate_timeout: Duration::from_millis(250),
            ..client(Duration::from_secs(15), Duration::from_secs(15))?
        };
        let start = Instant::now();
        let result = client.download_to_dir(&url, output.path()).await;
        let elapsed = start.elapsed();
        drop(server.join().expect("server panicked")?);
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(fs::read(result?)?, b"cached");
        Ok(())
    }
}
