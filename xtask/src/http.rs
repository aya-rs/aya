#![allow(clippy::print_stdout, reason = "xtask is a CLI tool")]
#![allow(clippy::use_debug, reason = "debug output aids troubleshooting")]

use std::{
    borrow::Cow,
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
        let response = timeout(limit, request.send()).await?;
        let response = response?;
        let response = response.error_for_status()?;
        Ok(response)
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
        let text = async {
            let text = timeout(self.response_timeout, response.text()).await?;
            let text = text?;
            anyhow::Ok(text)
        }
        .await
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

fn html_tag_href(tag: &str) -> Option<&str> {
    // `html.split('<')` leaves chunks that start with a tag name. First
    // identify anchor tags by the full `a` tag name; `href` is checked below
    // as an attribute because it does not have to be the first attribute.
    let tag = tag.trim_start();
    let mut chars = tag.chars();
    if !chars.next()?.eq_ignore_ascii_case(&'a') {
        return None;
    }
    let mut rest = chars.as_str();
    if !rest
        .chars()
        .next()
        .is_none_or(|char| char.is_ascii_whitespace() || char == '>' || char == '/')
    {
        return None;
    }

    // Apache directory listings use quoted attributes. Walk the attributes
    // until the `href` attribute is found, then return its value. Malformed
    // tags simply do not yield a link.
    loop {
        rest = rest.trim_start();
        if rest.starts_with('>') || rest.starts_with('/') {
            return None;
        }

        let (name, after_name) = rest.split_once('=')?;
        let after_equals = after_name.trim_start();
        let quote = after_equals
            .chars()
            .next()
            .filter(|quote| *quote == '"' || *quote == '\'')?;
        let value = after_equals.strip_prefix(quote)?;
        let value_end = value.find(quote)?;
        if name.trim_end().eq_ignore_ascii_case("href") {
            return Some(&value[..value_end]);
        }
        rest = &value[value_end + quote.len_utf8()..];
    }
}

pub(crate) fn directory_listing_urls<'a>(
    html: &'a str,
    base_url: &'a str,
) -> impl Iterator<Item = Cow<'a, str>> + 'a {
    html.split('<').filter_map(html_tag_href).map(move |href| {
        // Normalize Apache directory listing links to absolute URLs so callers
        // can compare and inspect them without carrying base URL state, e.g.
        // `/mainline/v6.18.32/`, `arm64/`, and `linux-modules-...deb`.
        if href.starts_with('/')
            && let Some(scheme_end) = base_url.find("://")
        {
            let host_start = scheme_end + "://".len();
            let origin_end = base_url[host_start..]
                .find('/')
                .map_or(base_url.len(), |index| host_start + index);
            return Cow::Owned(format!("{}{}", &base_url[..origin_end], href));
        }

        match href.split_once("://") {
            Some(("http" | "https", _)) => Cow::Borrowed(href),
            _ => Cow::Owned(format!("{}/{}", base_url.trim_end_matches('/'), href)),
        }
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream},
    };

    use super::*;

    fn client(response_timeout: Duration, overall_timeout: Duration) -> Result<HttpClient> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(overall_timeout)
            .build()?;
        Ok(HttpClient {
            client,
            response_timeout,
            revalidate_timeout: response_timeout,
        })
    }

    async fn listen() -> Result<(TcpListener, String)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        Ok((listener, format!("http://{addr}/")))
    }

    async fn read_request(listener: &TcpListener) -> Result<TcpStream> {
        let request = async {
            let (mut stream, _) = listener.accept().await?;
            let mut request = tokio::io::BufReader::new(&mut stream);
            let mut line = String::new();
            loop {
                line.clear();
                let read = request.read_line(&mut line).await?;
                if read == 0 {
                    bail!("request ended before its headers");
                }
                if line == "\r\n" {
                    break;
                }
            }
            Ok(stream)
        };
        timeout(Duration::from_secs(5), request)
            .await
            .context("timed out waiting for the request")?
    }

    fn assert_no_more_requests(listener: TcpListener) -> Result<()> {
        // Tokio's listener is nonblocking, so this reports a pending
        // connection without waiting for one.
        let listener = listener.into_std()?;
        let error = listener.accept().expect_err("unexpected extra request");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn get_text_retries_timeouts() -> Result<()> {
        for prefix in [
            b"".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\na",
        ] {
            for recover in [true, false] {
                let (listener, url) = listen().await?;
                let client = client(Duration::from_millis(250), Duration::from_secs(5))?;
                // The server returns the stalled connections rather than
                // dropping them, so they stay open until the client finishes
                // and only its timeouts, not server-side disconnects, trigger
                // retries.
                let server = async {
                    let mut stalled = Vec::new();
                    for attempt in 1..=3 {
                        let mut stream = read_request(&listener).await?;
                        if recover && attempt == 3 {
                            stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await?;
                        } else {
                            stream.write_all(prefix).await?;
                            stalled.push(stream);
                        }
                    }
                    anyhow::Ok(stalled)
                };
                let (result, stalled) = tokio::join!(client.get_text(&url), server);
                let stalled = stalled?;
                drop(stalled);
                if recover {
                    assert_eq!(result?, "ok");
                } else {
                    let error = result.expect_err("three stalled requests must fail");
                    assert!(error.is::<Elapsed>(), "{error:#}");
                }
                assert_no_more_requests(listener)?;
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
        let (listener, url) = listen().await?;
        let server = async {
            for status in statuses {
                let mut stream = read_request(&listener).await?;
                let response = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                stream.write_all(response.as_bytes()).await?;
            }
            anyhow::Ok(())
        };
        let client = client(Duration::from_secs(1), Duration::from_secs(1))?;
        let (result, server) = tokio::join!(client.get_text(&url), server);
        server?;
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
        assert_no_more_requests(listener)
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn download_outlives_metadata_timeouts() -> Result<()> {
        let (listener, url) = listen().await?;
        let url = format!("{url}kernel.deb");
        let server = async {
            let mut stream = read_request(&listener).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\na")
                .await?;
            // Headers arrive promptly, but the body takes longer than the
            // metadata response limit without exceeding the overall timeout.
            tokio::time::sleep(Duration::from_secs(1)).await;
            stream.write_all(b"b").await?;
            anyhow::Ok(())
        };

        let client = client(Duration::from_millis(250), Duration::from_secs(15))?;
        let output = tempfile::tempdir()?;
        let (result, server) = tokio::join!(client.download_to_dir(&url, output.path()), server);
        server?;
        let path = result?;
        let contents = fs::read(path)?;
        assert_eq!(contents, b"ab");
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "requires networking")]
    async fn download_uses_cache_when_revalidation_stalls() -> Result<()> {
        let (listener, url) = listen().await?;
        let url = format!("{url}kernel.deb");
        let output = tempfile::tempdir()?;
        fs::write(output.path().join("kernel.deb"), b"cached")?;
        fs::write(output.path().join("kernel.deb.etag"), "\"etag\"")?;
        // The server returns the connection without responding, so it stays
        // open until the client gives up.
        let server = read_request(&listener);

        let client = HttpClient {
            revalidate_timeout: Duration::from_millis(250),
            ..client(Duration::from_secs(15), Duration::from_secs(15))?
        };
        let start = Instant::now();
        let (result, server) = tokio::join!(client.download_to_dir(&url, output.path()), server);
        let elapsed = start.elapsed();
        let stream = server?;
        drop(stream);
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        let path = result?;
        let contents = fs::read(path)?;
        assert_eq!(contents, b"cached");
        Ok(())
    }
}
