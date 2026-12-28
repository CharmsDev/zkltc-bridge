//! The relayer's outbound HTTP seam.

use std::{cell::Cell, fmt, future::Future, pin::pin};

use futures::{Stream, TryStreamExt as _};

pub use fetch::FetchHttp;

/// The largest outbound response body, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Host of `url`, without userinfo, path, query, or fragment.
pub fn host(url: &str) -> &str {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority)
}

/// `text` with every `http(s)` URL replaced by its host, so path and query secrets stay out of
/// logs.
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = next_url(rest) {
        out.push_str(&rest[..at]);
        let url = &rest[at..];
        let end = url.find(|c: char| !is_url_char(c)).unwrap_or(url.len());
        out.push_str(host(&url[..end]));
        rest = &url[end..];
    }
    out.push_str(rest);
    out
}

/// RFC 3986 unreserved and reserved characters, plus `%` for percent-encoding.
fn is_url_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '-' | '.'
                | '_'
                | '~'
                | ':'
                | '/'
                | '?'
                | '#'
                | '['
                | ']'
                | '@'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | '%'
        )
}

fn next_url(text: &str) -> Option<usize> {
    match (text.find("https://"), text.find("http://")) {
        (Some(https), Some(http)) => Some(https.min(http)),
        (Some(https), None) => Some(https),
        (None, Some(http)) => Some(http),
        (None, None) => None,
    }
}

/// The body whose chunks `chunks` yields, or `Err` as soon as more than `max` bytes arrive,
/// without reading the rest.
pub async fn read_capped<E>(
    chunks: impl Stream<Item = Result<Vec<u8>, E>>,
    max: usize,
) -> Result<Result<Vec<u8>, HttpError>, E> {
    let mut chunks = pin!(chunks);
    let mut body = Vec::new();
    while let Some(chunk) = chunks.try_next().await? {
        if body.len() + chunk.len() > max {
            return Ok(Err(HttpError(format!("response body is over {max} bytes"))));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Ok(body))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post,
            url: url.into(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The body of a 2xx `response`, or an error naming `what` with the status and body.
pub fn success(response: Response, what: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        (200..300).contains(&response.status),
        "{what}: HTTP {}: {}",
        response.status,
        String::from_utf8_lossy(&response.body).trim()
    );
    Ok(response.body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpError(pub String);

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HttpError {}

pub trait Http {
    fn send(&self, request: Request) -> impl Future<Output = Result<Response, HttpError>>;
}

impl<H: Http> Http for &H {
    fn send(&self, request: Request) -> impl Future<Output = Result<Response, HttpError>> {
        (**self).send(request)
    }
}

/// Refuses every request after the first `limit`. A Worker invocation may make only so many
/// subrequests, and past that `fetch` fails for the rest of the invocation, so a tick spends a
/// budget below the cap and stops with an error it can report.
pub struct Budget<H> {
    inner: H,
    limit: u32,
    used: Cell<u32>,
}

impl<H> Budget<H> {
    pub fn new(inner: H, limit: u32) -> Self {
        Self {
            inner,
            limit,
            used: Cell::new(0),
        }
    }

    /// The subrequests charged so far, Workers KV operations included. A refused one is not
    /// charged.
    pub fn used(&self) -> u32 {
        self.used.get()
    }

    /// Subrequests still available, Workers KV operations included.
    pub fn remaining(&self) -> u32 {
        self.limit.saturating_sub(self.used.get())
    }

    /// Counts one subrequest, such as a Workers KV operation, or refuses it once the budget is
    /// spent.
    pub fn charge(&self) -> Result<(), HttpError> {
        let used = self.used.get();
        if used >= self.limit {
            return Err(HttpError(format!(
                "too many subrequests: the budget of {} is spent",
                self.limit
            )));
        }
        self.used.set(used + 1);
        Ok(())
    }
}

impl<H: Http> Http for Budget<H> {
    async fn send(&self, request: Request) -> Result<Response, HttpError> {
        self.charge()?;
        self.inner.send(request).await
    }
}

mod fetch {
    use worker::{Fetch, Headers, RequestInit, js_sys::Uint8Array};

    use super::{
        Http, HttpError, MAX_RESPONSE_BYTES, Method, Request, Response, read_capped, redact_urls,
    };

    /// [`Http`] over the Workers `fetch` API.
    pub struct FetchHttp;

    impl Http for FetchHttp {
        async fn send(&self, request: Request) -> Result<Response, HttpError> {
            let headers = Headers::new();
            for (name, value) in &request.headers {
                headers.set(name, value).map_err(error)?;
            }
            let mut init = RequestInit::new();
            init.with_method(match request.method {
                Method::Get => worker::Method::Get,
                Method::Post => worker::Method::Post,
            })
            .with_headers(headers);
            if !request.body.is_empty() {
                init.with_body(Some(Uint8Array::from(request.body.as_slice()).into()));
            }
            let fetch = worker::Request::new_with_init(&request.url, &init).map_err(error)?;
            let mut response = Fetch::Request(fetch).send().await.map_err(error)?;
            if let Some(length) = content_length(&response)?
                && length > MAX_RESPONSE_BYTES
            {
                return Err(too_large());
            }
            let body = match response.stream() {
                Ok(stream) => match read_capped(stream, MAX_RESPONSE_BYTES).await {
                    Ok(Ok(body)) => body,
                    Ok(Err(err)) => return Err(err),
                    Err(err) => return Err(error(err)),
                },
                Err(_) => {
                    let body = response.bytes().await.map_err(error)?;
                    if body.len() > MAX_RESPONSE_BYTES {
                        return Err(too_large());
                    }
                    body
                }
            };
            Ok(Response {
                status: response.status_code(),
                body,
            })
        }
    }

    fn content_length(response: &worker::Response) -> Result<Option<usize>, HttpError> {
        Ok(response
            .headers()
            .get("Content-Length")
            .map_err(error)?
            .and_then(|length| length.parse().ok()))
    }

    fn too_large() -> HttpError {
        HttpError(format!("response body is over {MAX_RESPONSE_BYTES} bytes"))
    }

    fn error(err: worker::Error) -> HttpError {
        HttpError(redact_urls(&err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use futures::{StreamExt as _, executor::block_on, stream};

    use super::*;

    #[derive(Default)]
    struct Counting {
        sent: Cell<u32>,
    }

    impl Http for Counting {
        async fn send(&self, _request: Request) -> Result<Response, HttpError> {
            self.sent.set(self.sent.get() + 1);
            Ok(Response {
                status: 200,
                body: Vec::new(),
            })
        }
    }

    #[test]
    fn budget_refuses_requests_past_its_limit() {
        let node = Counting::default();
        let budget = Budget::new(&node, 2);
        let send = || block_on(budget.send(Request::get("https://node.example/")));

        assert_eq!(send().unwrap().status, 200);
        assert_eq!(send().unwrap().status, 200);
        assert!(send().is_err());
        assert!(send().is_err());
        assert_eq!(node.sent.get(), 2);
        assert_eq!(budget.used(), 2);
        assert_eq!(budget.remaining(), 0);
    }

    struct Client<H>(H);

    impl<H: Http> Client<H> {
        fn get(&self) -> Result<Response, HttpError> {
            block_on(self.0.send(Request::get("https://node.example/")))
        }
    }

    #[test]
    fn clients_sharing_a_budget_spend_it_together() {
        let node = Counting::default();
        let budget = Budget::new(&node, 3);
        let (litecoin, ic) = (Client(&budget), Client(&budget));

        litecoin.get().unwrap();
        ic.get().unwrap();
        litecoin.get().unwrap();
        assert!(ic.get().is_err());
        assert_eq!(node.sent.get(), 3);
    }

    #[test]
    fn host_drops_userinfo_path_and_query() {
        assert_eq!(host("https://eth.example/v2/secret?key=abc"), "eth.example");
        assert_eq!(
            host("http://user:pass@rpc.example:8545/path"),
            "rpc.example:8545"
        );
        assert_eq!(host("https://beacon.example"), "beacon.example");
    }

    #[test]
    fn redact_urls_keeps_the_host_and_drops_secrets() {
        let text = "fetch failed: https://eth.example/v2/secret-key?token=abc (reset)";
        let redacted = redact_urls(text);
        assert_eq!(redacted, "fetch failed: eth.example (reset)");
        assert!(!redacted.contains("secret-key"));
        assert!(!redacted.contains("token=abc"));

        let text = "fetch failed: https://user:p,ass@rpc.example/path";
        let redacted = redact_urls(text);
        assert_eq!(redacted, "fetch failed: rpc.example");
        assert!(!redacted.contains("p,ass"));
        assert!(!redacted.contains("user:"));
    }

    #[test]
    fn read_capped_stops_once_the_body_passes_the_limit() {
        let read = |chunks: Vec<Vec<u8>>, max: usize| {
            block_on(read_capped(stream::iter(chunks).map(Ok::<_, ()>), max)).unwrap()
        };
        assert_eq!(
            read(vec![b"ab".to_vec(), b"c".to_vec()], 3),
            Ok(b"abc".to_vec())
        );
        assert_eq!(read(vec![], 3), Ok(Vec::new()));
        assert_eq!(
            read(vec![vec![b'q'; 3], vec![b'q']], 3),
            Err(HttpError("response body is over 3 bytes".to_string()))
        );

        let pulled = Cell::new(0);
        let endless = stream::repeat_with(|| {
            pulled.set(pulled.get() + 1);
            Ok::<_, ()>(vec![b'q'; 100])
        });
        assert!(block_on(read_capped(endless, 250)).unwrap().is_err());
        assert_eq!(pulled.get(), 3);
        let failing = stream::iter([Ok(b"{".to_vec()), Err("reset")]);
        assert_eq!(block_on(read_capped(failing, 16)), Err("reset"));
    }
}
