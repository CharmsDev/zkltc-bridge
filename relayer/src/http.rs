//! The relayer's outbound HTTP seam.

use std::{cell::Cell, fmt, future::Future};

pub use fetch::FetchHttp;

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

    use super::{Http, HttpError, Method, Request, Response};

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
            Ok(Response {
                status: response.status_code(),
                body: response.bytes().await.map_err(error)?,
            })
        }
    }

    fn error(err: worker::Error) -> HttpError {
        HttpError(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;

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
}
