//! An `Http` that answers from a closure and records every request, for adapter tests.

use std::{cell::RefCell, future::Future};

use crate::http::{Http, HttpError, Method, Request, Response};

pub struct FakeHttp<F> {
    answer: F,
    sent: RefCell<Vec<Request>>,
}

impl<F: Fn(&Request) -> Result<Response, HttpError>> FakeHttp<F> {
    pub fn new(answer: F) -> Self {
        Self {
            answer,
            sent: RefCell::new(Vec::new()),
        }
    }

    pub fn sent(&self) -> Vec<Request> {
        self.sent.borrow().clone()
    }
}

impl<F: Fn(&Request) -> Result<Response, HttpError>> Http for &FakeHttp<F> {
    fn send(&self, request: Request) -> impl Future<Output = Result<Response, HttpError>> {
        let reply = (self.answer)(&request);
        self.sent.borrow_mut().push(request);
        async move { reply }
    }
}

pub fn reply(status: u16, body: impl Into<Vec<u8>>) -> Result<Response, HttpError> {
    Ok(Response {
        status,
        body: body.into(),
    })
}

/// Serves `routes` by exact URL and answers 404 to other URLs. Any request but a GET panics.
pub fn get_routes(
    routes: Vec<(String, u16, Vec<u8>)>,
) -> FakeHttp<impl Fn(&Request) -> Result<Response, HttpError>> {
    FakeHttp::new(move |request: &Request| {
        assert_eq!(request.method, Method::Get, "{}", request.url);
        routes
            .iter()
            .find(|(url, _, _)| *url == request.url)
            .map_or_else(
                || reply(404, "not found"),
                |(_, status, body)| reply(*status, body.clone()),
            )
    })
}
