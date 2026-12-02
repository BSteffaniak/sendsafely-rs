//! Scripted in-memory transport for tests.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::{HttpRequest, HttpResponse, Method, Transport, TransportError};

type Handler = dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, TransportError>> + Send + Sync;

/// A recorded request.
pub type Recorded = HttpRequest;

/// An optional (method, URL substring) expectation plus the scripted result.
type Scripted = (
    Option<(Method, String)>,
    Result<HttpResponse, TransportError>,
);

#[derive(Default)]
struct State {
    queue: VecDeque<Scripted>,
    handlers: Vec<Arc<Handler>>,
    requests: Vec<HttpRequest>,
    sleeps: Vec<Duration>,
}

/// A [`Transport`] that replays scripted responses and records requests.
///
/// Responses are matched in order: queued responses first (optionally
/// asserting method and URL substring), then route handlers. An unmatched
/// request yields HTTP 599 so tests fail loudly.
#[derive(Clone, Default)]
pub struct MockTransport {
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for MockTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockTransport").finish_non_exhaustive()
    }
}

impl MockTransport {
    /// Create an empty mock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue a JSON response for the next request.
    pub fn push_json(&self, body: &str) {
        self.push(None, Ok(json(200, body)));
    }

    /// Queue a JSON response, asserting the next request's method and that
    /// its URL contains `url_contains`.
    pub fn expect_json(&self, method: Method, url_contains: &str, body: &str) {
        self.push(Some((method, url_contains.to_owned())), Ok(json(200, body)));
    }

    /// Queue an arbitrary response or error.
    pub fn push(
        &self,
        expect: Option<(Method, String)>,
        response: Result<HttpResponse, TransportError>,
    ) {
        self.lock().queue.push_back((expect, response));
    }

    /// Add a route handler consulted when the queue is empty.
    pub fn route(
        &self,
        handler: impl Fn(&HttpRequest) -> Option<Result<HttpResponse, TransportError>>
        + Send
        + Sync
        + 'static,
    ) {
        self.lock().handlers.push(Arc::new(handler));
    }

    /// All requests received so far.
    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.lock().requests.clone()
    }

    /// Every sleep duration requested (retry backoff).
    #[must_use]
    pub fn sleeps(&self) -> Vec<Duration> {
        self.lock().sleeps.clone()
    }

    /// Number of queued responses not yet consumed.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.lock().queue.len()
    }
}

/// Build a JSON response.
#[must_use]
pub fn json(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: body.as_bytes().to_vec(),
    }
}

impl MockTransport {
    fn respond(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let (queued, handlers) = {
            let mut state = self.lock();
            state.requests.push(request.clone());
            (state.queue.pop_front(), state.handlers.clone())
        };
        if let Some((expect, response)) = queued {
            if let Some((method, url)) = expect {
                assert_eq!(
                    request.method, method,
                    "unexpected method for {}",
                    request.url
                );
                assert!(
                    request.url.contains(&url),
                    "expected URL containing {url:?}, got {:?}",
                    request.url
                );
            }
            return response;
        }
        for handler in handlers {
            if let Some(response) = handler(request) {
                return response;
            }
        }
        Ok(json(
            599,
            &format!("unmatched mock request {} {}", request.method, request.url),
        ))
    }
}

impl Transport for MockTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        std::future::ready(self.respond(&request))
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        self.lock().sleeps.push(duration);
        std::future::ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queue_then_routes() {
        let mock = MockTransport::new();
        mock.expect_json(Method::Get, "/user/", r#"{"response":"SUCCESS"}"#);
        mock.route(|req| req.url.ends_with("/ping").then(|| Ok(json(200, "{}"))));
        let r = mock
            .send(HttpRequest::raw(
                Method::Get,
                "https://h/api/v2.0/user/",
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let r = mock
            .send(HttpRequest::raw(Method::Get, "https://h/ping", vec![]))
            .await
            .unwrap();
        assert_eq!(r.body, b"{}");
        let r = mock
            .send(HttpRequest::raw(Method::Get, "https://h/nope", vec![]))
            .await
            .unwrap();
        assert_eq!(r.status, 599);
        assert_eq!(mock.requests().len(), 3);
        mock.sleep(Duration::from_secs(1)).await;
        assert_eq!(mock.sleeps(), vec![Duration::from_secs(1)]);
    }
}
