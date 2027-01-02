//! Limits on slow and idle HTTP connections that the request-head timeout
//! (`http_header_timeout_secs`) does not cover (audit 2027-01, review of
//! P21).
//!
//! - A request body must arrive in full within `http_body_timeout_secs` of
//!   its request. A client that sent a head with a large Content-Length and
//!   then trickled the body, to a public route such as a print job, held
//!   its connection and file descriptor for as long as it liked.
//! - An HTTP/2 connection with no request in progress is closed (GOAWAY)
//!   after `http_header_timeout_secs`, as an idle HTTP/1.1 keep-alive
//!   connection already is. hyper has no idle limit for HTTP/2, and its
//!   keep-alive pings are answered by any live client, so one request and
//!   then silence held a connection forever. A request counts as in
//!   progress until its response body has been sent, so long polls and
//!   streamed downloads are not cut. A connection that has carried an
//!   accepted WebSocket (HTTP/2 extended CONNECT) is left alone, since the
//!   session lives on a stream of it.
//!
//! Response bodies are never timed, and neither is a WebSocket once
//! upgraded.

use axum::body::Body;
use axum::http::{Method, Request, Response, Version};
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{Instant, Sleep};

/// A request body that fails once `deadline` has passed without it ending.
pub struct DeadlineBody<B> {
    inner: B,
    deadline: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
    expired: bool,
}

impl<B> DeadlineBody<B> {
    pub fn new(inner: B, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Instant::now() + timeout,
            sleep: None,
            expired: false,
        }
    }
}

/// The error a body gives when it is too slow.
#[derive(Debug)]
pub struct BodyTimedOut;

impl std::fmt::Display for BodyTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body not received in time")
    }
}

impl std::error::Error for BodyTimedOut {}

impl<B> http_body::Body for DeadlineBody<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<axum::BoxError>,
{
    type Data = Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if this.expired {
            return Poll::Ready(None);
        }
        // What has already arrived is still delivered; only waiting for
        // more is bounded.
        if let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) {
            return Poll::Ready(frame.map(|r| r.map_err(Into::into)));
        }
        let deadline = this.deadline;
        let sleep = this
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                this.expired = true;
                Poll::Ready(Some(Err(Box::new(BodyTimedOut))))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.expired || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Gives every request body the deadline (a `map_request` step).
pub fn bound_body(req: Request<Body>, timeout: Duration) -> Request<Body> {
    req.map(|b| Body::new(DeadlineBody::new(b, timeout)))
}

/// One HTTP/2 connection's requests in progress.
struct ConnState {
    timeout: Duration,
    active: AtomicUsize,
    /// When the last request in progress finished; `None` while one is.
    idle_since: Mutex<Option<Instant>>,
    /// Carried an accepted WebSocket: never closed for being idle.
    pinned: AtomicBool,
    shutdown: Mutex<Option<axum_server::ConnectionShutdown>>,
    watching: AtomicBool,
}

impl ConnState {
    fn begin(&self) {
        self.active.fetch_add(1, Ordering::SeqCst);
        *self.idle_since.lock().unwrap() = None;
    }

    fn end(&self) {
        let mut idle = self.idle_since.lock().unwrap();
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            *idle = Some(Instant::now());
        }
    }
}

/// Watches one HTTP/2 connection until it ends, closing it once it has had
/// no request in progress for the timeout.
async fn watch(state: Weak<ConnState>) {
    loop {
        let wait = {
            let Some(s) = state.upgrade() else { return };
            let idle = *s.idle_since.lock().unwrap();
            match idle {
                Some(since) => (since + s.timeout).saturating_duration_since(Instant::now()),
                None => s.timeout,
            }
        };
        tokio::time::sleep(wait.max(Duration::from_millis(10))).await;
        let Some(s) = state.upgrade() else { return };
        if s.pinned.load(Ordering::SeqCst) {
            return;
        }
        let idle = *s.idle_since.lock().unwrap();
        if idle.is_some_and(|since| since.elapsed() >= s.timeout) {
            if let Some(shutdown) = s.shutdown.lock().unwrap().as_ref() {
                shutdown.graceful_shutdown();
            }
            return;
        }
    }
}

/// Ends a request's time in progress when dropped.
struct InProgress(Arc<ConnState>);

impl Drop for InProgress {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// A response body that keeps its request in progress until it is sent or
/// dropped.
pub struct TrackedBody<B> {
    inner: B,
    _guard: Option<InProgress>,
}

impl<B> http_body::Body for TrackedBody<B>
where
    B: http_body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The per-connection service: tracks HTTP/2 requests (HTTP/1.1 ones pass
/// straight through; their idle time is the header timeout's).
#[derive(Clone)]
pub struct IdleService<S> {
    inner: S,
    state: Arc<ConnState>,
}

impl<S, ReqB, ResB> tower::Service<Request<ReqB>> for IdleService<S>
where
    S: tower::Service<Request<ReqB>, Response = Response<ResB>>,
    S::Future: Send + 'static,
{
    type Response = Response<TrackedBody<ResB>>;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqB>) -> Self::Future {
        let tracked = req.version() == Version::HTTP_2;
        let connect = req.method() == Method::CONNECT;
        let guard = if tracked {
            let state = &self.state;
            if let Some(shutdown) = req.extensions().get::<axum_server::ConnectionShutdown>() {
                let mut slot = state.shutdown.lock().unwrap();
                if slot.is_none() {
                    *slot = Some(shutdown.clone());
                }
            }
            state.begin();
            if !state.watching.swap(true, Ordering::SeqCst) {
                tokio::spawn(watch(Arc::downgrade(state)));
            }
            Some(InProgress(state.clone()))
        } else {
            None
        };
        let state = self.state.clone();
        let fut = self.inner.call(req);
        Box::pin(async move {
            let resp = fut.await?;
            if tracked && connect && resp.status().is_success() {
                state.pinned.store(true, Ordering::SeqCst);
            }
            Ok(resp.map(|inner| TrackedBody {
                inner,
                _guard: guard,
            }))
        })
    }
}

/// An acceptor that wraps each connection's service in [`IdleService`],
/// around another acceptor (plain or TLS).
#[derive(Clone)]
pub struct IdleAcceptor<A> {
    inner: A,
    timeout: Duration,
}

impl<A> IdleAcceptor<A> {
    pub fn new(inner: A, timeout: Duration) -> Self {
        Self { inner, timeout }
    }
}

impl<A, I, S> axum_server::accept::Accept<I, S> for IdleAcceptor<A>
where
    A: axum_server::accept::Accept<I, S>,
    A::Future: Send + 'static,
{
    type Stream = A::Stream;
    type Service = IdleService<A::Service>;
    type Future = Pin<
        Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send + 'static>,
    >;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let timeout = self.timeout;
        let fut = self.inner.accept(stream, service);
        Box::pin(async move {
            let (stream, inner) = fut.await?;
            let state = Arc::new(ConnState {
                timeout,
                active: AtomicUsize::new(0),
                idle_since: Mutex::new(None),
                pinned: AtomicBool::new(false),
                shutdown: Mutex::new(None),
                watching: AtomicBool::new(false),
            });
            Ok((stream, IdleService { inner, state }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    /// A body that sends one byte, then nothing.
    struct Trickle(bool);

    impl http_body::Body for Trickle {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            if self.0 {
                Poll::Pending
            } else {
                self.0 = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
            }
        }
    }

    // audit 2027-01, review of P21
    #[tokio::test]
    async fn a_trickled_body_fails_at_the_deadline() {
        let body = DeadlineBody::new(Trickle(false), Duration::from_millis(300));
        let started = Instant::now();
        let err = body.collect().await.unwrap_err();
        assert!(err.is::<BodyTimedOut>(), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(300));
    }

    #[tokio::test]
    async fn a_whole_body_is_delivered_with_its_size() {
        let data = Bytes::from(vec![7u8; 200_000]);
        let body = DeadlineBody::new(Body::from(data.clone()), Duration::from_secs(60));
        assert_eq!(http_body::Body::size_hint(&body).exact(), Some(200_000));
        assert_eq!(body.collect().await.unwrap().to_bytes(), data);
        let empty = DeadlineBody::new(Body::empty(), Duration::from_secs(60));
        assert!(http_body::Body::is_end_stream(&empty));
    }
}
