//! 上游响应体流：逐块转发、背压、空闲超时与并发许可生命周期管理。
//!
//! - 只有下游 `poll_next` 时才轮询上游，慢客户端通过背压自然阻塞上游读取；
//! - `BODY_IDLE_TIMEOUT` 仅在等待上游下一数据块的时间上计时，下游背压等待不计时；
//! - 流结束/错误/取消/对象析构时恰好释放一次并发许可并触发完成回调。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use tokio::time::Sleep;

use crate::cache::CacheTap;
use crate::limits::concurrency::ConcurrencyPermit;
use crate::limits::shutdown::ForcedShutdownSubscription;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamOutcome {
    Complete,
    Cancelled,
    Error,
}

type UpstreamStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;
type FinishCallback = Box<dyn FnOnce(StreamOutcome) + Send>;

pub struct ProxyBodyStream {
    inner: Option<UpstreamStream>,
    permit: Option<ConcurrencyPermit>,
    idle_timeout: Option<Duration>,
    timer: Option<Pin<Box<Sleep>>>,
    on_finish: Option<FinishCallback>,
    cache_tap: Option<CacheTap>,
    forced_shutdown: Option<ForcedShutdownSubscription>,
    finished: bool,
}

impl ProxyBodyStream {
    pub fn new(
        stream: impl Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
        permit: ConcurrencyPermit,
        idle_timeout: Option<Duration>,
        on_finish: impl FnOnce(StreamOutcome) + Send + 'static,
    ) -> Self {
        Self {
            inner: Some(Box::pin(stream)),
            permit: Some(permit),
            idle_timeout,
            timer: None,
            on_finish: Some(Box::new(on_finish)),
            cache_tap: None,
            forced_shutdown: None,
            finished: false,
        }
    }

    pub fn with_cache_tap(mut self, cache_tap: Option<CacheTap>) -> Self {
        self.cache_tap = cache_tap;
        self
    }

    pub fn with_forced_shutdown(mut self, subscription: ForcedShutdownSubscription) -> Self {
        self.forced_shutdown = Some(subscription);
        self
    }

    fn finish(&mut self, outcome: StreamOutcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        // 先终止上游读取；完整结束才提交缓存，错误/取消则丢弃采集并释放预留。
        self.inner = None;
        if let Some(tap) = self.cache_tap.take() {
            match outcome {
                StreamOutcome::Complete => tap.complete(),
                StreamOutcome::Error | StreamOutcome::Cancelled => tap.cancel(),
            }
        }
        self.permit.take();
        self.timer = None;
        self.forced_shutdown = None;
        if let Some(callback) = self.on_finish.take() {
            callback(outcome);
        }
    }
}

impl Stream for ProxyBodyStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if let Some(subscription) = this.forced_shutdown.as_mut() {
            if subscription.is_triggered() {
                this.finish(StreamOutcome::Cancelled);
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "server shutting down",
                ))));
            }
            subscription.register(cx.waker());
            if subscription.is_triggered() {
                this.finish(StreamOutcome::Cancelled);
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "server shutting down",
                ))));
            }
        }
        let Some(inner) = this.inner.as_mut() else {
            this.finish(StreamOutcome::Complete);
            return Poll::Ready(None);
        };

        let polled = inner.as_mut().poll_next(cx);
        match polled {
            Poll::Ready(Some(Ok(chunk))) => {
                this.timer = None;
                if let Some(tap) = this.cache_tap.as_mut() {
                    tap.feed(&chunk);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish(StreamOutcome::Error);
                Poll::Ready(Some(Err(io::Error::other(error))))
            }
            Poll::Ready(None) => {
                this.finish(StreamOutcome::Complete);
                Poll::Ready(None)
            }
            Poll::Pending => {
                if let Some(timeout) = this.idle_timeout {
                    if this.timer.is_none() {
                        this.timer = Some(Box::pin(tokio::time::sleep(timeout)));
                    }
                    if let Some(timer) = this.timer.as_mut()
                        && timer.as_mut().poll(cx).is_ready()
                    {
                        this.finish(StreamOutcome::Error);
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upstream response body idle timeout",
                        ))));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl Drop for ProxyBodyStream {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(StreamOutcome::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ProxyBodyStream, StreamOutcome};
    use crate::limits::concurrency::ConcurrencyLimiter;
    use crate::limits::shutdown::ForcedShutdown;
    use bytes::Bytes;
    use futures_util::{Stream, StreamExt};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    fn permit(limiter: &Arc<ConcurrencyLimiter>) -> crate::limits::concurrency::ConcurrencyPermit {
        limiter.acquire("127.0.0.1").expect("permit")
    }

    #[tokio::test]
    async fn completion_releases_permit_and_calls_callback_once() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 1));
        let outcomes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let outcomes_clone = Arc::clone(&outcomes);
        let stream = futures_util::stream::iter(vec![
            Ok::<Bytes, reqwest::Error>(Bytes::from_static(b"a")),
            Ok(Bytes::from_static(b"b")),
        ]);
        let mut body = ProxyBodyStream::new(stream, permit(&limiter), None, move |outcome| {
            outcomes_clone.lock().unwrap().push(outcome)
        });
        assert_eq!(limiter.get_stats().total_count, 1);
        assert_eq!(
            body.next().await.unwrap().unwrap(),
            Bytes::from_static(b"a")
        );
        assert_eq!(
            body.next().await.unwrap().unwrap(),
            Bytes::from_static(b"b")
        );
        assert!(body.next().await.is_none());
        assert_eq!(limiter.get_stats().total_count, 0);
        assert_eq!(*outcomes.lock().unwrap(), vec![StreamOutcome::Complete]);
        drop(body);
        assert_eq!(*outcomes.lock().unwrap(), vec![StreamOutcome::Complete]);
    }

    #[tokio::test]
    async fn dropping_mid_stream_marks_cancelled_and_releases_permit() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 1));
        let outcome = Arc::new(AtomicU8::new(0));
        let outcome_clone = Arc::clone(&outcome);
        let stream = futures_util::stream::pending::<Result<Bytes, reqwest::Error>>();
        let mut body = ProxyBodyStream::new(stream, permit(&limiter), None, move |value| {
            outcome_clone.store(value as u8, Ordering::SeqCst);
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(5), body.next())
                .await
                .is_err()
        );
        drop(body);
        assert_eq!(limiter.get_stats().total_count, 0);
        assert_eq!(
            outcome.load(Ordering::SeqCst),
            StreamOutcome::Cancelled as u8
        );
    }

    #[tokio::test]
    async fn idle_timeout_triggers_only_while_waiting_for_upstream() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 1));
        let stream = futures_util::stream::pending::<Result<Bytes, reqwest::Error>>();
        let mut body = ProxyBodyStream::new(
            stream,
            permit(&limiter),
            Some(Duration::from_millis(15)),
            |_| {},
        );
        let error = body.next().await.expect("item").expect_err("timeout");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(limiter.get_stats().total_count, 0);
        assert!(body.next().await.is_none());
    }
    struct PendingDropStream {
        sent: bool,
        dropped: Arc<AtomicBool>,
    }

    impl Stream for PendingDropStream {
        type Item = Result<Bytes, reqwest::Error>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if !self.sent {
                self.sent = true;
                return Poll::Ready(Some(Ok(Bytes::from_static(b"first"))));
            }
            Poll::Pending
        }
    }

    impl Drop for PendingDropStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn forced_shutdown_wakes_pending_stream_and_releases_resources() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 1));
        let shutdown = ForcedShutdown::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(AtomicU8::new(0));
        let outcome_clone = Arc::clone(&outcome);
        let stream = PendingDropStream {
            sent: false,
            dropped: Arc::clone(&dropped),
        };
        let mut body = ProxyBodyStream::new(stream, permit(&limiter), None, move |value| {
            outcome_clone.store(value as u8, Ordering::SeqCst);
        })
        .with_forced_shutdown(shutdown.subscribe());
        assert_eq!(
            body.next().await.expect("first chunk").expect("bytes"),
            Bytes::from_static(b"first")
        );
        assert_eq!(limiter.get_stats().total_count, 1);

        let trigger = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            shutdown.trigger();
        };
        let (next, ()) = tokio::join!(body.next(), trigger);
        let error = next
            .expect("triggered stream must yield an error item")
            .expect_err("forced shutdown must surface truncation");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            dropped.load(Ordering::SeqCst),
            "inner stream must be dropped"
        );
        assert_eq!(limiter.get_stats().total_count, 0);
        assert_eq!(
            outcome.load(Ordering::SeqCst),
            StreamOutcome::Cancelled as u8
        );
        assert_eq!(limiter.get_stats().active_ips, 0);
    }
}
