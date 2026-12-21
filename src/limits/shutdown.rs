//! 强制停机取消信号：通知在途请求/响应流中断并释放资源（并发许可、上游流、缓存预留）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

pub struct ForcedShutdown {
    triggered: AtomicBool,
    next_id: AtomicU64,
    wakers: Mutex<HashMap<u64, Waker>>,
}

impl ForcedShutdown {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            triggered: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            wakers: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }

    pub fn trigger(&self) {
        if self.triggered.swap(true, Ordering::SeqCst) {
            return;
        }
        let wakers = {
            let mut map = self
                .wakers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *map)
        };
        for waker in wakers.into_values() {
            waker.wake();
        }
    }

    pub fn subscribe(self: &Arc<Self>) -> ForcedShutdownSubscription {
        ForcedShutdownSubscription {
            shutdown: Arc::clone(self),
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            registered_waker: Mutex::new(None),
        }
    }

    fn register(&self, id: u64, waker: &Waker) {
        if self.triggered.load(Ordering::SeqCst) {
            waker.wake_by_ref();
            return;
        }
        let mut map = self
            .wakers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.triggered.load(Ordering::SeqCst) {
            drop(map);
            waker.wake_by_ref();
            return;
        }
        map.insert(id, waker.clone());
    }

    fn unregister(&self, id: u64) {
        let mut map = self
            .wakers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&id);
    }
}

/// 某个请求/响应流对强制停机信号的订阅；析构时自动注销 waker。
pub struct ForcedShutdownSubscription {
    shutdown: Arc<ForcedShutdown>,
    id: u64,
    /// 本订阅最近一次注册的 waker；同一任务重复 poll 时跳过全局表锁。
    registered_waker: Mutex<Option<Waker>>,
}

impl ForcedShutdownSubscription {
    pub fn is_triggered(&self) -> bool {
        self.shutdown.is_triggered()
    }

    pub fn register(&self, waker: &Waker) {
        if self.shutdown.is_triggered() {
            waker.wake_by_ref();
            return;
        }
        {
            let mut registered = self
                .registered_waker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if registered
                .as_ref()
                .is_some_and(|existing| existing.will_wake(waker))
            {
                return;
            }
            *registered = Some(waker.clone());
        }
        self.shutdown.register(self.id, waker);
    }
}

impl Drop for ForcedShutdownSubscription {
    fn drop(&mut self) {
        self.shutdown.unregister(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::ForcedShutdown;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Wake, Waker};

    struct FlagWaker(AtomicBool);
    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn trigger_wakes_registered_subscribers_and_marks_triggered() {
        let shutdown = ForcedShutdown::new();
        let subscription = shutdown.subscribe();
        assert!(!subscription.is_triggered());
        let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        subscription.register(&waker);
        shutdown.trigger();
        assert!(subscription.is_triggered());
        assert!(flag.0.load(Ordering::SeqCst));

        // 触发后新注册的 waker 会立即被唤醒。
        let second_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let second_waker = Waker::from(Arc::clone(&second_flag));
        subscription.register(&second_waker);
        assert!(second_flag.0.load(Ordering::SeqCst));
    }
}
