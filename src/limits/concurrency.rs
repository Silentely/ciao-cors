//! 并发许可管理：使用 RAII 许可绑定完整请求生命周期，确保只释放一次。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrencyStats {
    pub total_count: usize,
    pub active_ips: usize,
}

#[derive(Debug)]
struct State {
    per_ip_count: HashMap<String, usize>,
    total_count: usize,
    per_ip_limit: usize,
    total_limit: usize,
}

pub struct ConcurrencyLimiter {
    state: Mutex<State>,
}

impl ConcurrencyLimiter {
    pub fn new(per_ip_limit: usize, total_limit: usize) -> Self {
        Self {
            state: Mutex::new(State {
                per_ip_count: HashMap::new(),
                total_count: 0,
                per_ip_limit,
                total_limit,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 获取并发许可；达到单 IP 或全局上限时返回 `None`。
    pub fn acquire(self: &Arc<Self>, ip: &str) -> Option<ConcurrencyPermit> {
        let mut state = self.lock_state();
        let current_per_ip = state.per_ip_count.get(ip).copied().unwrap_or(0);
        if current_per_ip >= state.per_ip_limit || state.total_count >= state.total_limit {
            return None;
        }

        state
            .per_ip_count
            .insert(ip.to_string(), current_per_ip + 1);
        state.total_count += 1;
        drop(state);

        Some(ConcurrencyPermit {
            limiter: Arc::clone(self),
            ip: ip.to_string(),
            released: false,
        })
    }

    /// 热重载时更新上限；已持有许可的请求在结束时仍能正确释放。
    pub fn set_limits(&self, per_ip_limit: usize, total_limit: usize) {
        let mut state = self.lock_state();
        state.per_ip_limit = per_ip_limit;
        state.total_limit = total_limit;
    }

    pub fn get_stats(&self) -> ConcurrencyStats {
        let state = self.lock_state();
        ConcurrencyStats {
            total_count: state.total_count,
            active_ips: state.per_ip_count.len(),
        }
    }

    fn release(&self, ip: &str) {
        let mut state = self.lock_state();
        let Some(current) = state.per_ip_count.get(ip).copied() else {
            return;
        };
        if current > 0 {
            if current == 1 {
                state.per_ip_count.remove(ip);
            } else {
                state.per_ip_count.insert(ip.to_string(), current - 1);
            }
            state.total_count = state.total_count.saturating_sub(1);
        }
    }
}

/// RAII 并发许可；析构时自动释放，显式 `release` 后析构不会重复释放。
#[must_use = "dropping the permit immediately releases the concurrency slot"]
pub struct ConcurrencyPermit {
    limiter: Arc<ConcurrencyLimiter>,
    ip: String,
    released: bool,
}

impl ConcurrencyPermit {
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.limiter.release(&self.ip);
    }
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::ConcurrencyLimiter;
    use std::sync::Arc;

    #[test]
    fn enforces_per_ip_and_total_limits() {
        let limiter = Arc::new(ConcurrencyLimiter::new(2, 3));
        let first = limiter.acquire("203.0.113.1").expect("slot 1");
        let second = limiter.acquire("203.0.113.1").expect("slot 2");
        assert!(limiter.acquire("203.0.113.1").is_none());
        let third = limiter.acquire("203.0.113.2").expect("global slot 3");
        assert!(limiter.acquire("203.0.113.3").is_none());

        assert_eq!(
            limiter.get_stats(),
            super::ConcurrencyStats {
                total_count: 3,
                active_ips: 2
            }
        );

        drop(first);
        drop(second);
        drop(third);
        assert_eq!(limiter.get_stats().total_count, 0);
        assert_eq!(limiter.get_stats().active_ips, 0);
    }

    #[test]
    fn explicit_release_does_not_double_decrement() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 1));
        let permit = limiter.acquire("203.0.113.1").expect("slot");
        permit.release();
        assert_eq!(limiter.get_stats().total_count, 0);

        let next = limiter.acquire("203.0.113.1").expect("reacquired");
        drop(next);
        assert_eq!(limiter.get_stats().total_count, 0);
    }

    #[test]
    fn reload_limits_keep_existing_permits_releasable() {
        let limiter = Arc::new(ConcurrencyLimiter::new(1, 10));
        let first = limiter.acquire("203.0.113.1").expect("slot 1");
        let second = limiter.acquire("203.0.113.2").expect("slot 2");
        limiter.set_limits(1, 1);
        assert!(limiter.acquire("203.0.113.3").is_none());

        drop(first);
        drop(second);
        assert_eq!(limiter.get_stats().total_count, 0);
        assert_eq!(limiter.get_stats().active_ips, 0);
    }
}
