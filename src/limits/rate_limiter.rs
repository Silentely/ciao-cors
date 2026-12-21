//! 有界滑动窗口限流器（按客户端 IP 计数），防止 IP 集合无界增长。

use std::num::NonZeroUsize;
use std::sync::Mutex;

use lru::LruCache;

use crate::observability::time::unix_millis;

const DEFAULT_MAX_KEYS: usize = 10_000;

#[derive(Debug)]
struct Bucket {
    count: u64,
    reset_at: u64,
}

#[derive(Debug)]
struct State {
    buckets: LruCache<String, Bucket>,
    window_ms: u64,
    max_requests: u64,
    last_cleanup: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimiterStats {
    pub total_ips: usize,
    pub total_requests: u64,
}

pub struct RateLimiter {
    state: Mutex<State>,
}

impl RateLimiter {
    pub fn new(window_ms: u64, max_requests: u64) -> Self {
        Self {
            state: Mutex::new(State {
                buckets: LruCache::sparse(
                    NonZeroUsize::new(DEFAULT_MAX_KEYS).expect("non-zero cap"),
                ),
                window_ms,
                max_requests,
                last_cleanup: unix_millis(),
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 记录一次请求；超过阈值返回 `false`。
    pub fn check_limit(&self, ip: &str) -> bool {
        let mut state = self.lock_state();
        let now = unix_millis();
        let window_ms = state.window_ms;
        let max_requests = state.max_requests;

        let cleanup_interval = window_ms.clamp(1_000, 60_000);
        if now.saturating_sub(state.last_cleanup) >= cleanup_interval {
            cleanup_expired(&mut state, now);
            state.last_cleanup = now;
        }

        if let Some(bucket) = state.buckets.get_mut(ip) {
            if now >= bucket.reset_at {
                bucket.count = 1;
                bucket.reset_at = now.saturating_add(window_ms);
                return true;
            }
            if bucket.count >= max_requests {
                return false;
            }
            bucket.count = bucket.count.saturating_add(1);
            return true;
        }

        // 容量满时由 LruCache::put 的 O(1) LRU 淘汰处理，避免请求路径全表扫描/克隆。
        state.buckets.put(
            ip.to_string(),
            Bucket {
                count: 1,
                reset_at: now.saturating_add(window_ms),
            },
        );
        true
    }

    /// 热重载时更新限流参数；窗口或阈值变化时清空旧桶（等价于重建实例）。
    pub fn set_limits(&self, window_ms: u64, max_requests: u64) {
        let mut state = self.lock_state();
        if state.window_ms != window_ms || state.max_requests != max_requests {
            state.buckets.clear();
            state.window_ms = window_ms;
            state.max_requests = max_requests;
            state.last_cleanup = unix_millis();
        }
    }

    pub fn cleanup(&self) {
        let mut state = self.lock_state();
        let now = unix_millis();
        cleanup_expired(&mut state, now);
        state.last_cleanup = now;
    }

    pub fn destroy(&self) {
        self.lock_state().buckets.clear();
    }

    pub fn get_stats(&self) -> RateLimiterStats {
        let state = self.lock_state();
        let total_requests = state.buckets.iter().map(|(_, bucket)| bucket.count).sum();
        RateLimiterStats {
            total_ips: state.buckets.len(),
            total_requests,
        }
    }
}

fn cleanup_expired(state: &mut State, now: u64) {
    let expired: Vec<String> = state
        .buckets
        .iter()
        .filter(|(_, bucket)| now >= bucket.reset_at)
        .map(|(ip, _)| ip.clone())
        .collect();
    for ip in expired {
        state.buckets.pop(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::RateLimiter;
    use std::time::Duration;

    #[test]
    fn intercepts_requests_exceeding_threshold() {
        let limiter = RateLimiter::new(60_000, 2);
        assert!(limiter.check_limit("203.0.113.1"));
        assert!(limiter.check_limit("203.0.113.1"));
        assert!(!limiter.check_limit("203.0.113.1"));
        assert!(limiter.check_limit("203.0.113.2"));

        let stats = limiter.get_stats();
        assert_eq!(stats.total_ips, 2);
        assert_eq!(stats.total_requests, 3);
    }

    #[test]
    fn window_reset_allows_new_requests_after_expiry() {
        let limiter = RateLimiter::new(5, 1);
        assert!(limiter.check_limit("203.0.113.9"));
        assert!(!limiter.check_limit("203.0.113.9"));
        std::thread::sleep(Duration::from_millis(12));
        assert!(limiter.check_limit("203.0.113.9"));
    }

    #[test]
    fn bucket_map_stays_bounded() {
        let limiter = RateLimiter::new(60_000, 100);
        for index in 0..10_050 {
            assert!(limiter.check_limit(&format!("198.51.100.{index}")));
        }
        assert_eq!(limiter.get_stats().total_ips, 10_000);
    }

    #[test]
    fn maintenance_cleanup_removes_expired_buckets() {
        let limiter = RateLimiter::new(5, 10);
        assert!(limiter.check_limit("203.0.113.9"));
        assert_eq!(limiter.get_stats().total_ips, 1);
        std::thread::sleep(Duration::from_millis(12));
        limiter.cleanup();
        assert_eq!(limiter.get_stats().total_ips, 0);
    }

    #[test]
    fn set_limits_clears_only_when_limits_change() {
        let limiter = RateLimiter::new(60_000, 1);
        assert!(limiter.check_limit("203.0.113.5"));
        limiter.set_limits(60_000, 1);
        assert!(!limiter.check_limit("203.0.113.5"));
        limiter.set_limits(60_000, 5);
        assert!(limiter.check_limit("203.0.113.5"));
    }
}
