//! 全局在途请求体内存预算。
//!
//! 用于防止大量并发的合法大请求体共同占用内存导致 OOM。
//! 预算按实际字节入账，通过 RAII 许可在请求结束、失败或客户端断开时自动释放；
//! `limit == 0` 表示不设上限（兼容旧行为，完全禁用该预算）。

use std::sync::{Arc, Mutex};

struct State {
    used: usize,
    limit: usize,
}

pub struct BodyBudget {
    state: Mutex<State>,
}

impl BodyBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State { used: 0, limit }),
        })
    }

    /// 热重载时更新预算上限；已持有许可的请求在释放时仍正确扣减。
    pub fn set_limit(&self, limit: usize) {
        self.lock_state().limit = limit;
    }

    pub fn limit(&self) -> usize {
        self.lock_state().limit
    }

    pub fn used(&self) -> usize {
        self.lock_state().used
    }

    /// 尝试为 `bytes` 字节申请预算；失败返回 `None`，不改变已占用计数。
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<BodyBudgetPermit> {
        let mut state = self.lock_state();
        if bytes > 0
            && state.limit > 0
            && state
                .used
                .checked_add(bytes)
                .is_none_or(|next| next > state.limit)
        {
            return None;
        }
        state.used = state.used.saturating_add(bytes);
        drop(state);
        Some(BodyBudgetPermit {
            budget: Arc::clone(self),
            reserved: bytes,
            released: false,
        })
    }

    fn release_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock_state();
        state.used = state.used.saturating_sub(bytes);
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// RAII 预算许可；析构时自动归还已预留字节。
#[must_use = "dropping the permit releases the reserved body budget"]
pub struct BodyBudgetPermit {
    budget: Arc<BodyBudget>,
    reserved: usize,
    released: bool,
}

impl BodyBudgetPermit {
    pub fn reserved(&self) -> usize {
        self.reserved
    }

    /// 追加预留；失败时不改变原预留，调用方应放弃请求。
    pub fn try_grow(&mut self, additional: usize) -> bool {
        if self.released {
            return false;
        }
        if additional == 0 {
            return true;
        }
        let mut state = self.budget.lock_state();
        if state.limit > 0
            && state
                .used
                .checked_add(additional)
                .is_none_or(|next| next > state.limit)
        {
            return false;
        }
        state.used = state.used.saturating_add(additional);
        self.reserved = self.reserved.saturating_add(additional);
        true
    }

    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.budget.release_bytes(self.reserved);
        self.reserved = 0;
    }
}

impl Drop for BodyBudgetPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::BodyBudget;

    #[test]
    fn reserve_grow_and_release_are_bounded() {
        let budget = BodyBudget::new(100);
        let mut first = budget.try_reserve(60).expect("first reservation");
        assert_eq!(budget.used(), 60);
        assert!(budget.try_reserve(41).is_none());
        assert_eq!(budget.used(), 60);
        assert!(first.try_grow(40));
        assert_eq!(first.reserved(), 100);
        assert_eq!(budget.used(), 100);
        assert!(!first.try_grow(1));
        assert_eq!(budget.used(), 100);

        drop(first);
        assert_eq!(budget.used(), 0);
        let second = budget.try_reserve(100).expect("released budget reusable");
        second.release();
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn zero_limit_means_unlimited_and_shrink_keeps_existing_permits_valid() {
        let budget = BodyBudget::new(0);
        let permit = budget.try_reserve(1_000_000).expect("unlimited");
        assert_eq!(budget.used(), 1_000_000);

        budget.set_limit(10);
        assert!(budget.try_reserve(1).is_none());
        drop(permit);
        assert_eq!(budget.used(), 0);

        let small = budget.try_reserve(10).expect("within new limit");
        assert_eq!(budget.used(), 10);
        drop(small);
        assert_eq!(budget.used(), 0);
    }
}
