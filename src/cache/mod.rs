//! 双限制 LRU 响应缓存与旁路流式采集。
//!
//! - 同时限制条目数、总字节数、单条最大字节数、TTL；
//! - 在途流式采集共享同额字节预算（每块按 2x 预留，覆盖分块与最终合并峰值）；
//! - 每个缓存实例独立记账，热重载替换实例后旧流释放不会串账到新实例；
//! - `clear()` 递增代数，阻止清理前启动的旧流在之后回填缓存。

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::HeaderMap;
use lru::LruCache;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::observability::time::unix_millis;

const CLEANUP_INTERVAL_MS: u64 = 30_000;
const BASE_METADATA_OVERHEAD: usize = 512;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheSnapshot {
    pub entries: usize,
    pub bytes: usize,
    pub pending_reserved_bytes: usize,
    pub max_bytes: usize,
    pub max_entries: usize,
}

#[derive(Debug, Clone)]
pub struct CachedResponseEntry {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub timestamp: u64,
    pub size: usize,
    pub vary: HashMap<String, Option<String>>,
}

impl CachedResponseEntry {
    pub fn new(
        status: u16,
        headers: HeaderMap,
        body: Bytes,
        vary: HashMap<String, Option<String>>,
        timestamp: u64,
    ) -> Self {
        let size = compute_entry_size(body.len(), &headers, &vary);
        Self {
            status,
            headers,
            body,
            timestamp,
            size,
            vary,
        }
    }
}

/// 计算缓存条目占用：响应体 + 固定元数据开销 + Header 名称/值 + Vary 键值。
pub fn compute_entry_size(
    body_len: usize,
    headers: &HeaderMap,
    vary: &HashMap<String, Option<String>>,
) -> usize {
    let header_bytes: usize = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 16)
        .sum();
    let vary_bytes: usize = vary
        .iter()
        .map(|(name, value)| name.len() + value.as_deref().map_or(0, str::len) + 8)
        .sum();
    body_len
        .saturating_add(BASE_METADATA_OVERHEAD)
        .saturating_add(header_bytes)
        .saturating_add(vary_bytes)
}

struct CacheState {
    map: LruCache<String, CachedResponseEntry>,
    current_bytes: usize,
    pending_reserved_bytes: usize,
    last_cleanup_ms: u64,
}

struct Inner {
    state: Mutex<CacheState>,
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    ttl_ms: u64,
    generation: AtomicU64,
}

#[derive(Clone)]
pub struct ByteLruCache {
    inner: Arc<Inner>,
}

impl ByteLruCache {
    pub fn new(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self::with_ttl(max_entries, max_bytes, max_entry_bytes, 60_000)
    }

    pub fn with_ttl(
        max_entries: usize,
        max_bytes: usize,
        max_entry_bytes: usize,
        ttl_ms: u64,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(CacheState {
                    // 使用稀疏容量：`MAX_CACHE_ENTRIES` 可被配置为超大值，不能预分配容量。
                    map: LruCache::sparse(
                        NonZeroUsize::new(max_entries.max(1)).expect("non-zero capacity"),
                    ),
                    current_bytes: 0,
                    pending_reserved_bytes: 0,
                    last_cleanup_ms: unix_millis(),
                }),
                max_entries,
                max_bytes,
                max_entry_bytes,
                ttl_ms,
                generation: AtomicU64::new(0),
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CacheState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn max_entries(&self) -> usize {
        self.inner.max_entries
    }

    pub fn max_bytes(&self) -> usize {
        self.inner.max_bytes
    }

    pub fn max_entry_bytes(&self) -> usize {
        self.inner.max_entry_bytes
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }

    pub fn snapshot(&self) -> CacheSnapshot {
        self.maybe_cleanup();
        let state = self.lock_state();
        CacheSnapshot {
            entries: state.map.len(),
            bytes: state.current_bytes,
            pending_reserved_bytes: state.pending_reserved_bytes,
            max_bytes: self.inner.max_bytes,
            max_entries: self.inner.max_entries,
        }
    }

    fn maybe_cleanup(&self) {
        let now = unix_millis();
        let mut state = self.lock_state();
        if now.saturating_sub(state.last_cleanup_ms) < CLEANUP_INTERVAL_MS {
            return;
        }
        state.last_cleanup_ms = now;
        remove_expired(&mut state, self.inner.ttl_ms, now);
    }

    /// 查找缓存条目：检查 TTL 与 Vary 匹配；命中时刷新 LRU 顺序。
    pub fn get(
        &self,
        key: &str,
        request_headers: Option<&HeaderMap>,
    ) -> Option<CachedResponseEntry> {
        self.maybe_cleanup();
        let now = unix_millis();
        let mut state = self.lock_state();

        let (expired, vary_match) = {
            let entry = state.map.peek(key)?;
            let expired = now.saturating_sub(entry.timestamp) >= self.inner.ttl_ms;
            let vary_match = match request_headers {
                Some(headers) => entry.vary.iter().all(|(name, expected)| {
                    let actual = combined_request_header(headers, name);
                    actual.as_ref() == expected.as_ref()
                }),
                None => true,
            };
            (expired, vary_match)
        };

        if expired {
            if let Some(old) = state.map.pop(key) {
                state.current_bytes = state.current_bytes.saturating_sub(old.size);
            }
            return None;
        }
        if !vary_match {
            return None;
        }
        // 命中后刷新 LRU 顺序。
        let entry = state.map.get(key)?.clone();
        Some(entry)
    }

    pub fn set(&self, key: String, entry: CachedResponseEntry) -> bool {
        self.set_inner(key, entry, None)
    }

    /// 仅当缓存实例自 `expected_generation` 以来未被清理时才写入；
    /// 代数检查与写入在同一把状态锁内完成，避免 `clear()` 后的旧流重新回填。
    fn set_for_generation(
        &self,
        key: String,
        entry: CachedResponseEntry,
        expected_generation: u64,
    ) -> bool {
        self.set_inner(key, entry, Some(expected_generation))
    }

    fn set_inner(
        &self,
        key: String,
        entry: CachedResponseEntry,
        expected_generation: Option<u64>,
    ) -> bool {
        if self.inner.max_entries == 0
            || entry.size > self.inner.max_entry_bytes
            || entry.size > self.inner.max_bytes
        {
            return false;
        }
        self.maybe_cleanup();
        let mut state = self.lock_state();
        if let Some(expected_generation) = expected_generation
            && self.inner.generation.load(Ordering::SeqCst) != expected_generation
        {
            return false;
        }

        if let Some(old) = state.map.pop(&key) {
            state.current_bytes = state.current_bytes.saturating_sub(old.size);
        }

        while state.map.len() >= self.inner.max_entries
            || (state.current_bytes.saturating_add(entry.size) > self.inner.max_bytes
                && !state.map.is_empty())
        {
            let Some((_, oldest)) = state.map.pop_lru() else {
                break;
            };
            state.current_bytes = state.current_bytes.saturating_sub(oldest.size);
        }

        if state.current_bytes.saturating_add(entry.size) > self.inner.max_bytes {
            return false;
        }
        state.current_bytes += entry.size;
        state.map.put(key, entry);
        true
    }

    pub fn delete(&self, key: &str) -> bool {
        let mut state = self.lock_state();
        if let Some(entry) = state.map.pop(key) {
            state.current_bytes = state.current_bytes.saturating_sub(entry.size);
            true
        } else {
            false
        }
    }

    /// 清空条目并递增代数；在途预留预算仍由各自许可负责释放。
    pub fn clear(&self) -> (usize, usize) {
        let mut state = self.lock_state();
        let entries = state.map.len();
        let bytes = state.current_bytes;
        state.map.clear();
        state.current_bytes = 0;
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        (entries, bytes)
    }

    pub fn cleanup(&self, ttl_ms: u64) {
        let now = unix_millis();
        let mut state = self.lock_state();
        remove_expired(&mut state, ttl_ms, now);
        state.last_cleanup_ms = now;
    }

    pub fn size(&self) -> usize {
        self.lock_state().map.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.lock_state().current_bytes
    }

    pub fn pending_reserved_bytes(&self) -> usize {
        self.lock_state().pending_reserved_bytes
    }

    pub fn create_reservation(&self) -> CacheBufferReservation {
        CacheBufferReservation {
            cache: self.clone(),
            buffered_bytes: 0,
            released: false,
        }
    }
}

fn remove_expired(state: &mut CacheState, ttl_ms: u64, now: u64) {
    let expired: Vec<String> = state
        .map
        .iter()
        .filter(|(_, entry)| now.saturating_sub(entry.timestamp) >= ttl_ms)
        .map(|(key, _)| key.clone())
        .collect();
    for key in expired {
        if let Some(entry) = state.map.pop(&key) {
            state.current_bytes = state.current_bytes.saturating_sub(entry.size);
        }
    }
}

/// 流式缓存采集的在途预算许可；每块按 2x 预留并绑定到创建它的缓存实例。
pub struct CacheBufferReservation {
    cache: ByteLruCache,
    buffered_bytes: usize,
    released: bool,
}

impl CacheBufferReservation {
    pub fn try_reserve(&mut self, chunk_bytes: usize) -> bool {
        if self.released || self.cache.inner.max_entries == 0 {
            return false;
        }
        if chunk_bytes == 0 {
            return true;
        }
        let Some(reservation) = chunk_bytes.checked_mul(2) else {
            return false;
        };
        let mut state = self.cache.lock_state();
        if self.buffered_bytes.saturating_add(chunk_bytes) > self.cache.inner.max_entry_bytes
            || state
                .pending_reserved_bytes
                .checked_add(reservation)
                .is_none_or(|next| next > self.cache.inner.max_bytes)
        {
            return false;
        }
        state.pending_reserved_bytes += reservation;
        self.buffered_bytes += chunk_bytes;
        true
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let Some(reservation) = self.buffered_bytes.checked_mul(2) else {
            self.buffered_bytes = 0;
            return;
        };
        let mut state = self.cache.lock_state();
        state.pending_reserved_bytes = state.pending_reserved_bytes.saturating_sub(reservation);
        self.buffered_bytes = 0;
    }
}

impl Drop for CacheBufferReservation {
    fn drop(&mut self) {
        self.release();
    }
}

/// 旁路缓存采集器：响应块先发给客户端，再尽力追加到缓存；超预算时放弃缓存。
pub struct CacheTap {
    cache: ByteLruCache,
    key: String,
    reservation: CacheBufferReservation,
    chunks: Vec<Bytes>,
    headers: HeaderMap,
    vary: HashMap<String, Option<String>>,
    status: u16,
    cacheable: bool,
    generation: u64,
}

impl CacheTap {
    pub fn new(
        cache: ByteLruCache,
        key: String,
        status: u16,
        headers: HeaderMap,
        vary: HashMap<String, Option<String>>,
    ) -> Self {
        let reservation = cache.create_reservation();
        let generation = cache.generation();
        Self {
            cache,
            key,
            reservation,
            chunks: Vec::new(),
            headers,
            vary,
            status,
            cacheable: true,
            generation,
        }
    }

    pub fn feed(&mut self, chunk: &Bytes) {
        if !self.cacheable {
            return;
        }
        if !self.reservation.try_reserve(chunk.len()) {
            self.discard();
            return;
        }
        if !chunk.is_empty() {
            self.chunks.push(chunk.clone());
        }
    }

    fn discard(&mut self) {
        self.reservation.release();
        self.chunks.clear();
        self.cacheable = false;
    }

    /// 流完整结束：合并缓冲并尝试写入缓存实例（若未在采集期间被清理）。
    pub fn complete(mut self) {
        if !self.cacheable || self.reservation.buffered_bytes() == 0 {
            self.discard();
            return;
        }
        if self.cache.generation() != self.generation {
            self.discard();
            return;
        }

        let buffered = self.reservation.buffered_bytes();
        let chunks = std::mem::take(&mut self.chunks);
        let mut body = Vec::with_capacity(buffered);
        for chunk in chunks {
            body.extend_from_slice(&chunk);
        }
        let body = Bytes::from(body);
        let headers = std::mem::take(&mut self.headers);
        let vary = std::mem::take(&mut self.vary);
        let entry = CachedResponseEntry::new(self.status, headers, body, vary, unix_millis());
        let key = std::mem::take(&mut self.key);
        let _ = self.cache.set_for_generation(key, entry, self.generation);
        self.reservation.release();
    }

    pub fn cancel(mut self) {
        self.discard();
    }
}

/// 生成与旧实现一致的缓存键：method + targetUrl + origin + accept + accept-language + headerCheckState。
pub fn generate_cache_key(
    method: &str,
    target_url: &str,
    origin: &str,
    accept: &str,
    accept_language: &str,
    header_check_bypassed: bool,
) -> String {
    let header_state = if header_check_bypassed { "1" } else { "0" };
    let key_data =
        format!("{method}\0{target_url}\0{origin}\0{accept}\0{accept_language}\0{header_state}");
    let digest = Sha256::digest(key_data.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 从上游响应头中按规则提取需要缓存的原始响应头（剥离 Access-Control-*）。
pub fn cacheable_response_headers(headers: &HeaderMap) -> HeaderMap {
    let mut stored = HeaderMap::new();
    for (name, value) in headers.iter() {
        if name
            .as_str()
            .to_ascii_lowercase()
            .starts_with("access-control-")
        {
            continue;
        }
        stored.append(name.clone(), value.clone());
    }
    stored
}

/// 读取请求头全部同名值并按 Fetch Headers 语义用 `, ` 合并（Vary 匹配使用）。
fn combined_request_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

/// 判断所有同名 Vary 响应头中是否包含 `*`（任一 token 为 `*` 即整体不可缓存）。
pub fn vary_contains_star(headers: &HeaderMap) -> bool {
    headers.get_all("vary").iter().any(|value| {
        let value = String::from_utf8_lossy(value.as_bytes());
        value.split(',').any(|token| token.trim() == "*")
    })
}

/// 解析全部 Vary 响应头（可多条同名头）并记录当前请求对应值。
pub fn collect_vary_values(
    headers: &HeaderMap,
    request_headers: &HeaderMap,
) -> HashMap<String, Option<String>> {
    let mut vary = HashMap::new();
    for value in headers.get_all("vary").iter() {
        let value = String::from_utf8_lossy(value.as_bytes());
        for token in value.split(',') {
            let name = token.trim().to_ascii_lowercase();
            if name.is_empty() || name == "*" {
                continue;
            }
            let actual = combined_request_header(request_headers, &name);
            vary.insert(name, actual);
        }
    }
    vary
}

#[cfg(test)]
mod tests {
    use super::{
        ByteLruCache, CacheTap, CachedResponseEntry, collect_vary_values, compute_entry_size,
        generate_cache_key,
    };
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use std::collections::HashMap;
    use std::time::Duration;

    fn entry(body: &[u8]) -> CachedResponseEntry {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        CachedResponseEntry::new(
            200,
            headers,
            Bytes::copy_from_slice(body),
            HashMap::new(),
            super::unix_millis(),
        )
    }

    #[test]
    fn evicts_by_max_entries_and_refreshes_lru_order() {
        let cache = ByteLruCache::new(2, 1024 * 1024, 1024 * 1024);
        assert!(cache.set("a".into(), entry(b"a")));
        assert!(cache.set("b".into(), entry(b"b")));
        assert!(cache.get("a", None).is_some());
        assert!(cache.set("c".into(), entry(b"c")));
        assert_eq!(cache.size(), 2);
        assert!(cache.get("b", None).is_none());
        assert!(cache.get("a", None).is_some());
        assert!(cache.get("c", None).is_some());
    }

    #[test]
    fn enforces_total_byte_budget_and_rejects_oversized_entries() {
        let cache = ByteLruCache::new(10, 1200, 1200);
        let one = entry(&vec![b'x'; 300]);
        let two = entry(&vec![b'y'; 300]);
        assert!(one.size > 800 && one.size < 900);
        assert!(cache.set("one".into(), one.clone()));
        assert!(cache.set("two".into(), two.clone()));
        assert_eq!(cache.size(), 1);
        assert!(cache.get("one", None).is_none());
        assert_eq!(cache.total_bytes(), two.size);

        let small = ByteLruCache::new(10, 10 * 1024, 1000);
        let big = entry(&vec![b'z'; 1000]);
        assert!(!small.set("big".into(), big));
        assert_eq!(small.size(), 0);

        assert!(small.set("ok".into(), entry(b"small")));
        assert!(small.delete("ok"));
        assert_eq!(small.total_bytes(), 0);
        assert!(small.set("again".into(), entry(b"small")));
        let (entries, _bytes) = small.clear();
        assert_eq!(entries, 1);
        assert_eq!(small.size(), 0);
    }

    #[test]
    fn vary_mismatch_and_ttl_cleanup() {
        let cache = ByteLruCache::with_ttl(10, 1024 * 1024, 1024 * 1024, 60_000);
        let mut vary = HashMap::new();
        vary.insert("accept-language".to_string(), Some("zh-CN".to_string()));
        let mut e = entry(b"vary");
        e.vary = vary;
        e.size = compute_entry_size(e.body.len(), &e.headers, &e.vary);
        assert!(cache.set("v".into(), e));

        let mut en = HeaderMap::new();
        en.insert("accept-language", HeaderValue::from_static("en-US"));
        let mut zh = HeaderMap::new();
        zh.insert("accept-language", HeaderValue::from_static("zh-CN"));
        assert!(cache.get("v", Some(&en)).is_none());
        assert!(cache.get("v", Some(&zh)).is_some());

        let old = CachedResponseEntry::new(
            200,
            HeaderMap::new(),
            Bytes::from_static(b"old"),
            HashMap::new(),
            super::unix_millis().saturating_sub(10_000),
        );
        assert!(cache.set("old".into(), old));
        cache.cleanup(1000);
        assert!(cache.get("old", None).is_none());
    }

    #[test]
    fn zero_entry_limit_reserves_no_streaming_buffer() {
        let cache = ByteLruCache::new(0, 1024, 1024);
        assert!(!cache.set("k".into(), entry(b"v")));
        let mut reservation = cache.create_reservation();
        assert!(!reservation.try_reserve(1));
        assert_eq!(cache.pending_reserved_bytes(), 0);
    }

    #[test]
    fn huge_entry_limit_is_sparse_and_does_not_panic() {
        let cache = ByteLruCache::new(usize::MAX, 1024, 1024);
        assert!(cache.set("k".into(), entry(b"v")));
        assert!(cache.get("k", None).is_some());
    }

    #[test]
    fn generation_guarded_set_rejects_stale_commit_and_accepts_current() {
        let cache = ByteLruCache::new(10, 100_000, 100_000);
        let stale_generation = cache.generation();
        cache.clear();

        assert!(!cache.set_for_generation("late".into(), entry(b"late"), stale_generation));
        assert!(cache.get("late", None).is_none());

        let current_generation = cache.generation();
        assert!(cache.set_for_generation("fresh".into(), entry(b"fresh"), current_generation));
    }

    #[test]
    fn reservation_budget_is_shared_and_released_on_cancel_or_complete() {
        let cache = ByteLruCache::new(10, 2000, 2000);
        let mut first = cache.create_reservation();
        let mut second = cache.create_reservation();
        assert!(first.try_reserve(700)); // 预留 1400
        assert!(second.try_reserve(300)); // 预留 600，累计 2000
        assert_eq!(cache.pending_reserved_bytes(), 2000);
        assert!(!second.try_reserve(1)); // 超出共享预算
        first.release();
        assert_eq!(cache.pending_reserved_bytes(), 600);
        drop(second);
        assert_eq!(cache.pending_reserved_bytes(), 0);
    }

    #[test]
    fn tap_commits_complete_stream_and_discards_on_cancel_or_clear() {
        let cache = ByteLruCache::new(10, 100_000, 100_000);
        let mut tap = CacheTap::new(
            cache.clone(),
            "key1".into(),
            200,
            HeaderMap::new(),
            HashMap::new(),
        );
        let chunk = Bytes::from_static(b"hello");
        tap.feed(&chunk);
        assert_eq!(cache.pending_reserved_bytes(), 10);
        tap.complete();
        assert_eq!(cache.pending_reserved_bytes(), 0);
        let stored = cache.get("key1", None).expect("cached");
        assert_eq!(stored.body.as_ref(), b"hello");

        let mut cancelled = CacheTap::new(
            cache.clone(),
            "key2".into(),
            200,
            HeaderMap::new(),
            HashMap::new(),
        );
        cancelled.feed(&Bytes::from_static(b"abc"));
        cancelled.cancel();
        assert_eq!(cache.pending_reserved_bytes(), 0);
        assert!(cache.get("key2", None).is_none());

        // clear() 后旧流不得回填。
        let mut stale = CacheTap::new(
            cache.clone(),
            "key3".into(),
            200,
            HeaderMap::new(),
            HashMap::new(),
        );
        stale.feed(&Bytes::from_static(b"stale"));
        cache.clear();
        stale.complete();
        assert_eq!(cache.pending_reserved_bytes(), 0);
        assert!(cache.get("key3", None).is_none());
    }

    #[test]
    fn cache_key_matches_contract_fields() {
        let key1 = generate_cache_key(
            "GET",
            "https://example.com/a",
            "https://origin.test",
            "application/json",
            "zh-CN",
            false,
        );
        let key2 = generate_cache_key(
            "GET",
            "https://example.com/a",
            "https://origin.test",
            "application/json",
            "zh-CN",
            false,
        );
        let key3 = generate_cache_key(
            "GET",
            "https://example.com/a",
            "https://origin.test",
            "application/json",
            "en-US",
            false,
        );
        assert_eq!(key1.len(), 64);
        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn vary_collection_ignores_star_and_records_request_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "vary",
            HeaderValue::from_static("Accept-Language, Accept-Encoding"),
        );
        let mut request = HeaderMap::new();
        request.insert("accept-language", HeaderValue::from_static("zh-CN"));
        let vary = collect_vary_values(&headers, &request);
        assert_eq!(
            vary.get("accept-language"),
            Some(&Some("zh-CN".to_string()))
        );
        assert_eq!(vary.get("accept-encoding"), Some(&None));

        let mut star = HeaderMap::new();
        star.insert("vary", HeaderValue::from_static("*"));
        assert!(collect_vary_values(&star, &request).is_empty());

        // 多条同名 Vary 响应头必须全部读取并记录。
        let mut multi = HeaderMap::new();
        multi.append("vary", HeaderValue::from_static("Accept-Language"));
        multi.append(
            "vary",
            HeaderValue::from_static("X-Variant, Accept-Encoding"),
        );
        request.append("x-variant", HeaderValue::from_static("one"));
        request.append("x-variant", HeaderValue::from_static("two"));
        let vary = collect_vary_values(&multi, &request);
        assert_eq!(
            vary.get("accept-language"),
            Some(&Some("zh-CN".to_string()))
        );
        assert_eq!(vary.get("accept-encoding"), Some(&None));
        assert_eq!(
            vary.get("x-variant"),
            Some(&Some("one, two".to_string())),
            "duplicate request header values are combined"
        );

        // 任一同名 Vary 头包含 * 时视为不可缓存（调用方结合 is_vary_star 判断）。
        let mut multi_star = HeaderMap::new();
        multi_star.append("vary", HeaderValue::from_static("Accept-Encoding"));
        multi_star.append("vary", HeaderValue::from_static("*"));
        assert!(!collect_vary_values(&multi_star, &request).contains_key("*"));
        assert!(super::vary_contains_star(&multi_star));

        let mut combined_star = HeaderMap::new();
        combined_star.append("vary", HeaderValue::from_static("Accept-Encoding, *"));
        assert!(super::vary_contains_star(&combined_star));
        let mut no_star = HeaderMap::new();
        no_star.append("vary", HeaderValue::from_static("Accept-Encoding"));
        no_star.append("vary", HeaderValue::from_static("Accept-Language"));
        assert!(!super::vary_contains_star(&no_star));
    }

    #[test]
    fn ttl_expires_on_get() {
        let cache = ByteLruCache::with_ttl(10, 1024 * 1024, 1024 * 1024, 5);
        cache.set("k".into(), entry(b"v"));
        std::thread::sleep(Duration::from_millis(15));
        assert!(cache.get("k", None).is_none());
        assert_eq!(cache.size(), 0);
    }
}
