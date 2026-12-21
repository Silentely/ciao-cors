//! 有界请求统计与 O(1) 响应时间滑窗。

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use serde::Serialize;

use super::time::unix_millis;

const MAX_RESPONSE_TIME_SAMPLES: usize = 1000;
const MAX_TOP_MAP_KEYS: usize = 512;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HourlyStat {
    pub timestamp: u64,
    pub requests: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestStats {
    pub total_requests: u64,
    pub successful_requests: u64,
    pub failed_requests: u64,
    pub top_domains: BTreeMap<String, u64>,
    #[serde(rename = "topIPs")]
    pub top_ips: BTreeMap<String, u64>,
    pub status_codes: BTreeMap<String, u64>,
    pub average_response_time: f64,
    pub start_time: u64,
    pub hourly_stats: Vec<HourlyStat>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceData {
    pub requests_per_minute: u64,
    pub average_response_time: f64,
    pub error_rate: f64,
    pub top_endpoints: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
struct CounterEntry {
    count: u64,
    last_used: u64,
}

#[derive(Debug)]
struct BoundedCounterMap {
    map: HashMap<String, CounterEntry>,
    clock: u64,
    max_keys: usize,
}

impl BoundedCounterMap {
    fn new(max_keys: usize) -> Self {
        Self {
            map: HashMap::new(),
            clock: 0,
            max_keys,
        }
    }

    /// LRU 风格的刷新：已存在的键更新计数与最近使用序号，超限时淘汰最久未用键。
    fn increment(&mut self, key: &str) {
        self.clock = self.clock.saturating_add(1);
        if let Some(entry) = self.map.get_mut(key) {
            entry.count = entry.count.saturating_add(1);
            entry.last_used = self.clock;
            return;
        }

        if self.map.len() >= self.max_keys
            && let Some(oldest_key) = self
                .map
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
        {
            self.map.remove(&oldest_key);
        }

        self.map.insert(
            key.to_string(),
            CounterEntry {
                count: 1,
                last_used: self.clock,
            },
        );
    }

    fn top(&self, limit: usize) -> Vec<(String, u64)> {
        let mut items: Vec<(&String, &CounterEntry)> = self.map.iter().collect();
        items.sort_by(|left, right| {
            right
                .1
                .count
                .cmp(&left.1.count)
                .then_with(|| right.1.last_used.cmp(&left.1.last_used))
        });
        items
            .into_iter()
            .take(limit)
            .map(|(key, entry)| (key.clone(), entry.count))
            .collect()
    }

    fn to_btreemap(&self) -> BTreeMap<String, u64> {
        self.map
            .iter()
            .map(|(key, entry)| (key.clone(), entry.count))
            .collect()
    }

    fn clear(&mut self) {
        self.map.clear();
        self.clock = 0;
    }
}

#[derive(Debug)]
struct State {
    enabled: bool,
    total_requests: u64,
    successful_requests: u64,
    failed_requests: u64,
    top_domains: BoundedCounterMap,
    top_ips: BoundedCounterMap,
    status_codes: BoundedCounterMap,
    response_time_ring: Box<[f64]>,
    response_time_cursor: usize,
    response_time_count: usize,
    response_time_sum: f64,
    average_response_time: f64,
    second_buckets: Box<[u64]>,
    current_bucket_sec: u64,
    hourly_stats: Vec<HourlyStat>,
    last_hour_request_count: u64,
    last_hour_record_ms: u64,
    start_time: u64,
}

pub struct StatsCollector {
    state: Mutex<State>,
}

impl StatsCollector {
    pub fn new(enabled: bool) -> Self {
        let now = unix_millis();
        Self {
            state: Mutex::new(State {
                enabled,
                total_requests: 0,
                successful_requests: 0,
                failed_requests: 0,
                top_domains: BoundedCounterMap::new(MAX_TOP_MAP_KEYS),
                top_ips: BoundedCounterMap::new(MAX_TOP_MAP_KEYS),
                status_codes: BoundedCounterMap::new(MAX_TOP_MAP_KEYS),
                response_time_ring: vec![0.0; MAX_RESPONSE_TIME_SAMPLES].into_boxed_slice(),
                response_time_cursor: 0,
                response_time_count: 0,
                response_time_sum: 0.0,
                average_response_time: 0.0,
                second_buckets: vec![0; 60].into_boxed_slice(),
                current_bucket_sec: now / 1000,
                hourly_stats: Vec::new(),
                last_hour_request_count: 0,
                last_hour_record_ms: now,
                start_time: now,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_enabled(&self, enabled: bool) {
        let mut state = self.lock_state();
        if enabled && !state.enabled {
            state.last_hour_record_ms = unix_millis();
        }
        state.enabled = enabled;
    }

    /// 由维护任务周期调用，保证空闲期间也按小时边界记录统计。
    pub fn record_hourly(&self) {
        let mut state = self.lock_state();
        maybe_record_hourly(&mut state, unix_millis());
    }

    pub fn record_request(
        &self,
        ip: &str,
        domain: &str,
        status_code: u16,
        response_time_ms: u64,
        success: bool,
    ) {
        let mut state = self.lock_state();
        if !state.enabled {
            return;
        }

        let now = unix_millis();
        maybe_record_hourly(&mut state, now);

        state.total_requests = state.total_requests.saturating_add(1);
        if success {
            state.successful_requests = state.successful_requests.saturating_add(1);
        } else {
            state.failed_requests = state.failed_requests.saturating_add(1);
        }

        state.top_domains.increment(domain);
        state.top_ips.increment(ip);
        state.status_codes.increment(&status_code.to_string());

        let sample = response_time_ms as f64;
        let cursor = state.response_time_cursor;
        if state.response_time_count < MAX_RESPONSE_TIME_SAMPLES {
            state.response_time_count += 1;
        } else {
            state.response_time_sum -= state.response_time_ring[cursor];
        }
        state.response_time_ring[cursor] = sample;
        state.response_time_sum += sample;
        state.response_time_cursor = (cursor + 1) % MAX_RESPONSE_TIME_SAMPLES;
        state.average_response_time =
            state.response_time_sum / state.response_time_count.max(1) as f64;

        let now_sec = now / 1000;
        reset_second_buckets(&mut state, now_sec);
        let bucket_index = (now_sec % 60) as usize;
        state.second_buckets[bucket_index] = state.second_buckets[bucket_index].saturating_add(1);
    }

    pub fn get_stats(&self) -> RequestStats {
        let mut state = self.lock_state();
        maybe_record_hourly(&mut state, unix_millis());

        let top_domains = state.top_domains.top(10).into_iter().collect();
        let top_ips = state.top_ips.top(10).into_iter().collect();

        RequestStats {
            total_requests: state.total_requests,
            successful_requests: state.successful_requests,
            failed_requests: state.failed_requests,
            top_domains,
            top_ips,
            status_codes: state.status_codes.to_btreemap(),
            average_response_time: state.average_response_time,
            start_time: state.start_time,
            hourly_stats: state.hourly_stats.clone(),
        }
    }

    pub fn get_performance_data(&self) -> PerformanceData {
        let mut state = self.lock_state();
        let now_sec = unix_millis() / 1000;
        reset_second_buckets(&mut state, now_sec);

        let requests_per_minute = state.second_buckets.iter().sum();
        let error_rate = if state.total_requests > 0 {
            state.failed_requests as f64 / state.total_requests as f64
        } else {
            0.0
        };
        let top_endpoints = state.top_domains.top(5);

        PerformanceData {
            requests_per_minute,
            average_response_time: state.average_response_time,
            error_rate,
            top_endpoints,
        }
    }

    pub fn reset(&self) {
        let mut state = self.lock_state();
        let now = unix_millis();
        state.total_requests = 0;
        state.successful_requests = 0;
        state.failed_requests = 0;
        state.top_domains.clear();
        state.top_ips.clear();
        state.status_codes.clear();
        state.response_time_ring.fill(0.0);
        state.response_time_cursor = 0;
        state.response_time_count = 0;
        state.response_time_sum = 0.0;
        state.average_response_time = 0.0;
        state.second_buckets.fill(0);
        state.current_bucket_sec = now / 1000;
        state.last_hour_request_count = 0;
        state.start_time = now;
    }
}

fn reset_second_buckets(state: &mut State, now_sec: u64) {
    let diff = now_sec.saturating_sub(state.current_bucket_sec);
    if diff > 0 {
        for offset in 1..=diff.min(60) {
            let index = ((state.current_bucket_sec + offset) % 60) as usize;
            state.second_buckets[index] = 0;
        }
        state.current_bucket_sec = now_sec;
    }
}

fn maybe_record_hourly(state: &mut State, now: u64) {
    const HOUR_MS: u64 = 3_600_000;
    if !state.enabled || now.saturating_sub(state.last_hour_record_ms) < HOUR_MS {
        return;
    }

    let mut boundary = state.last_hour_record_ms.saturating_add(HOUR_MS);
    let mut recorded = 0usize;
    while now >= boundary && recorded < 24 {
        let incremental = state
            .total_requests
            .saturating_sub(state.last_hour_request_count);
        state.last_hour_request_count = state.total_requests;
        state.hourly_stats.push(HourlyStat {
            timestamp: boundary,
            requests: incremental,
        });
        if state.hourly_stats.len() > 24 {
            state.hourly_stats.remove(0);
        }
        state.last_hour_record_ms = boundary;
        boundary = boundary.saturating_add(HOUR_MS);
        recorded += 1;
    }
    // 时钟大幅跳跃时最多补记 24 个边界，其余空小时直接快进，避免大循环。
    if now >= boundary {
        let elapsed_hours = now.saturating_sub(boundary) / HOUR_MS;
        state.last_hour_record_ms = boundary.saturating_add(elapsed_hours.saturating_mul(HOUR_MS));
    }
}

#[cfg(test)]
mod tests {
    use super::StatsCollector;

    #[test]
    fn ring_buffer_keeps_accurate_sliding_average_and_hot_domain() {
        let collector = StatsCollector::new(true);
        for _ in 0..1000 {
            collector.record_request("1.1.1.1", "hot.example.com", 200, 10, true);
        }
        assert_eq!(collector.get_stats().average_response_time, 10.0);

        for index in 0..1000 {
            let domain = if index % 100 == 0 {
                "hot.example.com".to_string()
            } else {
                format!("cold-{index}.example.com")
            };
            collector.record_request("1.1.1.1", &domain, 200, 30, true);
        }

        let stats = collector.get_stats();
        assert_eq!(stats.average_response_time, 30.0);
        assert!(stats.top_domains.contains_key("hot.example.com"));
        assert_eq!(stats.top_domains["hot.example.com"], 1010);
        assert_eq!(stats.total_requests, 2000);
        assert_eq!(stats.successful_requests, 2000);
    }

    #[test]
    fn performance_data_reports_rates_and_top_endpoints() {
        let collector = StatsCollector::new(true);
        collector.record_request("203.0.113.1", "a.example.com", 200, 10, true);
        collector.record_request("203.0.113.2", "a.example.com", 502, 30, false);
        collector.record_request("203.0.113.1", "b.example.com", 200, 20, true);

        let performance = collector.get_performance_data();
        assert_eq!(performance.requests_per_minute, 3);
        assert!((performance.error_rate - (1.0 / 3.0)).abs() < f64::EPSILON);
        assert_eq!(
            performance.top_endpoints.first().cloned(),
            Some(("a.example.com".to_string(), 2))
        );
        assert_eq!(performance.top_endpoints.len(), 2);
    }

    #[test]
    fn reset_and_enabled_switch_match_existing_semantics() {
        let collector = StatsCollector::new(false);
        collector.record_request("203.0.113.1", "a.example.com", 200, 10, true);
        assert_eq!(collector.get_stats().total_requests, 0);

        collector.set_enabled(true);
        collector.record_request("203.0.113.1", "a.example.com", 200, 10, true);
        assert_eq!(collector.get_stats().total_requests, 1);

        collector.reset();
        let stats = collector.get_stats();
        assert_eq!(stats.total_requests, 0);
        assert_eq!(stats.successful_requests, 0);
        assert_eq!(stats.failed_requests, 0);
        assert_eq!(stats.average_response_time, 0.0);
        assert!(stats.top_domains.is_empty());
    }

    #[test]
    fn hourly_stats_record_on_hour_boundaries_even_when_idle() {
        use super::maybe_record_hourly;
        let collector = StatsCollector::new(true);
        {
            let mut state = collector.lock_state();
            state.last_hour_record_ms = 1_000_000;
            state.total_requests = 5;
            maybe_record_hourly(&mut state, 1_000_000 + 3_600_000 + 15_000);
            assert_eq!(state.hourly_stats.len(), 1);
            assert_eq!(state.hourly_stats[0].timestamp, 1_000_000 + 3_600_000);
            assert_eq!(state.hourly_stats[0].requests, 5);

            // 随后两个空闲小时仍会按边界记录（每 30s 维护任务会触发）。
            maybe_record_hourly(&mut state, 1_000_000 + 3 * 3_600_000 + 10_000);
            assert_eq!(state.hourly_stats.len(), 3);
            assert_eq!(state.hourly_stats[1].timestamp, 1_000_000 + 2 * 3_600_000);
            assert_eq!(state.hourly_stats[1].requests, 0);
            assert_eq!(state.hourly_stats[2].timestamp, 1_000_000 + 3 * 3_600_000);
        }
    }

    #[test]
    fn top_maps_stay_bounded_under_unique_keys() {
        let collector = StatsCollector::new(true);
        for index in 0..1000 {
            collector.record_request(
                &format!("198.51.100.{index}"),
                &format!("domain-{index}.example.com"),
                200,
                1,
                true,
            );
        }
        let stats = collector.get_stats();
        assert!(stats.top_domains.len() <= 10);
        assert!(stats.top_ips.len() <= 10);
        assert!(stats.status_codes.len() <= 512);
        assert_eq!(stats.total_requests, 1000);
    }
}
