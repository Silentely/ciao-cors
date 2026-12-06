export interface RequestStats {
  totalRequests: number;
  successfulRequests: number;
  failedRequests: number;
  topDomains: Map<string, number>;
  topIPs: Map<string, number>;
  statusCodes: Map<number, number>;
  averageResponseTime: number;
  startTime: number;
}

const MAX_RESPONSE_TIME_SAMPLES = 1000;
const MAX_TOP_MAP_KEYS = 512;

export class StatsCollector {
  private stats: RequestStats;
  // O(1) 定长环形缓冲 + 增量求和，避免高并发下 shift() + reduce() 的 O(N) 抖动
  private responseTimeRing = new Float64Array(MAX_RESPONSE_TIME_SAMPLES);
  private responseTimeCursor = 0;
  private responseTimeCount = 0;
  private responseTimeSum = 0;
  private secondBuckets: number[] = new Array(60).fill(0);
  private currentBucketSec: number = Math.floor(Date.now() / 1000);
  private hourlyStats: { timestamp: number; requests: number }[] = [];
  private lastHourRequestCount = 0;
  private hourlyTimer: number | null = null;
  private isDestroyed = false;
  private enabled: boolean;

  constructor(enabled = true) {
    this.enabled = enabled;
    this.stats = {
      totalRequests: 0,
      successfulRequests: 0,
      failedRequests: 0,
      topDomains: new Map(),
      topIPs: new Map(),
      statusCodes: new Map(),
      averageResponseTime: 0,
      startTime: Date.now(),
    };

    this.setEnabled(enabled);
  }

  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    if (!enabled && this.hourlyTimer !== null) {
      clearInterval(this.hourlyTimer);
      this.hourlyTimer = null;
    } else if (enabled && this.hourlyTimer === null) {
      this.hourlyTimer = setInterval(() => {
        if (!this.isDestroyed) {
          this.recordHourlyStat();
        }
      }, 3600000) as unknown as number;
      Deno.unrefTimer(this.hourlyTimer);
    }
  }

  recordRequest(ip: string, domain: string, statusCode: number, responseTime: number, success: boolean): void {
    if (!this.enabled) return;

    this.stats.totalRequests++;
    if (success) {
      this.stats.successfulRequests++;
    } else {
      this.stats.failedRequests++;
    }

    // LRU 刷新的有界计数 Map，避免高频老键在超限时被 FIFO 误淘汰
    const updateBoundedMap = <K>(map: Map<K, number>, key: K) => {
      const count = map.get(key);
      if (count !== undefined) {
        map.delete(key);
        map.set(key, count + 1);
        return;
      }
      if (map.size >= MAX_TOP_MAP_KEYS) {
        const lruKey = map.keys().next().value;
        if (lruKey !== undefined) map.delete(lruKey);
      }
      map.set(key, 1);
    };

    updateBoundedMap(this.stats.topDomains, domain);
    updateBoundedMap(this.stats.topIPs, ip);
    updateBoundedMap(this.stats.statusCodes, statusCode);

    // O(1) 环形响应时间均值更新
    if (this.responseTimeCount < MAX_RESPONSE_TIME_SAMPLES) {
      this.responseTimeCount++;
    } else {
      this.responseTimeSum -= this.responseTimeRing[this.responseTimeCursor];
    }
    this.responseTimeRing[this.responseTimeCursor] = responseTime;
    this.responseTimeSum += responseTime;
    this.responseTimeCursor = (this.responseTimeCursor + 1) % MAX_RESPONSE_TIME_SAMPLES;
    this.stats.averageResponseTime = this.responseTimeSum / this.responseTimeCount;

    const nowSec = Math.floor(Date.now() / 1000);
    const diff = nowSec - this.currentBucketSec;
    if (diff > 0) {
      for (let i = 1; i <= Math.min(diff, 60); i++) {
        this.secondBuckets[(this.currentBucketSec + i) % 60] = 0;
      }
      this.currentBucketSec = nowSec;
    }
    this.secondBuckets[nowSec % 60]++;
  }

  private recordHourlyStat(): void {
    const now = Date.now();
    const currentRequests = this.stats.totalRequests;
    const hourlyIncrement = currentRequests - this.lastHourRequestCount;

    this.hourlyStats.push({
      timestamp: now,
      requests: Math.max(0, hourlyIncrement),
    });

    this.lastHourRequestCount = currentRequests;
    if (this.hourlyStats.length > 24) {
      this.hourlyStats.shift();
    }
  }

  getStats(): RequestStats & { hourlyStats?: { timestamp: number; requests: number }[] } {
    return {
      ...this.stats,
      topDomains: new Map(Array.from(this.stats.topDomains.entries()).sort((a, b) => b[1] - a[1]).slice(0, 10)),
      topIPs: new Map(Array.from(this.stats.topIPs.entries()).sort((a, b) => b[1] - a[1]).slice(0, 10)),
      hourlyStats: this.hourlyStats,
    };
  }

  getPerformanceData(): {
    requestsPerMinute: number;
    averageResponseTime: number;
    errorRate: number;
    topEndpoints: [string, number][];
  } {
    const nowSec = Math.floor(Date.now() / 1000);
    const diff = nowSec - this.currentBucketSec;
    if (diff > 0) {
      for (let i = 1; i <= Math.min(diff, 60); i++) {
        this.secondBuckets[(this.currentBucketSec + i) % 60] = 0;
      }
      this.currentBucketSec = nowSec;
    }

    const requestsLastMinute = this.secondBuckets.reduce((a, b) => a + b, 0);
    const errorRate = this.stats.totalRequests > 0 ? this.stats.failedRequests / this.stats.totalRequests : 0;
    const topEndpoints = Array.from(this.stats.topDomains.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5);

    return {
      requestsPerMinute: requestsLastMinute,
      averageResponseTime: this.stats.averageResponseTime,
      errorRate,
      topEndpoints,
    };
  }

  reset(): void {
    this.stats = {
      totalRequests: 0,
      successfulRequests: 0,
      failedRequests: 0,
      topDomains: new Map(),
      topIPs: new Map(),
      statusCodes: new Map(),
      averageResponseTime: 0,
      startTime: Date.now(),
    };
    this.responseTimeRing.fill(0);
    this.responseTimeCursor = 0;
    this.responseTimeCount = 0;
    this.responseTimeSum = 0;
    this.secondBuckets.fill(0);
    this.lastHourRequestCount = 0;
  }

  destroy(): void {
    this.isDestroyed = true;
    if (this.hourlyTimer !== null) {
      clearInterval(this.hourlyTimer);
      this.hourlyTimer = null;
    }
  }
}
