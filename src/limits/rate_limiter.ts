/**
 * 定长/有界限流器，防止客户端 IP 集合无界膨胀
 */
export class RateLimiter {
  private buckets: Map<string, { count: number; resetAt: number }> = new Map();
  private windowMs: number;
  private maxRequests: number;
  private maxKeys = 10000;
  private cleanupTimer: number | null = null;
  private isDestroyed = false;

  constructor(windowMs: number, maxRequests: number) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;

    const cleanupInterval = Math.max(1000, Math.min(windowMs, 60000));
    this.cleanupTimer = setInterval(() => {
      if (!this.isDestroyed) {
        this.cleanup();
      }
    }, cleanupInterval) as unknown as number;
    Deno.unrefTimer(this.cleanupTimer);
  }

  checkLimit(ip: string): boolean {
    const now = Date.now();
    let bucket = this.buckets.get(ip);

    if (!bucket || now >= bucket.resetAt) {
      if (!bucket && this.buckets.size >= this.maxKeys) {
        this.evictOne(now);
      }
      bucket = { count: 1, resetAt: now + this.windowMs };
      this.buckets.set(ip, bucket);
      return true;
    }

    if (bucket.count >= this.maxRequests) {
      return false;
    }

    bucket.count++;
    return true;
  }

  private evictOne(now: number): void {
    for (const [key, b] of this.buckets.entries()) {
      if (now >= b.resetAt) {
        this.buckets.delete(key);
        return;
      }
    }
    const oldestKey = this.buckets.keys().next().value;
    if (oldestKey !== undefined) {
      this.buckets.delete(oldestKey);
    }
  }

  cleanup(): void {
    const now = Date.now();
    for (const [ip, bucket] of this.buckets.entries()) {
      if (now >= bucket.resetAt) {
        this.buckets.delete(ip);
      }
    }
  }

  destroy(): void {
    this.isDestroyed = true;
    if (this.cleanupTimer !== null) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.buckets.clear();
  }

  getStats(): { totalIPs: number; totalRequests: number } {
    let totalRequests = 0;
    for (const b of this.buckets.values()) {
      totalRequests += b.count;
    }
    return {
      totalIPs: this.buckets.size,
      totalRequests,
    };
  }
}
