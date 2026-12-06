/**
 * 并发租赁令牌，确保在流式传输或异常分支中精确释放，防止重复释放与计数漂移
 */
export interface ConcurrencyLease {
  ip: string;
  released: boolean;
}

export class ConcurrencyLimiter {
  private perIpCount: Map<string, number> = new Map();
  private totalCount = 0;
  private perIpLimit: number;
  private totalLimit: number;

  constructor(perIpLimit: number, totalLimit: number) {
    this.perIpLimit = perIpLimit;
    this.totalLimit = totalLimit;
  }

  setLimits(perIpLimit: number, totalLimit: number): void {
    this.perIpLimit = perIpLimit;
    this.totalLimit = totalLimit;
  }

  acquire(ip: string): ConcurrencyLease | null {
    const currentPerIp = this.perIpCount.get(ip) || 0;
    if (currentPerIp >= this.perIpLimit || this.totalCount >= this.totalLimit) {
      return null;
    }
    this.perIpCount.set(ip, currentPerIp + 1);
    this.totalCount++;
    return { ip, released: false };
  }

  release(lease: ConcurrencyLease | null): void {
    if (!lease || lease.released) {
      return;
    }
    lease.released = true;
    const ip = lease.ip;
    const currentPerIp = this.perIpCount.get(ip) || 0;
    if (currentPerIp > 0) {
      if (currentPerIp === 1) {
        this.perIpCount.delete(ip);
      } else {
        this.perIpCount.set(ip, currentPerIp - 1);
      }
      this.totalCount = Math.max(0, this.totalCount - 1);
    }
  }

  getStats(): { perIpCount: Map<string, number>; totalCount: number } {
    return {
      perIpCount: new Map(this.perIpCount),
      totalCount: this.totalCount,
    };
  }
}
