import { isPrivateOrReservedIP, parseIPv4, parseIPv6 } from './ip.ts';

export type DnsRecordType = 'A' | 'AAAA';
export type DnsResolverFn = (hostname: string, recordType: DnsRecordType) => Promise<string[]>;

export interface DnsVerificationResult {
  safe: boolean;
  reason?: string;
}

interface DnsCacheEntry extends DnsVerificationResult {
  expireAt: number;
}

/**
 * 实例级 DNS 安全校验器：
 * - 动态解析域名真实 A / AAAA 记录并校验私网 IP，防范 SSRF
 * - 坚持 fail-closed 原则：解析失败或无记录时阻断请求
 * - 缓存归属实例而非模块全局，避免多实例/测试间状态污染
 */
export class DnsVerifier {
  private cache = new Map<string, DnsCacheEntry>();
  private readonly maxEntries: number;
  private readonly resolver?: DnsResolverFn;
  private readonly timeoutMs: number;
  private readonly successTtlMs: number;
  private readonly failureTtlMs: number;

  constructor(options?: {
    maxEntries?: number;
    resolver?: DnsResolverFn;
    timeoutMs?: number;
    successTtlMs?: number;
    failureTtlMs?: number;
  }) {
    this.maxEntries = options?.maxEntries ?? 256;
    this.resolver = options?.resolver;
    this.timeoutMs = options?.timeoutMs ?? 2500;
    this.successTtlMs = options?.successTtlMs ?? 60000;
    this.failureTtlMs = options?.failureTtlMs ?? 10000;
  }

  private resolveFn(): DnsResolverFn | undefined {
    if (this.resolver) return this.resolver;
    if (typeof Deno !== 'undefined' && typeof Deno.resolveDns === 'function') {
      return (host, type) => Deno.resolveDns(host, type);
    }
    return undefined;
  }

  private cacheResult(host: string, result: DnsVerificationResult, ttl: number): void {
    const now = Date.now();
    if (this.cache.size >= this.maxEntries) {
      for (const [key, entry] of this.cache) {
        if (now >= entry.expireAt) {
          this.cache.delete(key);
        }
      }
    }
    if (this.cache.size >= this.maxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(host, { ...result, expireAt: now + ttl });
  }

  async verify(hostname: string): Promise<DnsVerificationResult> {
    const cleanHost = hostname.replace(/^\[/, '').replace(/\]$/, '').trim();

    const isDirectIP = parseIPv4(cleanHost) !== null || parseIPv6(cleanHost) !== null;
    if (isDirectIP) {
      if (isPrivateOrReservedIP(cleanHost)) {
        return { safe: false, reason: 'Access to private or reserved IP address is forbidden' };
      }
      return { safe: true };
    }

    const now = Date.now();
    const cached = this.cache.get(cleanHost);
    if (cached && now < cached.expireAt) {
      return { safe: cached.safe, reason: cached.reason };
    }
    if (cached) {
      this.cache.delete(cleanHost);
    }

    const resolver = this.resolveFn();
    if (!resolver) {
      return { safe: true };
    }

    let dnsTimeoutId: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        dnsTimeoutId = setTimeout(() => reject(new Error('DNS resolution timeout')), this.timeoutMs);
      });
      timeoutPromise.catch(() => {});

      const resolveA = resolver(cleanHost, 'A').catch(() => [] as string[]);
      const resolveAAAA = resolver(cleanHost, 'AAAA').catch(() => [] as string[]);

      const [aRecords, aaaaRecords] = await Promise.race([
        Promise.all([resolveA, resolveAAAA]),
        timeoutPromise,
      ]);

      const records: string[] = [];
      if (Array.isArray(aRecords)) records.push(...aRecords);
      if (Array.isArray(aaaaRecords)) records.push(...aaaaRecords);

      if (records.length === 0) {
        return { safe: false, reason: `Target domain could not be resolved or returned no records: ${cleanHost}` };
      }

      for (const ip of records) {
        if (isPrivateOrReservedIP(ip)) {
          const res = { safe: false, reason: `Target domain resolves to restricted private IP: ${ip}` };
          this.cacheResult(cleanHost, res, this.failureTtlMs);
          return res;
        }
      }

      const res = { safe: true };
      this.cacheResult(cleanHost, res, this.successTtlMs);
      return res;
    } catch (e) {
      return {
        safe: false,
        reason: `Target domain DNS lookup failed: ${e instanceof Error ? e.message : 'Unknown DNS error'}`,
      };
    } finally {
      if (dnsTimeoutId !== undefined) {
        clearTimeout(dnsTimeoutId);
      }
    }
  }

  clear(): void {
    this.cache.clear();
  }
}
