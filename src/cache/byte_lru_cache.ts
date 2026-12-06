/**
 * 缓存条目定义：只保存固定字节数组，彻底摆脱 Response.clone() 导致的内存泄露
 */
export interface CachedResponseEntry {
  status: number;
  statusText: string;
  headers: [string, string][];
  body: Uint8Array;
  timestamp: number;
  size: number;
  vary: Record<string, string | null>;
}

/**
 * 流式写入时的在途缓存配额预留令牌。
 * 绑定到具体的 ByteLRUCache 实例，确保热重载替换缓存后旧流的释放不会串账到新实例。
 */
export interface CacheBufferReservation {
  tryReserve(chunkBytes: number): boolean;
  release(): void;
  readonly bufferedBytes: number;
}

/**
 * 双限制 LRU 缓存：同时限制最大条目数、最大总字节数以及在途流式预留字节预算
 */
export class ByteLRUCache {
  private map = new Map<string, CachedResponseEntry>();
  private maxEntries: number;
  private maxBytes: number;
  private maxEntryBytes: number;
  private currentBytes = 0;
  private _pendingReservedBytes = 0;

  constructor(maxEntries = 1000, maxBytes = 32 * 1024 * 1024, maxEntryBytes = 2 * 1024 * 1024) {
    this.maxEntries = maxEntries;
    this.maxBytes = maxBytes;
    this.maxEntryBytes = maxEntryBytes;
  }

  /**
   * 为单个流式响应创建绑定到本缓存实例的配额预留控制器。
   * 预留 2x 字节空间以覆盖暂存 chunks 与最终合并连续 Uint8Array 的峰值占用。
   */
  createReservation(): CacheBufferReservation {
    let bufferedBytes = 0;
    let released = false;

    return {
      tryReserve: (chunkBytes: number): boolean => {
        if (released || this.maxEntries <= 0) return false;
        if (chunkBytes === 0) return true;
        const reservation = chunkBytes * 2;
        if (
          bufferedBytes + chunkBytes > this.maxEntryBytes ||
          this._pendingReservedBytes + reservation > this.maxBytes
        ) {
          return false;
        }
        this._pendingReservedBytes += reservation;
        bufferedBytes += chunkBytes;
        return true;
      },
      release: (): void => {
        if (released) return;
        released = true;
        if (bufferedBytes > 0) {
          this._pendingReservedBytes = Math.max(0, this._pendingReservedBytes - bufferedBytes * 2);
          bufferedBytes = 0;
        }
      },
      get bufferedBytes(): number {
        return bufferedBytes;
      },
    };
  }

  get(key: string, requestHeaders?: Headers): CachedResponseEntry | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;

    if (requestHeaders && entry.vary) {
      for (const [headerName, expectedValue] of Object.entries(entry.vary)) {
        const actualValue = requestHeaders.get(headerName);
        if (actualValue !== expectedValue) {
          return undefined;
        }
      }
    }

    this.map.delete(key);
    this.map.set(key, entry);
    return entry;
  }

  set(key: string, entry: CachedResponseEntry): boolean {
    if (this.maxEntries <= 0 || entry.size > this.maxEntryBytes || entry.size > this.maxBytes) {
      return false;
    }

    if (this.map.has(key)) {
      const old = this.map.get(key)!;
      this.currentBytes -= old.size;
      this.map.delete(key);
    }

    while (this.map.size >= this.maxEntries || (this.currentBytes + entry.size > this.maxBytes && this.map.size > 0)) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.map.get(oldestKey);
      if (oldest) {
        this.currentBytes -= oldest.size;
      }
      this.map.delete(oldestKey);
    }

    if (this.currentBytes + entry.size > this.maxBytes) {
      return false;
    }

    this.map.set(key, entry);
    this.currentBytes += entry.size;
    return true;
  }

  delete(key: string): boolean {
    const entry = this.map.get(key);
    if (entry) {
      this.currentBytes -= entry.size;
      return this.map.delete(key);
    }
    return false;
  }

  clear(): void {
    this.map.clear();
    this.currentBytes = 0;
  }

  cleanup(ttl: number): void {
    const now = Date.now();
    for (const [key, entry] of this.map.entries()) {
      if (now - entry.timestamp > ttl) {
        this.currentBytes -= entry.size;
        this.map.delete(key);
      }
    }
  }

  get size(): number {
    return this.map.size;
  }

  get totalBytes(): number {
    return this.currentBytes;
  }

  get pendingReservedBytes(): number {
    return this._pendingReservedBytes;
  }

  entries(): IterableIterator<[string, CachedResponseEntry]> {
    return this.map.entries();
  }
}
