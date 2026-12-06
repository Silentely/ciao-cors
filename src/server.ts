import { handleManagementApi } from './api/management.ts';
import { ByteLRUCache } from './cache/byte_lru_cache.ts';
import { compileConfig, type CompiledConfig, type Config, loadConfig } from './config.ts';
import { PayloadTooLargeError, ProxyError } from './errors.ts';
import { ConcurrencyLimiter } from './limits/concurrency_limiter.ts';
import { RateLimiter } from './limits/rate_limiter.ts';
import { Logger } from './observability/logger.ts';
import { StatsCollector } from './observability/stats.ts';
import { prepareRequestBody } from './proxy/body.ts';
import { applyCorsOrigin, buildCorsHeaders, buildTargetPath } from './proxy/headers.ts';
import { type FetcherFn, isIdempotentRequest, performProxy } from './proxy/upstream.ts';
import { type DnsResolverFn, DnsVerifier } from './security/dns.ts';
import { fixUrl, resolveTargetHostname } from './security/hostname.ts';
import { resolveClientIP } from './security/ip.ts';
import { validateRequestPreFlight } from './security/validator.ts';
import { VERSION } from './version.ts';

export interface ServerDeps {
  fetcher?: FetcherFn;
  dnsResolver?: DnsResolverFn;
}

interface RuntimeConfig {
  config: Config;
  compiled: CompiledConfig;
}

export class CiaoCorsServer {
  private runtime: RuntimeConfig;
  private rateLimiter: RateLimiter;
  private concurrencyLimiter: ConcurrencyLimiter;
  private statsCollector: StatsCollector;
  private logger: Logger;
  private responseCache: ByteLRUCache;
  private dnsVerifier: DnsVerifier;
  private fetcher?: FetcherFn;
  private cacheCleanupTimer: number | null = null;
  private isDestroyed = false;

  constructor(initialConfig?: Config, deps?: ServerDeps) {
    const config = initialConfig ?? loadConfig();
    this.runtime = { config, compiled: compileConfig(config) };
    this.fetcher = deps?.fetcher;
    this.dnsVerifier = new DnsVerifier({ resolver: deps?.dnsResolver });
    this.rateLimiter = new RateLimiter(config.rateLimitWindow, config.rateLimit);
    this.concurrencyLimiter = new ConcurrencyLimiter(config.concurrentLimit, config.totalConcurrentLimit);
    this.statsCollector = new StatsCollector(config.enableStats);
    this.logger = new Logger(config.enableLogging, config.logWebhook);
    this.responseCache = new ByteLRUCache(
      config.maxCacheEntries,
      config.maxCacheBytes,
      config.maxCacheEntryBytes,
    );

    if (config.enableCache) {
      this.cacheCleanupTimer = setInterval(() => {
        if (!this.isDestroyed) {
          this.responseCache.cleanup(this.runtime.config.cacheTtl);
        }
      }, 30000) as unknown as number;
    }
  }

  async handleRequest(request: Request, remoteAddr?: { hostname: string }): Promise<Response> {
    // 捕获请求级不可变配置与预编译规则快照，避免热重载撕裂
    const { config, compiled } = this.runtime;
    const requestId = crypto.randomUUID
      ? crypto.randomUUID()
      : `req-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`;
    const startTime = Date.now();
    const clientIP = resolveClientIP(request, remoteAddr, config);
    const origin = request.headers.get('origin');

    try {
      // 1. 处理 OPTIONS 预检请求（放行鉴权与限流）
      if (request.method === 'OPTIONS') {
        return this.handlePreflight(request, config);
      }

      // 2. 解析目标路径（用于鉴权的 proxy_key 不能透传给上游目标）
      const url = new URL(request.url);
      const proxyKeyFromQuery = url.searchParams.get('proxy_key');
      const stripProxyKeyParam = config.proxyApiKey !== undefined &&
        proxyKeyFromQuery !== null &&
        this.constantTimeCompare(proxyKeyFromQuery, config.proxyApiKey);
      let targetPath: string;
      try {
        targetPath = buildTargetPath(url, stripProxyKeyParam);
      } catch {
        return this.createErrorResponse(400, 'Invalid URL encoding', undefined, undefined, config);
      }

      // 3. 处理健康检查路径（无外部依赖，不要求鉴权与并发槽）
      if (targetPath === 'health' || targetPath === '_health') {
        const healthHeaders = buildCorsHeaders(
          new Headers({ 'Content-Type': 'application/json' }),
          config,
          origin || undefined,
        );
        return new Response(
          JSON.stringify({
            status: 'healthy',
            ok: true,
            healthy: true,
            timestamp: new Date().toISOString(),
            version: VERSION,
            profile: config.resourceProfile,
          }),
          { headers: healthHeaders },
        );
      }

      // 4. 处理管理 API 路由
      if (targetPath.startsWith('_api/')) {
        return this.handleManagementApi(request, targetPath);
      }

      // 5. 验证基本 URL 格式与长度
      if (targetPath.length > config.maxUrlLength) {
        return this.createErrorResponse(400, 'URL too long', undefined, undefined, config);
      }
      if (
        targetPath.length < 3 ||
        (!targetPath.includes('.') && !targetPath.includes(':') && !targetPath.startsWith('localhost')) ||
        targetPath === 'favicon.ico' || targetPath === 'robots.txt'
      ) {
        return this.createErrorResponse(
          400,
          'Invalid URL format',
          {
            usage: 'https://your-domain.com/{target-url} or https://your-domain.com/?url={target-url}',
            example: 'https://your-domain.com/httpbin.org/get',
          },
          undefined,
          config,
        );
      }

      // 6. 独立代理访问鉴权 (PROXY_API_KEY)
      if (config.proxyApiKey) {
        const proxyKey = request.headers.get('x-proxy-key') ||
          request.headers.get('proxy-authorization')?.replace(/^Bearer\s+/i, '') ||
          proxyKeyFromQuery;

        if (!proxyKey || !this.constantTimeCompare(proxyKey, config.proxyApiKey)) {
          return this.createErrorResponse(
            401,
            'Invalid or missing Proxy API Key',
            {
              header: 'X-Proxy-Key',
            },
            origin || undefined,
            config,
          );
        }
      }

      // 7. 必需头部验证（如 Origin / X-Requested-With）
      const hasOrigin = request.headers.has('origin');
      const hasXRequestedWith = request.headers.has('x-requested-with');
      const missingRequiredHeaders = !hasOrigin && !hasXRequestedWith;
      const headerExempt = config.requireHeaders && missingRequiredHeaders &&
        this.isHeaderCheckExempt(targetPath, config, compiled);
      if (config.requireHeaders && missingRequiredHeaders && !headerExempt) {
        return this.createErrorResponse(
          403,
          'Missing required request header. Must specify one of: origin, x-requested-with',
          { usage: 'Add "Origin" or "X-Requested-With" header to your request' },
          origin || undefined,
          config,
        );
      }
      const headerCheckBypassed = config.requireHeaders && missingRequiredHeaders && headerExempt;

      // 8. 请求频率限制
      if (!this.rateLimiter.checkLimit(clientIP)) {
        return this.createErrorResponse(
          429,
          'Rate limit exceeded',
          {
            retryAfter: Math.ceil(config.rateLimitWindow / 1000),
          },
          origin || undefined,
          config,
        );
      }

      // 9. Stage 1 纯内存安全预检（前置到并发槽与 DNS 解析之前，避免无效请求消耗并发配额）
      const preFlight = validateRequestPreFlight(targetPath, clientIP, config, compiled, origin || undefined);
      if (!preFlight.valid || !preFlight.parsed) {
        return this.createErrorResponse(
          403,
          preFlight.reason || 'Request blocked',
          undefined,
          origin || undefined,
          config,
        );
      }
      const { hostname: targetHost } = preFlight.parsed;
      const targetUrl = fixUrl(targetPath);

      // 10. 获取并发令牌 (Lease)
      const concurrencyLimiter = this.concurrencyLimiter;
      const lease = concurrencyLimiter.acquire(clientIP);
      if (!lease) {
        return this.createErrorResponse(
          503,
          'Concurrency limit exceeded',
          {
            retryAfter: 5,
          },
          origin || undefined,
          config,
        );
      }

      let leaseReleased = false;
      const releaseLease = () => {
        if (!leaseReleased) {
          leaseReleased = true;
          concurrencyLimiter.release(lease);
        }
      };

      try {
        // Stage 2：动态 DNS 解析与私网 IP 校验
        const dnsCheck = await this.dnsVerifier.verify(targetHost);
        if (!dnsCheck.safe) {
          releaseLease();
          const isDnsFailure = dnsCheck.reason?.includes('could not be resolved') ||
            dnsCheck.reason?.includes('DNS lookup failed');
          const statusCode = isDnsFailure ? 502 : 403;
          return this.createErrorResponse(
            statusCode,
            dnsCheck.reason || 'Request blocked',
            undefined,
            origin || undefined,
            config,
          );
        }

        const hasAuthHeader = request.headers.has('authorization') ||
          request.headers.has('cookie') ||
          request.headers.has('token') ||
          request.headers.has('x-access-token');
        const requestCacheControl = (request.headers.get('cache-control') || '').toLowerCase();
        const bypassCache = requestCacheControl.includes('no-cache') || requestCacheControl.includes('no-store');
        const canCheckCache = config.enableCache && config.maxCacheEntries > 0 && request.method === 'GET' &&
          !hasAuthHeader && !bypassCache;
        const cacheKey = canCheckCache ? this.generateCacheKey(request, targetUrl, headerCheckBypassed) : '';
        const responseCache = this.responseCache;
        const cachedEntry = canCheckCache ? responseCache.get(cacheKey, request.headers) : undefined;

        if (cachedEntry && (Date.now() - cachedEntry.timestamp < config.cacheTtl)) {
          releaseLease();

          const cachedHeaders = new Headers();
          for (const [k, v] of cachedEntry.headers) {
            if (k.toLowerCase() === 'set-cookie') {
              cachedHeaders.append(k, v);
            } else {
              cachedHeaders.set(k, v);
            }
          }

          const response = new Response(cachedEntry.body as unknown as BodyInit, {
            status: cachedEntry.status,
            statusText: cachedEntry.statusText,
            headers: buildCorsHeaders(cachedHeaders, config, origin || undefined),
          });

          if (config.enableStats) {
            this.statsCollector.recordRequest(clientIP, targetHost, response.status, Date.now() - startTime, true);
          }
          this.logger.logRequest(request, response, targetUrl, Date.now() - startTime, clientIP);

          return response;
        }

        // 不可重试请求支持大体积流式透传（>64KiB），降低低内存容器上传峰值
        const isIdempotent = isIdempotentRequest(request);
        const preparedBody = await prepareRequestBody(request, config.maxBodySize, !isIdempotent);

        let proxyResponse: Response;
        try {
          proxyResponse = await performProxy(
            request,
            targetUrl,
            config,
            preparedBody.body,
            this.dnsVerifier,
            headerCheckBypassed,
            this.fetcher,
            compiled,
          );
        } catch (proxyErr) {
          const overflow = preparedBody.getOverflowError();
          if (overflow) throw overflow;
          throw proxyErr;
        } finally {
          await preparedBody.cancel();
        }

        const success = proxyResponse.status < 400;

        const cc = (proxyResponse.headers.get('cache-control') || '').toLowerCase();
        const isNoStore = cc.includes('no-store') || cc.includes('no-cache') || cc.includes('private');
        const ct = (proxyResponse.headers.get('content-type') || '').toLowerCase();
        const isStreaming = ct.includes('text/event-stream') || ct.includes('application/x-ndjson') ||
          ct.includes('multipart/x-mixed-replace');
        const hasSetCookie = proxyResponse.headers.has('set-cookie');
        const isVaryStar = (proxyResponse.headers.get('vary') || '').trim() === '*';

        const shouldCache = canCheckCache && success && !isNoStore && !isStreaming && !hasSetCookie && !isVaryStar &&
          proxyResponse.status === 200;

        const corsHeaders = buildCorsHeaders(proxyResponse.headers, config, origin || undefined);

        if (!proxyResponse.body) {
          releaseLease();
          const response = new Response(null, {
            status: proxyResponse.status,
            statusText: proxyResponse.statusText,
            headers: corsHeaders,
          });
          if (config.enableStats) {
            this.statsCollector.recordRequest(clientIP, targetHost, response.status, Date.now() - startTime, success);
          }
          this.logger.logRequest(request, response, targetUrl, Date.now() - startTime, clientIP);
          return response;
        }

        const varyRecord: Record<string, string | null> = {};
        const rawHeaders: [string, string][] = [];
        if (shouldCache) {
          const varyHeader = proxyResponse.headers.get('vary');
          if (varyHeader) {
            for (const v of varyHeader.split(',')) {
              const name = v.trim().toLowerCase();
              if (name && name !== '*') {
                varyRecord[name] = request.headers.get(name);
              }
            }
          }

          for (const [k, v] of proxyResponse.headers.entries()) {
            const lk = k.toLowerCase();
            if (!lk.startsWith('access-control-')) {
              rawHeaders.push([k, v]);
            }
          }
        }

        const chunks: Uint8Array[] = [];
        const reservation = shouldCache ? responseCache.createReservation() : null;
        let cacheable = shouldCache;
        let finished = false;
        const discardBuffer = () => {
          reservation?.release();
          chunks.length = 0;
        };
        const finish = (outcome: 'complete' | 'cancelled' | 'error') => {
          if (finished) return;
          finished = true;
          discardBuffer();
          releaseLease();
          const elapsed = Date.now() - startTime;
          if (config.enableStats) {
            this.statsCollector.recordRequest(
              clientIP,
              targetHost,
              proxyResponse.status,
              elapsed,
              success && outcome === 'complete',
            );
          }
          this.logger.logRequest(request, proxyResponse, targetUrl, elapsed, clientIP, outcome);
        };
        const reader = proxyResponse.body.getReader();
        const idleTimeout = isStreaming ? 0 : config.bodyIdleTimeout;
        const finalStream = new ReadableStream<Uint8Array>({
          pull: async (controller) => {
            const timer = idleTimeout > 0
              ? setTimeout(() => {
                if (finished) return;
                const error = new Error('Upstream response body idle timeout');
                controller.error(error);
                finish('error');
                reader.cancel(error).catch(() => {});
              }, idleTimeout)
              : undefined;
            try {
              const { done, value } = await reader.read();
              if (finished) return;
              if (done) {
                const bufferedBytes = reservation?.bufferedBytes ?? 0;
                if (cacheable && bufferedBytes > 0 && responseCache === this.responseCache) {
                  const fullBody = new Uint8Array(bufferedBytes);
                  let offset = 0;
                  for (const chunk of chunks) {
                    fullBody.set(chunk, offset);
                    offset += chunk.byteLength;
                  }
                  responseCache.set(cacheKey, {
                    status: proxyResponse.status,
                    statusText: proxyResponse.statusText,
                    headers: rawHeaders,
                    body: fullBody,
                    timestamp: Date.now(),
                    size: fullBody.byteLength + 512,
                    vary: varyRecord,
                  });
                }
                controller.close();
                finish('complete');
                return;
              }
              controller.enqueue(value);
              if (cacheable && reservation) {
                if (!reservation.tryReserve(value.byteLength)) {
                  cacheable = false;
                  discardBuffer();
                } else if (value.byteLength > 0) {
                  chunks.push(value);
                }
              }
            } catch (error) {
              controller.error(error);
              finish('error');
            } finally {
              if (timer !== undefined) clearTimeout(timer);
            }
          },
          cancel: (reason) => {
            finish('cancelled');
            return reader.cancel(reason);
          },
        });
        return new Response(finalStream, {
          status: proxyResponse.status,
          statusText: proxyResponse.statusText,
          headers: corsHeaders,
        });
      } catch (innerError) {
        releaseLease();
        if (innerError instanceof PayloadTooLargeError) {
          return this.createErrorResponse(413, innerError.message, undefined, origin || undefined, config);
        }
        throw innerError;
      }
    } catch (error) {
      this.logger.logError(error as Error, {
        url: request.url,
        ip: clientIP,
        requestId,
        timestamp: new Date().toISOString(),
      });

      let statusCode = 500;
      let sanitizedMessage = 'Unknown error';

      if (error instanceof ProxyError) {
        statusCode = error.statusCode;
        sanitizedMessage = error.publicMessage;
      } else if (error instanceof Error) {
        if (error.message.includes('ENOTFOUND')) {
          statusCode = 502;
          sanitizedMessage = 'Target host not found';
        } else if (error.message.includes('ECONNREFUSED')) {
          statusCode = 502;
          sanitizedMessage = 'Connection refused';
        } else if (error.message.toLowerCase().includes('timeout')) {
          statusCode = 504;
          sanitizedMessage = 'Request timeout';
        } else {
          sanitizedMessage = 'Proxy error';
        }
      }

      if (config.enableStats) {
        this.statsCollector.recordRequest(clientIP, 'error', statusCode, Date.now() - startTime, false);
      }

      return this.createErrorResponse(statusCode, sanitizedMessage, undefined, origin || undefined, config);
    }
  }

  handlePreflight(request: Request, config: Config = this.runtime.config): Response {
    const origin = request.headers.get('origin');
    const headers = buildCorsHeaders(new Headers(), config, origin || undefined);

    const requestHeaders = request.headers.get('access-control-request-headers');
    if (requestHeaders) {
      const safeRequestHeaders = requestHeaders.replace(/[\r\n]/g, '').trim();
      const currentAllow = headers.get('Access-Control-Allow-Headers') || '';
      headers.set('Access-Control-Allow-Headers', `${currentAllow}, ${safeRequestHeaders}`);
    }

    return new Response(null, { status: 204, headers });
  }

  handleManagementApi(request: Request, path: string): Response {
    return handleManagementApi(request, path, {
      getConfig: () => this.runtime.config,
      getStatsCollector: () => this.statsCollector,
      getRateLimiter: () => this.rateLimiter,
      getConcurrencyLimiter: () => this.concurrencyLimiter,
      getResponseCache: () => this.responseCache,
      reloadConfig: () => this.reloadConfig(),
      constantTimeCompare: (a, b) => this.constantTimeCompare(a, b),
      createErrorResponse: (code, message, details, origin) => this.createErrorResponse(code, message, details, origin),
    });
  }

  createErrorResponse(
    code: number,
    message: string,
    details?: Record<string, unknown>,
    origin?: string,
    config: Config = this.runtime.config,
  ): Response {
    const body = {
      error: true,
      code,
      message,
      timestamp: new Date().toISOString(),
      ...details,
    };

    const headers = new Headers({ 'Content-Type': 'application/json' });
    applyCorsOrigin(headers, config, origin);

    if (details?.retryAfter) {
      headers.set('Retry-After', String(details.retryAfter));
    }

    return new Response(JSON.stringify(body, null, 2), { status: code, headers });
  }

  private isHeaderCheckExempt(targetPath: string, config: Config, compiled: CompiledConfig): boolean {
    if (!config.requireHeaders || compiled.exemptDomainsSet.size === 0) {
      return false;
    }
    const hostname = resolveTargetHostname(targetPath);
    return hostname !== null && compiled.exemptDomainsSet.has(hostname);
  }

  private constantTimeCompare(a: string, b: string): boolean {
    const maxLen = Math.max(a.length, b.length);
    let result = a.length ^ b.length;
    for (let i = 0; i < maxLen; i++) {
      const ca = i < a.length ? a.charCodeAt(i) : 0;
      const cb = i < b.length ? b.charCodeAt(i) : 0;
      result |= ca ^ cb;
    }
    return result === 0;
  }

  private generateCacheKey(
    request: Request,
    targetUrl: string,
    headerCheckBypassed: boolean,
  ): string {
    const method = request.method;
    const accept = request.headers.get('accept') || '';
    const acceptLanguage = request.headers.get('accept-language') || '';
    const origin = request.headers.get('origin') || '';
    const headerCheckState = headerCheckBypassed ? '1' : '0';

    // 直接使用完整规范化键（受 maxUrlLength 约束），零哈希计算开销且免疫碰撞/缓存投毒
    return `${method}\0${targetUrl}\0${origin}\0${accept}\0${acceptLanguage}\0${headerCheckState}`;
  }

  reloadConfig(): void {
    const newConfig = loadConfig();
    const prevConfig = this.runtime.config;

    this.logger.cleanup();
    if (newConfig.rateLimitWindow !== prevConfig.rateLimitWindow || newConfig.rateLimit !== prevConfig.rateLimit) {
      this.rateLimiter.destroy();
      this.rateLimiter = new RateLimiter(newConfig.rateLimitWindow, newConfig.rateLimit);
    }
    if (this.cacheCleanupTimer !== null) {
      clearInterval(this.cacheCleanupTimer);
      this.cacheCleanupTimer = null;
    }

    this.statsCollector.setEnabled(newConfig.enableStats);
    this.runtime = { config: newConfig, compiled: compileConfig(newConfig) };

    this.concurrencyLimiter.setLimits(newConfig.concurrentLimit, newConfig.totalConcurrentLimit);
    this.logger = new Logger(newConfig.enableLogging, newConfig.logWebhook);
    this.dnsVerifier.clear();
    this.responseCache = new ByteLRUCache(
      newConfig.maxCacheEntries,
      newConfig.maxCacheBytes,
      newConfig.maxCacheEntryBytes,
    );

    if (newConfig.enableCache) {
      this.cacheCleanupTimer = setInterval(() => {
        if (!this.isDestroyed) {
          this.responseCache.cleanup(this.runtime.config.cacheTtl);
        }
      }, 30000) as unknown as number;
    }

    console.log(`✅ Configuration reloaded successfully [profile: ${newConfig.resourceProfile}]`);
  }

  cleanup(): void {
    this.isDestroyed = true;
    this.logger.cleanup();
    this.rateLimiter.destroy();
    this.statsCollector.destroy();
    this.dnsVerifier.clear();
    if (this.cacheCleanupTimer !== null) {
      clearInterval(this.cacheCleanupTimer);
      this.cacheCleanupTimer = null;
    }
    this.responseCache.clear();
  }
}

/**
 * 主动启动入口（Docker / 本地 `deno task start` 通过 main.ts 调用）。
 */
export async function startServer(): Promise<void> {
  const config = loadConfig();
  const server = new CiaoCorsServer(config);

  console.log(`
====================================================
  🚀 CIAO-CORS Server v${VERSION}
====================================================
  📌 Listen: ${config.host}:${config.port}
  🏷️ Profile: ${config.resourceProfile}
  📊 Stats: ${config.enableStats ? 'enabled' : 'disabled'}
  📝 Logging: ${config.enableLogging ? 'enabled' : 'disabled'}
  ⏱️ Rate limit: ${config.rateLimit} requests per ${config.rateLimitWindow / 1000}s
  🔄 Concurrent limit: ${config.concurrentLimit} per IP, ${config.totalConcurrentLimit} total
  🔒 API key (admin): ${config.apiKey ? 'configured' : 'not set'}
  🔑 Proxy API key: ${config.proxyApiKey ? 'configured' : 'disabled (open proxy)'}
  🛡️ Header validation: ${config.requireHeaders ? 'enabled' : 'disabled'}
  🪪 Header-exempt domains: ${
    !config.requireHeaders
      ? 'inactive (header validation disabled)'
      : config.requireHeadersExemptDomains.length === 0
      ? 'none'
      : `${config.requireHeadersExemptDomains.length} (${config.requireHeadersExemptDomains.join(', ')})`
  }
  🍪 CORS credentials: ${config.allowCredentials ? 'enabled' : 'disabled'}
  ✂️ Remove Origin header: ${config.removeOriginHeader ? 'enabled' : 'disabled'}
  🚫 Keyword blocking: ${config.enableKeywordBlock ? `enabled (${config.blockedKeywords.length} keywords)` : 'disabled'}
  📦 LRU Cache: ${
    config.enableCache
      ? `enabled (max ${config.maxCacheEntries} entries, ${
        Math.round(config.maxCacheBytes / 1024 / 1024)
      }MB total, max ${Math.round(config.maxCacheEntryBytes / 1024)}KB/entry)`
      : 'disabled'
  }
  ✂️ Drop upstream headers: ${config.dropHeaders.length > 0 ? config.dropHeaders.join(', ') : 'none'}
====================================================
  `);

  if (config.enableManagementApi && !config.apiKey) {
    console.warn(
      '⚠️  Management API is enabled without API_KEY; /_api/* is publicly accessible. Set API_KEY or ENABLE_MANAGEMENT_API=false.',
    );
  }

  const abortController = new AbortController();

  const handleShutdown = () => {
    console.log('💤 Shutting down gracefully...');
    abortController.abort();
    server.cleanup();
  };

  if (typeof Deno.addSignalListener === 'function') {
    try {
      Deno.addSignalListener('SIGINT', handleShutdown);
      Deno.addSignalListener('SIGTERM', handleShutdown);
      Deno.addSignalListener('SIGHUP', () => {
        console.log('🔄 Received SIGHUP, reloading configuration...');
        try {
          server.reloadConfig();
        } catch (error) {
          console.error('❌ Failed to reload configuration:', error);
        }
      });
    } catch (e) {
      console.warn('Unable to register signal listeners:', e);
    }
  }

  try {
    console.log(`🌐 Starting server on http://${config.host}:${config.port}...`);
    const serverInstance = Deno.serve({
      port: config.port,
      hostname: config.host,
      signal: abortController.signal,
      onError: (error) => {
        console.error('Server error:', error);
        return new Response('Internal Server Error', { status: 500 });
      },
    }, (request: Request, info: Deno.ServeHandlerInfo) => {
      const remoteAddr = info?.remoteAddr && 'hostname' in info.remoteAddr ? info.remoteAddr : undefined;
      return server.handleRequest(request, remoteAddr);
    });

    await serverInstance.finished;
    console.log('🛑 Server stopped gracefully');
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      console.log('🛑 Server stopped by abort signal');
      return;
    }
    console.error('Failed to start server:', error);
    if (error instanceof Error && error.message.includes('Address already in use')) {
      console.error(`Port ${config.port} is already in use.`);
    }
    Deno.exit(1);
  }
}
