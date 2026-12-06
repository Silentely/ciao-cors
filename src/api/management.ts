import type { ByteLRUCache } from '../cache/byte_lru_cache.ts';
import type { Config } from '../config.ts';
import type { ConcurrencyLimiter } from '../limits/concurrency_limiter.ts';
import type { RateLimiter } from '../limits/rate_limiter.ts';
import type { StatsCollector } from '../observability/stats.ts';
import { VERSION } from '../version.ts';

export interface ManagementApiContext {
  getConfig: () => Config;
  getStatsCollector: () => StatsCollector;
  getRateLimiter: () => RateLimiter;
  getConcurrencyLimiter: () => ConcurrencyLimiter;
  getResponseCache: () => ByteLRUCache;
  reloadConfig: () => void;
  constantTimeCompare: (a: string, b: string) => boolean;
  createErrorResponse: (code: number, message: string, details?: Record<string, unknown>, origin?: string) => Response;
}

function createMethodNotAllowed(ctx: ManagementApiContext, allow: string): Response {
  const res = ctx.createErrorResponse(405, `Method not allowed. Use ${allow}`);
  res.headers.set('Allow', allow);
  return res;
}

export function handleManagementApi(
  request: Request,
  path: string,
  ctx: ManagementApiContext,
): Response {
  const config = ctx.getConfig();

  if (!config.enableManagementApi) {
    return ctx.createErrorResponse(404, 'Management API disabled');
  }

  if (config.apiKey) {
    const authHeader = request.headers.get('authorization');
    const providedKey = authHeader?.replace(/^Bearer\s+/i, '') ||
      new URL(request.url).searchParams.get('key');

    if (!providedKey || !ctx.constantTimeCompare(providedKey, config.apiKey)) {
      return ctx.createErrorResponse(401, 'Invalid API key');
    }
  }

  const apiPath = path.substring(5).split('?')[0].replace(/\/+$/, '');
  const responseCache = ctx.getResponseCache();
  const statsCollector = ctx.getStatsCollector();

  switch (apiPath) {
    case 'stats': {
      if (!config.enableStats) {
        return ctx.createErrorResponse(404, 'Stats disabled');
      }
      const stats = statsCollector.getStats();
      const rateLimiterStats = ctx.getRateLimiter().getStats();
      const concurrencyStats = ctx.getConcurrencyLimiter().getStats();

      return new Response(
        JSON.stringify(
          {
            stats: {
              ...stats,
              topDomains: Object.fromEntries(stats.topDomains),
              topIPs: Object.fromEntries(stats.topIPs),
              statusCodes: Object.fromEntries(stats.statusCodes),
              hourlyStats: stats.hourlyStats,
            },
            rateLimiter: rateLimiterStats,
            concurrency: {
              totalCount: concurrencyStats.totalCount,
              activeIPs: concurrencyStats.perIpCount.size,
            },
            cache: {
              entries: responseCache.size,
              bytes: responseCache.totalBytes,
              pendingReservedBytes: responseCache.pendingReservedBytes,
              maxBytes: config.maxCacheBytes,
              maxEntries: config.maxCacheEntries,
            },
            uptime: Date.now() - stats.startTime,
            version: VERSION,
          },
          null,
          2,
        ),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }

    case 'health': {
      const mem = typeof Deno.memoryUsage === 'function' ? Deno.memoryUsage() : undefined;
      return new Response(
        JSON.stringify({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          version: VERSION,
          profile: config.resourceProfile,
          memory: mem
            ? {
              rss: mem.rss,
              heapTotal: mem.heapTotal,
              heapUsed: mem.heapUsed,
            }
            : undefined,
        }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }

    case 'config': {
      const safeConfig: Record<string, unknown> = { ...config };
      if (safeConfig.apiKey) safeConfig.apiKey = '***';
      if (safeConfig.proxyApiKey) safeConfig.proxyApiKey = '***';
      if (safeConfig.logWebhook) safeConfig.logWebhook = '***';

      return new Response(JSON.stringify(safeConfig, null, 2), {
        headers: { 'Content-Type': 'application/json' },
      });
    }

    case 'reset-stats': {
      if (request.method !== 'POST') {
        return createMethodNotAllowed(ctx, 'POST');
      }
      if (!config.enableStats) {
        return ctx.createErrorResponse(404, 'Stats disabled');
      }
      statsCollector.reset();
      return new Response(
        JSON.stringify({
          success: true,
          message: 'Statistics reset successfully',
        }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }

    case 'clear-cache': {
      if (request.method !== 'POST') {
        return createMethodNotAllowed(ctx, 'POST');
      }
      const cacheSize = responseCache.size;
      const cacheBytes = responseCache.totalBytes;
      responseCache.clear();
      return new Response(
        JSON.stringify({
          success: true,
          message: `Cache cleared successfully (${cacheSize} entries, ${cacheBytes} bytes)`,
        }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }

    case 'reload-config': {
      if (request.method !== 'POST') {
        return createMethodNotAllowed(ctx, 'POST');
      }
      try {
        ctx.reloadConfig();
        const latest = ctx.getConfig();
        return new Response(
          JSON.stringify({
            success: true,
            message: 'Configuration reloaded successfully',
            timestamp: new Date().toISOString(),
            profile: latest.resourceProfile,
          }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      } catch (error) {
        return new Response(
          JSON.stringify({
            success: false,
            error: 'Failed to reload configuration',
            message: error instanceof Error ? error.message : 'Unknown error',
            timestamp: new Date().toISOString(),
          }),
          { status: 500, headers: { 'Content-Type': 'application/json' } },
        );
      }
    }

    case 'performance': {
      if (!config.enableStats) {
        return ctx.createErrorResponse(404, 'Stats disabled');
      }
      return new Response(JSON.stringify(statsCollector.getPerformanceData(), null, 2), {
        headers: { 'Content-Type': 'application/json' },
      });
    }

    case 'version': {
      return new Response(
        JSON.stringify({
          version: VERSION,
          runtime: `Deno ${Deno.version.deno}`,
          typescript: Deno.version.typescript,
          v8: Deno.version.v8,
        }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }

    default:
      return ctx.createErrorResponse(404, 'API endpoint not found');
  }
}
