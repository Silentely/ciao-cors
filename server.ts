/**
 * CIAO-CORS - 高性能 CORS 代理服务
 * 门面入口：统一重导出公开 API，同时保留 Deno Deploy 默认 `{ fetch }` 导出与直接启动兼容。
 *
 * 作者: Silentely
 * 项目: https://github.com/Silentely/ciao-cors
 */

export { VERSION } from './src/version.ts';
export { type Config, DEFAULT_BLOCKED_KEYWORDS, loadConfig } from './src/config.ts';
export {
  PayloadTooLargeError,
  ProxyError,
  RedirectBlockedError,
  TooManyRedirectsError,
  UpstreamConnectionError,
  UpstreamTimeoutError,
} from './src/errors.ts';
export {
  fixUrl,
  isHeaderExemptDomain,
  normalizeExemptDomainEntry,
  normalizeHostname,
  parseExemptDomains,
  resolveTargetHostname,
} from './src/security/hostname.ts';
export { isPrivateOrReservedIP, isTrustedIP, matchesIPRule, resolveClientIP } from './src/security/ip.ts';
export { type DnsResolverFn, DnsVerifier } from './src/security/dns.ts';
export { ByteLRUCache, type CacheBufferReservation, type CachedResponseEntry } from './src/cache/byte_lru_cache.ts';
export { buildProxyHeaders, buildTargetPath, stripQueryParam } from './src/proxy/headers.ts';
export { processRequestBody } from './src/proxy/body.ts';
export { type FetcherFn } from './src/proxy/upstream.ts';
export { CiaoCorsServer, type ServerDeps, startServer } from './src/server.ts';

import { CiaoCorsServer, startServer } from './src/server.ts';

// Deno Deploy 兼容的默认导出
let deployServer: CiaoCorsServer | null = null;

export default {
  fetch(request: Request, info?: { remoteAddr?: { hostname: string } }): Promise<Response> {
    if (!deployServer) {
      deployServer = new CiaoCorsServer();
    }
    return deployServer.handleRequest(request, info?.remoteAddr);
  },
  cleanup(): void {
    deployServer?.cleanup();
    deployServer = null;
  },
};

if (import.meta.main) {
  startServer();
}
