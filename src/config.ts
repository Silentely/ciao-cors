import { parseExemptDomains } from './security/hostname.ts';

/**
 * 默认阻断的常见URL关键字（参考 netnr/workers）
 * 主要是流媒体分片切片、播放列表及高频被滥用消耗流量的流媒体站点
 */
export const DEFAULT_BLOCKED_KEYWORDS: string[] = [
  '.m3u8',
  '.ts',
  '.m4s',
  '.mpd',
  '.acc',
  'googlevideo.com',
  'photocall.tv',
  'liveradio.ie',
];

export interface Config {
  port: number;
  host: string;
  resourceProfile: 'standard' | 'low-memory';
  allowedOrigins: string[];
  blockedIPs: string[];
  blockedDomains: string[];
  allowedDomains: string[];
  rateLimit: number;
  rateLimitWindow: number;
  concurrentLimit: number;
  totalConcurrentLimit: number;
  apiKey?: string;
  proxyApiKey?: string;
  trustedProxies: string[];
  enableStats: boolean;
  enableLogging: boolean;
  logWebhook?: string;
  maxUrlLength: number;
  maxBodySize: number;
  timeout: number;
  bodyIdleTimeout: number;
  requireHeaders: boolean;
  requireHeadersExemptDomains: string[];
  allowCredentials: boolean;
  removeOriginHeader: boolean;
  enableKeywordBlock: boolean;
  blockedKeywords: string[];
  enableCache: boolean;
  maxCacheEntries: number;
  maxCacheBytes: number;
  maxCacheEntryBytes: number;
  cacheTtl: number;
  dropHeaders: string[];
  forwardSetCookie: boolean;
  enableManagementApi: boolean;
}

export interface CompiledConfig {
  allowedOriginsSet: ReadonlySet<string>;
  hasWildcardOrigin: boolean;
  exemptDomainsSet: ReadonlySet<string>;
  blockedKeywordsLower: readonly string[];
}

export function compileConfig(config: Config): CompiledConfig {
  return {
    allowedOriginsSet: new Set(config.allowedOrigins),
    hasWildcardOrigin: config.allowedOrigins.includes('*'),
    exemptDomainsSet: new Set(config.requireHeadersExemptDomains),
    blockedKeywordsLower: config.blockedKeywords.map((kw) => kw.toLowerCase()),
  };
}

/**
 * 加载和解析环境变量配置
 * 支持 low-memory 预设配置，同时允许具体环境变量单独覆盖
 */
export function loadConfig(): Config {
  const parseArray = (str?: string): string[] => {
    if (!str) return [];
    try {
      const parsed = JSON.parse(str);
      if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
        return parsed.filter(Boolean);
      }
      return str.split(',').map((s) => s.trim()).filter(Boolean);
    } catch {
      return str.split(',').map((s) => s.trim()).filter(Boolean);
    }
  };

  const validatePort = (port: number): number => {
    if (isNaN(port) || port < 1 || port > 65535) {
      console.warn(`Invalid port ${port}, using default 3000`);
      return 3000;
    }
    return port;
  };

  const validatePositiveInt = (value: number, defaultValue: number, name: string): number => {
    if (isNaN(value) || value < 0) {
      console.warn(`Invalid ${name} ${value}, using default ${defaultValue}`);
      return defaultValue;
    }
    return value;
  };

  const profileRaw = (Deno.env.get('RESOURCE_PROFILE') || '').toLowerCase().trim();
  const isLowMemory = profileRaw === 'low-memory' || profileRaw === 'low';
  const resourceProfile: 'standard' | 'low-memory' = isLowMemory ? 'low-memory' : 'standard';

  const defaultRateLimit = isLowMemory ? 500 : 2500;
  const defaultConcurrentLimit = isLowMemory ? 4 : 10;
  const defaultTotalConcurrentLimit = isLowMemory ? 16 : 1000;
  const defaultMaxBodySize = isLowMemory ? 1 * 1024 * 1024 : 10 * 1024 * 1024;
  const defaultMaxCacheEntries = isLowMemory ? 32 : 1000;
  const defaultMaxCacheBytes = isLowMemory ? 8 * 1024 * 1024 : 32 * 1024 * 1024;
  const defaultMaxCacheEntryBytes = isLowMemory ? 256 * 1024 : 2 * 1024 * 1024;
  const defaultCacheTtl = isLowMemory ? 15000 : 60000;

  const config: Config = {
    port: validatePort(parseInt(Deno.env.get('PORT') || '3000')),
    host: Deno.env.get('HOST') || '0.0.0.0',
    resourceProfile,
    allowedOrigins: parseArray(Deno.env.get('ALLOWED_ORIGINS')),
    blockedIPs: parseArray(Deno.env.get('BLOCKED_IPS')),
    blockedDomains: parseArray(Deno.env.get('BLOCKED_DOMAINS')),
    allowedDomains: parseArray(Deno.env.get('ALLOWED_DOMAINS')),
    rateLimit: validatePositiveInt(
      parseInt(Deno.env.get('RATE_LIMIT') || String(defaultRateLimit)),
      defaultRateLimit,
      'RATE_LIMIT',
    ),
    rateLimitWindow: validatePositiveInt(
      parseInt(Deno.env.get('RATE_LIMIT_WINDOW') || '60000'),
      60000,
      'RATE_LIMIT_WINDOW',
    ),
    concurrentLimit: validatePositiveInt(
      parseInt(Deno.env.get('CONCURRENT_LIMIT') || String(defaultConcurrentLimit)),
      defaultConcurrentLimit,
      'CONCURRENT_LIMIT',
    ),
    totalConcurrentLimit: validatePositiveInt(
      parseInt(Deno.env.get('TOTAL_CONCURRENT_LIMIT') || String(defaultTotalConcurrentLimit)),
      defaultTotalConcurrentLimit,
      'TOTAL_CONCURRENT_LIMIT',
    ),
    apiKey: Deno.env.get('API_KEY')?.trim() || undefined,
    proxyApiKey: Deno.env.get('PROXY_API_KEY')?.trim() || undefined,
    trustedProxies: parseArray(Deno.env.get('TRUSTED_PROXIES')),
    enableStats: Deno.env.get('ENABLE_STATS') !== 'false',
    enableLogging: Deno.env.get('ENABLE_LOGGING') !== 'false',
    logWebhook: Deno.env.get('LOG_WEBHOOK')?.trim() || undefined,
    maxUrlLength: validatePositiveInt(parseInt(Deno.env.get('MAX_URL_LENGTH') || '2048'), 2048, 'MAX_URL_LENGTH'),
    maxBodySize: validatePositiveInt(
      parseInt(Deno.env.get('MAX_BODY_SIZE') || String(defaultMaxBodySize)),
      defaultMaxBodySize,
      'MAX_BODY_SIZE',
    ),
    timeout: validatePositiveInt(parseInt(Deno.env.get('TIMEOUT') || '30000'), 30000, 'TIMEOUT'),
    bodyIdleTimeout: validatePositiveInt(parseInt(Deno.env.get('BODY_IDLE_TIMEOUT') || '0'), 0, 'BODY_IDLE_TIMEOUT'),
    requireHeaders: Deno.env.get('REQUIRE_HEADERS') !== 'false',
    requireHeadersExemptDomains: [],
    allowCredentials: Deno.env.get('ALLOW_CREDENTIALS') === 'true',
    removeOriginHeader: Deno.env.get('REMOVE_ORIGIN_HEADER') === 'true' ||
      Deno.env.get('DROP_ORIGIN_HEADER') === 'true',
    enableKeywordBlock: Deno.env.get('ENABLE_KEYWORD_BLOCK') !== 'false',
    blockedKeywords: (() => {
      const raw = Deno.env.get('BLOCKED_KEYWORDS') || Deno.env.get('BLOCK_KEYWORDS');
      return raw !== undefined ? parseArray(raw) : [...DEFAULT_BLOCKED_KEYWORDS];
    })(),
    enableCache: Deno.env.get('ENABLE_CACHE') !== 'false',
    maxCacheEntries: validatePositiveInt(
      parseInt(Deno.env.get('MAX_CACHE_ENTRIES') || String(defaultMaxCacheEntries)),
      defaultMaxCacheEntries,
      'MAX_CACHE_ENTRIES',
    ),
    maxCacheBytes: validatePositiveInt(
      parseInt(Deno.env.get('MAX_CACHE_BYTES') || String(defaultMaxCacheBytes)),
      defaultMaxCacheBytes,
      'MAX_CACHE_BYTES',
    ),
    maxCacheEntryBytes: validatePositiveInt(
      parseInt(Deno.env.get('MAX_CACHE_ENTRY_BYTES') || String(defaultMaxCacheEntryBytes)),
      defaultMaxCacheEntryBytes,
      'MAX_CACHE_ENTRY_BYTES',
    ),
    cacheTtl: validatePositiveInt(
      parseInt(Deno.env.get('CACHE_TTL') || String(defaultCacheTtl)),
      defaultCacheTtl,
      'CACHE_TTL',
    ),
    dropHeaders: parseArray(Deno.env.get('DROP_HEADERS')),
    forwardSetCookie: Deno.env.get('FORWARD_SET_COOKIE') === 'true',
    enableManagementApi: Deno.env.get('ENABLE_MANAGEMENT_API') !== 'false',
  };

  const validateArrayConfig = (arr: string[], name: string) => {
    if (arr.some((item) => typeof item !== 'string' || item.trim() === '')) {
      console.warn(`Warning: ${name} contains invalid entries, filtering out empty values`);
      return arr.filter((item) => typeof item === 'string' && item.trim() !== '');
    }
    return arr;
  };

  const normalizeDomainList = (arr: string[]): string[] =>
    arr.map((item) => item.trim().toLowerCase().replace(/\.+$/, '')).filter(Boolean);

  config.allowedOrigins = validateArrayConfig(config.allowedOrigins, 'ALLOWED_ORIGINS');
  config.blockedIPs = validateArrayConfig(config.blockedIPs, 'BLOCKED_IPS');
  config.blockedDomains = normalizeDomainList(validateArrayConfig(config.blockedDomains, 'BLOCKED_DOMAINS'));
  const allowedDomains = validateArrayConfig(config.allowedDomains, 'ALLOWED_DOMAINS');
  config.allowedDomains = normalizeDomainList(allowedDomains);
  if (allowedDomains.length > 0 && config.allowedDomains.length === 0) {
    throw new Error('ALLOWED_DOMAINS contains no valid domain entries');
  }
  config.blockedKeywords = validateArrayConfig(config.blockedKeywords, 'BLOCKED_KEYWORDS');
  config.dropHeaders = validateArrayConfig(config.dropHeaders, 'DROP_HEADERS').map((h) => h.toLowerCase());
  config.trustedProxies = validateArrayConfig(config.trustedProxies, 'TRUSTED_PROXIES');
  config.requireHeadersExemptDomains = parseExemptDomains(
    validateArrayConfig(parseArray(Deno.env.get('REQUIRE_HEADERS_EXEMPT_DOMAINS')), 'REQUIRE_HEADERS_EXEMPT_DOMAINS'),
  );

  // 凭证模式必须搭配显式允许的 Origin 列表；通配符模式下强制关闭，避免 `*` + credentials 的非法组合
  if (config.allowCredentials && (config.allowedOrigins.length === 0 || config.allowedOrigins.includes('*'))) {
    console.warn(
      '⚠️  ALLOW_CREDENTIALS requires an explicit ALLOWED_ORIGINS list; disabling credentials mode.',
    );
    config.allowCredentials = false;
  }

  return config;
}
