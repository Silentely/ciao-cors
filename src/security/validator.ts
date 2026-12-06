import type { CompiledConfig, Config } from '../config.ts';
import type { DnsVerifier } from './dns.ts';
import { fixUrl, normalizeHostname } from './hostname.ts';
import { isTrustedIP } from './ip.ts';

const RESTRICTED_DOMAINS: readonly string[] = [
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
  '169.254.42.42',
  'metadata',
  'instance-data',
  'consul',
  'vault.service.consul',
];

const RESTRICTED_PORTS = new Set<number>([
  22,
  23,
  25,
  53,
  135,
  139,
  445,
  993,
  995,
  1433,
  1521,
  3306,
  3389,
  5432,
  5984,
  6379,
  9200,
  11211,
  27017,
]);

export interface ParsedTarget {
  targetUrl: URL;
  normalizedUrl: string;
  hostname: string;
}

/**
 * 纯内存 URL 语法与静态安全策略检查（不触发任何 DNS / 网络 I/O）。
 * 解析结果可沿请求管道复用，避免同一请求反复 new URL()。
 */
export function validateTargetSyntax(
  rawUrl: string,
): { valid: boolean; reason?: string; parsed?: ParsedTarget } {
  let targetUrl: URL;
  try {
    targetUrl = new URL(fixUrl(rawUrl));
  } catch {
    return { valid: false, reason: 'Invalid URL' };
  }

  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
    return { valid: false, reason: 'Unsupported URL protocol' };
  }

  if (targetUrl.username || targetUrl.password) {
    return { valid: false, reason: 'URLs with userinfo credentials are not allowed' };
  }

  // deno-lint-ignore no-control-regex
  if (/[\u0000-\u001F\u007F-\u009F]/.test(rawUrl)) {
    return { valid: false, reason: 'URL contains control characters' };
  }

  const hostname = normalizeHostname(targetUrl.hostname);
  if (!hostname) {
    return { valid: false, reason: 'Invalid target hostname' };
  }

  if (RESTRICTED_DOMAINS.some((domain) => hostname === domain || hostname.endsWith('.' + domain))) {
    return { valid: false, reason: 'Access to restricted domains is not allowed' };
  }

  if (targetUrl.port) {
    const portNum = parseInt(targetUrl.port, 10);
    if (RESTRICTED_PORTS.has(portNum)) {
      return { valid: false, reason: 'Access to restricted ports is not allowed' };
    }
  }

  return {
    valid: true,
    parsed: {
      targetUrl,
      normalizedUrl: targetUrl.toString(),
      hostname,
    },
  };
}

/**
 * 完整校验目标 URL 安全性（静态策略 + 动态 DNS 解析）
 */
export async function validateTargetUrl(
  rawUrl: string,
  dnsVerifier: DnsVerifier,
): Promise<{ valid: boolean; reason?: string; targetUrl?: URL; hostname?: string }> {
  const syntax = validateTargetSyntax(rawUrl);
  if (!syntax.valid || !syntax.parsed) {
    return { valid: false, reason: syntax.reason };
  }

  const dnsCheck = await dnsVerifier.verify(syntax.parsed.hostname);
  if (!dnsCheck.safe) {
    return { valid: false, reason: dnsCheck.reason };
  }

  return { valid: true, targetUrl: syntax.parsed.targetUrl, hostname: syntax.parsed.hostname };
}

/**
 * 检查 URL 是否命中关键字黑名单（同时检查解码后的形式，防止编码绕过）
 */
export function findBlockedKeyword(
  url: string,
  config: Config,
  compiled?: CompiledConfig,
): string | undefined {
  if (!config.enableKeywordBlock || config.blockedKeywords.length === 0) {
    return undefined;
  }
  let lowerUrl = url.toLowerCase();
  try {
    lowerUrl = decodeURIComponent(lowerUrl);
  } catch {
    // 解码失败继续使用原字符串
  }
  const lowerKeywords = compiled?.blockedKeywordsLower;
  if (lowerKeywords) {
    for (let i = 0; i < lowerKeywords.length; i++) {
      if (lowerUrl.includes(lowerKeywords[i])) {
        return config.blockedKeywords[i];
      }
    }
    return undefined;
  }
  return config.blockedKeywords.find((kw) => lowerUrl.includes(kw.toLowerCase()));
}

/**
 * 域名黑名单校验（包含子域名）
 */
export function isDomainBlocked(domain: string, config: Config): boolean {
  return config.blockedDomains.some((blocked) => domain === blocked || domain.endsWith('.' + blocked));
}

/**
 * 域名白名单校验（包含子域名）；未配置白名单时全部放行
 */
export function isDomainAllowed(domain: string, config: Config): boolean {
  if (config.allowedDomains.length === 0) {
    return true;
  }
  return config.allowedDomains.some((allowed) => domain === allowed || domain.endsWith('.' + allowed));
}

/**
 * Stage 1（纯内存、无 I/O）请求安全预检：
 * 在获取并发槽与发起 DNS 解析之前拦截 IP 黑名单、关键字、非法 URL、域名黑白名单和 Origin 白名单。
 */
export function validateRequestPreFlight(
  rawUrl: string,
  ip: string,
  config: Config,
  compiled: CompiledConfig,
  origin?: string | null,
): { valid: boolean; reason?: string; parsed?: ParsedTarget } {
  if (config.blockedIPs.length > 0 && isTrustedIP(ip, config.blockedIPs)) {
    return { valid: false, reason: 'IP blocked' };
  }

  const matchedKeyword = findBlockedKeyword(rawUrl, config, compiled);
  if (matchedKeyword) {
    return { valid: false, reason: `URL contains blocked keyword: ${matchedKeyword}` };
  }

  const syntax = validateTargetSyntax(rawUrl);
  if (!syntax.valid || !syntax.parsed) {
    return { valid: false, reason: syntax.reason };
  }

  const targetDomain = syntax.parsed.hostname;

  if (isDomainBlocked(targetDomain, config)) {
    return { valid: false, reason: 'Domain blocked' };
  }

  if (!isDomainAllowed(targetDomain, config)) {
    return { valid: false, reason: 'Domain not allowed' };
  }

  if (config.allowedOrigins.length > 0 && origin) {
    if (!compiled.hasWildcardOrigin && !compiled.allowedOriginsSet.has(origin)) {
      return { valid: false, reason: 'Origin not allowed' };
    }
  }

  return { valid: true, parsed: syntax.parsed };
}
