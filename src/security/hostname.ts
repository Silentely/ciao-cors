import { parseIPv4, parseIPv6 } from './ip.ts';

const HOSTNAME_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function fixUrl(url: string): string {
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) {
    return url;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/(?!\/)/.test(url)) {
    return url.replace(':/', '://');
  }
  return 'https://' + url;
}

/**
 * 规范化用于比较的主机名：统一小写、移除末尾根点（FQDN 写法），
 * IPv6 保持方括号形式，国际化域名交由 URL 解析转为 punycode。
 * 返回 null 表示无法安全规范化，调用方必须按“不匹配”处理。
 */
export function normalizeHostname(rawHost: string): string | null {
  if (typeof rawHost !== 'string') return null;
  const host = rawHost.trim().toLowerCase();
  if (!host) return null;
  if (/[\s/\\@*?#%]/.test(host)) return null;
  if (host.startsWith('.') || host.includes('..')) return null;

  if (host.includes(':')) {
    if (!host.startsWith('[') || !host.endsWith(']')) return null;
    if (parseIPv6(host.slice(1, -1)) === null) return null;
    try {
      return new URL(`http://${host}/`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  if (host.startsWith('[') || host.endsWith(']')) return null;

  try {
    const hostname = new URL(`http://${host}/`).hostname.toLowerCase().replace(/\.+$/, '');
    return hostname || null;
  } catch {
    return null;
  }
}

/**
 * 将配置项规范化为精确匹配用的主机名。
 * 拒绝协议前缀、路径、端口、通配符、空标签等无效或容易产生歧义的规则。
 */
export function normalizeExemptDomainEntry(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return null;
  if (/[/\\?#'"@*,\s]/.test(value)) return null;

  const hostname = normalizeHostname(value);
  if (!hostname) return null;

  // ASCII 输入必须保持原样（仅大小写与尾部根点允许变化），拒绝 0x7f.1 等歧义别名
  // deno-lint-ignore no-control-regex
  if (/^[\u0000-\u007F]+$/.test(value)) {
    const expected = value.toLowerCase().replace(/\.+$/, '');
    if (hostname !== expected) return null;
  }

  if (hostname.startsWith('[')) return hostname;

  const labels = hostname.split('.');
  if (labels.length > 127) return null;
  if (labels.some((label) => !HOSTNAME_LABEL_PATTERN.test(label))) return null;
  if (labels.every((label) => /^\d+$/.test(label)) && parseIPv4(hostname) === null) return null;

  return hostname;
}

/**
 * 解析 REQUIRE_HEADERS_EXEMPT_DOMAINS：规范化、去重并丢弃非法条目。
 */
export function parseExemptDomains(entries: string[]): string[] {
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    const hostname = normalizeExemptDomainEntry(entry);
    if (!hostname) {
      console.warn(`⚠️  Ignoring invalid REQUIRE_HEADERS_EXEMPT_DOMAINS entry: ${JSON.stringify(entry)}`);
      continue;
    }
    if (!seen.has(hostname)) {
      seen.add(hostname);
      normalized.push(hostname);
    }
  }
  return normalized;
}

/**
 * 判断目标主机名是否在请求头豁免名单中（精确匹配，不隐式包含子域名）。
 */
export function isHeaderExemptDomain(hostname: string, exemptDomains: readonly string[]): boolean {
  if (exemptDomains.length === 0) return false;
  const normalized = normalizeHostname(hostname);
  if (!normalized) return false;
  return exemptDomains.includes(normalized);
}

/**
 * 从代理目标路径中解析规范化后的主机名；无法解析时返回 null（不进入豁免流程）。
 */
export function resolveTargetHostname(targetPath: string): string | null {
  try {
    const url = new URL(fixUrl(targetPath));
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    return normalizeHostname(url.hostname);
  } catch {
    return null;
  }
}
