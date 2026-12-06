/**
 * IPv4 / IPv6 解析、私网/保留地址校验、CIDR 匹配与客户端真实 IP 解析
 */

/**
 * 解析 IPv4 地址字符串为 32 位无符号整数
 */
export function parseIPv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^\d{1,3}$/.test(part)) return null;
    // 严格禁止前导 0 混淆（八进制绕过）
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

/**
 * 解析 IPv6 地址为 8 个 16 位数字
 */
export function parseIPv6(ip: string): number[] | null {
  let clean = ip.toLowerCase();
  const zoneIndex = clean.indexOf('%');
  if (zoneIndex !== -1) {
    clean = clean.substring(0, zoneIndex);
  }

  // 处理末尾带点分十进制的 IPv4-mapped IPv6，如 ::ffff:192.168.1.1
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1) {
    const potentialIpv4 = clean.substring(lastColon + 1);
    if (potentialIpv4.includes('.')) {
      const v4Num = parseIPv4(potentialIpv4);
      if (v4Num === null) return null;
      const part7 = (v4Num >>> 16) & 0xffff;
      const part8 = v4Num & 0xffff;
      clean = clean.substring(0, lastColon) + ':' + part7.toString(16) + ':' + part8.toString(16);
    }
  }

  const parts = clean.split('::');
  if (parts.length > 2) return null;

  const head: number[] = [];
  const tail: number[] = [];

  if (parts[0]) {
    const h = parts[0].split(':').filter(Boolean);
    for (const seg of h) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      head.push(parseInt(seg, 16));
    }
  }

  if (parts.length === 2 && parts[1]) {
    const t = parts[1].split(':').filter(Boolean);
    for (const seg of t) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      tail.push(parseInt(seg, 16));
    }
  }

  if (parts.length === 1) {
    if (head.length !== 8) return null;
    return head;
  }

  const missing = 8 - head.length - tail.length;
  if (missing < 0) return null;
  const zeros = new Array(missing).fill(0);
  return [...head, ...zeros, ...tail];
}

function isPrivateIPv4(n: number): boolean {
  const b0 = (n >>> 24) & 0xff;
  const b1 = (n >>> 16) & 0xff;
  const b2 = (n >>> 8) & 0xff;
  const b3 = n & 0xff;

  if (b0 === 0) return true; // 0.0.0.0/8
  if (b0 === 10) return true; // 10.0.0.0/8
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10
  if (b0 === 100 && b1 === 100 && b2 === 100 && b3 === 200) return true; // 阿里云元数据
  if (b0 === 127) return true; // 127.0.0.0/8
  if (b0 === 169 && b1 === 254) return true; // 169.254.0.0/16 (链路本地 / 云元数据)
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12
  if (b0 === 192 && b1 === 0 && b2 === 0) return true; // 192.0.0.0/24
  if (b0 === 192 && b1 === 0 && b2 === 2) return true; // 192.0.2.0/24
  if (b0 === 192 && b1 === 168) return true; // 192.168.0.0/16
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return true; // 198.18.0.0/15
  if (b0 === 198 && b1 === 51 && b2 === 100) return true; // 198.51.100.0/24
  if (b0 === 203 && b1 === 0 && b2 === 113) return true; // 203.0.113.0/24
  if (b0 >= 224 && b0 <= 239) return true; // 224.0.0.0/4 (组播)
  if (b0 >= 240) return true; // 240.0.0.0/4 (保留)

  return false;
}

/**
 * 完整校验 IPv4 和 IPv6 是否属于私有、保留、组播或受限地址段
 */
export function isPrivateOrReservedIP(ip: string): boolean {
  const cleanIp = ip.toLowerCase().replace(/^\[/, '').replace(/\]$/, '').trim();

  const v4Int = parseIPv4(cleanIp);
  if (v4Int !== null) {
    return isPrivateIPv4(v4Int);
  }

  const v6Parts = parseIPv6(cleanIp);
  if (v6Parts !== null) {
    // IPv4-mapped IPv6 (::ffff:0:0/96)
    if (
      v6Parts[0] === 0 && v6Parts[1] === 0 && v6Parts[2] === 0 && v6Parts[3] === 0 && v6Parts[4] === 0 &&
      v6Parts[5] === 0xffff
    ) {
      const embeddedV4 = ((v6Parts[6] << 16) | v6Parts[7]) >>> 0;
      return isPrivateIPv4(embeddedV4);
    }
    // NAT64 (64:ff9b::/96)
    if (
      v6Parts[0] === 0x0064 && v6Parts[1] === 0xff9b && v6Parts[2] === 0 && v6Parts[3] === 0 && v6Parts[4] === 0 &&
      v6Parts[5] === 0
    ) {
      const embeddedV4 = ((v6Parts[6] << 16) | v6Parts[7]) >>> 0;
      return isPrivateIPv4(embeddedV4);
    }
    // 6to4 (2002::/16)
    if (v6Parts[0] === 0x2002) {
      const embeddedV4 = ((v6Parts[1] << 16) | v6Parts[2]) >>> 0;
      return isPrivateIPv4(embeddedV4);
    }

    if (v6Parts.every((p) => p === 0)) return true; // ::/128
    if (v6Parts.slice(0, 7).every((p) => p === 0) && v6Parts[7] === 1) return true; // ::1/128
    if ((v6Parts[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((v6Parts[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (链路本地)
    if ((v6Parts[0] & 0xff00) === 0xff00) return true; // ff00::/8 (组播)
    if (v6Parts[0] === 0x2001 && v6Parts[1] === 0x0db8) return true; // 2001:db8::/32
    if (v6Parts[0] === 0x0100 && v6Parts[1] === 0 && v6Parts[2] === 0 && v6Parts[3] === 0) return true; // 100::/64

    return false;
  }

  return true;
}

function matchesIPv6Cidr(target: number[], cidr: number[], prefix: number): boolean {
  if (prefix < 0 || prefix > 128) return false;
  const fullSegments = Math.floor(prefix / 16);
  const remainingBits = prefix % 16;

  for (let i = 0; i < fullSegments; i++) {
    if (target[i] !== cidr[i]) return false;
  }
  if (remainingBits > 0) {
    const mask = (0xffff << (16 - remainingBits)) & 0xffff;
    if ((target[fullSegments] & mask) !== (cidr[fullSegments] & mask)) return false;
  }
  return true;
}

/**
 * 校验目标 IP 是否匹配单条 IP / CIDR / `*` 规则（同时支持 IPv4 与 IPv6）
 */
export function matchesIPRule(ip: string, rule: string): boolean {
  const cleanTarget = ip.toLowerCase().replace(/^\[/, '').replace(/\]$/, '').trim();
  const cleanRule = rule.toLowerCase().replace(/^\[/, '').replace(/\]$/, '').trim();
  if (!cleanTarget || !cleanRule) return false;
  if (cleanRule === '*' || cleanRule === cleanTarget) return true;

  if (cleanRule.includes('/')) {
    const slashIdx = cleanRule.indexOf('/');
    const cidrIp = cleanRule.slice(0, slashIdx).replace(/^\[/, '').replace(/\]$/, '');
    const prefixStr = cleanRule.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = parseInt(prefixStr, 10);

    const targetV4 = parseIPv4(cleanTarget);
    const cidrV4 = parseIPv4(cidrIp);
    if (targetV4 !== null && cidrV4 !== null && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
      return (targetV4 & mask) === (cidrV4 & mask);
    }

    const targetV6 = parseIPv6(cleanTarget);
    const cidrV6 = parseIPv6(cidrIp);
    if (targetV6 !== null && cidrV6 !== null) {
      return matchesIPv6Cidr(targetV6, cidrV6, prefix);
    }
    return false;
  }

  const targetV4 = parseIPv4(cleanTarget);
  const ruleV4 = parseIPv4(cleanRule);
  if (targetV4 !== null && ruleV4 !== null) {
    return targetV4 === ruleV4;
  }

  const targetV6 = parseIPv6(cleanTarget);
  const ruleV6 = parseIPv6(cleanRule);
  if (targetV6 !== null && ruleV6 !== null) {
    for (let i = 0; i < 8; i++) {
      if (targetV6[i] !== ruleV6[i]) return false;
    }
    return true;
  }

  return false;
}

/**
 * 校验给定 IP 是否与 IP / CIDR 列表匹配（同时支持 IPv4 与 IPv6）
 */
export function isTrustedIP(ip: string, trustedList: readonly string[]): boolean {
  if (trustedList.length === 0) return false;
  return trustedList.some((rule) => matchesIPRule(ip, rule));
}

/**
 * 解析客户端真实 IP，仅在直接对端属于 TRUSTED_PROXIES 时信任代理请求头。
 * 未提供 remoteAddr（Deno Deploy / 单元测试）时回退到请求头。
 */
export function resolveClientIP(
  request: Request,
  remoteAddr: { hostname: string } | undefined,
  config: { trustedProxies: readonly string[] },
): string {
  const peerIP = remoteAddr?.hostname ? remoteAddr.hostname.toLowerCase().replace(/^\[/, '').replace(/\]$/, '') : '';

  if (!peerIP) {
    return request.headers.get('cf-connecting-ip') ||
      request.headers.get('x-real-ip') ||
      request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
      '127.0.0.1';
  }

  if (config.trustedProxies.length > 0 && isTrustedIP(peerIP, config.trustedProxies)) {
    const cfIp = request.headers.get('cf-connecting-ip');
    if (cfIp) return cfIp.trim();

    const xRealIp = request.headers.get('x-real-ip');
    if (xRealIp) return xRealIp.trim();

    const xff = request.headers.get('x-forwarded-for');
    if (xff) {
      const ips = xff.split(',').map((s) => s.trim()).filter(Boolean);
      for (let i = ips.length - 1; i >= 0; i--) {
        const ip = ips[i];
        if (!isTrustedIP(ip, config.trustedProxies)) {
          return ip;
        }
      }
      return ips[0] || peerIP;
    }
  }

  return peerIP;
}
