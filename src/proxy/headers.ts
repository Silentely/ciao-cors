import type { Config } from '../config.ts';

const BASE_DROP_REQUEST_HEADERS = new Set<string>([
  'content-length',
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'cf-connecting-ip',
  'cf-ray',
  'cf-visitor',
  'cf-ipcountry',
  'cdn-loop',
  'k-proxy-request',
  'x-proxy-key',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-real-ip',
  'forwarded',
  'x-remove-origin',
  'x-drop-origin',
]);

const BASE_SKIP_RESPONSE_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'trailer',
  'proxy-authenticate',
  'upgrade',
]);

/**
 * 从查询串中移除指定参数，并保留其余参数的原始编码
 * 用于避免代理鉴权参数被原样转发给上游目标
 */
export function stripQueryParam(search: string, name: string): string {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (!raw) return '';

  const kept = raw.split('&').filter((pair) => {
    if (!pair) return false;
    const separator = pair.indexOf('=');
    const rawName = separator === -1 ? pair : pair.slice(0, separator);
    let decodedName = rawName;
    try {
      decodedName = decodeURIComponent(rawName.replace(/\+/g, ' '));
    } catch {
      // 解码失败时按原始名称比较
    }
    return decodedName !== name;
  });

  return kept.length > 0 ? `?${kept.join('&')}` : '';
}

/**
 * 解析代理目标：支持路径模式与 ?url= 模式，并在需要时剥离代理鉴权参数
 */
export function buildTargetPath(url: URL, stripProxyKey: boolean): string {
  const queryUrl = url.searchParams.get('url');
  if (queryUrl) {
    return queryUrl.trim();
  }
  const search = stripProxyKey ? stripQueryParam(url.search, 'proxy_key') : url.search;
  return decodeURIComponent(url.pathname.substring(1)) + search;
}

/**
 * 构建代理请求的 headers，无条件剥离代理鉴权头及敏感 hop-by-hop 头
 */
export function buildProxyHeaders(originalHeaders: Headers, config?: Config): Headers {
  const headers = new Headers();

  let extraDrop: Set<string> | null = null;

  // RFC 9110 7.6.1：Connection 中列出的字段同样是逐跳头部，必须一并剥离
  const connectionHeader = originalHeaders.get('connection');
  if (connectionHeader) {
    for (const token of connectionHeader.split(',')) {
      const name = token.trim().toLowerCase();
      if (name) {
        (extraDrop ??= new Set<string>()).add(name);
      }
    }
  }

  const shouldRemoveOrigin = config?.removeOriginHeader ||
    originalHeaders.get('x-remove-origin') === 'true' ||
    originalHeaders.get('x-drop-origin') === 'true';

  if (shouldRemoveOrigin) {
    (extraDrop ??= new Set<string>()).add('origin');
  }

  if (config?.dropHeaders && config.dropHeaders.length > 0) {
    for (const h of config.dropHeaders) {
      (extraDrop ??= new Set<string>()).add(h.toLowerCase().trim());
    }
  }

  for (const [key, value] of originalHeaders.entries()) {
    const lower = key.toLowerCase();
    if (!BASE_DROP_REQUEST_HEADERS.has(lower) && !extraDrop?.has(lower)) {
      headers.set(key, value);
    }
  }

  if (!headers.has('user-agent')) {
    headers.set(
      'user-agent',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    );
  }
  if (!headers.has('accept')) {
    headers.set(
      'accept',
      'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
    );
  }
  if (!headers.has('accept-language')) {
    headers.set('accept-language', 'en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7');
  }
  if (!headers.has('accept-encoding')) {
    headers.set('accept-encoding', 'gzip, deflate, br');
  }

  return headers;
}

/**
 * 设置单条响应的 CORS 来源头；多来源白名单模式下补充 Vary: Origin。
 */
export function applyCorsOrigin(
  headers: Headers,
  config: Pick<Config, 'allowedOrigins' | 'allowCredentials'>,
  origin?: string,
): void {
  const hasExplicitAllowlist = config.allowedOrigins.length > 0 && !config.allowedOrigins.includes('*');

  if (hasExplicitAllowlist) {
    if (!origin || !config.allowedOrigins.includes(origin)) return;

    headers.set('Access-Control-Allow-Origin', origin);
    if (config.allowCredentials) {
      headers.set('Access-Control-Allow-Credentials', 'true');
    }
    const existingVary = headers.get('Vary');
    if (!existingVary) {
      headers.set('Vary', 'Origin');
      return;
    }
    const varyValues = existingVary.toLowerCase().split(',').map((s) => s.trim());
    if (!varyValues.includes('origin')) {
      headers.set('Vary', `${existingVary}, Origin`);
    }
    return;
  }

  headers.set('Access-Control-Allow-Origin', '*');
}

export function buildCorsHeaders(
  originalHeaders: Headers,
  config: Pick<Config, 'allowedOrigins' | 'allowCredentials' | 'forwardSetCookie'>,
  origin?: string,
): Headers {
  const headers = new Headers();

  let extraSkip: Set<string> | null = null;

  if (!config.forwardSetCookie) {
    (extraSkip ??= new Set<string>()).add('set-cookie');
    extraSkip.add('set-cookie2');
  }

  const connectionHeader = originalHeaders.get('connection');
  if (connectionHeader) {
    for (const token of connectionHeader.split(',')) {
      const name = token.trim().toLowerCase();
      if (name) {
        (extraSkip ??= new Set<string>()).add(name);
      }
    }
  }

  for (const [key, value] of originalHeaders.entries()) {
    const lowerKey = key.toLowerCase();
    if (
      lowerKey.startsWith('access-control-') ||
      BASE_SKIP_RESPONSE_HEADERS.has(lowerKey) ||
      extraSkip?.has(lowerKey)
    ) {
      continue;
    }
    if (lowerKey === 'set-cookie') {
      headers.append(key, value);
    } else {
      headers.set(key, value);
    }
  }

  applyCorsOrigin(headers, config, origin);

  headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD');
  headers.set(
    'Access-Control-Allow-Headers',
    'Accept, Authorization, Cache-Control, Content-Type, DNT, If-Modified-Since, Keep-Alive, Origin, User-Agent, X-Requested-With, Token, x-access-token, X-Proxy-Key, Proxy-Authorization',
  );
  headers.set(
    'Access-Control-Expose-Headers',
    headers.get('Access-Control-Allow-Credentials') === 'true'
      ? 'Accept, Authorization, Cache-Control, Content-Type, DNT, ETag, Last-Modified, Location, Retry-After, Vary'
      : '*',
  );
  headers.set('Access-Control-Max-Age', '86400');

  return headers;
}
