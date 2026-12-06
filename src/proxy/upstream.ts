import type { CompiledConfig, Config } from '../config.ts';
import {
  RedirectBlockedError,
  TooManyRedirectsError,
  UpstreamConnectionError,
  UpstreamTimeoutError,
} from '../errors.ts';
import type { DnsVerifier } from '../security/dns.ts';
import { isHeaderExemptDomain, normalizeHostname } from '../security/hostname.ts';
import { findBlockedKeyword, isDomainAllowed, isDomainBlocked, validateTargetUrl } from '../security/validator.ts';
import { buildProxyHeaders } from './headers.ts';

export type FetcherFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'PUT', 'DELETE', 'OPTIONS']);

export function isIdempotentRequest(request: Request): boolean {
  return IDEMPOTENT_METHODS.has(request.method) || request.headers.has('idempotency-key');
}

/**
 * 执行代理请求（带重试与严格重定向校验）
 */
export async function performProxy(
  request: Request,
  targetUrl: string,
  config: Config,
  body: BodyInit | undefined,
  dnsVerifier: DnsVerifier,
  headerCheckBypassed = false,
  fetcher?: FetcherFn,
  compiled?: CompiledConfig,
): Promise<Response> {
  const fetchFn: FetcherFn = fetcher ?? ((input, init) => globalThis.fetch(input, init));
  const originalHeaders = buildProxyHeaders(request.headers, config);

  const maxRetries = 2;
  const retryDelay = [100, 300];
  const maxRedirects = 5;
  const isIdempotent = isIdempotentRequest(request);

  const shouldRetry = (error: unknown, attempt: number): boolean => {
    if (attempt >= maxRetries || !isIdempotent) return false;
    if (error instanceof Error) {
      const message = error.message.toLowerCase();
      return message.includes('network') ||
        message.includes('connection') ||
        message.includes('econnrefused') ||
        message.includes('timeout') ||
        message.includes('fetch');
    }
    return false;
  };

  const shouldRetryStatus = (status: number, attempt: number): boolean => {
    if (attempt >= maxRetries || !isIdempotent) return false;
    return status === 502 || status === 503 || status === 504 || status === 429;
  };

  const validateRedirectTarget = async (location: string, baseUrl: string): Promise<string> => {
    let resolved: URL;
    try {
      resolved = new URL(location, baseUrl);
    } catch {
      throw new RedirectBlockedError('Redirect blocked: Invalid Location');
    }

    const resolvedStr = resolved.toString();
    if (resolvedStr.length > config.maxUrlLength) {
      throw new RedirectBlockedError('Redirect blocked: URL too long');
    }

    const matchedKeyword = findBlockedKeyword(resolvedStr, config, compiled);
    if (matchedKeyword) {
      throw new RedirectBlockedError(`Redirect blocked: contains blocked keyword: ${matchedKeyword}`);
    }

    const check = await validateTargetUrl(resolvedStr, dnsVerifier);
    if (!check.valid || !check.targetUrl) {
      throw new RedirectBlockedError(`Redirect blocked: ${check.reason}`);
    }

    const domain = check.hostname ?? normalizeHostname(check.targetUrl.hostname);
    if (!domain) {
      throw new RedirectBlockedError('Redirect blocked: Invalid target hostname');
    }
    if (isDomainBlocked(domain, config) || !isDomainAllowed(domain, config)) {
      throw new RedirectBlockedError('Redirect target domain is not allowed');
    }

    if (headerCheckBypassed && !isHeaderExemptDomain(domain, config.requireHeadersExemptDomains)) {
      throw new RedirectBlockedError('Redirect blocked: target domain is not exempt from required request headers');
    }

    return check.targetUrl.toString();
  };

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const headers = new Headers(originalHeaders);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), config.timeout);

    try {
      let currentUrl = targetUrl;
      let method = request.method;
      let currentBody: BodyInit | undefined = body;
      let redirectCount = 0;

      while (true) {
        const response = await fetchFn(currentUrl, {
          method,
          headers,
          body: currentBody,
          signal: controller.signal,
          redirect: 'manual',
          cache: request.headers.get('cache-control')?.includes('no-cache') ? 'no-cache' : 'default',
        });

        const location = response.headers.get('location');
        if (REDIRECT_STATUS.has(response.status) && location) {
          if (redirectCount >= maxRedirects) {
            await response.body?.cancel();
            throw new TooManyRedirectsError();
          }

          redirectCount++;
          await response.body?.cancel();

          const nextUrl = await validateRedirectTarget(location, currentUrl);

          const prevOrigin = new URL(currentUrl).origin;
          const nextOrigin = new URL(nextUrl).origin;
          if (prevOrigin !== nextOrigin) {
            headers.delete('authorization');
            headers.delete('cookie');
            headers.delete('proxy-authorization');
          }

          if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
            method = 'GET';
            currentBody = undefined;
            headers.delete('content-type');
            headers.delete('content-encoding');
          }

          currentUrl = nextUrl;
          continue;
        }

        if (attempt < maxRetries && shouldRetryStatus(response.status, attempt)) {
          console.warn(`Attempt ${attempt + 1} failed with status ${response.status}, retrying...`);
          await response.body?.cancel();
          clearTimeout(timeoutId);
          await new Promise((resolve) => setTimeout(resolve, retryDelay[attempt]));
          break;
        }

        clearTimeout(timeoutId);
        return response;
      }
    } catch (error) {
      clearTimeout(timeoutId);

      if (error instanceof Error && error.name === 'AbortError') {
        if (attempt < maxRetries && isIdempotent) {
          console.warn(`Attempt ${attempt + 1} timed out, retrying...`);
          await new Promise((resolve) => setTimeout(resolve, retryDelay[attempt]));
          continue;
        }
        throw new UpstreamTimeoutError();
      }

      if (shouldRetry(error, attempt)) {
        console.warn(
          `Attempt ${attempt + 1} failed: ${error instanceof Error ? error.message : 'Unknown error'}, retrying...`,
        );
        await new Promise((resolve) => setTimeout(resolve, retryDelay[attempt]));
        continue;
      }

      throw error;
    }
  }

  throw new UpstreamConnectionError('Proxy request failed after retries', 'Proxy error');
}
