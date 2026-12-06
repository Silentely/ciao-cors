/**
 * 类型化代理错误体系，统一映射 HTTP 状态码与可对外暴露的安全提示。
 */
export class ProxyError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly publicMessage: string;
  readonly retryable: boolean;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    options?: { publicMessage?: string; retryable?: boolean },
  ) {
    super(message);
    this.name = 'ProxyError';
    this.statusCode = statusCode;
    this.code = code;
    this.publicMessage = options?.publicMessage ?? message;
    this.retryable = options?.retryable ?? false;
  }
}

export class PayloadTooLargeError extends ProxyError {
  constructor(message = 'Request body too large') {
    super(413, 'PAYLOAD_TOO_LARGE', message);
    this.name = 'PayloadTooLargeError';
  }
}

export class RedirectBlockedError extends ProxyError {
  constructor(message: string) {
    super(403, 'REDIRECT_BLOCKED', message);
    this.name = 'RedirectBlockedError';
  }
}

export class TooManyRedirectsError extends ProxyError {
  constructor(message = 'Too many redirects') {
    super(502, 'TOO_MANY_REDIRECTS', message);
    this.name = 'TooManyRedirectsError';
  }
}

export class UpstreamTimeoutError extends ProxyError {
  constructor(message = 'Request timeout after retries') {
    super(504, 'UPSTREAM_TIMEOUT', message, { publicMessage: 'Request timeout', retryable: true });
    this.name = 'UpstreamTimeoutError';
  }
}

export class UpstreamConnectionError extends ProxyError {
  constructor(message = 'Upstream connection failed', publicMessage = 'Upstream connection failed') {
    super(502, 'UPSTREAM_CONNECTION_ERROR', message, { publicMessage, retryable: true });
    this.name = 'UpstreamConnectionError';
  }
}
