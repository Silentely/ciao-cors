const SENSITIVE_QUERY_PARAMS = [
  'key',
  'token',
  'password',
  'secret',
  'auth',
  'api_key',
  'proxy_key',
  'access_token',
  'refresh_token',
  'client_secret',
];

export class Logger {
  private enableConsole: boolean;
  private webhookUrl?: string;
  private logBuffer: string[] = [];
  private bufferSize = 10;
  private maxBufferSize = 100;
  private bufferTimer: number | null = null;
  private isDestroyed = false;

  constructor(enableConsole: boolean, webhookUrl?: string) {
    this.enableConsole = enableConsole;
    this.webhookUrl = webhookUrl;

    if (this.webhookUrl) {
      this.bufferTimer = setInterval(() => {
        if (!this.isDestroyed) {
          this.flushLogBuffer();
        }
      }, 30000) as unknown as number;
      Deno.unrefTimer(this.bufferTimer);
    }
  }

  logRequest(
    request: Request,
    response: Response,
    proxyUrl?: string,
    responseTime?: number,
    clientIP?: string,
    outcome?: string,
  ): void {
    if (!this.enableConsole && !this.webhookUrl) return;

    const sanitizedUrl = this.sanitizeUrl(request.url);
    const sanitizedProxyUrl = proxyUrl ? this.sanitizeUrl(proxyUrl) : undefined;
    const sanitizedUserAgent = this.sanitizeUserAgent(request.headers.get('user-agent'));

    const logData = {
      timestamp: new Date().toISOString(),
      method: request.method,
      url: sanitizedUrl,
      proxyUrl: sanitizedProxyUrl,
      statusCode: response.status,
      responseTime,
      outcome,
      userAgent: sanitizedUserAgent,
      ip: clientIP || 'unknown',
    };

    if (this.enableConsole) {
      console.log(
        `[${logData.timestamp}] ${logData.method} ${logData.url} -> ${logData.proxyUrl} (${logData.statusCode}) ${logData.responseTime}ms ${
          outcome ?? ''
        }`,
      );
    }

    if (this.webhookUrl) {
      if (this.logBuffer.length >= this.maxBufferSize) {
        this.logBuffer.shift();
      }
      this.logBuffer.push(JSON.stringify(logData));
      if (this.logBuffer.length >= this.bufferSize) {
        this.flushLogBuffer();
      }
    }
  }

  logError(error: Error, context?: Record<string, unknown>): void {
    if (!this.enableConsole && !this.webhookUrl) return;

    const safeContext: Record<string, unknown> = { ...context };
    if (typeof safeContext.url === 'string') {
      safeContext.url = this.sanitizeUrl(safeContext.url);
    }

    const logData = {
      timestamp: new Date().toISOString(),
      level: 'ERROR',
      message: error.message,
      context: safeContext,
    };

    if (this.enableConsole) {
      console.error(`[${logData.timestamp}] ERROR: ${error.message}`, safeContext);
    }

    if (this.webhookUrl) {
      fetch(this.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(logData),
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }
  }

  private flushLogBuffer(): void {
    if (this.webhookUrl && this.logBuffer.length > 0) {
      const logs = [...this.logBuffer];
      this.logBuffer = [];

      fetch(this.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ logs }),
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }
  }

  cleanup(): void {
    this.isDestroyed = true;
    if (this.bufferTimer !== null) {
      clearInterval(this.bufferTimer);
      this.bufferTimer = null;
    }
    this.flushLogBuffer();
  }

  private sanitizeUrl(url: string): string {
    try {
      const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url);
      const base = hasScheme ? url : `http://example.com${url.startsWith('/') ? '' : '/'}${url}`;
      const urlObj = new URL(base);
      for (const param of SENSITIVE_QUERY_PARAMS) {
        if (urlObj.searchParams.has(param)) {
          urlObj.searchParams.set(param, '***');
        }
      }
      const nestedUrl = urlObj.searchParams.get('url');
      if (nestedUrl) {
        urlObj.searchParams.set('url', this.sanitizeUrl(nestedUrl));
      }
      return hasScheme ? urlObj.toString() : urlObj.pathname + urlObj.search;
    } catch {
      return url;
    }
  }

  private sanitizeUserAgent(userAgent: string | null): string | null {
    if (!userAgent) return null;
    return userAgent.replace(/\b[\w-]{32,}\b/g, '***');
  }
}
