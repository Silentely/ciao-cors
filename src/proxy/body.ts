import { PayloadTooLargeError } from '../errors.ts';

const METHODS_WITH_BODY = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const STREAM_SPILLOVER_THRESHOLD = 64 * 1024; // 64 KiB

function assertContentLengthWithinLimit(request: Request, maxBodySize: number): number | null {
  const contentLength = request.headers.get('content-length');
  if (!contentLength) return null;
  const size = parseInt(contentLength, 10);
  if (!isNaN(size) && size > maxBodySize) {
    throw new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
  }
  return isNaN(size) ? null : size;
}

function concatChunks(chunks: Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 1) return chunks[0];
  const result = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

/**
 * 流式按块读取请求体到内存，并在超过限制时立刻终止读取（用于可重试的幂等请求或单测调用）
 */
export async function processRequestBody(request: Request, maxBodySize: number): Promise<Uint8Array | undefined> {
  if (!METHODS_WITH_BODY.has(request.method)) {
    return undefined;
  }

  assertContentLengthWithinLimit(request, maxBodySize);

  if (!request.body) {
    return undefined;
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBodySize) {
          await reader.cancel();
          throw new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
        }
        chunks.push(value);
      }
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  }

  return concatChunks(chunks, totalBytes);
}

export interface PreparedRequestBody {
  body: BodyInit | undefined;
  getOverflowError: () => PayloadTooLargeError | null;
  cancel: () => Promise<void>;
}

/**
 * 自适应请求体准备：
 * - 可重试请求（幂等或带 Idempotency-Key）：完整缓冲为 Uint8Array 以支持重试；
 * - 不可重试请求：小请求（≤64KiB）缓冲为 Uint8Array（零额外开销且兼容 307/308）；
 *   大请求（>64KiB）自动切为有界流式透传，峰值内存封顶在 64KiB + chunkSize，超限立即返回 413。
 */
export async function prepareRequestBody(
  request: Request,
  maxBodySize: number,
  allowStreaming: boolean,
  spilloverThreshold = STREAM_SPILLOVER_THRESHOLD,
): Promise<PreparedRequestBody> {
  let overflowError: PayloadTooLargeError | null = null;
  const noopCancel = () => Promise.resolve();
  if (!METHODS_WITH_BODY.has(request.method)) {
    return { body: undefined, getOverflowError: () => overflowError, cancel: noopCancel };
  }

  const declaredSize = assertContentLengthWithinLimit(request, maxBodySize);
  if (!request.body) {
    return { body: undefined, getOverflowError: () => overflowError, cancel: noopCancel };
  }

  if (!allowStreaming) {
    const buffered = await processRequestBody(request, maxBodySize);
    return { body: buffered as BodyInit | undefined, getOverflowError: () => overflowError, cancel: noopCancel };
  }

  const reader = request.body.getReader();
  const initialChunks: Uint8Array[] = [];
  let totalBytes = 0;
  let streamSettled = false;

  const cancelReader = async () => {
    if (streamSettled) return;
    streamSettled = true;
    await reader.cancel().catch(() => {});
  };

  const createSpilloverStream = (prefetched: Uint8Array[]): ReadableStream<Uint8Array> => {
    let idx = 0;
    return new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (idx < prefetched.length) {
          controller.enqueue(prefetched[idx++]);
          if (idx === prefetched.length) prefetched.length = 0;
          return;
        }
        try {
          const { done, value } = await reader.read();
          if (done) {
            streamSettled = true;
            controller.close();
            return;
          }
          if (value) {
            totalBytes += value.byteLength;
            if (totalBytes > maxBodySize) {
              overflowError = new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
              streamSettled = true;
              await reader.cancel(overflowError).catch(() => {});
              controller.error(overflowError);
              return;
            }
            controller.enqueue(value);
          }
        } catch (err) {
          streamSettled = true;
          await reader.cancel(err).catch(() => {});
          controller.error(err);
        }
      },
      cancel(reason) {
        streamSettled = true;
        return reader.cancel(reason);
      },
    });
  };

  // 若显式声明的 Content-Length 已超过阈值，直接以流式透传，无需先攒 64KiB
  if (declaredSize !== null && declaredSize > spilloverThreshold) {
    return { body: createSpilloverStream([]), getOverflowError: () => overflowError, cancel: cancelReader };
  }

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        streamSettled = true;
        return {
          body: concatChunks(initialChunks, totalBytes) as BodyInit,
          getOverflowError: () => overflowError,
          cancel: noopCancel,
        };
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBodySize) {
          streamSettled = true;
          await reader.cancel();
          throw new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
        }
        initialChunks.push(value);
        if (totalBytes > spilloverThreshold) {
          return {
            body: createSpilloverStream(initialChunks),
            getOverflowError: () => overflowError,
            cancel: cancelReader,
          };
        }
      }
    }
  } catch (e) {
    streamSettled = true;
    await reader.cancel().catch(() => {});
    throw e;
  }
}
