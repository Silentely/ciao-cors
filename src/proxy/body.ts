import { PayloadTooLargeError } from '../errors.ts';

const METHODS_WITH_BODY = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function assertContentLengthWithinLimit(request: Request, maxBodySize: number): void {
  const contentLength = request.headers.get('content-length');
  if (!contentLength) return;
  const size = parseInt(contentLength, 10);
  if (!isNaN(size) && size > maxBodySize) {
    throw new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
  }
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
 * 流式按块读取请求体到内存，并在超过限制时立刻终止读取，使重试与保留方法的重定向都能重放请求体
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
          throw new PayloadTooLargeError(`Request body too large. Maximum size: ${maxBodySize} bytes`);
        }
        chunks.push(value);
      }
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  } finally {
    reader.releaseLock();
  }

  return concatChunks(chunks, totalBytes);
}
