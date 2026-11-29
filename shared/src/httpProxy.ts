/**
 * TLS-over-vsock HTTP proxy.
 *
 * Makes HTTPS requests by tunneling TLS through vsock-proxy:
 * 1. Connect to host's vsock-proxy via AF_VSOCK (CID 3 = host)
 * 2. Wrap the vsock connection in a TLS socket (servername for SNI + cert verification)
 * 3. Send raw HTTP request over TLS
 * 4. Parse HTTP response
 *
 * The host's vsock-proxy is a blind TCP tunnel — it sees only encrypted TLS traffic.
 * TLS is negotiated end-to-end between the enclave and the remote server.
 * The CA bundle is baked into the Docker image (contributing to PCR0).
 */

import * as tls from 'node:tls';
import { Duplex } from 'node:stream';
import { VsockStream } from '@tytle-enclaves/native';
import { VsockDuplex } from './vsockStream.js';
import { ResponseCollector, type HttpResponse } from './httpParse.js';
import { DEFAULT_FETCH_TIMEOUT_MS } from './requestBudget.js';

export type { HttpResponse } from './httpParse.js';

/** CID 3 = host parent from inside the enclave */
const HOST_CID = 3;

/**
 * The socket read/write timeout for a fetch budget: whole seconds, at least 1 (0 means "never" to the kernel). A
 * backstop: each read and write waits only a slice (vsockWait.ts), and the fetch's own timer below ends the fetch.
 */
function socketTimeoutSecs(timeoutMs: number): number {
  return Math.max(1, Math.ceil(timeoutMs / 1000));
}

/**
 * Per-hostname TLS session cache for session resumption.
 * Avoids a full TLS handshake on subsequent requests to the same host.
 * Bounded naturally: each enclave has 1-2 fixed hosts.
 * Node.js TLS falls back to a full handshake if a cached ticket is rejected.
 */
const tlsSessionCache = new Map<string, Buffer>();

/** The request headers the enclave writes itself, in lower case. */
const ENCLAVE_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding']);

/**
 * The request as it goes on the wire: Host first (RFC 9110 §7.2), the caller's headers, `Connection: close`, and the
 * body's Content-Length. A caller header the enclave writes itself is dropped, whatever its case or the spaces around
 * it: the enclave's own was set after a spread of the caller's, and object keys are case-sensitive, so a caller `host`
 * or `content-length` went out beside it (enclave review 2026-10-09, E1 F-5). CR and LF are stripped from every name
 * and value (no header injection), and spaces from around a name (a line that starts with a space continues the line
 * before it).
 */
function requestText(method: string, path: string, hostname: string, headers: Record<string, string>, body?: string): string {
  let text = `${method} ${path} HTTP/1.1\r\nHost: ${hostname.replace(/[\r\n]/g, '')}\r\n`;
  for (const [key, value] of Object.entries(headers)) {
    const name = key.replace(/[\r\n]/g, '').trim();
    if (ENCLAVE_HEADERS.has(name.toLowerCase())) continue;
    text += `${name}: ${value.replace(/[\r\n]/g, '')}\r\n`;
  }
  text += 'Connection: close\r\n';
  if (body) {
    text += `Content-Length: ${Buffer.byteLength(body, 'utf-8')}\r\n`;
  }
  return `${text}\r\n${body ?? ''}`;
}

/**
 * Make an HTTPS request through a vsock-proxy tunnel.
 *
 * @param vsockPort - The vsock-proxy port on the host (e.g., 8443 for ec.europa.eu)
 * @param hostname - The remote hostname for TLS SNI + cert verification
 * @param method - HTTP method
 * @param path - Request path (e.g., /taxation_customs/vies/services/checkVatService)
 * @param headers - HTTP headers
 * @param body - Optional request body
 * @param timeoutMs - Timeout in ms (default DEFAULT_FETCH_TIMEOUT_MS, 25 s)
 */
export async function proxyFetch(
  vsockPort: number,
  hostname: string,
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string,
  timeoutMs: number = DEFAULT_FETCH_TIMEOUT_MS,
): Promise<HttpResponse> {
  return new Promise<HttpResponse>((resolve, reject) => {
    let duplex: VsockDuplex | null = null;

    const timer = setTimeout(() => {
      // Destroy the underlying socket to prevent FD leak on timeout
      duplex?.destroy();
      // The host only: the path can hold the number asked, and this message is logged and answered (security review E4)
      reject(new Error(`proxyFetch timeout after ${timeoutMs}ms to ${hostname}`));
    }, timeoutMs);

    try {
      // Step 1: Connect to host's vsock-proxy. Each read and write waits a slice at a time (VsockDuplex), so this
      // fetch's timer fires on time: a proxy that accepts and goes silent ends the fetch at its timeout.
      const vsockRaw = VsockStream.connect(HOST_CID, vsockPort, socketTimeoutSecs(timeoutMs));
      duplex = new VsockDuplex(vsockRaw);

      // Step 2: TLS handshake over vsock tunnel (with session resumption)
      const tlsSocket = tls.connect(
        {
          socket: duplex as Duplex,
          servername: hostname,
          rejectUnauthorized: true,
          session: tlsSessionCache.get(hostname),
        },
        () => {
          // TLS handshake complete - send HTTP request
          tlsSocket.write(requestText(method, path, hostname, headers, body));
        },
      );

      // Cache TLS session ticket for resumption on next connection
      tlsSocket.on('session', (session: Buffer) => {
        tlsSessionCache.set(hostname, session);
      });

      // Step 3: Collect the response (bytes, at most MAX_RESPONSE_BYTES) and read it under httpParse.ts's rules: when
      // the connection ends, or as soon as the reply is complete by its own framing (the server may keep it open)
      const collector = new ResponseCollector(hostname);
      tlsSocket.on('data', (chunk: Buffer) => {
        try {
          collector.push(chunk);
          if (collector.complete()) {
            clearTimeout(timer);
            tlsSocket.destroy();
            duplex?.destroy();
            resolve(collector.finish());
          }
        } catch (err) {
          clearTimeout(timer);
          tlsSocket.destroy();
          duplex?.destroy();
          reject(err);
        }
      });

      tlsSocket.on('end', () => {
        clearTimeout(timer);
        try {
          resolve(collector.finish());
        } catch (err) {
          reject(err);
        }
      });

      tlsSocket.on('error', (err: Error) => {
        clearTimeout(timer);
        duplex?.destroy();
        reject(new Error(`TLS error to ${hostname}: ${err.message}`));
      });
    } catch (err) {
      clearTimeout(timer);
      duplex?.destroy();
      reject(err);
    }
  });
}

/**
 * Make a plain HTTP request through a vsock-proxy tunnel (no TLS).
 *
 * Same as proxyFetch but skips the TLS handshake - writes raw HTTP directly
 * to the VsockDuplex stream. Use for HTTP-only hosts (e.g., www.sicae.pt).
 *
 * TRUST MODEL: Without TLS, the host vsock-proxy sees plaintext traffic and
 * could modify responses before the enclave processes them. The attestation
 * still proves which code ran (PCR0) and which host was contacted, but
 * CANNOT prove the response was not tampered by the host operating system.
 * Only appropriate for public, non-sensitive data where integrity can be
 * cross-verified through other sources.
 */
export async function proxyFetchPlain(
  vsockPort: number,
  hostname: string,
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string,
  timeoutMs: number = DEFAULT_FETCH_TIMEOUT_MS,
): Promise<HttpResponse> {
  return new Promise<HttpResponse>((resolve, reject) => {
    let duplex: VsockDuplex | null = null;

    const timer = setTimeout(() => {
      // Destroy the underlying socket to prevent FD leak on timeout
      duplex?.destroy();
      // The host only: the path can hold the number asked, and this message is logged and answered (security review E4)
      reject(new Error(`proxyFetchPlain timeout after ${timeoutMs}ms to ${hostname}`));
    }, timeoutMs);

    try {
      // Connect to host's vsock-proxy (no TLS — write raw HTTP); reads and writes wait a slice at a time
      const vsockRaw = VsockStream.connect(HOST_CID, vsockPort, socketTimeoutSecs(timeoutMs));
      duplex = new VsockDuplex(vsockRaw);

      // Build and send HTTP request directly over the vsock tunnel
      duplex.write(requestText(method, path, hostname, headers, body));

      // Collect the response (bytes, at most MAX_RESPONSE_BYTES) and read it under httpParse.ts's rules: when the
      // connection ends, or as soon as the reply is complete by its own framing (the server may keep it open)
      const collector = new ResponseCollector(hostname);
      const plain = duplex;
      plain.on('data', (chunk: Buffer) => {
        try {
          collector.push(chunk);
          if (collector.complete()) {
            clearTimeout(timer);
            plain.destroy();
            resolve(collector.finish());
          }
        } catch (err) {
          clearTimeout(timer);
          plain.destroy();
          reject(err);
        }
      });

      plain.on('end', () => {
        clearTimeout(timer);
        try {
          resolve(collector.finish());
        } catch (err) {
          reject(err);
        }
      });

      plain.on('error', (err: Error) => {
        clearTimeout(timer);
        plain.destroy();
        reject(new Error(`Plain HTTP error to ${hostname}: ${err.message}`));
      });
    } catch (err) {
      clearTimeout(timer);
      duplex?.destroy();
      reject(err);
    }
  });
}
