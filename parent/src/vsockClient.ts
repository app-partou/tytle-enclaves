/**
 * vsock Client - connects to Nitro Enclaves via AF_VSOCK using the native addon.
 *
 * Uses vsockConnectAsync() for non-blocking connect with kernel-level
 * timeouts, and the shared protocol module for length-prefixed message framing. The framing's reads and writes wait
 * in slices (shared vsockWait.ts): while one enclave takes its time, this server goes on serving every other request
 * and /health (enclave review 2026-10-09, D7: a blocking read froze the whole parent for an enclave's answer).
 *
 * Build note: The parent server runs on EC2 (Amazon Linux 2023, glibc).
 * The native addon must be compiled with a glibc-based Rust toolchain,
 * NOT the musl toolchain used for enclave Docker images. See parent/Dockerfile.
 */

import { vsockConnectAsync } from '@tytle-enclaves/native';
import { readMessage, writeMessage } from '@tytle-enclaves/shared';
import type { EnclaveRequest, EnclaveResponse } from './types.js';

/**
 * How long the parent waits for an enclave's answer (enclave audit F6; D-P1-11 "A", LJ 2026-10-08): longer than the
 * enclave's own budget for a request (30 s from accept, plus 2 s to hand over an answer on its way; shared
 * requestBudget.ts), shorter than data-bridge's 45 s for a whole call. It was 30 s while the enclave allowed a handler
 * 60 s, so the parent gave up on answers the enclave went on to produce.
 */
export const ENCLAVE_ANSWER_BUDGET_MS = 35_000;

/**
 * Send a request to an enclave via vsock and return the response.
 *
 * @param cid - Enclave CID (e.g., 16 for VIES)
 * @param port - Enclave vsock port (e.g., 5000)
 * @param request - Request to forward
 * @param timeoutMs - Timeout in ms (default ENCLAVE_ANSWER_BUDGET_MS, 35 s)
 */
export async function sendToEnclave(
  cid: number,
  port: number,
  request: EnclaveRequest,
  timeoutMs: number = ENCLAVE_ANSWER_BUDGET_MS,
): Promise<EnclaveResponse> {
  // The deadline bounds the whole exchange, the request's write and the answer's read: a peer that sends one byte
  // at a time, or drains our bytes one at a time, cannot hold the connection past it.
  const deadlineMs = Date.now() + timeoutMs;
  const timeoutSecs = Math.max(1, Math.ceil(timeoutMs / 1000));
  const conn = await vsockConnectAsync(cid, port, timeoutSecs);

  try {
    return await withTimeout(
      async () => {
        await writeMessage(conn, request, { deadlineMs });
        return readMessage<EnclaveResponse>(conn, { deadlineMs });
      },
      timeoutMs,
      `Enclave request timed out after ${timeoutMs}ms (CID ${cid}, port ${port})`,
    );
  } finally {
    try { conn.close(); } catch { /* ignore */ }
  }
}

/** What a ping found: whether the enclave answered, and how far its clock is from this host's. */
export interface PingResult {
  responsive: boolean;
  /**
   * The enclave's clock (the pong's `timestamp`) minus this host's at the middle of the round trip, in ms;
   * null when it did not answer or its pong carries no clock. This host keeps NTP time; an enclave has no NTP
   * and drifts (audit §5.1 F1). Diagnostic: the attestation time follows the hypervisor (attestor.ts).
   */
  clockDriftMs: number | null;
  /**
   * Whether the enclave can sign nonce version 3, as its pong says when asked (its self-check of the NSM's GetRandom;
   * shared nonce3Readiness.ts): 'ready', 'unavailable' (it refuses nonce-3 requests, NONCE3_UNAVAILABLE, and serves
   * nonce 1 and 2), or 'unknown' - no answer, or a pong that names no state (an image from before the check).
   */
  nonce3: 'ready' | 'unavailable' | 'unknown';
  /** Why nonce 3 is unavailable, as the enclave names it (never a byte of the NSM's). */
  nonce3Reason?: string;
}

/**
 * Send a lightweight ping to an enclave and wait for pong.
 * Used by the health check to verify vsock connectivity beyond nitro-cli state, and to read the enclave's clock.
 */
export async function pingEnclave(
  cid: number,
  port: number,
  timeoutMs: number = 2_000,
): Promise<PingResult> {
  try {
    const deadlineMs = Date.now() + timeoutMs;
    const timeoutSecs = Math.max(1, Math.ceil(timeoutMs / 1000));
    const conn = await vsockConnectAsync(cid, port, timeoutSecs);
    try {
      return await withTimeout(
        async (): Promise<PingResult> => {
          const sentAtMs = Date.now();
          // The ping asks for the nonce-3 state: an enclave of an older release reads only `type`, and answers its plain
          // pong; one of this release answers it in two more fields, and may first run its synchronous re-check (a slow
          // NSM can delay the pong, as it delays any attestation). The pong never changes for a ping that does not ask
          // (an older parent's).
          await writeMessage(conn, { type: 'ping', nonce3Readiness: true }, { deadlineMs });
          const resp = await readMessage<{ type?: unknown; timestamp?: unknown; nonce3?: unknown; nonce3Reason?: unknown }>(conn, { deadlineMs });
          const receivedAtMs = Date.now();
          if (resp.type !== 'pong') return { responsive: false, clockDriftMs: null, nonce3: 'unknown' };
          const clock = resp.timestamp;
          const nonce3 = resp.nonce3 === 'ready' || resp.nonce3 === 'unavailable' ? resp.nonce3 : 'unknown';
          return {
            responsive: true,
            clockDriftMs: typeof clock === 'number' && Number.isFinite(clock) ? Math.round(clock - (sentAtMs + receivedAtMs) / 2) : null,
            nonce3,
            ...(nonce3 === 'unavailable' && typeof resp.nonce3Reason === 'string' ? { nonce3Reason: resp.nonce3Reason } : {}),
          };
        },
        timeoutMs,
        'ping timeout',
      );
    } finally {
      try { conn.close(); } catch { /* ignore */ }
    }
  } catch {
    return { responsive: false, clockDriftMs: null, nonce3: 'unknown' };
  }
}

async function withTimeout<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    fn().then(
      (result) => { clearTimeout(timer); resolve(result); },
      (err) => { clearTimeout(timer); reject(err); },
    );
  });
}
