/**
 * One enclave answer under a frozen clock and a fixed attestation id, as the bytes the enclave writes to the parent
 * (protocol.ts writeMessage sends JSON.stringify of the answer). Two runs of the same request give the same bytes, so a
 * test can hold an answer to the bytes an earlier release wrote for it.
 *
 * The clock is the fake NSM's signed time (helpers/fakeNsm.ts), so the attestation time is the same whatever ran
 * before: the gap to the hypervisor the attestor keeps is then 0. Only Date is faked; timers run as they do.
 */
import crypto from 'node:crypto';
import { vi } from 'vitest';

/** The fake NSM's signed time (createFakeNsm's default), in epoch ms. */
export const FROZEN_NOW_MS = 1_760_000_000_000;

/** The attestation id every frozen answer carries. */
export const FROZEN_UUID = '00000000-0000-4000-8000-000000000000';

/** The answer `run` gives under the frozen clock and id, as text: the exact bytes the enclave writes. */
export async function frozenAnswerText(run: () => Promise<unknown>): Promise<string> {
  vi.useFakeTimers({ now: FROZEN_NOW_MS, toFake: ['Date'] });
  const uuid = vi.spyOn(crypto, 'randomUUID').mockReturnValue(FROZEN_UUID);
  try {
    return JSON.stringify(await run());
  } finally {
    uuid.mockRestore();
    vi.useRealTimers();
  }
}

/** The SHA-256 (hex) of a frozen answer's bytes. */
export function digestOf(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}
