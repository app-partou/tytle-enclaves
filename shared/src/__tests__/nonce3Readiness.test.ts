/**
 * The nonce-3 readiness of an enclave (nonce3Readiness.ts; security review E2), over the REAL self-check
 * (attestor.ts nsmRandomSelfCheck) with only the NSM device replaced (helpers/fakeNsm.ts: its GetRandom answers random
 * bytes unless a test queues its own, and fails when told to). The clock and the boot's pause are the test's.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createFakeNsm } from './helpers/fakeNsm.js';

const { nsm } = vi.hoisted(() => ({
  nsm: { current: null as ReturnType<typeof import('./helpers/fakeNsm.js').createFakeNsm> | null, failCalls: 0 },
}));
vi.mock('@tytle-enclaves/native', () => ({
  nsmRequest: (request: Buffer) => {
    if (nsm.failCalls > 0) {
      nsm.failCalls--;
      throw new Error('NSM ioctl failed');
    }
    return nsm.current!.nsmRequest(request);
  },
}));

import {
  NONCE3_BOOT_GAP_MS, NONCE3_BOOT_TRIES, NONCE3_RECHECK_MS, NONCE3_UNAVAILABLE, createNonce3Readiness,
} from '../nonce3Readiness.js';

let now = 1_000_000;
let slept: number[] = [];
let lines: string[] = [];

function readiness() {
  return createNonce3Readiness({
    name: 'test',
    nowMs: () => now,
    sleep: async (ms) => {
      slept.push(ms);
      now += ms;
    },
    log: (l) => lines.push(l),
    warn: (l) => lines.push(l),
  });
}

/** Queue GetRandom answers, in order (each try of the check asks twice). */
const queue = (...answers: Buffer[]) => answers.forEach((a) => nsm.current!.randomNext(a));
const SHORT = () => Buffer.alloc(30, 0x33);
const ZEROS = () => Buffer.alloc(256, 0);

beforeEach(() => {
  nsm.current = createFakeNsm();
  nsm.failCalls = 0;
  now = 1_000_000;
  slept = [];
  lines = [];
});

describe('the boot check', () => {
  it('🔴 a sound NSM: ready after one try (two GetRandom asks), no pause; the log says so and names no byte', async () => {
    queue(Buffer.alloc(256, 0x11), Buffer.alloc(256, 0x22));
    const r = readiness();
    expect(await r.boot()).toEqual({ ready: true });
    expect(nsm.current!.randomAsks).toBe(2);
    expect(slept).toEqual([]);
    expect(lines).toEqual(['[enclave:test] NSM GetRandom self-check passed']);
  });

  it.each([
    ['short', () => queue(...Array.from({ length: 6 }, SHORT))],
    ['all_zero', () => queue(...Array.from({ length: 6 }, ZEROS))],
    ['repeated', () => queue(...[1, 2, 3].flatMap(() => [Buffer.alloc(256, 0x44), Buffer.alloc(256, 0x44)]))],
    ['nsm_error', () => { nsm.failCalls = 3; }],
  ] as const)('🔴 %s on every try: %s after three tries a second apart, named; the log names the reason, never a byte', async (reason, arrange) => {
    arrange();
    const r = readiness();
    expect(await r.boot()).toEqual({ ready: false, reason });
    expect(slept).toEqual([NONCE3_BOOT_GAP_MS, NONCE3_BOOT_GAP_MS]);
    expect(NONCE3_BOOT_TRIES).toBe(3);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain(`NSM GetRandom self-check FAILED (${reason}) after 3 tries`);
    expect(lines[0]).toContain(NONCE3_UNAVAILABLE);
    expect(lines[0]).not.toMatch(/3333|4444|0000/);
  });

  it('🔴 an NSM error, then a sound answer: ready on the second try', async () => {
    nsm.failCalls = 1;
    const r = readiness();
    expect(await r.boot()).toEqual({ ready: true });
    expect(slept).toEqual([NONCE3_BOOT_GAP_MS]);
    expect(lines).toEqual(['[enclave:test] NSM GetRandom self-check passed (try 2 of 3)']);
  });
});

describe('while it fails, it heals without a restart', () => {
  it('🔴 an error at boot, then a sound NSM: re-checked at most every 15 s, ready again, and never checked again once ready', async () => {
    nsm.failCalls = 3;
    const r = readiness();
    expect(await r.boot()).toEqual({ ready: false, reason: 'nsm_error' });
    const asksAfterBoot = nsm.current!.randomAsks;

    // Within the window: the state as it was, no ask of the NSM
    now += NONCE3_RECHECK_MS - 1;
    expect(r.current()).toEqual({ ready: false, reason: 'nsm_error' });
    expect(r.current()).toEqual({ ready: false, reason: 'nsm_error' });
    expect(nsm.current!.randomAsks).toBe(asksAfterBoot);

    // Past it: one re-check, which passes
    now += 1;
    expect(r.current()).toEqual({ ready: true });
    expect(nsm.current!.randomAsks).toBe(asksAfterBoot + 2);
    expect(lines.at(-1)).toBe('[enclave:test] NSM GetRandom self-check passed on a re-check: nonce 3 is served again');

    // Ready: never checked again, however often it is asked
    now += 10 * NONCE3_RECHECK_MS;
    for (let i = 0; i < 5; i++) expect(r.current()).toEqual({ ready: true });
    expect(nsm.current!.randomAsks).toBe(asksAfterBoot + 2);
  });

  it('🔴 a re-check that fails again keeps it unavailable, and the next one waits another 15 s', async () => {
    queue(...Array.from({ length: 6 }, ZEROS));
    const r = readiness();
    await r.boot();
    now += NONCE3_RECHECK_MS;
    queue(SHORT(), SHORT());
    expect(r.current()).toEqual({ ready: false, reason: 'short' });
    expect(lines.at(-1)).toContain('FAILED again (short)');
    const asks = nsm.current!.randomAsks;
    now += NONCE3_RECHECK_MS - 1;
    expect(r.current()).toEqual({ ready: false, reason: 'short' });
    expect(nsm.current!.randomAsks).toBe(asks);
  });

  it('🔴 by default the 15 s are measured on a monotonic clock (performance.now): a wall clock set back or forward moves no re-check', async () => {
    let mono = 50_000;
    vi.spyOn(performance, 'now').mockImplementation(() => mono);
    const wall = vi.spyOn(Date, 'now').mockReturnValue(1_760_000_000_000);
    nsm.failCalls = 3;
    const r = createNonce3Readiness({ name: 'test', sleep: async () => {}, log: () => {}, warn: () => {} });
    expect(await r.boot()).toEqual({ ready: false, reason: 'nsm_error' });
    const asks = nsm.current!.randomAsks;
    // The wall clock jumps a day ahead: no re-check, the monotonic clock has not moved
    wall.mockReturnValue(1_760_000_000_000 + 86_400_000);
    expect(r.current()).toEqual({ ready: false, reason: 'nsm_error' });
    expect(nsm.current!.randomAsks).toBe(asks);
    // The monotonic clock moves 15 s (the wall clock set back meanwhile): the re-check runs, and passes
    wall.mockReturnValue(1_000);
    mono += NONCE3_RECHECK_MS;
    expect(r.current()).toEqual({ ready: true });
    expect(nsm.current!.randomAsks).toBe(asks + 2);
    vi.restoreAllMocks();
  });

  it('🔒 asked before the boot ran, it runs the check then', () => {
    expect(readiness().current()).toEqual({ ready: true });
    expect(nsm.current!.randomAsks).toBe(2);
  });
});
