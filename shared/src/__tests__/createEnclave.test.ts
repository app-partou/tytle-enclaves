/**
 * The enclave's accept loop (startEnclave) with only the vsock listener and the NSM replaced: each accepted
 * connection is a scripted stream, the NSM is the fake device (helpers/fakeNsm.ts: its GetRandom answers random bytes
 * unless a test queues its own), and the boot self-check, the dispatch, the framing and the handler call run for real.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createFakeNsm } from './helpers/fakeNsm.js';
import type { EnclaveRequest, EnclaveResponse } from '../types.js';

/** An accepted connection that hands out `bytes` `perRead` at a time; resolves `done` when the enclave closes it. */
class ScriptedConnection {
  readonly written: Buffer[] = [];
  /** When the native accept returned it: now, by the clock the test set */
  readonly openedAtMs = Date.now();
  reads = 0;
  readonly done: Promise<void>;
  private offset = 0;
  private resolveDone!: () => void;
  constructor(
    private readonly bytes: Buffer,
    private readonly perRead: number,
    private readonly onRead: () => void = () => {},
  ) {
    this.done = new Promise((r) => { this.resolveDone = r; });
  }
  readWithin(size: number, _timeoutMs: number): Buffer | null {
    this.reads++;
    this.onRead();
    const n = Math.min(size, this.perRead, this.bytes.length - this.offset);
    const out = this.bytes.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
  writeWithin(data: Buffer, _timeoutMs: number): number {
    this.written.push(Buffer.from(data));
    return data.length;
  }
  close(): void {
    this.resolveDone();
  }
  /** The one framed message the enclave wrote back. */
  reply(): unknown {
    const all = Buffer.concat(this.written);
    const length = all.readUInt32BE(0);
    return JSON.parse(all.subarray(4, 4 + length).toString('utf-8'));
  }
}

const { pending, nsm } = vi.hoisted(() => ({
  pending: [] as Array<ScriptedConnection | (() => Promise<ScriptedConnection>)>,
  nsm: { current: null as ReturnType<typeof import('./helpers/fakeNsm.js').createFakeNsm> | null, failCalls: 0 },
}));
vi.mock('@tytle-enclaves/native', () => ({
  // The NSM device: the boot self-check asks its GetRandom (twice a try); `failCalls` asks fail as an ioctl error
  nsmRequest: (request: Buffer) => {
    if (nsm.failCalls > 0) {
      nsm.failCalls--;
      throw new Error('NSM ioctl failed');
    }
    return nsm.current!.nsmRequest(request);
  },
  VsockListener: {
    bind: () => ({
      // Hands out the scripted connections (a function: one that arrives when it resolves), then waits forever (the
      // loop stays parked).
      acceptAsync: () => {
        const next = pending.shift();
        if (next === undefined) return new Promise(() => {});
        return typeof next === 'function' ? next() : Promise.resolve(next);
      },
    }),
  },
}));

import { startEnclave } from '../createEnclave.js';

function frame(message: unknown): Buffer {
  const payload = Buffer.from(JSON.stringify(message), 'utf-8');
  const header = Buffer.alloc(4);
  header.writeUInt32BE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

const REQUEST: EnclaveRequest = { id: 'req-1', url: 'https://ec.europa.eu/x', method: 'POST', headers: {}, body: '{}' };

beforeEach(() => {
  pending.length = 0;
  nsm.current = createFakeNsm();
  nsm.failCalls = 0;
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

/** Every line the enclave wrote to its console. */
const consoleLines = (): string[] => [
  ...vi.mocked(console.log).mock.calls,
  ...vi.mocked(console.error).mock.calls,
].map((args) => args.map(String).join(' '));

afterEach(() => {
  vi.restoreAllMocks();
});

describe('startEnclave', () => {
  it('answers a ping with a pong without calling the handler (lock)', async () => {
    const conn = new ScriptedConnection(frame({ type: 'ping' }), 65536);
    pending.push(conn);
    const handler = vi.fn();
    startEnclave({ name: 'test-ping', hosts: [], customHandler: handler });
    await conn.done;
    expect(conn.reply()).toMatchObject({ type: 'pong' });
    expect(handler).not.toHaveBeenCalled();
  });

  it('the pong carries the enclave\'s own clock, which the parent compares with its own (lock)', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(1_760_000_123_456);
    const conn = new ScriptedConnection(frame({ type: 'ping' }), 65536);
    pending.push(conn);
    startEnclave({ name: 'test-pong-clock', hosts: [], customHandler: vi.fn() });
    await conn.done;
    expect(conn.reply()).toEqual({ type: 'pong', timestamp: 1_760_000_123_456 });
  });

  it('hands a request to the handler and writes its answer back (lock)', async () => {
    const conn = new ScriptedConnection(frame(REQUEST), 65536);
    pending.push(conn);
    const answer: EnclaveResponse = { success: true, status: 200, headers: {}, rawBody: 'ok' };
    const handler = vi.fn(async (_request: EnclaveRequest, _budget?: unknown) => answer);
    startEnclave({ name: 'test-request', hosts: [], customHandler: handler });
    await conn.done;
    expect(handler.mock.calls[0]?.[0]).toEqual(REQUEST);
    expect(conn.reply()).toEqual(answer);
  });

  it('🔴 the handler gets the request\'s budget: 30 s from the accept (D-P1-11)', async () => {
    let now = 5_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    const conn = new ScriptedConnection(frame(REQUEST), 65536, () => { now += 1_000; });
    pending.push(conn);
    const handler = vi.fn(async (_request: EnclaveRequest, _budget?: unknown): Promise<EnclaveResponse> => ({ success: true, status: 200, headers: {}, rawBody: '' }));
    startEnclave({ name: 'test-budget', hosts: [], customHandler: handler });
    await conn.done;
    // Counted from the accept, before the request was read (the read moved the clock): the read is inside it.
    expect(handler.mock.calls[0]?.[1]).toEqual({ deadlineMs: 5_000_000 + 30_000 });
  });

  it('🔴 a handler with no answer 2 s after its budget: the parent gets a 504 then, not after 60 s (D-P1-11)', async () => {
    vi.useFakeTimers({ now: 6_000_000 });
    try {
      const conn = new ScriptedConnection(frame(REQUEST), 65536);
      pending.push(conn);
      const handler = vi.fn((): Promise<EnclaveResponse> => new Promise(() => {}));
      startEnclave({ name: 'test-overrun', hosts: [], customHandler: handler });
      await vi.advanceTimersByTimeAsync(31_900);
      expect(conn.written).toEqual([]);
      await vi.advanceTimersByTimeAsync(200);
      await conn.done;
      expect(conn.reply()).toMatchObject({ success: false, status: 504 });
      expect((conn.reply() as EnclaveResponse).error).toMatch(/budget was spent before the answer/);
    } finally {
      vi.useRealTimers();
    }
  });

  it('a peer that trickles its request past 10 s is cut off: an error answer, the handler never called', async () => {
    // Each read hands out one byte and moves the clock 3 s (the time it took).
    let now = 5_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    const conn = new ScriptedConnection(frame(REQUEST), 1, () => { now += 3_000; });
    pending.push(conn);
    const handler = vi.fn(async (): Promise<EnclaveResponse> => ({ success: true, status: 200, headers: {}, rawBody: '' }));
    startEnclave({ name: 'test-trickle', hosts: [], customHandler: handler });
    await conn.done;
    expect(handler).not.toHaveBeenCalled();
    // The deadline is 10 s: four 3-second reads reach t+12 s, and the check before the fifth stops it.
    expect(conn.reads).toBe(4);
    expect(conn.reply()).toMatchObject({ success: false, status: 500 });
    expect((conn.reply() as EnclaveResponse).error).toMatch(/^Read deadline passed/);
  });
});

describe('a request slot is held while its handler runs (enclave review 2026-10-09, E1 F-7)', () => {
  const OK: EnclaveResponse = { success: true, status: 200, headers: {}, rawBody: 'ok' };

  it('🔴 a 504 keeps the slot until the handler itself stops: meanwhile the next request is refused, after it is served', async () => {
    // A 504 ends the answer, not the handler, which may still hold its upstream socket. Before, the slot was freed with
    // the 504, and a fifth request ran beside four handlers still at work.
    vi.useFakeTimers({ now: 7_000_000 });
    try {
      const release: Array<() => void> = [];
      const handler = vi.fn((request: EnclaveRequest): Promise<EnclaveResponse> => (request.id.startsWith('stuck')
        ? new Promise((resolve) => { release.push(() => resolve(OK)); })
        : Promise.resolve(OK)));
      const stuck = [1, 2, 3, 4].map((i) => new ScriptedConnection(frame({ ...REQUEST, id: `stuck-${i}` }), 65536));
      const arrive: Array<(conn: ScriptedConnection) => void> = [];
      const later = (): Promise<ScriptedConnection> => new Promise((resolve) => { arrive.push(resolve); });
      pending.push(...stuck, later, later);
      startEnclave({ name: 'test-slot-held', hosts: [], customHandler: handler });

      await vi.advanceTimersByTimeAsync(32_100);
      for (const conn of stuck) {
        await conn.done;
        expect(conn.reply()).toMatchObject({ success: false, status: 504 });
      }

      const fifth = new ScriptedConnection(frame({ ...REQUEST, id: 'fifth' }), 65536);
      arrive[0](fifth);
      await fifth.done;
      expect(fifth.reply()).toMatchObject({ success: false, status: 503, error: 'Enclave at capacity' });
      expect(handler).toHaveBeenCalledTimes(4);

      // The four handlers stop: their slots are free again
      for (const stop of release) stop();
      await vi.advanceTimersByTimeAsync(0);
      const sixth = new ScriptedConnection(frame({ ...REQUEST, id: 'sixth' }), 65536);
      arrive[1](sixth);
      await sixth.done;
      expect(sixth.reply()).toEqual(OK);
    } finally {
      vi.useRealTimers();
    }
  });

  it('a handler that throws at once: a 500, and its slot is free again (lock)', async () => {
    const conns = [1, 2, 3, 4, 5].map((i) => new ScriptedConnection(frame({ ...REQUEST, id: `throws-${i}` }), 65536));
    pending.push(...conns);
    const handler = vi.fn((): Promise<EnclaveResponse> => { throw new Error('no answer today'); });
    startEnclave({ name: 'test-throws-at-once', hosts: [], customHandler: handler });
    for (const conn of conns) {
      await conn.done;
      expect(conn.reply()).toMatchObject({ success: false, status: 500, error: 'no answer today' });
    }
    expect(handler).toHaveBeenCalledTimes(5);
  });
});

describe('nonce 3 and the self-check of the NSM\'s GetRandom (security review E2: the salt of every nonce-3 answer)', () => {
  const OK: EnclaveResponse = { success: true, status: 200, headers: {}, rawBody: 'ok' };
  const CHALLENGE = 'c'.repeat(64);

  /**
   * Starts an enclave whose boot check meets the NSM as `arrange` left it (three tries, a second apart: the timers are
   * advanced past them), on `conns`, and gives their replies and the handler.
   */
  async function startOn(name: string, conns: ScriptedConnection[]) {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      pending.push(...conns);
      const handler = vi.fn(async (_request: EnclaveRequest): Promise<EnclaveResponse> => OK);
      startEnclave({ name, hosts: [], customHandler: handler });
      await vi.advanceTimersByTimeAsync(2_100);
      for (const conn of conns) await conn.done;
      return { replies: conns.map((c) => c.reply() as Record<string, unknown>), handler };
    } finally {
      vi.useRealTimers();
    }
  }
  const conn = (message: unknown) => new ScriptedConnection(frame(message), 65536);
  const failEveryTry = () => queueAll(() => Buffer.alloc(256, 0));
  /** Six GetRandom answers: every boot try (two asks each) gets one of `make`. */
  const queueAll = (make: () => Buffer) => { for (let i = 0; i < 6; i++) nsm.current!.randomNext(make()); };

  it('🔒 the reply to a ping is byte for byte what every release wrote, whatever the check says: an old parent reads it during a rolling reload', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(1_760_000_123_456);
    const expected = frame({ type: 'pong', timestamp: 1_760_000_123_456 });
    const sound = conn({ type: 'ping' });
    await startOn('test-ping-bytes-ok', [sound]);
    expect(Buffer.concat(sound.written)).toEqual(expected);
    failEveryTry();
    const failing = conn({ type: 'ping' });
    // Anything but `nonce3Readiness: true` is no ask: the plain pong
    const notAsking = conn({ type: 'ping', nonce3Readiness: 'yes' });
    await startOn('test-ping-bytes-failing', [failing, notAsking]);
    expect(Buffer.concat(failing.written)).toEqual(expected);
    expect(Buffer.concat(notAsking.written)).toEqual(expected);
  });

  it('🔴 a ping that asks for it (a new parent) gets the state in its pong: ready, or unavailable with the reason', async () => {
    const { replies: [ready] } = await startOn('test-ping-asks-ok', [conn({ type: 'ping', nonce3Readiness: true })]);
    expect(ready).toEqual({ type: 'pong', timestamp: expect.any(Number), nonce3: 'ready' });
    failEveryTry();
    const { replies: [unavailable] } = await startOn('test-ping-asks-failing', [conn({ type: 'ping', nonce3Readiness: true })]);
    expect(unavailable).toEqual({ type: 'pong', timestamp: expect.any(Number), nonce3: 'unavailable', nonce3Reason: 'all_zero' });
  });

  it.each([
    ['short', () => queueAll(() => Buffer.alloc(30, 0x33))],
    ['all_zero', () => queueAll(() => Buffer.alloc(256, 0))],
    ['repeated', () => queueAll(() => Buffer.alloc(256, 0x44))],
    ['nsm_error', () => { nsm.failCalls = 3; }],
  ] as const)('🔴 GetRandom %s: a nonce-3 request is refused NONCE3_UNAVAILABLE, nonce 1 and 2 are served as before, the handler runs only for them', async (reason, arrange) => {
    arrange();
    const v3 = conn({ ...REQUEST, id: 'v3', challenge: CHALLENGE, nonceVersion: 3 });
    const v1 = conn({ ...REQUEST, id: 'v1' });
    const v2 = conn({ ...REQUEST, id: 'v2', challenge: CHALLENGE });
    const { replies, handler } = await startOn(`test-nonce3-${reason}`, [v3, v1, v2]);
    expect(replies[0]).toEqual({
      success: false, status: 503, headers: {}, rawBody: '', code: 'NONCE3_UNAVAILABLE',
      error: `NONCE3_UNAVAILABLE: this enclave cannot sign nonce version 3 now (its NSM GetRandom self-check: ${reason})`,
    });
    expect(replies[1]).toEqual(OK);
    expect(replies[2]).toEqual(OK);
    expect(handler.mock.calls.map(([r]) => r.id)).toEqual(['v1', 'v2']);
    const lines = consoleLines();
    expect(lines.some((l) => l.includes(`NSM GetRandom self-check FAILED (${reason}) after 3 tries`))).toBe(true);
    for (const l of lines) expect(l).not.toMatch(/3333|4444/);
  });

  it('🔴 a sound NSM: a nonce-3 request goes to the handler', async () => {
    const { replies, handler } = await startOn('test-nonce3-ok', [conn({ ...REQUEST, id: 'v3', challenge: CHALLENGE, nonceVersion: 3 })]);
    expect(replies[0]).toEqual(OK);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(consoleLines().some((l) => l.includes('NSM GetRandom self-check passed'))).toBe(true);
  });

  it('🔴 an NSM error at boot, then a sound NSM: after the re-check window a nonce-3 request is served, with no restart', async () => {
    nsm.failCalls = 3;
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date', 'performance'] });
    try {
      const refused = conn({ ...REQUEST, id: 'early', challenge: CHALLENGE, nonceVersion: 3 });
      const later = (): Promise<ScriptedConnection> => new Promise((resolve) => { arrive.push(resolve); });
      const arrive: Array<(c: ScriptedConnection) => void> = [];
      pending.push(refused, later);
      const handler = vi.fn(async (_request: EnclaveRequest): Promise<EnclaveResponse> => OK);
      startEnclave({ name: 'test-nonce3-heals', hosts: [], customHandler: handler });
      await vi.advanceTimersByTimeAsync(2_100);
      await refused.done;
      expect(refused.reply()).toMatchObject({ status: 503, code: 'NONCE3_UNAVAILABLE' });

      await vi.advanceTimersByTimeAsync(15_000);
      const served = conn({ ...REQUEST, id: 'healed', challenge: CHALLENGE, nonceVersion: 3 });
      arrive[0](served);
      await served.done;
      expect(served.reply()).toEqual(OK);
      expect(handler.mock.calls.map(([r]) => r.id)).toEqual(['healed']);
      expect(consoleLines().some((l) => l.includes('passed on a re-check'))).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('the request log names the host only (security review E4)', () => {
  it('🔴 a request whose path holds the number asked: the log line has its host, never its path or query', async () => {
    const url = 'https://api.service.hmrc.gov.uk/organisations/vat/check-vat-number/lookup/123123123?x=987654321';
    const conn = new ScriptedConnection(frame({ ...REQUEST, url }), 65536);
    pending.push(conn);
    startEnclave({ name: 'test-log-host', hosts: [], customHandler: vi.fn(async (): Promise<EnclaveResponse> => ({ success: true, status: 200, headers: {}, rawBody: '' })) });
    await conn.done;
    const lines = consoleLines();
    expect(lines.some((l) => l.includes('api.service.hmrc.gov.uk'))).toBe(true);
    for (const l of lines) {
      expect(l).not.toContain('123123123');
      expect(l).not.toContain('987654321');
      expect(l).not.toContain('/organisations');
    }
  });
});
