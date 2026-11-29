/**
 * The parent's /attest/fetch and the nonce version a caller asks for, over real HTTP (the app on an ephemeral port)
 * with only the native vsock connect replaced: what reaches the enclave is read back from the bytes the parent framed
 * to it. The parent forwards the field untouched; the enclave decides (absent or 3) and refuses the rest. A parent that
 * dropped it would have every enclave answer version 2.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';

/** A fake enclave connection: records the framed request, answers with one framed response. */
function enclaveConnection(answer: unknown) {
  const payload = Buffer.from(JSON.stringify(answer), 'utf-8');
  const header = Buffer.alloc(4);
  header.writeUInt32BE(payload.length, 0);
  const reply = Buffer.concat([header, payload]);
  let offset = 0;
  const written: Buffer[] = [];
  return {
    written,
    request(): Record<string, unknown> {
      const all = Buffer.concat(written);
      return JSON.parse(all.subarray(4, 4 + all.readUInt32BE(0)).toString('utf-8')) as Record<string, unknown>;
    },
    readWithin(size: number, _timeoutMs: number): Buffer | null {
      const out = reply.subarray(offset, Math.min(reply.length, offset + size));
      offset += out.length;
      return out;
    },
    writeWithin(data: Buffer, _timeoutMs: number): number {
      written.push(Buffer.from(data));
      return data.length;
    },
    close(): void {},
  };
}

const { vsockConnectAsync } = vi.hoisted(() => ({ vsockConnectAsync: vi.fn() }));
vi.mock('@tytle-enclaves/native', () => ({ vsockConnectAsync }));

import { createApp } from '../app.js';

const ANSWER = {
  success: true, status: 200, headers: {}, rawBody: 'b64', bn254: 'b64',
  attestation: {
    nonceVersion: 3, challenge: 'c'.repeat(64), providerId: 'vies', vectorVersion: 2, disclosed: '', answerCommitment: 'a'.repeat(64),
    requestCommitment: 'b'.repeat(64),
  },
  // The opening is the answer's own field, beside the attestation: passed back untouched like the rest
  opening: {
    salt: 'd'.repeat(62), requestHash: 'e'.repeat(64), requestUrl: 'https://ec.europa.eu/x', requestMethod: 'POST',
    requestHeaders: { countryCode: 'DE', vatNumber: '1', 'x-manifest-hash': 'f'.repeat(64) },
  },
};
let server: Server;
let base: string;

beforeAll(async () => {
  server = createApp().listen(0, '127.0.0.1');
  await new Promise<void>((r) => server.once('listening', () => r()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

beforeEach(() => {
  vsockConnectAsync.mockReset();
  vi.spyOn(console, 'log').mockImplementation(() => {});
});

function post(body: unknown) {
  return fetch(`${base}/attest/fetch`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

describe('POST /attest/fetch and the nonce version', () => {
  it('forwards nonceVersion 3 to the enclave beside the challenge, and passes its answer back whole (red)', async () => {
    const conn = enclaveConnection(ANSWER);
    vsockConnectAsync.mockResolvedValue(conn);
    const res = await post({ id: '7d0f3b2a-1c4e-4f6a-8b9d-0e1f2a3b4c5d', url: 'https://ec.europa.eu/x', method: 'POST', body: '{}', challenge: 'c'.repeat(64), nonceVersion: 3 });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(ANSWER);
    expect(conn.request()).toEqual({ id: '7d0f3b2a-1c4e-4f6a-8b9d-0e1f2a3b4c5d', url: 'https://ec.europa.eu/x', method: 'POST', headers: {}, body: '{}', challenge: 'c'.repeat(64), nonceVersion: 3 });
  });

  it('another integer goes on untouched too: the enclave is the one that refuses it (red)', async () => {
    const conn = enclaveConnection({ success: false, status: 400, headers: {}, rawBody: '', error: 'Invalid request: nonceVersion must be 3 when given' });
    vsockConnectAsync.mockResolvedValue(conn);
    await post({ id: '8e1a4c3b-2d5f-4a7b-9c0e-1f2a3b4c5d6e', url: 'https://ec.europa.eu/x', method: 'POST', body: '{}', challenge: 'c'.repeat(64), nonceVersion: 2 });
    expect(conn.request().nonceVersion).toBe(2);
  });

  it('without one, the enclave request names none (lock: a caller from before the release)', async () => {
    const conn = enclaveConnection({ success: true, status: 200, headers: {}, rawBody: '' });
    vsockConnectAsync.mockResolvedValue(conn);
    await post({ id: '9f2b5d4c-3e6a-4b8c-8d1f-2a3b4c5d6e7f', url: 'https://ec.europa.eu/x', method: 'POST', body: '{}', challenge: 'c'.repeat(64) });
    expect(conn.request()).not.toHaveProperty('nonceVersion');
  });

  it.each([
    ['text', '3'],
    ['a fraction', 3.5],
    ['null', null],
  ])('a nonceVersion that is %s is a 400 and the enclave is never called (red)', async (_label, nonceVersion) => {
    const res = await post({ id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', url: 'https://ec.europa.eu/x', method: 'POST', body: '{}', challenge: 'c'.repeat(64), nonceVersion });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ success: false, error: 'nonceVersion must be an integer' });
    expect(vsockConnectAsync).not.toHaveBeenCalled();
  });
});
