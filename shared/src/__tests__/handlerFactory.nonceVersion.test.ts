/**
 * Nonce version 3 through attestAnswer() and the REAL handler factory, with only the NSM device replaced
 * (helpers/fakeNsm.ts: it answers GetRandom and Attestation as the device does) and the clock frozen at the NSM's signed
 * time, so the attestation time is exact.
 *
 * - The golden vectors (fixtures/enclave-answer-vectors.json, computed from the published formula alone): the enclave's
 *   own path - the NSM's random bytes, the request it hashes, the vector it encodes - gives every output byte for byte,
 *   for every provider, and asks the NSM to sign exactly that nonce with the answer commitment as user_data.
 * - The request: absent keeps versions 1 and 2 (and draws no salt); 3 is answered only with a challenge, only by a
 *   handler that names its provider; any other value is a 400 before anything is fetched, drawn or signed.
 * - The answer: the public parts in `attestation`, the opening in its own field `opening` beside it (never inside the
 *   attestation, which a caller may forward as it is), and no plain hash of the response, the vector or the endpoint.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import cbor from 'cbor';
import { createFakeNsm } from './helpers/fakeNsm.js';

const { fake } = vi.hoisted(() => ({
  fake: {
    current: null as ReturnType<typeof import('./helpers/fakeNsm.js').createFakeNsm> | null,
    /** Raw CBOR the NSM answers its next request with, once, instead of the fake's own answer. */
    nextRaw: null as Buffer | null,
  },
}));
vi.mock('@tytle-enclaves/native', () => ({
  nsmRequest: (request: Buffer) => {
    if (fake.nextRaw) {
      const raw = fake.nextRaw;
      fake.nextRaw = null;
      return raw;
    }
    return fake.current!.nsmRequest(request);
  },
}));

import { attestAnswer } from '../attestor.js';
import { createHandler, type HandlerDef } from '../handlerFactory.js';
import { createRequestHandler } from '../requestHandler.js';
import { STRIP_AUTH } from '../policies.js';
import { MONERIUM_PAYMENT_SCHEMA, SICAE_SCHEMA, STRIPE_PAYMENT_SCHEMA, VIES_SCHEMA, type FieldDef } from '../bn254Codec.js';
import type { EnclaveProviderId } from '../answerFormat.js';
import type { EnclaveRequest } from '../types.js';

interface GoldenAnswer {
  inputs: {
    providerId: EnclaveProviderId;
    vectorVersion: number;
    values: Record<string, string | number | null>;
    vectorHex: string;
    salt: string;
    request: { url: string; method: string; headers: Record<string, string> };
    requestHash: string;
    apiEndpoint: string;
    timestamp: number;
    challenge: string;
  };
  outputs: { answerCommitment: string; requestCommitment: string; disclosed: string; nonce: string };
}

const GOLDEN = JSON.parse(readFileSync(new URL('./fixtures/enclave-answer-vectors.json', import.meta.url), 'utf8')) as {
  vectors: Record<string, GoldenAnswer>;
};
const ANSWER_VECTORS = Object.entries(GOLDEN.vectors).filter(([name]) => name.startsWith('nonce@3+answer@1/'));

const CODEC_SCHEMAS: Record<EnclaveProviderId, FieldDef[]> = {
  vies: VIES_SCHEMA,
  sicae: SICAE_SCHEMA,
  stripe_payment: STRIPE_PAYMENT_SCHEMA,
  monerium_payment: MONERIUM_PAYMENT_SCHEMA,
};

/** The golden vectors' time (all share it), in epoch ms: the clock and the NSM's signed time in this file. */
const NOW_MS = 1_791_201_600_000;
const CHALLENGE = '0123456789abcdef'.repeat(4);
const sha256 = (data: string | Buffer) => crypto.createHash('sha256').update(data).digest('hex');

/** An NSM GetRandom answer whose first 31 bytes are the salt, then bytes the salt must never take. */
const randomFor = (salt: string) => Buffer.concat([Buffer.from(salt, 'hex'), Buffer.alloc(225, 0xff)]);

beforeEach(() => {
  vi.useFakeTimers({ now: NOW_MS, toFake: ['Date'] });
  fake.current = createFakeNsm(NOW_MS);
  fake.nextRaw = null;
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('the golden vectors, through attestAnswer: the NSM\'s salt, the request, the vector', () => {
  it.each(ANSWER_VECTORS)('%s', async (_name, { inputs, outputs }) => {
    fake.current!.randomNext(randomFor(inputs.salt));
    const { attestation: doc, opening } = await attestAnswer(inputs.request.url, inputs.request.method, inputs.request.headers, {
      providerId: inputs.providerId,
      vectorVersion: inputs.vectorVersion,
      vector: Buffer.from(inputs.vectorHex, 'hex'),
      challenge: inputs.challenge,
    });
    expect(doc).toMatchObject({
      nonceVersion: 3,
      providerId: inputs.providerId,
      vectorVersion: inputs.vectorVersion,
      disclosed: outputs.disclosed,
      answerCommitment: outputs.answerCommitment,
      requestCommitment: outputs.requestCommitment,
      timestamp: inputs.timestamp,
      challenge: inputs.challenge,
      nonce: outputs.nonce,
    });
    expect(opening).toEqual({
      salt: inputs.salt,
      requestHash: inputs.requestHash,
      requestUrl: inputs.request.url,
      requestMethod: inputs.request.method,
      requestHeaders: inputs.request.headers,
    });
    for (const part of Object.keys(opening)) expect(doc).not.toHaveProperty(part);
    expect(fake.current!.randomAsks).toBe(1);
    expect(fake.current!.asks).toHaveLength(1);
    expect(fake.current!.asks[0].nonce?.toString('hex')).toBe(outputs.nonce);
    expect(fake.current!.asks[0].userData?.toString('hex')).toBe(outputs.answerCommitment);
    expect(fake.current!.asks[0].publicKey).toBeNull();
  });
});

/** A handler of `providerId` whose upstream answered `values` for `request` (its x-manifest-hash is the manifest's). */
function goldenDef(inputs: GoldenAnswer['inputs']): HandlerDef<unknown> {
  const { 'x-manifest-hash': manifestHash, ...sent } = inputs.request.headers;
  return {
    name: 'golden',
    providerId: inputs.providerId,
    schema: CODEC_SCHEMAS[inputs.providerId],
    manifestHash,
    policies: [],
    requiredHosts: [],
    parseParams: (body) => body,
    execute: async () => ({
      values: inputs.values,
      apiEndpoint: inputs.apiEndpoint,
      method: inputs.request.method,
      url: inputs.request.url,
      requestHeaders: sent,
      responseHeaders: {},
    }),
  };
}

function request(extra: Partial<EnclaveRequest> = {}): EnclaveRequest {
  return { id: 'r1', url: 'https://example.invalid/x', method: 'POST', headers: {}, body: '{}', ...extra };
}

describe('the golden vectors, through the handler factory: the answer it hands the parent', () => {
  it.each(ANSWER_VECTORS)('%s', async (_name, { inputs, outputs }) => {
    fake.current!.randomNext(randomFor(inputs.salt));
    const res = await createHandler(goldenDef(inputs), [])(request({ challenge: inputs.challenge, nonceVersion: 3 }));
    const vectorB64 = Buffer.from(inputs.vectorHex, 'hex').toString('base64');
    expect(res).toMatchObject({ success: true, status: 200, rawBody: vectorB64, bn254: vectorB64 });
    expect(res.attestation).toMatchObject({
      nonceVersion: 3,
      providerId: inputs.providerId,
      vectorVersion: inputs.vectorVersion,
      disclosed: outputs.disclosed,
      answerCommitment: outputs.answerCommitment,
      requestCommitment: outputs.requestCommitment,
      nonce: outputs.nonce,
    });
    expect(res.opening).toEqual({
      salt: inputs.salt,
      requestHash: inputs.requestHash,
      requestUrl: inputs.request.url,
      requestMethod: inputs.request.method,
      requestHeaders: inputs.request.headers,
    });
    // The header object as the parent receives it: the exact text the request hash was computed over
    expect(JSON.stringify(res.opening?.requestHeaders)).toBe(JSON.stringify(inputs.request.headers));
  });
});

/** A VIES-shaped handler that sends a credential the factory strips from what it hashes. */
const execute = vi.fn(async () => ({
  values: { countryCode: 'DE', vatNumber: '123123123', valid: 1, name: 'N', address: 'A', dataHash: 'ab'.repeat(32) },
  apiEndpoint: 'ec.europa.eu/taxation_customs/vies/services/checkVatService',
  method: 'POST',
  url: 'https://ec.europa.eu/taxation_customs/vies/services/checkVatService',
  requestHeaders: { Authorization: 'Bearer testonly-secret', countryCode: 'DE', vatNumber: '123123123' },
  responseHeaders: {},
}));
const viesDef: HandlerDef<unknown> = {
  name: 'vies',
  providerId: 'vies',
  schema: VIES_SCHEMA,
  manifestHash: 'm'.repeat(64),
  policies: [STRIP_AUTH],
  requiredHosts: [],
  parseParams: (body) => body,
  execute,
};
const viesHandler = createHandler(viesDef, []);

describe('what a request may ask', () => {
  beforeEach(() => execute.mockClear());

  it('no nonce version: version 1 without a challenge, 2 with one, and no salt is drawn (lock)', async () => {
    const v1 = await viesHandler(request());
    const v2 = await viesHandler(request({ challenge: CHALLENGE }));
    expect(v1.attestation).toMatchObject({ nonce: expect.any(String) });
    expect(v1.attestation).not.toHaveProperty('nonceVersion', 2);
    expect(v2.attestation).toMatchObject({ nonceVersion: 2, challenge: CHALLENGE });
    // A version-1 or 2 answer has no opening: its envelope keeps the keys it always had
    expect(v1).not.toHaveProperty('opening');
    expect(v2).not.toHaveProperty('opening');
    expect(fake.current!.randomAsks).toBe(0);
  });

  it.each([
    ['2', 2],
    ['1', 1],
    ['4 (a version this enclave does not know)', 4],
    ['the text "3"', '3'],
    ['null', null],
  ])('nonceVersion %s is a 400 before anything is fetched, drawn or signed (red)', async (_label, nonceVersion) => {
    const res = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: nonceVersion as unknown as number }));
    expect(res).toEqual({ success: false, status: 400, headers: {}, rawBody: '', error: 'Invalid request: nonceVersion must be 3 when given' });
    expect(execute).not.toHaveBeenCalled();
    expect(fake.current!.randomAsks + fake.current!.asks.length).toBe(0);
  });

  it('nonce version 3 without a challenge is a 400 (red)', async () => {
    const res = await viesHandler(request({ nonceVersion: 3 }));
    expect(res).toMatchObject({ success: false, status: 400, error: 'Invalid request: nonce version 3 needs a challenge' });
    expect(execute).not.toHaveBeenCalled();
  });

  it('nonce version 3 with a malformed challenge is a 400 for the challenge (lock)', async () => {
    const res = await viesHandler(request({ nonceVersion: 3, challenge: 'NOT-HEX' }));
    expect(res).toMatchObject({ success: false, status: 400 });
    expect(res.error).toMatch(/^Invalid request: challenge must be 32 bytes of lowercase hex/);
  });

  it('a handler that names no provider refuses nonce version 3 (red)', async () => {
    const { providerId: _none, ...anonymous } = viesDef;
    const res = await createHandler(anonymous, [])(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    expect(res).toMatchObject({ success: false, status: 400, error: 'Invalid request: this enclave does not sign nonce version 3' });
    expect(execute).not.toHaveBeenCalled();
  });

  it('the generic proxy handler refuses nonce version 3: it has no vector to commit to (red)', async () => {
    const generic = createRequestHandler({ name: 'generic', hosts: [] });
    const res = await generic(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    expect(res).toEqual({ success: false, status: 400, headers: {}, rawBody: '', error: 'Invalid request: this enclave does not sign nonce version 3' });
    const bad = await generic(request({ challenge: CHALLENGE, nonceVersion: 2 }));
    expect(bad).toMatchObject({ success: false, status: 400, error: 'Invalid request: nonceVersion must be 3 when given' });
  });
});

describe('a nonce-3 answer', () => {
  beforeEach(() => execute.mockClear());

  it('carries the public parts in `attestation` and the opening beside it, and no plain hash of the response, the vector or the endpoint (red)', async () => {
    const res = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    expect(res.success).toBe(true);
    expect(Object.keys(res.attestation!).sort()).toEqual([
      'answerCommitment', 'attestationId', 'challenge', 'disclosed', 'nonce', 'nonceVersion', 'nsmDocument', 'pcrs',
      'providerId', 'requestCommitment', 'timestamp', 'vectorVersion',
    ]);
    expect(Object.keys(res.opening!).sort()).toEqual(['requestHash', 'requestHeaders', 'requestMethod', 'requestUrl', 'salt']);
    const att = res.attestation as Record<string, unknown>;
    const opening = res.opening!;
    // The request it hashed: the credential stripped, the manifest hash added, in the order hashed
    const headers = { countryCode: 'DE', vatNumber: '123123123', 'x-manifest-hash': 'm'.repeat(64) };
    expect(opening.requestHeaders).toEqual(headers);
    expect(opening.requestHash).toBe(sha256(`${opening.requestUrl}|${opening.requestMethod}|${JSON.stringify(headers)}`));
    expect(att.requestCommitment).toBe(sha256(Buffer.concat([Buffer.from(opening.salt, 'hex'), Buffer.from(opening.requestHash, 'hex')])));
    // The NSM signed the nonce of exactly these public parts, with the answer commitment as user_data
    const preimage = `tytle/format.enclave-nonce/3|vies|2|${att.disclosed}|${att.answerCommitment}|${att.requestCommitment}|${att.timestamp}|${CHALLENGE}`;
    expect(att.nonce).toBe(sha256(Buffer.from(preimage, 'utf8')));
    expect(fake.current!.asks[0].nonce?.toString('hex')).toBe(att.nonce);
    expect(fake.current!.asks[0].userData?.toString('hex')).toBe(att.answerCommitment);
    // The envelope around it is the one every answer has
    expect(res.headers['x-vies-manifest-hash']).toBe('m'.repeat(64));
    expect(res.rawBody).toBe(res.bn254);
  });

  it('the attestation object forwarded as it is names nothing of the opening: no salt, request hash, url, header or number (red, security review E1)', async () => {
    const res = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    const forwarded = JSON.stringify(res.attestation);
    const opening = res.opening!;
    for (const plain of [opening.salt, opening.requestHash, opening.requestUrl, '123123123', 'vatNumber', 'x-manifest-hash']) {
      expect(forwarded, plain).not.toContain(plain);
    }
  });

  it('each answer draws its own salt from the NSM (red)', async () => {
    const a = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    const b = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    const [sa, sb] = [a, b].map((r) => r.opening!.salt);
    expect(sa).toMatch(/^[0-9a-f]{62}$/);
    expect(sa).not.toBe(sb);
    expect(fake.current!.randomAsks).toBe(2);
    expect((a.attestation as { answerCommitment: string }).answerCommitment).not.toBe((b.attestation as { answerCommitment: string }).answerCommitment);
  });

  it('an NSM that answers GetRandom with an error: a 502, and nothing is signed (red)', async () => {
    fake.nextRaw = Buffer.from(cbor.encode({ Error: 'InternalError' }));
    const res = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    expect(res).toMatchObject({ success: false, status: 502, error: 'NSM GetRandom answered no random bytes' });
    expect(res.attestation).toBeUndefined();
    expect(res.opening).toBeUndefined();
    expect(fake.current!.asks).toHaveLength(0);
  });

  it('an NSM that answers fewer than 31 random bytes: a 502 (red)', async () => {
    fake.current!.randomNext(Buffer.alloc(30, 1));
    const res = await viesHandler(request({ challenge: CHALLENGE, nonceVersion: 3 }));
    expect(res).toMatchObject({ success: false, status: 502, error: 'NSM GetRandom answered no random bytes' });
    expect(fake.current!.asks).toHaveLength(0);
  });
});

describe('the handler\'s log names the endpoint\'s host only (security review E4)', () => {
  it('🔴 an endpoint whose path holds the number asked (the HMRC lookup): the "Request complete" line has the host, never the path', async () => {
    const hmrc = createHandler({
      ...viesDef,
      execute: async () => ({
        ...(await execute()),
        apiEndpoint: 'api.service.hmrc.gov.uk/organisations/vat/check-vat-number/lookup/123123123',
        url: 'https://api.service.hmrc.gov.uk/organisations/vat/check-vat-number/lookup/123123123',
      }),
    }, []);
    const res = await hmrc(request({ challenge: CHALLENGE }));
    expect(res.success).toBe(true);
    const lines = vi.mocked(process.stdout.write).mock.calls.map(([chunk]) => String(chunk));
    const complete = lines.find((l) => l.includes('Request complete'));
    expect(complete).toBeDefined();
    expect(JSON.parse(complete!)).toMatchObject({ endpoint: 'api.service.hmrc.gov.uk' });
    for (const l of lines) {
      expect(l).not.toContain('123123123');
      expect(l).not.toContain('/organisations');
    }
  });
});

describe('a handler that could not sign nonce version 3 is refused when it is made', () => {
  it('a schema that is no vector version of its provider (red)', () => {
    expect(() => createHandler({ ...viesDef, schema: SICAE_SCHEMA }, [])).toThrow(/no vector version of vies/);
  });

  it('a vector version with no disclosed row (red)', () => {
    expect(() => createHandler({ ...viesDef, schema: VIES_SCHEMA.slice(0, 5) }, [])).toThrow(/no disclosed fields are defined for vies vector version 1/);
  });
});
