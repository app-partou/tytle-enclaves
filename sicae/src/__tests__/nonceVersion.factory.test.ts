/**
 * The SICAE handler and the nonce version a request asks for, through the REAL handler factory.
 *
 * MOCK BOUNDARY: the vsock socket to the host's proxy and the NSM device (shared/src/__tests__/helpers/fakeEnclaveIo.ts);
 * the clock and the attestation id are frozen (helpers/frozenAnswer.ts) so an answer's bytes can be compared with the
 * bytes of the release before.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';

vi.mock('@tytle-enclaves/native', async () => (await import('../../../shared/src/__tests__/helpers/fakeEnclaveIo.js')).nativeModule);
vi.mock('node:tls', async () => (await import('../../../shared/src/__tests__/helpers/fakeEnclaveIo.js')).tlsModule);

import { createHandler, getHeadersToStrip } from '@tytle-enclaves/shared';
import type { EnclaveRequest } from '@tytle-enclaves/shared';
import { fakeIo, httpReply } from '../../../shared/src/__tests__/helpers/fakeEnclaveIo.js';
import { digestOf, frozenAnswerText } from '../../../shared/src/__tests__/helpers/frozenAnswer.js';
import { expectNonce3Answer } from '../../../shared/src/__tests__/helpers/nonce3Answer.js';
import { headerNamesOfRawRequests, headerSafetyViolations } from '../../../shared/src/__tests__/helpers/headerSafety.js';
import { SICAE_SCHEMA } from '../../../shared/src/bn254Codec.js';
import { sicaeHandlerDef, SICAE_HOSTS } from '../sicaeHandler.js';
import { MANIFEST_HASH } from '../manifest.js';

const page = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf-8');
const SEARCH_PAGE = page('consulta-get.html');
const FOUND = page('post-found-503504564.html');
const PORT = 8445;
const CHALLENGE = '0123456789abcdef'.repeat(4);

const handler = createHandler(sicaeHandlerDef, SICAE_HOSTS);

function scriptFound(): void {
  fakeIo.reply(PORT, httpReply(200, SEARCH_PAGE, {
    'Content-Type': 'text/html; charset=utf-8',
    'Set-Cookie': 'ASP.NET_SessionId=fake0session0id0for0tests; path=/; HttpOnly',
  }));
  fakeIo.reply(PORT, httpReply(200, FOUND, { 'Content-Type': 'text/html; charset=utf-8' }));
}

function lookup(extra: Partial<EnclaveRequest> = {}) {
  return handler({ id: 'req-1', url: 'http://www.sicae.pt/Consulta.aspx', method: 'POST', headers: {}, body: JSON.stringify({ nif: '503504564' }), ...extra });
}

beforeEach(() => {
  fakeIo.reset();
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

// The SHA-256 of each answer's bytes as the release before this one wrote them (recorded on it, with the same frozen
// clock and id): a request that names no nonce version gets exactly that answer.
const BEFORE = {
  noChallenge: '105c1ba07c4cc64b3ce8ab07c8f19a2edcf0adf050e620cfd2cf7e8d2fcd71dc',
  challenge: '6811f3e95aaa70c0a69d09b0bd72a76fc89d13f9f3637a96ce5cf8556bd9d703',
};

describe('a request that names no nonce version: the answer of the release before, byte for byte (lock)', () => {
  it('no challenge (nonce version 1)', async () => {
    scriptFound();
    expect(digestOf(await frozenAnswerText(() => lookup()))).toBe(BEFORE.noChallenge);
  });

  it('a challenge (nonce version 2)', async () => {
    scriptFound();
    expect(digestOf(await frozenAnswerText(() => lookup({ challenge: CHALLENGE })))).toBe(BEFORE.challenge);
  });
});

const field = (name: string) => SICAE_SCHEMA.find((f) => f.name === name)!;

describe('a request that asks for nonce version 3: sicae vector version 2, the activity codes and the transport in the clear (red)', () => {
  it('a results row', async () => {
    scriptFound();
    const res = await lookup({ challenge: CHALLENGE, nonceVersion: 3 });
    expectNonce3Answer(res, {
      providerId: 'sicae',
      vectorVersion: 2,
      challenge: CHALLENGE,
      disclosed: [
        { def: field('cae1Code'), value: '35151' },
        { def: field('cae2Code'), value: '35230' },
        { def: field('transport'), value: 'http' },
      ],
      request: { url: 'http://www.sicae.pt/Consulta.aspx', method: 'POST', headers: { nif: '503504564', 'x-manifest-hash': MANIFEST_HASH } },
    }, fakeIo.nsmAsks);
    expect(fakeIo.nsmRandomAsks).toBe(1);
  });

  it('a nonce version other than 3: a 400, and SICAE is never asked', async () => {
    const res = await lookup({ challenge: CHALLENGE, nonceVersion: 2 });
    expect(res).toMatchObject({ success: false, status: 400, error: 'Invalid request: nonceVersion must be 3 when given' });
    expect(fakeIo.requests(PORT)).toEqual([]);
  });
});

describe('every header the handler sends upstream is stripped before it is returned, or on the safe list with its reason (security review E3)', () => {
  it.each([
    ['the GET and the POST (its session cookie goes upstream only)', [PORT], () => {
      scriptFound();
      return lookup({ challenge: CHALLENGE, nonceVersion: 3 });
    }],
  ] as const)('%s: nothing unclassified sent, nothing unsafe returned in the opening', async (_label, ports, run) => {
    const res = await run();
    expect(res.success).toBe(true);
    const raw = ports.flatMap((port) => fakeIo.requests(port));
    expect(raw.length).toBeGreaterThan(0);
    expect(headerSafetyViolations({
      sent: headerNamesOfRawRequests(raw),
      returned: Object.keys(res.opening?.requestHeaders ?? {}),
      stripped: getHeadersToStrip(sicaeHandlerDef.policies),
    })).toEqual([]);
  });
});
