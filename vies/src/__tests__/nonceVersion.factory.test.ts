/**
 * The VIES/HMRC handler and the nonce version a request asks for, through the REAL handler factory.
 *
 * MOCK BOUNDARY: the vsock socket to the host's proxy (and TLS over it) and the NSM device
 * (shared/src/__tests__/helpers/fakeEnclaveIo.ts); the clock and the attestation id are frozen
 * (helpers/frozenAnswer.ts) so an answer's bytes can be compared with the bytes of the release before.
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
import { VIES_SCHEMA } from '../../../shared/src/bn254Codec.js';
import { viesHandlerDef, VIES_HOSTS } from '../viesHandler.js';
import { MANIFEST_HASH } from '../manifest.js';

const VIES_VALID = readFileSync(new URL('./fixtures/checkvat-valid-PT503504564.xml', import.meta.url), 'utf-8');
const HMRC_REGISTERED = JSON.stringify({
  target: { name: 'EXAMPLE TRADING LTD', vatNumber: '123456789', address: { line1: '10 EXAMPLE STREET', line2: 'EXAMPLETOWN', postcode: 'EX1 1EX', countryCode: 'GB' } },
  processingDate: '2026-10-08T03:00:00+01:00',
});
const VIES_PORT = 8443;
const HMRC_PORT = 8444;
const CHALLENGE = '0123456789abcdef'.repeat(4);

const handler = createHandler(viesHandlerDef, VIES_HOSTS);

function ask(body: unknown, extra: Partial<EnclaveRequest> = {}) {
  return handler({ id: 'req-1', url: 'https://ec.europa.eu/x', method: 'POST', headers: {}, body: JSON.stringify(body), ...extra });
}

beforeEach(() => {
  fakeIo.reset();
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

// The SHA-256 of each answer's bytes as the release before this one wrote them (recorded on it, with the same frozen
// clock and id): a request that names no nonce version gets exactly that answer.
const BEFORE = {
  viesNoChallenge: '6de89d96e5b56986af6124421a5382507168594027891dad208424f95c95ae3f',
  viesChallenge: 'e3bf41c238753d968bc030451eb4e979d2f4a67d188de08d5b207e84e1fe45a9',
  hmrcChallenge: 'ebbb6dba77d0dd7802252685ba6452b8505248e37f6550c6a4a960b2c64e8c3f',
};

describe('a request that names no nonce version: the answer of the release before, byte for byte (lock)', () => {
  it('VIES, no challenge (nonce version 1)', async () => {
    fakeIo.reply(VIES_PORT, httpReply(200, VIES_VALID, { 'Content-Type': 'text/xml; charset=UTF-8' }));
    const text = await frozenAnswerText(() => ask({ countryCode: 'PT', vatNumber: '503504564' }));
    expect(digestOf(text)).toBe(BEFORE.viesNoChallenge);
  });

  it('VIES, a challenge (nonce version 2)', async () => {
    fakeIo.reply(VIES_PORT, httpReply(200, VIES_VALID, { 'Content-Type': 'text/xml; charset=UTF-8' }));
    const text = await frozenAnswerText(() => ask({ countryCode: 'PT', vatNumber: '503504564' }, { challenge: CHALLENGE }));
    expect(digestOf(text)).toBe(BEFORE.viesChallenge);
  });

  it('HMRC, a challenge (nonce version 2)', async () => {
    fakeIo.reply(HMRC_PORT, httpReply(200, HMRC_REGISTERED, { 'Content-Type': 'application/json' }));
    const text = await frozenAnswerText(() => ask({ countryCode: 'GB', vatNumber: '123456789', hmrcAccessToken: 'testonly-hmrc-access-token-0001' }, { challenge: CHALLENGE }));
    expect(digestOf(text)).toBe(BEFORE.hmrcChallenge);
  });
});

const field = (name: string) => VIES_SCHEMA.find((f) => f.name === name)!;

describe('a request that asks for nonce version 3: vies vector version 2, the country and the verdict in the clear (red)', () => {
  it('VIES', async () => {
    fakeIo.reply(VIES_PORT, httpReply(200, VIES_VALID, { 'Content-Type': 'text/xml; charset=UTF-8' }));
    const res = await ask({ countryCode: 'PT', vatNumber: '503504564' }, { challenge: CHALLENGE, nonceVersion: 3 });
    expectNonce3Answer(res, {
      providerId: 'vies',
      vectorVersion: 2,
      challenge: CHALLENGE,
      disclosed: [{ def: field('countryCode'), value: 'PT' }, { def: field('valid'), value: 1 }],
      request: {
        url: 'https://ec.europa.eu/taxation_customs/vies/services/checkVatService',
        method: 'POST',
        headers: { countryCode: 'PT', vatNumber: '503504564', 'x-manifest-hash': MANIFEST_HASH },
      },
    }, fakeIo.nsmAsks);
    expect(fakeIo.nsmRandomAsks).toBe(1);
  });

  it('HMRC: the number is in the url, so the url is part of the opening and never of the nonce', async () => {
    fakeIo.reply(HMRC_PORT, httpReply(200, HMRC_REGISTERED, { 'Content-Type': 'application/json' }));
    const res = await ask({ countryCode: 'GB', vatNumber: '123456789', hmrcAccessToken: 'testonly-hmrc-access-token-0001' }, { challenge: CHALLENGE, nonceVersion: 3 });
    expectNonce3Answer(res, {
      providerId: 'vies',
      vectorVersion: 2,
      challenge: CHALLENGE,
      disclosed: [{ def: field('countryCode'), value: 'GB' }, { def: field('valid'), value: 1 }],
      request: {
        url: 'https://api.service.hmrc.gov.uk/organisations/vat/check-vat-number/lookup/123456789',
        method: 'GET',
        headers: { countryCode: 'GB', vatNumber: '123456789', 'x-manifest-hash': MANIFEST_HASH },
      },
    }, fakeIo.nsmAsks);
    // The token went to HMRC only: not in the answer
    expect(JSON.stringify(res)).not.toContain('testonly-hmrc-access-token-0001');
  });

  it('without a challenge: a 400, and VIES is never asked', async () => {
    const res = await ask({ countryCode: 'PT', vatNumber: '503504564' }, { nonceVersion: 3 });
    expect(res).toMatchObject({ success: false, status: 400, error: 'Invalid request: nonce version 3 needs a challenge' });
    expect(fakeIo.requests(VIES_PORT)).toEqual([]);
  });
});

describe('every header the handler sends upstream is stripped before it is returned, or on the safe list with its reason (security review E3)', () => {
  it.each([
    ['VIES', [VIES_PORT], () => {
      fakeIo.reply(VIES_PORT, httpReply(200, VIES_VALID, { 'Content-Type': 'text/xml; charset=UTF-8' }));
      return ask({ countryCode: 'PT', vatNumber: '503504564' }, { challenge: CHALLENGE, nonceVersion: 3 });
    }],
    ['HMRC (its bearer token goes upstream: stripped)', [HMRC_PORT], () => {
      fakeIo.reply(HMRC_PORT, httpReply(200, HMRC_REGISTERED, { 'Content-Type': 'application/json' }));
      return ask({ countryCode: 'GB', vatNumber: '123456789', hmrcAccessToken: 'testonly-hmrc-access-token-0001' }, { challenge: CHALLENGE, nonceVersion: 3 });
    }],
  ] as const)('%s: nothing unclassified sent, nothing unsafe returned in the opening', async (_label, ports, run) => {
    const res = await run();
    expect(res.success).toBe(true);
    const raw = ports.flatMap((port) => fakeIo.requests(port));
    expect(raw.length).toBeGreaterThan(0);
    expect(headerSafetyViolations({
      sent: headerNamesOfRawRequests(raw),
      returned: Object.keys(res.opening?.requestHeaders ?? {}),
      stripped: getHeadersToStrip(viesHandlerDef.policies),
    })).toEqual([]);
  });
});
