/**
 * The Stripe handler and the nonce version a request asks for, through the REAL handler factory.
 *
 * MOCK BOUNDARY: the vsock socket to the host's proxy (and TLS over it) and the NSM device
 * (shared/src/__tests__/helpers/fakeEnclaveIo.ts); the clock and the attestation id are frozen
 * (helpers/frozenAnswer.ts) so an answer's bytes can be compared with the bytes of the release before.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('@tytle-enclaves/native', async () => (await import('../../../shared/src/__tests__/helpers/fakeEnclaveIo.js')).nativeModule);
vi.mock('node:tls', async () => (await import('../../../shared/src/__tests__/helpers/fakeEnclaveIo.js')).tlsModule);

import { createHandler, getHeadersToStrip } from '@tytle-enclaves/shared';
import type { EnclaveRequest } from '@tytle-enclaves/shared';
import { fakeIo, httpReply } from '../../../shared/src/__tests__/helpers/fakeEnclaveIo.js';
import { digestOf, frozenAnswerText } from '../../../shared/src/__tests__/helpers/frozenAnswer.js';
import { expectNonce3Answer } from '../../../shared/src/__tests__/helpers/nonce3Answer.js';
import { headerNamesOfRawRequests, headerSafetyViolations } from '../../../shared/src/__tests__/helpers/headerSafety.js';
import { STRIPE_PAYMENT_SCHEMA } from '../../../shared/src/bn254Codec.js';
import { stripePaymentHandlerDef, STRIPE_HOSTS } from '../stripePaymentHandler.js';
import { MANIFEST_HASH, STRIPE_API_VERSION } from '../manifest.js';

const CHARGE = { id: 'ch_3Pexample1', object: 'charge', amount: 5000, currency: 'eur', status: 'succeeded' };
const LIST_CHARGES = JSON.stringify({ object: 'list', data: [CHARGE, { ...CHARGE, id: 'ch_3Pexample2' }], has_more: true, url: '/v1/charges' });
const STRIPE_PORT = 8446;
const API_KEY = 'sk_test_51Example00000000000000';
const ACCT = 'acct_1Example0Connected';
const CHALLENGE = '0123456789abcdef'.repeat(4);

const handler = createHandler(stripePaymentHandlerDef, STRIPE_HOSTS);

function listCharges(extra: Partial<EnclaveRequest> = {}) {
  fakeIo.reply(STRIPE_PORT, httpReply(200, LIST_CHARGES, { 'Content-Type': 'application/json', 'Stripe-Account': ACCT }));
  const body = { operation: 'list_charges', apiKey: API_KEY, stripeAccount: ACCT, queryParams: { limit: '2' } };
  return handler({ id: 'req-1', url: 'https://api.stripe.com/v1/charges', method: 'POST', headers: {}, body: JSON.stringify(body), ...extra });
}

beforeEach(() => {
  fakeIo.reset();
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

// The SHA-256 of each answer's bytes as the release before this one wrote them (recorded on it, with the same frozen
// clock and id): a request that names no nonce version gets exactly that answer.
const BEFORE = {
  noChallenge: 'b75a5a7ee5cd53229afe725c2f042f3a392088ea24d707595d5151c52a348069',
  challenge: '727d757af7520f997515e2ff3f6ed42174c530e2943d3be11044f4531f213778',
};

describe('a request that names no nonce version: the answer of the release before, byte for byte (lock)', () => {
  it('no challenge (nonce version 1)', async () => {
    expect(digestOf(await frozenAnswerText(() => listCharges()))).toBe(BEFORE.noChallenge);
  });

  it('a challenge (nonce version 2)', async () => {
    expect(digestOf(await frozenAnswerText(() => listCharges({ challenge: CHALLENGE })))).toBe(BEFORE.challenge);
  });
});

const field = (name: string) => STRIPE_PAYMENT_SCHEMA.find((f) => f.name === name)!;

describe('a request that asks for nonce version 3: stripe_payment vector version 2, the call\'s shape in the clear (red)', () => {
  it('a connected account\'s charges: the account id is in the opening (a header), never in the clear', async () => {
    const res = await listCharges({ challenge: CHALLENGE, nonceVersion: 3 });
    expectNonce3Answer(res, {
      providerId: 'stripe_payment',
      vectorVersion: 2,
      challenge: CHALLENGE,
      disclosed: [
        { def: field('operation'), value: 'list_charges' },
        { def: field('objectType'), value: 'list' },
        { def: field('totalCount'), value: 2 },
        { def: field('hasMore'), value: 1 },
        { def: field('livemode'), value: 0 },
      ],
      request: {
        url: 'https://api.stripe.com/v1/charges?limit=2',
        method: 'GET',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Stripe-Version': STRIPE_API_VERSION, 'Stripe-Account': ACCT, 'x-manifest-hash': MANIFEST_HASH },
      },
    }, fakeIo.nsmAsks);
    // The API key went to Stripe only: never in the answer, nor in the request it hashed
    expect(JSON.stringify(res)).not.toContain(API_KEY);
  });
});

describe('every header the handler sends upstream is stripped before it is returned, or on the safe list with its reason (security review E3)', () => {
  it.each([
    ['a connected account\'s charges (its API key goes upstream: stripped)', [STRIPE_PORT], () => listCharges({ challenge: CHALLENGE, nonceVersion: 3 })],
  ] as const)('%s: nothing unclassified sent, nothing unsafe returned in the opening', async (_label, ports, run) => {
    const res = await run();
    expect(res.success).toBe(true);
    const raw = ports.flatMap((port) => fakeIo.requests(port));
    expect(raw.length).toBeGreaterThan(0);
    expect(headerSafetyViolations({
      sent: headerNamesOfRawRequests(raw),
      returned: Object.keys(res.opening?.requestHeaders ?? {}),
      stripped: getHeadersToStrip(stripePaymentHandlerDef.policies),
    })).toEqual([]);
  });
});
