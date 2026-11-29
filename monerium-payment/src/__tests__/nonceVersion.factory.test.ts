/**
 * The Monerium handler and the nonce version a request asks for, through the REAL handler factory.
 *
 * MOCK BOUNDARY: the vsock socket to the host's proxies (and TLS over it) and the NSM device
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
import { MONERIUM_PAYMENT_SCHEMA } from '../../../shared/src/bn254Codec.js';
import { moneriumPaymentHandlerDef, MONERIUM_HOSTS } from '../moneriumPaymentHandler.js';
import { MANIFEST_HASH } from '../manifest.js';

const ORDER_ID = '8c0fd7b1-01da-11ed-89c1-52c47a86c354';
const ORDER = JSON.stringify({
  id: ORDER_ID, kind: 'issue', profile: 'a78d8ff2-e51f-11ed-9e13-cacb9390199c', address: '0x59cFC408d310697f9D3598e1BE75B0157a072407',
  chain: 'gnosis', currency: 'eur', amount: '999',
  counterpart: { identifier: { standard: 'iban', iban: 'PT50000000000000000000000' }, details: { firstName: 'Example', lastName: 'Payer', country: 'PT' } },
  memo: 'Example payment', state: 'processed',
  meta: { placedAt: '2026-10-01T10:00:00.000000Z', processedAt: '2026-10-01T10:00:05.000000Z' },
});
const BALANCE = JSON.stringify({ jsonrpc: '2.0', id: 1, result: `0x${(999n * 10n ** 18n).toString(16).padStart(64, '0')}` });
const MONERIUM_PORT = 8447;
const RPC_PORT = 8448;
const CHALLENGE = '0123456789abcdef'.repeat(4);

const handler = createHandler(moneriumPaymentHandlerDef, MONERIUM_HOSTS);

function orderWithBalance(extra: Partial<EnclaveRequest> = {}) {
  fakeIo.reply(MONERIUM_PORT, httpReply(200, ORDER, { 'Content-Type': 'application/json' }));
  fakeIo.reply(RPC_PORT, httpReply(200, BALANCE, { 'Content-Type': 'application/json' }));
  const body = { operation: 'get_order_with_balance', accessToken: 'slBcjO-QTJGGMRbYTJHq8A', orderId: ORDER_ID };
  return handler({ id: 'req-1', url: `https://api.monerium.app/orders/${ORDER_ID}`, method: 'POST', headers: {}, body: JSON.stringify(body), ...extra });
}

beforeEach(() => {
  fakeIo.reset();
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

// The SHA-256 of each answer's bytes as the release before this one wrote them (recorded on it, with the same frozen
// clock and id): a request that names no nonce version gets exactly that answer.
const BEFORE = {
  noChallenge: '129050d3d4624029283b6f3acb01c3700df901ad1b548ebcfc857eb8b18b741c',
  challenge: '6167e883dcfc8ea9ce5c93497cf8ac8867ffc458a01144cf5aeca88b8a0db0b8',
};

describe('a request that names no nonce version: the answer of the release before, byte for byte (lock)', () => {
  it('no challenge (nonce version 1)', async () => {
    expect(digestOf(await frozenAnswerText(() => orderWithBalance()))).toBe(BEFORE.noChallenge);
  });

  it('a challenge (nonce version 2)', async () => {
    expect(digestOf(await frozenAnswerText(() => orderWithBalance({ challenge: CHALLENGE })))).toBe(BEFORE.challenge);
  });
});

const field = (name: string) => MONERIUM_PAYMENT_SCHEMA.find((f) => f.name === name)!;

describe('a request that asks for nonce version 3: monerium_payment vector version 1, the state and the currency in the clear (red)', () => {
  it('an order and its balance: the order id and the amount stay in the commitment', async () => {
    const res = await orderWithBalance({ challenge: CHALLENGE, nonceVersion: 3 });
    expectNonce3Answer(res, {
      providerId: 'monerium_payment',
      vectorVersion: 1,
      challenge: CHALLENGE,
      disclosed: [{ def: field('state'), value: 'processed' }, { def: field('currency'), value: 'eur' }],
      request: {
        url: `https://api.monerium.app/orders/${ORDER_ID}`,
        method: 'GET',
        headers: { Accept: 'application/vnd.monerium.api-v2+json', 'x-manifest-hash': MANIFEST_HASH },
      },
    }, fakeIo.nsmAsks);
    // The access token went to Monerium only
    expect(JSON.stringify(res)).not.toContain('slBcjO-QTJGGMRbYTJHq8A');
  });
});

describe('every header the handler sends upstream is stripped before it is returned, or on the safe list with its reason (security review E3)', () => {
  it.each([
    ['an order and its balance (its access token goes upstream: stripped)', [MONERIUM_PORT, RPC_PORT], () => orderWithBalance({ challenge: CHALLENGE, nonceVersion: 3 })],
  ] as const)('%s: nothing unclassified sent, nothing unsafe returned in the opening', async (_label, ports, run) => {
    const res = await run();
    expect(res.success).toBe(true);
    const raw = ports.flatMap((port) => fakeIo.requests(port));
    expect(raw.length).toBeGreaterThan(0);
    expect(headerSafetyViolations({
      sent: headerNamesOfRawRequests(raw),
      returned: Object.keys(res.opening?.requestHeaders ?? {}),
      stripped: getHeadersToStrip(moneriumPaymentHandlerDef.policies),
    })).toEqual([]);
  });
});
