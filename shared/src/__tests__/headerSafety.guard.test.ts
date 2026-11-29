/**
 * The header guard itself (helpers/headerSafety.ts; security review E3): it catches what it exists for - a secret header
 * a future handler sends or returns - and reads raw requests as the fake upstream records them. Each handler package
 * runs it over its own lookups (src/__tests__/nonceVersion.factory.test.ts).
 */
import { describe, it, expect } from 'vitest';
import { SAFE_HEADERS, headerNamesOfRawRequests, headerSafetyViolations } from './helpers/headerSafety.js';
import { STRIP_AUTH } from '../policies.js';
import { getHeadersToStrip } from '../policyEngine.js';

const stripped = getHeadersToStrip([STRIP_AUTH]);

describe('headerSafetyViolations', () => {
  it('🔴 a secret header a handler sends that is neither stripped nor safe fails it, in any case', () => {
    expect(headerSafetyViolations({ sent: ['X-Api-Key'], returned: [], stripped })).toEqual(['x-api-key: sent upstream, neither stripped nor on the safe list']);
    expect(headerSafetyViolations({ sent: ['PROXY-AUTHORIZATION'], returned: [], stripped })).toEqual(['proxy-authorization: sent upstream, neither stripped nor on the safe list']);
  });

  it('🔴 a header returned in the opening that is not on the safe list, or safe upstream only, fails it', () => {
    expect(headerSafetyViolations({ sent: [], returned: ['X-Api-Key'], stripped })).toEqual(['x-api-key: returned, and not on the safe list']);
    expect(headerSafetyViolations({ sent: ['Cookie'], returned: ['Cookie'], stripped })).toEqual(['cookie: safe upstream only, yet returned']);
    expect(headerSafetyViolations({ sent: [], returned: ['authorization'], stripped })).toEqual(['authorization: on the strip list, yet returned']);
  });

  it('🔒 a stripped secret sent upstream, and safe headers sent and returned, hold it', () => {
    expect(headerSafetyViolations({
      sent: ['Host', 'Authorization', 'Accept', 'Stripe-Version', 'Connection', 'Content-Length'],
      returned: ['Accept', 'Stripe-Version', 'x-manifest-hash'],
      stripped,
    })).toEqual([]);
  });

  it('🔒 every safe entry names its reason, in lower case', () => {
    for (const [name, entry] of Object.entries(SAFE_HEADERS)) {
      expect(name).toBe(name.toLowerCase());
      expect(entry.reason.length).toBeGreaterThan(10);
    }
    expect(SAFE_HEADERS).not.toHaveProperty('authorization');
  });
});

describe('headerNamesOfRawRequests', () => {
  it('🔒 the names of each request\'s header lines, never its request line or body', () => {
    const raw = 'POST /x HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: text/xml\r\nConnection: close\r\nContent-Length: 7\r\n\r\nA: body';
    expect(headerNamesOfRawRequests([raw, 'GET / HTTP/1.1\r\nHost: b.invalid\r\n\r\n'])).toEqual(['Host', 'Content-Type', 'Connection', 'Content-Length', 'Host']);
  });
});
