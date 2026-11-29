/**
 * THE GUARD of the headers an enclave handler sends upstream (security review E3). A nonce-3 answer returns the request
 * it hashed - its header object, secrets stripped - in the clear to its caller (the answer's `opening`), so a secret
 * header that is not stripped would be returned as it was sent. Every header a handler sends upstream, and every header
 * its answer returns, must be one of:
 * - stripped before it is hashed or returned: in the handler's strip list (its manifest's header_strip policies, STRIP_AUTH);
 * - on SAFE_HEADERS below, with the reason it is no secret. An entry marked `upstreamOnly` may be sent, and must never be
 *   returned.
 * A header that is neither fails the guard: a future secret header is classified before it can ship. Each handler
 * package runs the guard over its own lookups (src/__tests__/nonceVersion.factory.test.ts), through the real handler
 * factory, with the upstream faked (fakeEnclaveIo.ts records what was written to it).
 */

export interface SafeHeader {
  /** Why the header carries no secret. */
  reason: string;
  /** Sent upstream only: it must never be in what an answer returns. */
  upstreamOnly?: true;
}

/** Header names in lower case (HTTP names headers in any case). */
export const SAFE_HEADERS: Readonly<Record<string, SafeHeader>> = Object.freeze({
  host: { reason: 'Written by httpProxy itself: the allowlisted host', upstreamOnly: true },
  connection: { reason: 'Written by httpProxy itself: close', upstreamOnly: true },
  'content-length': { reason: 'Written by httpProxy itself: the length of the body', upstreamOnly: true },
  accept: { reason: 'The media type the handler asks for' },
  'accept-language': { reason: 'The language SICAE answers in' },
  'content-type': { reason: 'The media type of the body the handler sends' },
  'user-agent': { reason: 'A fixed browser string SICAE is asked with' },
  referer: { reason: 'The SICAE form page\'s own address' },
  origin: { reason: 'The SICAE site\'s own origin' },
  soapaction: { reason: 'The VIES SOAP action (empty)' },
  'stripe-version': { reason: 'The Stripe API version the manifest pins' },
  'stripe-account': { reason: 'The connected account asked: an account id, part of the request the opening proves' },
  cookie: {
    reason: 'SICAE: the anonymous session cookie sicae.pt set on the GET of the same request, no one\'s credential; '
      + 'never in what the answer returns',
    upstreamOnly: true,
  },
  countrycode: { reason: 'VIES: the country asked, a request parameter reported as a header (disclosed in the clear anyway)' },
  vatnumber: { reason: 'VIES: the number asked, a request parameter reported as a header; the opening exists to prove it, and goes to the caller alone' },
  nif: { reason: 'SICAE: the number asked, a request parameter reported as a header; the opening exists to prove it, and goes to the caller alone' },
  'x-manifest-hash': { reason: 'The handler manifest\'s public hash, added by the handler factory' },
});

/** The header names of raw HTTP/1.1 requests (as fakeEnclaveIo.ts records what a handler wrote upstream). */
export function headerNamesOfRawRequests(raw: readonly string[]): string[] {
  return raw.flatMap((request) => {
    const head = request.split('\r\n\r\n')[0] ?? '';
    return head.split('\r\n').slice(1).map((line) => line.slice(0, line.indexOf(':')).trim()).filter((name) => name !== '');
  });
}

/**
 * The violations of the guard, one line each (empty when it holds): `sent` the header names written upstream, `returned`
 * the names of the header object the answer returns (its opening's requestHeaders), `stripped` the handler's strip list.
 */
export function headerSafetyViolations(o: { sent: readonly string[]; returned: readonly string[]; stripped: readonly string[] }): string[] {
  const stripped = new Set(o.stripped.map((n) => n.toLowerCase()));
  const safe = (name: string): SafeHeader | undefined => (Object.hasOwn(SAFE_HEADERS, name) ? SAFE_HEADERS[name] : undefined);
  const violations = new Set<string>();
  for (const name of o.sent.map((n) => n.toLowerCase())) {
    if (!stripped.has(name) && safe(name) === undefined) violations.add(`${name}: sent upstream, neither stripped nor on the safe list`);
  }
  for (const name of o.returned.map((n) => n.toLowerCase())) {
    if (stripped.has(name)) violations.add(`${name}: on the strip list, yet returned`);
    else if (safe(name) === undefined) violations.add(`${name}: returned, and not on the safe list`);
    else if (safe(name)?.upstreamOnly) violations.add(`${name}: safe upstream only, yet returned`);
  }
  return [...violations].sort();
}
