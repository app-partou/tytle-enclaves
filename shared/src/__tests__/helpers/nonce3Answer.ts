/**
 * What every nonce-3 answer must hold, recomputed in a test from the answer's own public parts (`attestation`) and its
 * opening (the sibling field `opening`, never inside the attestation), by the
 * written recipe (VERIFICATION.md, "Nonce Version 3") with SHA-256 and the Poseidon2 the golden vectors and the
 * reference test vector pin (poseidon2.ts). A handler's test names what it expects in the clear (the provider, the
 * vector version, the disclosed words, the request it hashed); this checks the rest.
 */
import crypto from 'node:crypto';
import { expect } from 'vitest';
import { poseidon2Hash } from '../../poseidon2.js';
import { ANSWER_DOMAIN, providerFieldOf, type EnclaveProviderId } from '../../answerFormat.js';
import { encodeFieldElements, type FieldDef } from '../../bn254Codec.js';
import type { EnclaveResponse } from '../../types.js';
import type { NsmAsk } from './fakeNsm.js';

const sha256 = (data: string | Buffer) => crypto.createHash('sha256').update(data).digest('hex');
const hex64 = (n: bigint) => n.toString(16).padStart(64, '0');

export interface Nonce3Expectation {
  providerId: EnclaveProviderId;
  vectorVersion: number;
  challenge: string;
  /** The disclosed fields' values, in the vector's order, with their encodings: encoded here by the codec. */
  disclosed: Array<{ def: FieldDef; value: string | number }>;
  request: { url: string; method: string; headers: Record<string, string> };
}

/** Checks `res` is a nonce-3 answer of `want` that the NSM was asked to sign (`asks`: its attestation asks). */
export function expectNonce3Answer(res: EnclaveResponse, want: Nonce3Expectation, asks: readonly NsmAsk[]): void {
  expect(res.success).toBe(true);
  const att = res.attestation as unknown as Record<string, unknown>;
  expect(att).toMatchObject({
    nonceVersion: 3,
    providerId: want.providerId,
    vectorVersion: want.vectorVersion,
    challenge: want.challenge,
  });
  for (const plain of ['responseHash', 'apiEndpoint', 'apiMethod', 'bn254Hash']) expect(att).not.toHaveProperty(plain);
  // The opening travels beside the attestation, never in it: a caller may forward the attestation as it is.
  for (const part of ['salt', 'requestHash', 'requestUrl', 'requestMethod', 'requestHeaders']) expect(att).not.toHaveProperty(part);
  const opening = res.opening;
  expect(opening).toMatchObject({
    requestUrl: want.request.url,
    requestMethod: want.request.method,
    requestHeaders: want.request.headers,
  });
  expect(JSON.stringify(opening?.requestHeaders)).toBe(JSON.stringify(want.request.headers));

  const salt = opening?.salt as string;
  expect(salt).toMatch(/^[0-9a-f]{62}$/);
  const requestHash = sha256(`${want.request.url}|${want.request.method}|${JSON.stringify(want.request.headers)}`);
  expect(opening?.requestHash).toBe(requestHash);
  expect(att.requestCommitment).toBe(sha256(Buffer.concat([Buffer.from(salt, 'hex'), Buffer.from(requestHash, 'hex')])));

  const vector = Buffer.from(res.bn254 as string, 'base64');
  expect(res.rawBody).toBe(res.bn254);
  const words = Array.from({ length: vector.length / 32 }, (_, i) => BigInt(`0x${vector.subarray(i * 32, (i + 1) * 32).toString('hex')}`));
  const answer = hex64(poseidon2Hash([ANSWER_DOMAIN, providerFieldOf(want.providerId), BigInt(want.vectorVersion), ...words, BigInt(`0x${salt}`)]));
  expect(att.answerCommitment).toBe(answer);

  const disclosed = want.disclosed.map(({ def, value }) => encodeFieldElements([def], { [def.name]: value }).toString('hex')).join(',');
  expect(att.disclosed).toBe(disclosed);

  const preimage = `tytle/format.enclave-nonce/3|${want.providerId}|${want.vectorVersion}|${disclosed}|${answer}|${att.requestCommitment}|${att.timestamp}|${want.challenge}`;
  expect(att.nonce).toBe(sha256(Buffer.from(preimage, 'utf8')));
  expect(asks.map((a) => a.nonce?.toString('hex'))).toEqual([att.nonce]);
  expect(asks.map((a) => a.userData?.toString('hex'))).toEqual([answer]);
}
