/**
 * The nonce-3 recipes (answerFormat.ts), their Poseidon2 (poseidon2.ts) and their generated constants
 * (generated/enclaveFormats.ts), held to values computed elsewhere:
 * - the Poseidon2 permutation to the Poseidon2 reference implementation's published test vector for BN254, width 4;
 * - the recipes to the golden vectors (fixtures/enclave-answer-vectors.json, a generated copy of the verifier's, computed
 *   from the published formula alone, never through this code), byte for byte, for every provider;
 * - the generated constants to the codec this repository encodes with (bn254Codec.ts): its schemas are the newest vector
 *   version of each provider, and each provider's field is its short-string encoding.
 * Nothing is mocked: every function here is pure.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { poseidon2Hash, poseidon2Permute } from '../poseidon2.js';
import {
  ANSWER_DOMAIN,
  ANSWER_TAG_INPUTS,
  BN254_FIELD_MODULUS,
  ENCLAVE_PROVIDER_IDS,
  NONCE_V3_PREFIX,
  answerCommitmentOf,
  disclosedEntriesOf,
  disclosedOf,
  nonceV3Of,
  nonceV3PreimageOf,
  providerFieldOf,
  requestCommitmentOf,
  requestHashOf,
  schemaOfVectorVersion,
  vectorVersionOf,
  vectorVersionsOf,
  type EnclaveProviderId,
} from '../answerFormat.js';
import {
  BN254_MODULUS,
  MONERIUM_PAYMENT_SCHEMA,
  SICAE_SCHEMA,
  STRIPE_PAYMENT_SCHEMA,
  VIES_SCHEMA,
  encodeFieldElements,
  type FieldDef,
} from '../bn254Codec.js';

interface GoldenAnswer {
  inputs: {
    providerId: EnclaveProviderId;
    vectorVersion: number;
    values: Record<string, string | number | null>;
    vectorHex: string;
    salt: string;
    request: { url: string; method: string; headers: Record<string, string> };
    requestHash: string;
    timestamp: number;
    challenge: string;
  };
  outputs: {
    domAnswer: string;
    providerField: string;
    answerCommitment: string;
    requestCommitment: string;
    disclosed: string;
    noncePreimage: string;
    nonce: string;
  };
}

const GOLDEN = JSON.parse(readFileSync(new URL('./fixtures/enclave-answer-vectors.json', import.meta.url), 'utf8')) as {
  vectors: Record<string, GoldenAnswer>;
};
const ANSWER_VECTORS = Object.entries(GOLDEN.vectors).filter(([name]) => name.startsWith('nonce@3+answer@1/'));

/** The codec's schema each provider's enclave encodes with today. */
const CODEC_SCHEMAS: Record<EnclaveProviderId, FieldDef[]> = {
  vies: VIES_SCHEMA,
  sicae: SICAE_SCHEMA,
  stripe_payment: STRIPE_PAYMENT_SCHEMA,
  monerium_payment: MONERIUM_PAYMENT_SCHEMA,
};

const hex64 = (n: bigint) => n.toString(16).padStart(64, '0');

describe('Poseidon2 over BN254, width 4', () => {
  it('the permutation of [0, 1, 2, 3] is the reference implementation\'s published test vector', () => {
    expect(poseidon2Permute([0n, 1n, 2n, 3n]).map(hex64)).toEqual([
      '01bd538c2ee014ed5141b29e9ae240bf8db3fe5b9a38629a9647cf8d76c01737',
      '239b62e7db98aa3a2a8f6a0d2fa1709e7a35959aa6c7034814d9daa90cbac662',
      '04cbb44c61d928ed06808456bf758cbf0c18d1e15a7b6dbc8245fa7515d5e3cb',
      '2e11c5cff2a22c64d01304b778d78f6998eff1ab73163a35603f54794c30847a',
    ]);
  });

  it('the hash is the verifier\'s: three inputs of different lengths, values from its Poseidon2', () => {
    expect(hex64(poseidon2Hash([]))).toBe('18dfb8dc9b82229cff974efefc8df78b1ce96d9d844236b496785c698bc6732e');
    expect(hex64(poseidon2Hash([1n, 2n]))).toBe('038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383');
    expect(hex64(poseidon2Hash(Array.from({ length: 12 }, (_, i) => BigInt(i))))).toBe('04f1f5394c02a3cbe29386ea8a540223cd3cbf0edb3fb7b51a7ac8d02a9321a3');
  });

  it('binds the input length: zeros appended give another hash', () => {
    expect(poseidon2Hash([1n, 2n, 0n])).not.toBe(poseidon2Hash([1n, 2n]));
    expect(poseidon2Hash([0n, 0n, 0n])).not.toBe(poseidon2Hash([]));
  });

  it('refuses a value that is not a field element', () => {
    expect(() => poseidon2Hash([BN254_FIELD_MODULUS])).toThrow(/field element/);
    expect(() => poseidon2Hash([-1n])).toThrow(/field element/);
    expect(() => poseidon2Permute([0n, 1n, 2n])).toThrow(/4 field elements/);
  });
});

describe('the generated constants', () => {
  it('the answer domain is Poseidon2 of its tag inputs: the format tag \'tyfm\', the format id, version 1', () => {
    expect(ANSWER_TAG_INPUTS).toEqual([0x7479666dn, BigInt(`0x${Buffer.from('format.enclave-answer', 'ascii').toString('hex')}`), 1n]);
    expect(poseidon2Hash([...ANSWER_TAG_INPUTS])).toBe(ANSWER_DOMAIN);
  });

  it('the nonce prefix is the format\'s, and the modulus the codec\'s', () => {
    expect(NONCE_V3_PREFIX).toBe('tytle/format.enclave-nonce/3|');
    expect(BN254_FIELD_MODULUS).toBe(BN254_MODULUS);
  });

  it.each(ENCLAVE_PROVIDER_IDS)('%s: its field is the codec\'s short-string encoding of its name', (providerId) => {
    const word = encodeFieldElements([{ name: 'p', encoding: 'shortString' }], { p: providerId });
    expect(hex64(providerFieldOf(providerId))).toBe(word.toString('hex'));
  });

  it.each(ENCLAVE_PROVIDER_IDS)('%s: the codec\'s schema is its newest vector version, field by field (drift lock)', (providerId) => {
    const versions = vectorVersionsOf(providerId);
    const newest = versions[versions.length - 1];
    const codec = CODEC_SCHEMAS[providerId];
    expect(codec.map((f) => ({ name: f.name, encoding: f.encoding, jsType: f.jsType ?? 'string' }))).toEqual(newest);
    expect(vectorVersionOf(providerId, codec)).toBe(versions.length);
  });

  it('the vector version of each schema today: vies 2, sicae 2, stripe_payment 2, monerium_payment 1', () => {
    expect(Object.fromEntries(ENCLAVE_PROVIDER_IDS.map((p) => [p, vectorVersionOf(p, CODEC_SCHEMAS[p])])))
      .toEqual({ vies: 2, sicae: 2, stripe_payment: 2, monerium_payment: 1 });
  });

  it('a schema no version of the provider signed has no vector version', () => {
    expect(() => vectorVersionOf('vies', SICAE_SCHEMA)).toThrow(/no vector version of vies/);
    expect(() => schemaOfVectorVersion('monerium_payment', 2)).toThrow(/has no vector version 2/);
  });
});

describe('the golden vectors: the recipes give every output byte for byte', () => {
  it('there is one for every provider', () => {
    expect([...new Set(ANSWER_VECTORS.map(([, v]) => v.inputs.providerId))].sort()).toEqual([...ENCLAVE_PROVIDER_IDS].sort());
  });

  it.each(ANSWER_VECTORS)('%s', (_name, { inputs, outputs }) => {
    const vector = Buffer.from(inputs.vectorHex, 'hex');
    // The codec this repository encodes with gives the vector the formula was computed over
    expect(encodeFieldElements(CODEC_SCHEMAS[inputs.providerId], inputs.values).toString('hex')).toBe(inputs.vectorHex);
    expect(`0x${hex64(ANSWER_DOMAIN)}`).toBe(outputs.domAnswer);
    expect(`0x${hex64(providerFieldOf(inputs.providerId))}`).toBe(outputs.providerField);

    const requestHash = requestHashOf(inputs.request.url, inputs.request.method, inputs.request.headers);
    expect(requestHash).toBe(inputs.requestHash);
    const answerCommitment = answerCommitmentOf({ providerId: inputs.providerId, vectorVersion: inputs.vectorVersion, vector, salt: inputs.salt });
    expect(answerCommitment).toBe(outputs.answerCommitment);
    const requestCommitment = requestCommitmentOf(inputs.salt, requestHash);
    expect(requestCommitment).toBe(outputs.requestCommitment);
    const disclosed = disclosedOf(inputs.providerId, inputs.vectorVersion, vector);
    expect(disclosed).toBe(outputs.disclosed);

    const fields = { providerId: inputs.providerId, vectorVersion: inputs.vectorVersion, disclosed, answerCommitment, requestCommitment, timestamp: inputs.timestamp, challenge: inputs.challenge };
    expect(nonceV3PreimageOf(fields)).toBe(outputs.noncePreimage);
    expect(nonceV3Of(fields)).toBe(outputs.nonce);
  });
});

describe('a malformed part is refused, never computed with', () => {
  const [, { inputs, outputs }] = ANSWER_VECTORS[0];
  const vector = Buffer.from(inputs.vectorHex, 'hex');
  const fields = {
    providerId: inputs.providerId, vectorVersion: inputs.vectorVersion, disclosed: outputs.disclosed,
    answerCommitment: outputs.answerCommitment, requestCommitment: outputs.requestCommitment, timestamp: inputs.timestamp, challenge: inputs.challenge,
  };

  it('a salt that is not 31 bytes of lowercase hex', () => {
    for (const salt of ['ab'.repeat(32), 'AB'.repeat(31), 'zz'.repeat(31)]) {
      expect(() => answerCommitmentOf({ providerId: inputs.providerId, vectorVersion: inputs.vectorVersion, vector, salt })).toThrow(/31 bytes/);
      expect(() => requestCommitmentOf(salt, inputs.requestHash)).toThrow(/31 bytes/);
    }
  });

  it('a vector of another length, or with a word not below the modulus', () => {
    expect(() => disclosedOf(inputs.providerId, inputs.vectorVersion, vector.subarray(32))).toThrow(/bytes, not/);
    const big = Buffer.from(vector);
    Buffer.from(hex64(BN254_FIELD_MODULUS), 'hex').copy(big, 0);
    expect(() => disclosedOf(inputs.providerId, inputs.vectorVersion, big)).toThrow(/not below the BN254 modulus/);
  });

  it('disclosed words of another count or shape, and every other field of the nonce', () => {
    expect(() => nonceV3PreimageOf({ ...fields, disclosed: fields.disclosed.split(',')[0] })).toThrow(/disclosed must be 2 words/);
    expect(() => nonceV3PreimageOf({ ...fields, disclosed: `${fields.disclosed.slice(0, -1)}A` })).toThrow(/disclosed must be/);
    expect(() => nonceV3PreimageOf({ ...fields, answerCommitment: 'x' })).toThrow(/answer commitment/);
    expect(() => nonceV3PreimageOf({ ...fields, requestCommitment: '' })).toThrow(/request commitment/);
    expect(() => nonceV3PreimageOf({ ...fields, timestamp: 1.5 })).toThrow(/timestamp/);
    expect(() => nonceV3PreimageOf({ ...fields, challenge: 'C'.repeat(64) })).toThrow(/challenge/);
    expect(() => nonceV3PreimageOf({ ...fields, vectorVersion: 1 })).toThrow(/no disclosed fields are defined for vies vector version 1/);
    expect(() => nonceV3PreimageOf({ ...fields, providerId: 'stripe' as EnclaveProviderId })).toThrow(/not an enclave provider/);
  });

  it('the disclosed words read back as their fields', () => {
    expect(disclosedEntriesOf('vies', 2, outputs.disclosed).map((e) => [e.name, e.word])).toEqual([['countryCode', 0x4445n], ['valid', 1n]]);
  });
});
