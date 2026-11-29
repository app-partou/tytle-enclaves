/**
 * Nonce version 3 in the verify CLI.
 *
 * - The CLI's copies of the recipes (lib/answerFormat.ts, lib/poseidon2.ts, lib/generated/enclaveFormats.ts) are the
 *   enclaves' own files byte for byte (drift lock): the CLI computes with the text the enclave signs with.
 * - Its nonce recipe gives the golden vectors' nonces (shared/src/__tests__/fixtures/enclave-answer-vectors.json,
 *   computed from the published formula alone), for every provider.
 * - runVerification on AWS-shaped nonce-3 documents (helpers/syntheticNsm.ts buildAnswerDoc) over those vectors: a
 *   genuine one passes every check, with and without its opening; each tampered part fails exactly its own check.
 *
 * As in e2e.test.ts, ONE module is swapped: the trust anchor returns the synthetic root. The network is replaced by
 * --pcr0, and the report is read where the CLI writes it, the console.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runVerification, type VerifyOptions } from '../commands/verify.js';
import { verifyNonce } from '../lib/nonce.js';
import type { AnswerAttestationDocument, ServiceName } from '../lib/types.js';
import { buildAnswerDoc, CHAINS, SIGNED_AT_SEC, type AnswerParts } from './helpers/syntheticNsm.js';

const anchor = vi.hoisted(() => ({ pem: '' }));
vi.mock('../lib/trustAnchor.js', async () => {
  const { X509Certificate } = await import('node:crypto');
  return { getAwsNitroRootCa: () => new X509Certificate(anchor.pem) };
});

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const read = (rel: string) => readFileSync(path.join(ROOT, rel), 'utf8');

interface GoldenAnswer {
  inputs: {
    providerId: string;
    vectorVersion: number;
    vectorHex: string;
    salt: string;
    request: { url: string; method: string; headers: Record<string, string> };
    requestHash: string;
    timestamp: number;
    challenge: string;
  };
  outputs: { answerCommitment: string; requestCommitment: string; disclosed: string; nonce: string };
}
const GOLDEN = JSON.parse(read('shared/src/__tests__/fixtures/enclave-answer-vectors.json')) as { vectors: Record<string, GoldenAnswer> };
const ANSWER_VECTORS = Object.entries(GOLDEN.vectors).filter(([name]) => name.startsWith('nonce@3+answer@1/'));

const SERVICE_OF: Record<string, ServiceName> = {
  vies: 'vies', sicae: 'sicae', stripe_payment: 'stripe-payment', monerium_payment: 'monerium-payment',
};

function partsOf({ inputs, outputs }: GoldenAnswer): AnswerParts {
  return {
    providerId: inputs.providerId,
    vectorVersion: inputs.vectorVersion,
    disclosed: outputs.disclosed,
    answerCommitment: outputs.answerCommitment,
    requestCommitment: outputs.requestCommitment,
    nonce: outputs.nonce,
    timestamp: inputs.timestamp,
    challenge: inputs.challenge,
    opening: {
      salt: inputs.salt,
      vector: Buffer.from(inputs.vectorHex, 'hex').toString('base64'),
      requestHash: inputs.requestHash,
      requestUrl: inputs.request.url,
      requestMethod: inputs.request.method,
      requestHeaders: inputs.request.headers,
    },
  };
}

describe('the CLI computes with the enclaves\' own text (drift lock)', () => {
  it.each([
    ['shared/src/answerFormat.ts', 'verify/src/lib/answerFormat.ts'],
    ['shared/src/poseidon2.ts', 'verify/src/lib/poseidon2.ts'],
    ['shared/src/generated/enclaveFormats.ts', 'verify/src/lib/generated/enclaveFormats.ts'],
  ])('%s is %s, byte for byte', (enclave, cli) => {
    expect(read(cli)).toBe(read(enclave));
  });
});

describe('the nonce-3 recipe gives the golden vectors\' nonces', () => {
  it('the golden vectors are signed at the synthetic chain\'s time', () => {
    expect(new Set(ANSWER_VECTORS.map(([, v]) => v.inputs.timestamp))).toEqual(new Set([SIGNED_AT_SEC]));
  });

  it.each(ANSWER_VECTORS)('%s', (_name, golden) => {
    const { document } = buildAnswerDoc(partsOf(golden));
    expect(verifyNonce(document)).toEqual({ valid: true, expected: golden.outputs.nonce, actual: golden.outputs.nonce });
  });

  it('a part that is not of its shape is invalid, and says which (red)', () => {
    const [, golden] = ANSWER_VECTORS[0];
    const { document } = buildAnswerDoc(partsOf(golden));
    expect(verifyNonce({ ...document, disclosed: '' })).toMatchObject({ valid: false, error: expect.stringMatching(/^nonce version 3: disclosed must be 2 words/) });
    expect(verifyNonce({ ...document, providerId: 'stripe' })).toMatchObject({ valid: false, error: 'nonce version 3: not an enclave provider: stripe' });
    expect(verifyNonce({ ...document, challenge: 'C'.repeat(64) })).toMatchObject({ valid: false, error: 'nonce version 3: the challenge is 64 lowercase hex' });
  });
});

const MINUTE_MS = 60_000;
const NOW_MS = SIGNED_AT_SEC * 1000 + 3 * 24 * 60 * MINUTE_MS;
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'verify-answer-'));
  anchor.pem = CHAINS.main().anchorPem;
  vi.useFakeTimers({ toFake: ['Date'], now: NOW_MS });
  vi.stubGlobal('fetch', vi.fn(async () => {
    throw new Error('no network in tests');
  }));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const write = (name: string, content: string): string => {
  const file = path.join(dir, name);
  writeFileSync(file, content);
  return file;
};
const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');

/** Run the CLI's verification on `document`, as `verify --service <s> --attestation <file> --pcr0 <its PCR0> --skip-build`. */
async function run(document: AnswerAttestationDocument, service: ServiceName, options: Partial<VerifyOptions> = {}) {
  const lines: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    lines.push(stripAnsi(args.map(String).join(' ')));
  });
  let ok: boolean;
  try {
    ok = await runVerification({
      service,
      attestation: write('attestation.json', JSON.stringify(document)),
      skipBuild: true,
      pcr0: document.pcrs.pcr0,
      ...options,
    });
  } finally {
    spy.mockRestore();
  }
  const checks: Array<[string, boolean]> = [];
  const skipped: string[] = [];
  for (const line of lines.flatMap((l) => l.split('\n'))) {
    const check = /^║  \[(PASS|FAIL|SKIP)\] (.+?) *║$/.exec(line);
    if (check?.[1] === 'SKIP') skipped.push(check[2]);
    else if (check) checks.push([check[2], check[1] === 'PASS']);
  }
  return { ok, checks, skipped, failed: checks.filter(([, passed]) => !passed).map(([name]) => name), output: lines.join('\n') };
}

/** Every check a nonce-3 run with --pcr0, an opening that names the request, and --skip-build runs, in report order. */
const ALL_CHECKS = [
  'COSE_Sign1 signature valid',
  'Certificate chain roots to AWS Nitro CA',
  'Enclave ran in release mode (PCR0 not all zeroes)',
  'Nonce matches recomputed value',
  'The nonce names the service verified',
  'COSE payload nonce matches application nonce',
  'Attestation time agrees with the signed NSM time',
  'Signed time is under a year old, not in the future',
  'COSE user_data equals answerCommitment',
  'answerCommitment is Poseidon2 of the vector and the salt (opening)',
  'disclosed is the vector\'s disclosed words (opening)',
  'requestCommitment is SHA-256(salt || requestHash) (opening)',
  'requestHash is SHA-256 of the request (opening)',
  'PCR0 matches published value (API)',
];

describe('runVerification on a nonce-3 document', () => {
  it.each(ANSWER_VECTORS)('%s: a genuine one with its opening passes every check (red)', async (_name, golden) => {
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, SERVICE_OF[golden.inputs.providerId], { opening: write('opening.json', JSON.stringify(opening)) });
    expect(r.checks).toEqual(ALL_CHECKS.map((name) => [name, true]));
    expect(r.ok).toBe(true);
    expect(r.output).toContain('Nonce matches recomputed SHA-256(tytle/format.enclave-nonce/3|providerId|vectorVersion|disclosed|answerCommitment|requestCommitment|timestamp|challenge)');
  });

  it('without its opening it passes on what the document signs, and says the disclosed outcome in plain words (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'vies');
    expect(r.failed).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.output).toContain('No opening given (--opening, --bn254)');
    expect(r.output).toContain('  disclosed      countryCode="DE", valid=1');
    expect(r.output).toContain('  attestationId  "enc-synthetic"');
  });

  it('the vector by --bn254 and the salt by --opening: the answer commitment is recomputed (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/sicae-2'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'sicae', { bn254: write('vector.b64', opening.vector), opening: write('opening.json', JSON.stringify({ salt: opening.salt })) });
    expect(r.failed).toEqual([]);
    expect(r.checks.map(([name]) => name)).toContain('answerCommitment is Poseidon2 of the vector and the salt (opening)');
  });

  // The opening is the answer's own field `opening`, beside the attestation and never inside it (security review E1): a
  // document that carries a part of it is no enclave's, and the CLI takes the opening only from --opening (and --bn254).
  it.each(['salt', 'requestHash', 'requestUrl', 'requestMethod', 'requestHeaders'] as const)(
    'a document that carries the opening\'s %s is refused: the opening comes only from its own field (--opening) (red)',
    async (part) => {
      const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
      const { document, opening } = buildAnswerDoc(partsOf(golden));
      const withPart = { ...document, [part]: opening[part] } as unknown as AnswerAttestationDocument;
      await expect(run(withPart, 'vies')).rejects.toThrow(`Attestation field ${part} belongs to the opening`);
      await expect(run(withPart, 'vies', { opening: write('opening.json', JSON.stringify(opening)) })).rejects.toThrow('--opening');
    },
  );

  // A server that keeps no request hash for a version-3 answer (it is part of the opening) sends its full view with
  // requestHash null, beside the legacy fields it has no value for: null is "not given", never a malformed opening.
  it('a full-view document (requestHash, responseHash and apiEndpoint null) is read, and passes on what it signs (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const fullView = { ...document, responseHash: null, requestHash: null, apiEndpoint: null, apiMethod: 'POST' } as unknown as AnswerAttestationDocument;
    const r = await run(fullView, 'vies');
    expect(r.failed).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.output).toContain('No opening given (--opening, --bn254)');
    // ... and its holder's opening still opens it
    const opened = await run(fullView, 'vies', { opening: write('opening.json', JSON.stringify(opening)) });
    expect(opened.checks).toEqual(ALL_CHECKS.map((name) => [name, true]));
  });

  it('a vector given (--bn254) with no salt anywhere is a SKIPPED check, never a silent pass (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/sicae-2'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'sicae', { bn254: write('vector.b64', opening.vector) });
    expect(r.failed).toEqual([]);
    expect(r.skipped).toContain('answerCommitment is Poseidon2 of the vector and the salt (opening)');
    expect(r.output).toContain('Not verified: the vector given was not checked against the answerCommitment: no salt (--opening)');
    expect(r.output).not.toContain('Result: ALL CHECKS PASSED');
  });

  it('a request hash given with no salt is a SKIPPED check too (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'vies', { opening: write('opening.json', JSON.stringify({ requestHash: opening.requestHash })) });
    expect(r.failed).toEqual([]);
    expect(r.skipped).toContain('requestCommitment is SHA-256(salt || requestHash) (opening)');
    expect(r.output).toContain('Not verified: the requestHash given was not checked against the requestCommitment: no salt (--opening)');
  });

  it('a document of one enclave verified as another: the provider check fails (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/stripe_payment-2'];
    const { document } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'vies');
    expect(r.failed).toEqual(['The nonce names the service verified']);
    expect(r.ok).toBe(false);
  });

  it('another disclosed outcome than the one signed: the nonce fails (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-invalid'];
    const valid = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document } = buildAnswerDoc(partsOf(golden));
    const r = await run({ ...document, disclosed: valid.outputs.disclosed }, 'vies');
    // The NSM signed the document's nonce; recomputed from the outcome it claims, it is another
    expect(r.failed).toEqual(['Nonce matches recomputed value']);
  });

  it('🔴 a nonce with one hex character more fails both nonce checks: hex is compared at its exact length (security review E5)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document } = buildAnswerDoc(partsOf(golden));
    const r = await run({ ...document, nonce: `${document.nonce}0` }, 'vies');
    expect(r.failed).toEqual(['Nonce matches recomputed value', 'COSE payload nonce matches application nonce']);
    expect(r.ok).toBe(false);
  });

  it('a user_data that is not the answer commitment fails the data binding (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/monerium_payment-1'];
    const { document } = buildAnswerDoc(partsOf(golden), { userData: Buffer.alloc(32, 7) });
    const r = await run(document, 'monerium-payment');
    expect(r.failed).toEqual(['COSE user_data equals answerCommitment']);
  });

  it('an opening with another salt opens neither commitment (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const r = await run(document, 'vies', { opening: write('opening.json', JSON.stringify({ ...opening, salt: '00'.repeat(31) })) });
    expect(r.failed).toEqual([
      'answerCommitment is Poseidon2 of the vector and the salt (opening)',
      'requestCommitment is SHA-256(salt || requestHash) (opening)',
    ]);
  });

  it('an opening with another vector or another request fails exactly its own check (red)', async () => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const other = GOLDEN.vectors['nonce@3+answer@1/vies-2-invalid'];
    const { document, opening } = buildAnswerDoc(partsOf(golden));
    const otherVector = Buffer.from(other.inputs.vectorHex, 'hex').toString('base64');
    const r1 = await run(document, 'vies', { opening: write('o1.json', JSON.stringify({ ...opening, vector: otherVector })) });
    expect(r1.failed).toEqual(['answerCommitment is Poseidon2 of the vector and the salt (opening)', 'disclosed is the vector\'s disclosed words (opening)']);
    const r2 = await run(document, 'vies', { opening: write('o2.json', JSON.stringify({ ...opening, requestHeaders: { ...opening.requestHeaders, vatNumber: '000000000' } })) });
    expect(r2.failed).toEqual(['requestHash is SHA-256 of the request (opening)']);
  });

  it.each([
    ['no providerId', (d: Record<string, unknown>) => { delete d.providerId; }, /providerId must name an enclave provider/],
    ['a vectorVersion the provider never signed', (d: Record<string, unknown>) => { d.vectorVersion = 9; }, /vies has no vector version 9/],
    ['no challenge', (d: Record<string, unknown>) => { delete d.challenge; }, /a version-3 document always has one/],
    ['an answerCommitment that is not 64 hex', (d: Record<string, unknown>) => { d.answerCommitment = 'x'; }, /answerCommitment must be 64 lowercase hex/],
    ['a salt, of any shape (the opening\'s, never the document\'s)', (d: Record<string, unknown>) => { d.salt = 'ab'; }, /salt belongs to the opening/],
    ['a requestHash (null is "not given"; any value is the opening\'s)', (d: Record<string, unknown>) => { d.requestHash = 'not-a-hash'; }, /requestHash belongs to the opening/],
    ['a requestHash that is a number', (d: Record<string, unknown>) => { d.requestHash = 7; }, /requestHash belongs to the opening/],
  ])('a document with %s is refused when it is read (red)', async (_label, edit, error) => {
    const golden = GOLDEN.vectors['nonce@3+answer@1/vies-2-valid'];
    const { document } = buildAnswerDoc(partsOf(golden));
    const d = { ...document } as Record<string, unknown>;
    edit(d);
    await expect(run(d as unknown as AnswerAttestationDocument, 'vies')).rejects.toThrow(error);
  });
});
