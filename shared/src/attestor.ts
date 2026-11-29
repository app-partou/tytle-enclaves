/**
 * NSM Attestor — creates Nitro Enclave attestation documents.
 *
 * Flow:
 * 1. CBOR-encode the NSM request: {"Attestation": {"nonce": <bytes>, "user_data": <bytes or null>, "public_key": null}}
 * 2. Send via ioctl to /dev/nsm (through native addon)
 * 3. Decode COSE_Sign1 response: [protected, unprotected, payload, signature]
 * 4. Extract PCR0-2 from payload.pcrs Map<number, Buffer>
 *
 * Two kinds of data attestation (VERIFICATION.md, "The nonce"):
 * - attest(): nonce version 1 (no challenge) or 2 (the caller's challenge appended), user_data = SHA-256 of the
 *   vector. What every request that names no nonce version gets, byte for byte as before.
 * - attestAnswer(): nonce version 3, asked by name (the request's nonceVersion: 3) and always with a challenge: the
 *   nonce names the provider, the vector version, the disclosed outcome and two SALTED commitments (answerFormat.ts),
 *   and user_data is the answer commitment. The salt is 31 bytes from the NSM's own random number generator. It gives
 *   the public document and, apart from it, the opening: the answer carries them in two sibling fields.
 *
 * CBOR encoding/decoding is done in TypeScript (cbor npm) for auditability.
 * The Rust layer is just a thin ioctl wrapper.
 */

import crypto from 'node:crypto';
import cbor from 'cbor';
import { nsmRequest } from '@tytle-enclaves/native';
import {
  ANSWER_NONCE_VERSION,
  answerCommitmentOf,
  disclosedOf,
  nonceV3Of,
  requestCommitmentOf,
  requestHashOf,
  type EnclaveProviderId,
} from './answerFormat.js';

/**
 * A caller challenge: 32 bytes as 64 lowercase hex. The verifiers read a challenge by the same rule, so a challenge the
 * enclave signs is one they can check.
 */
export const CHALLENGE_PATTERN = /^[0-9a-f]{64}$/;

/** A challenge that is not 64 lowercase hex: refused before anything is fetched or signed. */
export class InvalidChallengeError extends Error {
  readonly code = 'INVALID_CHALLENGE' as const;
  constructor() {
    super('challenge must be 32 bytes of lowercase hex (64 characters)');
    this.name = 'InvalidChallengeError';
  }
}

/** Throws InvalidChallengeError unless `challenge` is absent or 64 lowercase hex. */
export function assertChallenge(challenge: unknown): asserts challenge is string | undefined {
  if (challenge !== undefined && (typeof challenge !== 'string' || !CHALLENGE_PATTERN.test(challenge))) {
    throw new InvalidChallengeError();
  }
}

/** A request's nonceVersion that is neither absent nor 3, or 3 without a challenge: refused before anything is fetched. */
export class InvalidNonceVersionError extends Error {
  readonly code = 'INVALID_NONCE_VERSION' as const;
  constructor(message: string) {
    super(message);
    this.name = 'InvalidNonceVersionError';
  }
}

/**
 * Throws InvalidNonceVersionError unless `nonceVersion` is absent, or is 3 with a challenge. Absent keeps every answer
 * as it was (version 1 without a challenge, 2 with one); any other value is refused, never read as another version.
 */
export function assertNonceVersion(nonceVersion: unknown, challenge: unknown): void {
  if (nonceVersion === undefined) return;
  if (nonceVersion !== ANSWER_NONCE_VERSION) {
    throw new InvalidNonceVersionError(`nonceVersion must be ${ANSWER_NONCE_VERSION} when given`);
  }
  if (challenge === undefined) {
    throw new InvalidNonceVersionError(`nonce version ${ANSWER_NONCE_VERSION} needs a challenge`);
  }
}

export interface AttestOptions {
  /** Hex for NSM user_data (e.g., SHA-256 of the BN254 field elements). */
  userDataHex?: string;
  /** The caller's challenge (64 lowercase hex): mixed into the nonce as version 2. */
  challenge?: string;
}

export interface AttestationDocument {
  attestationId: string;
  responseHash: string;
  requestHash: string;
  apiEndpoint: string;
  apiMethod: string;
  /** Unix seconds, in the nonce: the hypervisor's time as the enclave last read it (see attestationTimeSec). */
  timestamp: number;
  nsmDocument: string; // Base64 COSE_Sign1
  pcrs: {
    pcr0: string;
    pcr1: string;
    pcr2: string;
  };
  nonce: string;
  /** 1 = SHA-256(responseHash|apiEndpoint|timestamp); 2 = the same with `|challenge` appended. */
  nonceVersion: 1 | 2;
  /** The caller's challenge, echoed; present exactly when nonceVersion is 2. */
  challenge?: string;
}

/**
 * The attestation time comes from the hypervisor, never from the enclave's own clock (P1.4 row "canonical
 * timestamp", audit §5.1 F1). An enclave has no NTP and no RTC: its Date.now() runs free from the host's time it
 * started with, 0.5-0.9 s a day in the field, and the verifiers refuse a document whose time is more than
 * 10 minutes from its signed one. The NSM payload's `timestamp` is stamped by the Nitro hypervisor and signed -
 * the time every verifier reads - but it exists only after the NSM call, and the nonce needs its time before.
 * So each attestation reads the signed time of its own document and keeps its gap to the enclave's clock, and
 * the next one signs the enclave's clock plus that gap. The first one after a launch signs the clock as it is.
 * Date.now() alone is diagnostic only: the pong carries it, and the parent reports its drift.
 */
let hypervisorGapMs = 0;

/**
 * The hypervisor's time as this enclave knows it, in epoch ms: its clock plus its last measured gap. Whatever this
 * enclave signs with a time takes it from here: an attestation, and the KMS request (sealedSecret.ts), which KMS refuses
 * more than 5 minutes off its own time (enclave review 2026-10-09, E1 F-9).
 */
export function hypervisorNowMs(): number {
  return Date.now() + hypervisorGapMs;
}

/** The time an attestation signs, in Unix seconds: the enclave's clock plus its last measured gap to the hypervisor. */
function attestationTimeSec(): number {
  return Math.floor(hypervisorNowMs() / 1000);
}

/**
 * Create an attestation for a proxied request/response.
 *
 * @param apiEndpoint - host + path of the API call
 * @param apiMethod - HTTP method
 * @param rawBody - Raw response body
 * @param url - Full request URL
 * @param requestHeaders - Request headers (for request hash)
 * @param options - `userDataHex` for NSM user_data; `challenge` (64 lowercase hex) for nonce version 2
 */
export async function attest(
  apiEndpoint: string,
  apiMethod: string,
  rawBody: string,
  url: string,
  requestHeaders: Record<string, string>,
  options: AttestOptions = {},
): Promise<AttestationDocument> {
  const { userDataHex, challenge } = options;
  // Before anything is signed: a malformed challenge is refused, never signed into a nonce.
  assertChallenge(challenge);

  const timestamp = attestationTimeSec();
  const attestationId = `enc-${crypto.randomUUID()}`;

  // Hash the response body
  const responseHash = crypto
    .createHash('sha256')
    .update(rawBody)
    .digest('hex');

  // Hash the request config: SHA-256(url|method|JSON(headers))
  const requestHash = requestHashOf(url, apiMethod, requestHeaders);

  // Compute nonce. Version 1: SHA-256(responseHash|apiEndpoint|timestamp). Version 2 appends the
  // caller's challenge, so the document answers THIS request. Pipe delimiter prevents domain
  // collisions from field concatenation. The two preimages are written out in full: a verifier's
  // own copy of them can be held to this text.
  const nonceVersion: 1 | 2 = challenge === undefined ? 1 : 2;
  const nonceHash = crypto.createHash('sha256');
  if (challenge === undefined) {
    nonceHash.update(`${responseHash}|${apiEndpoint}|${timestamp}`);
  } else {
    nonceHash.update(`${responseHash}|${apiEndpoint}|${timestamp}|${challenge}`);
  }
  const nonce = nonceHash.digest('hex');

  // Request NSM attestation with the nonce and optional user_data
  const { nsmDocument, pcrs, signedAtMs, answeredAtMs } = await requestNsmAttestation(nonce, userDataHex);
  // This document's signed time sets the gap for the next attestation.
  hypervisorGapMs = signedAtMs - answeredAtMs;

  return {
    attestationId,
    responseHash,
    requestHash,
    apiEndpoint,
    apiMethod,
    timestamp,
    nsmDocument,
    pcrs,
    nonce,
    nonceVersion,
    ...(challenge === undefined ? {} : { challenge }),
  };
}

/** What a nonce-3 answer signs over, beside the request: the provider, its vector version, the vector and the challenge. */
export interface AnswerAttestOptions {
  providerId: EnclaveProviderId;
  /** The 1-based position of the vector's schema in the provider's vector versions (answerFormat.ts). */
  vectorVersion: number;
  /** The vector the handler encoded: N x 32 bytes, big-endian. */
  vector: Uint8Array;
  /** The caller's challenge (64 lowercase hex): required. */
  challenge: string;
}

/**
 * A nonce-3 answer's attestation document (VERIFICATION.md, "Nonce version 3"): the public part only - the provider,
 * the vector version, the disclosed words, the two commitments, the time, the challenge, the nonce, the NSM document and
 * its PCRs. No plain hash of the response, the vector or the endpoint is in it, and none of the opening: each can hold
 * the number asked, and a caller may forward this object as it is.
 */
export interface AnswerAttestationDocument {
  attestationId: string;
  nonceVersion: typeof ANSWER_NONCE_VERSION;
  challenge: string;
  providerId: EnclaveProviderId;
  vectorVersion: number;
  disclosed: string;
  answerCommitment: string;
  requestCommitment: string;
  /** Unix seconds, in the nonce: the hypervisor's time as the enclave last read it (see attestationTimeSec). */
  timestamp: number;
  nonce: string;
  nsmDocument: string; // Base64 COSE_Sign1
  pcrs: {
    pcr0: string;
    pcr1: string;
    pcr2: string;
  };
}

/**
 * A nonce-3 answer's OPENING, for the caller alone: the salt, the request hash and the request it hashes (url, method
 * and the exact header object, its secrets stripped and the manifest hash added); the vector is the answer's `bn254`.
 * It travels in its own field `opening`, beside `attestation` and never inside it (security review E1): whoever
 * forwards the attestation object unchanged forwards nothing that identifies the number.
 */
export interface AnswerOpening {
  /** 31 bytes from the NSM, 62 lowercase hex. */
  salt: string;
  /** SHA-256(requestUrl|requestMethod|JSON(requestHeaders)). */
  requestHash: string;
  requestUrl: string;
  requestMethod: string;
  requestHeaders: Record<string, string>;
}

/** What attestAnswer gives: the public document and, apart from it, its opening. */
export interface AnswerAttestation {
  attestation: AnswerAttestationDocument;
  opening: AnswerOpening;
}

/** The salt's length in bytes: below the BN254 modulus as an integer, whatever its bytes. */
const SALT_BYTES = 31;

/**
 * The bytes one NSM GetRandom answers: the request is the NSM API's GetRandom (the CBOR text "GetRandom"), the answer
 * {"GetRandom": {"random": <bytes>}}. THROWS for an answer without them (an NSM error).
 */
function nsmRandomBytes(): Buffer {
  const envelope = cbor.decodeFirstSync(nsmRequest(Buffer.from(cbor.encode('GetRandom'))));
  const random: unknown = envelope?.GetRandom?.random;
  if (!(random instanceof Uint8Array)) throw new Error('NSM GetRandom answered no random bytes');
  return Buffer.from(random);
}

/**
 * 31 bytes from the NSM's random number generator, as 62 lowercase hex: one nonce-3 answer's salt (the first 31 bytes
 * of a GetRandom answer). An answer without them (an NSM error, a short answer) throws: nothing is signed without a salt.
 */
export function nsmSalt(): string {
  const random = nsmRandomBytes();
  if (random.length < SALT_BYTES) throw new Error('NSM GetRandom answered no random bytes');
  return random.subarray(0, SALT_BYTES).toString('hex');
}

/** What the boot self-check of the NSM's GetRandom found: sound, or why not (never the bytes). */
export type NsmRandomSelfCheck =
  | { ok: true }
  | { ok: false; reason: 'nsm_error' | 'short' | 'all_zero' | 'repeated' };

/**
 * The boot self-check of the NSM's random number generator (security review E2), which every nonce-3 salt comes from:
 * GetRandom asked twice. Unsound when either answer fails (an NSM error), is shorter than a salt, has a salt's worth of
 * zero bytes, or when the two give the same salt. The enclave runs it at start, three tries a second apart, and again
 * while it fails, at most every 15 s (nonce3Readiness.ts); while it fails, nonce-3 requests are refused
 * (NONCE3_UNAVAILABLE) and nonce 1 and 2 are served as before (createEnclave.ts). It returns the outcome only: no byte
 * it read leaves this function.
 */
export function nsmRandomSelfCheck(): NsmRandomSelfCheck {
  let first: Buffer;
  let second: Buffer;
  try {
    first = nsmRandomBytes();
    second = nsmRandomBytes();
  } catch {
    return { ok: false, reason: 'nsm_error' };
  }
  if (first.length < SALT_BYTES || second.length < SALT_BYTES) return { ok: false, reason: 'short' };
  const [a, b] = [first.subarray(0, SALT_BYTES), second.subarray(0, SALT_BYTES)];
  if (a.every((byte) => byte === 0) || b.every((byte) => byte === 0)) return { ok: false, reason: 'all_zero' };
  if (a.equals(b)) return { ok: false, reason: 'repeated' };
  return { ok: true };
}

/**
 * Create a nonce-3 attestation (VERIFICATION.md, "Nonce version 3"): draw the salt from the NSM, commit to the vector
 * (the answer commitment, the NSM document's user_data) and to the request (the request commitment), disclose the
 * provider's outcome fields, and sign the nonce over those public parts.
 *
 * @param url - Full request URL, as the handler sent it
 * @param method - HTTP method
 * @param requestHeaders - The request headers it hashes, secrets stripped and the manifest hash added
 */
export async function attestAnswer(
  url: string,
  method: string,
  requestHeaders: Record<string, string>,
  options: AnswerAttestOptions,
): Promise<AnswerAttestation> {
  const { providerId, vectorVersion, vector, challenge } = options;
  // Before anything is drawn or signed: a nonce-3 answer always answers a challenge, and only a well-formed one.
  assertChallenge(challenge);
  if (challenge === undefined) throw new InvalidNonceVersionError(`nonce version ${ANSWER_NONCE_VERSION} needs a challenge`);

  const timestamp = attestationTimeSec();
  const attestationId = `enc-${crypto.randomUUID()}`;
  const requestHash = requestHashOf(url, method, requestHeaders);

  const salt = nsmSalt();
  const answerCommitment = answerCommitmentOf({ providerId, vectorVersion, vector, salt });
  const requestCommitment = requestCommitmentOf(salt, requestHash);
  const disclosed = disclosedOf(providerId, vectorVersion, vector);
  const nonce = nonceV3Of({ providerId, vectorVersion, disclosed, answerCommitment, requestCommitment, timestamp, challenge });

  const { nsmDocument, pcrs, signedAtMs, answeredAtMs } = await requestNsmAttestation(nonce, answerCommitment);
  hypervisorGapMs = signedAtMs - answeredAtMs;

  return {
    attestation: {
      attestationId,
      nonceVersion: ANSWER_NONCE_VERSION,
      challenge,
      providerId,
      vectorVersion,
      disclosed,
      answerCommitment,
      requestCommitment,
      timestamp,
      nonce,
      nsmDocument,
      pcrs,
    },
    opening: { salt, requestHash, requestUrl: url, requestMethod: method, requestHeaders },
  };
}

/**
 * An attestation document whose public_key is `publicKeyDer` (an SPKI DER key) and that carries nothing else: the
 * Recipient of a KMS Decrypt (sealedSecret.ts, enclave audit P1.7). KMS encrypts its answer to that key, and the key
 * policy accepts only a document of an enclave image it names. The data attestations (attest) keep public_key null:
 * their nonce, user_data and verifiers are untouched by this one.
 */
export function recipientAttestation(publicKeyDer: Buffer): Buffer {
  const request = cbor.encode({ Attestation: { nonce: null, user_data: null, public_key: publicKeyDer } });
  const envelope = cbor.decodeFirstSync(nsmRequest(Buffer.from(request)));
  const documentBytes = envelope.Attestation?.document;
  if (!documentBytes) {
    throw new Error('NSM response missing Attestation.document');
  }
  return Buffer.from(documentBytes);
}

/**
 * Request an NSM attestation document from /dev/nsm.
 *
 * @param nonceHex - Hex-encoded nonce to include in attestation
 * @param userDataHex - Optional hex-encoded user_data (e.g., SHA-256 of BN254 field elements)
 * @returns Base64 NSM document, its PCR values, its signed time, and the enclave's clock when the NSM answered
 */
async function requestNsmAttestation(nonceHex: string, userDataHex?: string): Promise<{
  nsmDocument: string;
  pcrs: { pcr0: string; pcr1: string; pcr2: string };
  /** The payload's `timestamp`: milliseconds, stamped by the hypervisor and signed. */
  signedAtMs: number;
  /** The enclave's own clock right after the NSM answered, before anything is decoded. */
  answeredAtMs: number;
}> {
  // CBOR encode the NSM request
  const request = cbor.encode({
    Attestation: {
      nonce: Buffer.from(nonceHex, 'hex'),
      user_data: userDataHex ? Buffer.from(userDataHex, 'hex') : null,
      public_key: null,
    },
  });

  // Call native ioctl
  const responseBytes = nsmRequest(Buffer.from(request));
  const answeredAtMs = Date.now();

  // Decode the outer CBOR response envelope: {"Attestation": {"document": <bytes>}}
  const envelope = cbor.decodeFirstSync(responseBytes);
  const documentBytes = envelope.Attestation?.document;

  if (!documentBytes) {
    throw new Error('NSM response missing Attestation.document');
  }

  // The document is a COSE_Sign1 structure: [protected, unprotected, payload, signature]
  // We return the full COSE_Sign1 as base64 (verifiers will decode it themselves)
  const nsmDocument = Buffer.from(documentBytes).toString('base64');

  // One decode of the signed payload: its PCRs, and its time.
  let payload: SignedPayload;
  try {
    payload = payloadOf(documentBytes);
  } catch (err: unknown) {
    throw new Error(`Failed to extract PCRs from COSE_Sign1 document: ${err instanceof Error ? err.message : String(err)}`);
  }

  return { nsmDocument, pcrs: pcrsOf(payload), signedAtMs: signedTimestampOf(payload), answeredAtMs };
}

/** The payload fields this enclave reads from its own document. */
interface SignedPayload {
  pcrs?: Map<number, Uint8Array> | Record<number, Uint8Array>;
  timestamp?: unknown;
}

/**
 * The payload of a COSE_Sign1 document.
 *
 * COSE_Sign1 structure: CBOR Tag 18 → [protected_headers, unprotected_headers, payload, signature]
 * Payload is CBOR-encoded and contains: { pcrs: Map<number, Buffer>, timestamp, ... }
 */
function payloadOf(coseSign1Bytes: Buffer): SignedPayload {
  // Decode COSE_Sign1 array
  const coseArray = cbor.decodeFirstSync(coseSign1Bytes);
  // coseArray is [protected, unprotected, payload, signature]
  // For tagged CBOR, it may be a Tagged object
  const arr = coseArray.value || coseArray;

  if (!Array.isArray(arr) || arr.length < 4) {
    throw new Error('Invalid COSE_Sign1 structure');
  }

  // Payload is at index 2
  return cbor.decodeFirstSync(arr[2]) as SignedPayload;
}

/**
 * The payload's `timestamp`: milliseconds since the epoch (a uint64), stamped by the hypervisor. A document
 * without a valid one is refused here, as every verifier refuses it.
 */
function signedTimestampOf(payload: SignedPayload): number {
  const raw = payload.timestamp;
  const ms = typeof raw === 'bigint' ? Number(raw) : raw;
  if (typeof ms !== 'number' || !Number.isSafeInteger(ms) || ms <= 0) {
    throw new Error('NSM document has no valid signed timestamp');
  }
  return ms;
}

/** PCR0-2 of the payload, as hex ('' for one it lacks). PCRs are a Map<number, Buffer> in the payload. */
function pcrsOf(payload: SignedPayload): { pcr0: string; pcr1: string; pcr2: string } {
  const pcrsMap = payload.pcrs;
  const getPcr = (idx: number): string => {
    if (pcrsMap instanceof Map) {
      const val = pcrsMap.get(idx);
      return val ? Buffer.from(val).toString('hex') : '';
    }
    // Object fallback
    const val = pcrsMap?.[idx];
    return val ? Buffer.from(val).toString('hex') : '';
  };

  return {
    pcr0: getPcr(0),
    pcr1: getPcr(1),
    pcr2: getPcr(2),
  };
}
