/**
 * Shared helpers for enclave handlers.
 *
 * DRY utilities for error responses and BN254 encode + attest pattern
 * that every handler (VIES, SICAE, Stripe, Monerium) uses identically.
 */

import { encodeFieldElements, hashFieldElements } from './bn254Codec.js';
import { attest, attestAnswer } from './attestor.js';
import type { FieldDef } from './bn254Codec.js';
import type { AnswerAttestationDocument, AnswerOpening, AttestationDocument } from './attestor.js';
import type { EnclaveProviderId } from './answerFormat.js';
import type { EnclaveResponse } from './types.js';

// =============================================================================
// Error Response Helper
// =============================================================================

/**
 * Create a standard error EnclaveResponse.
 * Eliminates the repeated { success: false, status, headers: {}, rawBody: '', error } pattern.
 */
export function errorResponse(
  status: number,
  error: string,
  headers: Record<string, string> = {},
): EnclaveResponse {
  return { success: false, status, headers, rawBody: '', error };
}

// =============================================================================
// BN254 Encode + Attest Helper
// =============================================================================

export interface Bn254AttestResult {
  /** Base64-encoded BN254 field elements (also serves as rawBody) */
  rawBody: string;
  /** SHA-256 of the encoded field elements */
  bn254Hash: string;
  /** NSM attestation document with bn254Hash included */
  attestation: AttestationDocument & { bn254Hash: string };
}

/**
 * Encode values as BN254 field elements and create an NSM attestation.
 *
 * This is the core pattern shared by all handlers:
 * 1. Encode values → concatenated 32-byte field elements
 * 2. SHA-256 hash the encoding → bn254Hash
 * 3. Attest with bn254Hash as NSM user_data
 */
export async function encodeBn254AndAttest(
  schema: FieldDef[],
  values: Record<string, string | number | bigint | null>,
  attestArgs: {
    apiEndpoint: string;
    method: string;
    url: string;
    requestHeaders: Record<string, string>;
    /** The caller's challenge, if any (nonce version 2). */
    challenge?: string;
  },
): Promise<Bn254AttestResult> {
  const encodedBytes = encodeFieldElements(schema, values);
  const rawBody = encodedBytes.toString('base64');
  const bn254Hash = hashFieldElements(encodedBytes);

  const attestation = await attest(
    attestArgs.apiEndpoint,
    attestArgs.method,
    rawBody,
    attestArgs.url,
    attestArgs.requestHeaders,
    { userDataHex: bn254Hash, challenge: attestArgs.challenge },
  );

  return {
    rawBody,
    bn254Hash,
    attestation: { ...attestation, bn254Hash },
  };
}

export interface Bn254AnswerResult {
  /** Base64-encoded BN254 field elements (also serves as rawBody) */
  rawBody: string;
  /** The nonce-3 attestation: user_data is the answer commitment, no plain hash of the vector, none of the opening */
  attestation: AnswerAttestationDocument;
  /** The opening (the salt, the request hash, the request): the answer's own field beside the attestation */
  opening: AnswerOpening;
}

/**
 * Encode values as BN254 field elements and create a nonce-3 attestation over them (attestAnswer): the answer
 * commitment, not a hash of the vector, is the NSM user_data, and the request travels as the caller's opening, apart
 * from the attestation.
 */
export async function encodeBn254AndAttestAnswer(
  schema: FieldDef[],
  values: Record<string, string | number | bigint | null>,
  attestArgs: {
    method: string;
    url: string;
    requestHeaders: Record<string, string>;
    /** The caller's challenge: a nonce-3 answer always answers one. */
    challenge: string;
    providerId: EnclaveProviderId;
    vectorVersion: number;
  },
): Promise<Bn254AnswerResult> {
  const encodedBytes = encodeFieldElements(schema, values);
  const { attestation, opening } = await attestAnswer(attestArgs.url, attestArgs.method, attestArgs.requestHeaders, {
    providerId: attestArgs.providerId,
    vectorVersion: attestArgs.vectorVersion,
    vector: encodedBytes,
    challenge: attestArgs.challenge,
  });
  return { rawBody: encodedBytes.toString('base64'), attestation, opening };
}
