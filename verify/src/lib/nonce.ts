/**
 * Nonce computation and verification: the same preimages the enclave signs (shared/src/attestor.ts for versions 1 and
 * 2, shared/src/answerFormat.ts for version 3; this package carries an identical copy of answerFormat.ts).
 *
 * Version 1: nonce = SHA-256(responseHash|apiEndpoint|timestamp)
 * Version 2: nonce = SHA-256(responseHash|apiEndpoint|timestamp|challenge) - the caller's challenge (32 bytes as
 * 64 lowercase hex) binds the document to the request whose challenge it is: only the caller who chose it can tell
 * the document answers its request.
 * Version 3: nonce = SHA-256('tytle/format.enclave-nonce/3|' + providerId|vectorVersion|disclosed|answerCommitment|
 * requestCommitment|timestamp|challenge): no endpoint and no plain hash of anything that names the number asked; the
 * outcome is in the clear (disclosed) and the rest is behind two salted commitments.
 * A document says which version it signed (`nonceVersion`, absent = 1) and echoes the challenge.
 */

import crypto from 'node:crypto';
import { nonceV3Of, type EnclaveProviderId } from './answerFormat.js';
import { hexEqual } from './hex.js';
import { isAnswerDocument, type AttestationDocument } from './types.js';

/** A caller challenge: 32 bytes as 64 lowercase hex (the enclave's CHALLENGE_PATTERN). */
export const CHALLENGE_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Compute the expected nonce of a version 1 or 2 document.
 * Pipe delimiter prevents domain collisions from field concatenation.
 * With a challenge it is version 2; without one, version 1.
 */
export function computeNonce(
  responseHash: string,
  apiEndpoint: string,
  timestamp: number,
  challenge?: string,
): string {
  const base = `${responseHash}|${apiEndpoint}|${timestamp}`;
  return crypto
    .createHash('sha256')
    .update(challenge === undefined ? base : `${base}|${challenge}`)
    .digest('hex');
}

/**
 * Verify that the nonce in an attestation matches the expected value for the version it says it signed.
 * Version 2 needs its challenge; version 1 must carry none; version 3 needs every public part, each of its shape.
 * Uses constant-time comparison.
 */
export function verifyNonce(attestation: AttestationDocument): {
  valid: boolean;
  expected: string;
  actual: string;
  error?: string;
} {
  if (isAnswerDocument(attestation)) {
    let expected: string;
    try {
      expected = nonceV3Of({
        providerId: attestation.providerId as EnclaveProviderId,
        vectorVersion: attestation.vectorVersion,
        disclosed: attestation.disclosed,
        answerCommitment: attestation.answerCommitment,
        requestCommitment: attestation.requestCommitment,
        timestamp: attestation.timestamp,
        challenge: attestation.challenge,
      });
    } catch (err: unknown) {
      return { valid: false, expected: '', actual: attestation.nonce, error: `nonce version 3: ${err instanceof Error ? err.message : String(err)}` };
    }
    return { valid: hexEqual(expected, attestation.nonce), expected, actual: attestation.nonce };
  }

  const version = attestation.nonceVersion ?? 1;
  const { challenge } = attestation;
  if (version === 2 && (typeof challenge !== 'string' || !CHALLENGE_PATTERN.test(challenge))) {
    return { valid: false, expected: '', actual: attestation.nonce, error: 'nonce version 2 needs a challenge of 64 lowercase hex' };
  }
  if (version === 1 && challenge !== undefined) {
    return { valid: false, expected: '', actual: attestation.nonce, error: 'a challenge was given but the nonce is version 1' };
  }
  const expected = computeNonce(
    attestation.responseHash,
    attestation.apiEndpoint,
    attestation.timestamp,
    version === 2 ? challenge : undefined,
  );

  return { valid: hexEqual(expected, attestation.nonce), expected, actual: attestation.nonce };
}

