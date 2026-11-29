/**
 * Types for the verification CLI.
 * The attestation shapes are duplicated from shared/src/attestor.ts to keep this package standalone.
 */

/**
 * A nonce version 1 or 2 document. What a check may rely on: the fields the NSM signs, itself (nsmDocument) or through
 * the nonce (responseHash, apiEndpoint, timestamp, challenge), and the bindings to them (nonce, bn254Hash).
 * `attestationId`, `requestHash` and `apiMethod` are NOT signed: the enclave mints the id and hashes the request, but
 * neither enters the nonce or user_data, so whoever hands over the JSON can write anything there. The CLI reports them
 * as not signed, and never requires them (enclave review 2026-10-09, E2b F-8).
 */
export interface LegacyAttestationDocument {
  /** Not signed. */
  attestationId?: string;
  responseHash: string;
  /** Not signed. */
  requestHash?: string;
  apiEndpoint: string;
  /** Not signed. */
  apiMethod?: string;
  timestamp: number;
  nsmDocument: string; // Base64 COSE_Sign1
  pcrs: {
    pcr0: string;
    pcr1: string;
    pcr2: string;
  };
  nonce: string;
  /** SHA-256 (hex) of the BN254 vector: the NSM document's user_data. */
  bn254Hash?: string;
  /** 1 = SHA-256(responseHash|apiEndpoint|timestamp); 2 = the same with `|challenge` appended. Absent = 1. */
  nonceVersion?: 1 | 2;
  /** The caller's challenge (64 lowercase hex), echoed: present exactly when nonceVersion is 2. */
  challenge?: string;
}

/**
 * A nonce version 3 document (VERIFICATION.md, "Nonce version 3"). Signed through the nonce: providerId, vectorVersion,
 * disclosed, answerCommitment, requestCommitment, timestamp and challenge; the NSM's user_data is answerCommitment.
 * `attestationId` is not signed. The opening (salt, requestHash, the request, the vector) is no part of the document:
 * the enclave's answer carries it in its own field `opening`, beside `attestation`, and the CLI takes it only from
 * there (--opening, and the vector by --bn254), checked against the two commitments.
 */
export interface AnswerAttestationDocument {
  /** Not signed. */
  attestationId?: string;
  nonceVersion: 3;
  providerId: string;
  vectorVersion: number;
  disclosed: string;
  answerCommitment: string;
  requestCommitment: string;
  timestamp: number;
  challenge: string;
  nonce: string;
  nsmDocument: string; // Base64 COSE_Sign1
  pcrs: {
    pcr0: string;
    pcr1: string;
    pcr2: string;
  };
}

export type AttestationDocument = LegacyAttestationDocument | AnswerAttestationDocument;

/** Whether a document is signed under nonce version 3. */
export function isAnswerDocument(doc: AttestationDocument): doc is AnswerAttestationDocument {
  return doc.nonceVersion === 3;
}

/**
 * A nonce-3 answer's opening, as its holder gives it (--opening: the answer's `opening` field, as the enclave wrote it):
 * the salt, and as many of the rest as they hold. Each part given is checked against what the document signs; a part
 * not given checks nothing.
 */
export interface AnswerOpening {
  salt: string;
  /** The vector, base64 (or given by --bn254). */
  vector?: string;
  requestHash?: string;
  requestUrl?: string;
  requestMethod?: string;
  requestHeaders?: Record<string, string>;
}

export interface Pcr0ServiceInfo {
  pcr0: string;
  gitCommit: string;
  repoUrl: string;
  buildDir: string;
  history: Array<{
    pcr0: string;
    gitCommit: string;
    environment: string;
    deployedAt: string;
  }>;
}

export interface Pcr0ApiResponse {
  enclaves: Record<string, Pcr0ServiceInfo>;
  verificationGuide: string;
}

export type ServiceName = 'vies' | 'sicae' | 'stripe-payment' | 'monerium-payment';

export const VALID_SERVICES: ServiceName[] = ['vies', 'sicae', 'stripe-payment', 'monerium-payment'];

/** Map service name to the key used in the API response and SSM (stripe-payment -> stripe_payment) */
export function apiKeyForService(service: ServiceName): string {
  return service.replace('-', '_');
}

export interface CheckResult {
  name: string;
  /** False for a check that failed, and for one that did not run (`skipped`). */
  passed: boolean;
  /** Set when the check did not run: what is therefore not verified, for the result line. Never a pass. */
  skipped?: string;
  detail?: string;
}
