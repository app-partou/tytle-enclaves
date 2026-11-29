import type { AwsCredentials } from './hostCredentials.js';

/** Enclave routing entry. */
export interface EnclaveRoute {
  /** Enclave CID (unique per enclave instance) */
  cid: number;
  /** vsock port the enclave listens on */
  port: number;
  /** Hostnames this enclave handles */
  hosts: string[];
}

/** Request forwarded to an enclave. */
export interface EnclaveRequest {
  id: string;
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
  /** The caller's challenge (64 lowercase hex), forwarded untouched; the enclave signs it into the nonce. */
  challenge?: string;
  /** The nonce version the caller asks for (absent, or 3), forwarded untouched; the enclave refuses any other. */
  nonceVersion?: number;
  /**
   * The host role's credentials (hostCredentials.ts), set by the parent itself and only for a request that sends a
   * sealed secret to an enclave that opens one (enclaveRouter.ts sendsSealedSecret). Never taken from a caller, never
   * logged.
   */
  awsCredentials?: AwsCredentials;
}

/**
 * A nonce-3 attestation (the enclave's attestAnswer): the public parts only. The parent reads none of it.
 */
export interface AnswerAttestation {
  attestationId: string;
  nonceVersion: 3;
  challenge: string;
  providerId: string;
  vectorVersion: number;
  disclosed: string;
  answerCommitment: string;
  requestCommitment: string;
  timestamp: number;
  nonce: string;
  nsmDocument: string;
  pcrs: {
    pcr0: string;
    pcr1: string;
    pcr2: string;
  };
}

/**
 * A nonce-3 answer's opening, which its caller alone keeps (the salt, the request hash, the request): the answer's own
 * field beside `attestation`, never inside it. The parent reads none of it and passes it back untouched.
 */
export interface AnswerOpening {
  salt: string;
  requestHash: string;
  requestUrl: string;
  requestMethod: string;
  requestHeaders: Record<string, string>;
}

/** Response from an enclave. */
export interface EnclaveResponse {
  success: boolean;
  status: number;
  headers: Record<string, string>;
  rawBody: string;
  error?: string;
  /** A refusal's name, passed back as the enclave wrote it: NONCE3_UNAVAILABLE (503) for a nonce-3 request it cannot sign now. */
  code?: string;
  /** Passed back to the caller as the enclave wrote it: a nonce version 1 or 2 attestation, or a nonce version 3 one. */
  attestation?: AnswerAttestation | {
    attestationId: string;
    responseHash: string;
    requestHash: string;
    apiEndpoint: string;
    apiMethod: string;
    timestamp: number;
    nsmDocument: string;
    pcrs: {
      pcr0: string;
      pcr1: string;
      pcr2: string;
    };
    nonce: string;
    /** 1 = SHA-256(responseHash|apiEndpoint|timestamp); 2 = the same with `|challenge` appended. */
    nonceVersion?: 1 | 2;
    /** The caller's challenge, echoed (nonce version 2). */
    challenge?: string;
    /** SHA-256 of BN254 field elements (included in NSM user_data) */
    bn254Hash?: string;
  };
  /** A nonce-3 answer's opening, passed back as the enclave wrote it (absent on a version-1 or 2 answer). */
  opening?: AnswerOpening;
  /** BN254 field elements as base64 (from custom handler encoding) */
  bn254?: string;
  /** Human-readable values for sha256 fields (from custom handler) */
  bn254Headers?: Record<string, string>;
}
