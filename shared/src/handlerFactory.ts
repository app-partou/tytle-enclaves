/**
 * Handler Factory - eliminates boilerplate across enclave handlers.
 *
 * Each handler exports a HandlerDef with parseParams + execute. The factory
 * wraps them with: JSON parsing, error handling, policy enforcement, BN254
 * encoding, attestation, and response construction.
 */

import { encodeBn254AndAttest, encodeBn254AndAttestAnswer } from './enclaveHelpers.js';
import { assertChallenge, assertNonceVersion, InvalidNonceVersionError } from './attestor.js';
import { ANSWER_NONCE_VERSION, disclosedFieldsOf, vectorVersionOf, type EnclaveProviderId } from './answerFormat.js';
import { errorResponse } from './enclaveHelpers.js';
import { toErrorMessage } from './errorUtils.js';
import { proxyFetch, proxyFetchPlain, type HttpResponse } from './httpProxy.js';
import { proxyFetchWithRetry, type RetryConfig } from './retryProxy.js';
import { DEFAULT_FETCH_TIMEOUT_MS, RequestDeadlineError, requestBudget, timeFor, type RequestBudget } from './requestBudget.js';
import { getHeadersToStrip, redactError } from './policyEngine.js';
import { unsealSecret } from './sealedSecret.js';
import { logHostOf, stripSensitiveHeaders } from './sanitize.js';
import type { FieldDef } from './bn254Codec.js';
import type { PolicyDef } from './manifest.js';
import type { EnclaveRequest, EnclaveResponse, AllowedHost } from './types.js';
import { createLogger, type Logger } from './logger.js';

// ---------------------------------------------------------------------------
// Public Types
// ---------------------------------------------------------------------------

export interface HandlerResult {
  values: Record<string, string | number | bigint | null>;
  apiEndpoint: string;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  bn254Headers?: Record<string, string>;
  status?: number;
  skipAttestation?: boolean;
  rawPassthrough?: { status: number; headers: Record<string, string>; rawBody: string };
  /**
   * The upstream body the signed `dataHash` commits to: sent beside the signed answer, never signed itself. A reader
   * uses it only when its SHA-256 is the vector's dataHash. Every handler with a dataHash sends it (enclave review
   * 2026-10-09, E-4: VIES, SICAE and Monerium kept theirs inside the enclave, so nobody could open the commitment).
   */
  upstreamBody?: string;
}

/**
 * What a handler may do for one request. Every upstream read, retry and KMS call takes what is left of the request's
 * budget (requestBudget.ts): a `timeoutMs` the handler names can only be shortened, never lengthened.
 */
export interface HandlerContext {
  hosts: AllowedHost[];
  log: Logger;
  fetch(host: AllowedHost, method: string, path: string, headers: Record<string, string>, body?: string, timeoutMs?: number): Promise<HttpResponse>;
  fetchWithRetry(host: AllowedHost, method: string, path: string, headers: Record<string, string>, body?: string, timeoutMs?: number, retryConfig?: RetryConfig): Promise<HttpResponse>;
  /**
   * The secret a ciphertext sealed for the enclave named `context` holds (sealedSecret.ts, enclave audit P1.7),
   * opened through KMS - which the enclave's allowlist must name - with the AWS credentials the parent sent with THIS
   * request.
   */
  unsealSecret(ciphertext: string, context: string): Promise<string>;
}

export interface HandlerDef<TParams> {
  name: string;
  /**
   * The provider this handler answers for, by its lower-case name (answerFormat.ts): with it, a request may ask for
   * nonce version 3. Its schema must be one of the provider's vector versions with a disclosed row, or createHandler
   * throws. Without it, a request that asks for nonce version 3 is a 400.
   */
  providerId?: EnclaveProviderId;
  schema: FieldDef[];
  manifestHash: string;
  policies: PolicyDef[];
  requiredHosts: string[];
  parseParams: (body: unknown) => TParams;
  execute: (params: TParams, ctx: HandlerContext) => Promise<HandlerResult>;
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

/**
 * Create a request handler from a HandlerDef.
 *
 * Validates required hosts at construction time (fail-fast on misconfiguration).
 * At request time, handles all boilerplate: JSON parsing, policy enforcement,
 * BN254 encoding + attestation, and response construction.
 *
 * `budget` is the request's (requestBudget.ts; startEnclave starts it at accept): when it is spent before a read or
 * before the attestation, the answer is 504 and no document is minted. A caller that names none (a test) gets a fresh
 * one.
 */
export function createHandler<TParams>(
  def: HandlerDef<TParams>,
  hosts: AllowedHost[],
): (request: EnclaveRequest, budget?: RequestBudget) => Promise<EnclaveResponse> {
  for (const required of def.requiredHosts) {
    if (!hosts.find((h) => h.hostname === required)) {
      throw new Error(`Handler "${def.name}" requires host "${required}" but it is not in the allowlist`);
    }
  }

  const headersToStrip = getHeadersToStrip(def.policies);
  const log = createLogger(def.name);
  // The nonce-3 answer this handler signs, fixed at construction: its schema's vector version, and a disclosed row for it
  const answer = def.providerId === undefined ? undefined : answerOf(def.providerId, def.schema);

  /** The context of one request: its reads, retries and KMS call take what is left of its budget. */
  const contextFor = (request: EnclaveRequest, budget: RequestBudget): HandlerContext => ({
    hosts,
    log,
    async fetch(host, method, path, headers, body, timeoutMs) {
      const fetchFn = host.tls !== false ? proxyFetch : proxyFetchPlain;
      const readMs = timeFor(budget, `the read of ${host.hostname}`, timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS);
      return fetchFn(host.vsockProxyPort, host.hostname, method, path, headers, body, readMs);
    },
    fetchWithRetry(host, method, path, headers, body, timeoutMs, retryConfig) {
      return proxyFetchWithRetry(
        host.vsockProxyPort, host.hostname, method, path, headers, body,
        timeoutMs, host.tls !== false, retryConfig, budget,
      );
    },
    unsealSecret: (ciphertext, context) => unsealSecret(ciphertext, context, request.awsCredentials, hosts, budget),
  });

  return async (request: EnclaveRequest, budget: RequestBudget = requestBudget(Date.now())): Promise<EnclaveResponse> => {
    try {
      let params: TParams;
      try {
        // A malformed challenge, or a nonce version this enclave does not sign, is refused before any upstream call
        // (and attest() refuses a malformed challenge again).
        assertChallenge(request.challenge);
        assertNonceVersion(request.nonceVersion, request.challenge);
        if (request.nonceVersion !== undefined && answer === undefined) {
          throw new InvalidNonceVersionError(`this enclave does not sign nonce version ${ANSWER_NONCE_VERSION}`);
        }
        const body = JSON.parse(request.body || '{}');
        params = def.parseParams(body);
      } catch (err: unknown) {
        return errorResponse(400, `Invalid request: ${toErrorMessage(err)}`);
      }

      const startMs = Date.now();
      const result = await def.execute(params, contextFor(request, budget));
      const executeMs = Date.now() - startMs;

      if (result.rawPassthrough) {
        log.info('Passthrough response', { status: result.rawPassthrough.status, execute_ms: executeMs });

        return {
          success: true,
          status: result.rawPassthrough.status,
          headers: result.rawPassthrough.headers,
          rawBody: result.rawPassthrough.rawBody,
        };
      }

      if (result.skipAttestation) {
        log.info('Skip attestation', { status: result.status ?? 200, execute_ms: executeMs });
        return {
          success: true,
          status: result.status ?? 200,
          headers: result.responseHeaders,
          rawBody: '',
        };
      }

      const attestHeaders = headersToStrip.length > 0
        ? stripSensitiveHeaders(result.requestHeaders, headersToStrip)
        : result.requestHeaders;

      // No document is minted once the budget is spent: the parent has given up on this answer, or is about to
      timeFor(budget, 'the attestation');
      const attestStartMs = Date.now();
      const attestArgs = {
        apiEndpoint: result.apiEndpoint,
        method: result.method,
        url: result.url,
        requestHeaders: { ...attestHeaders, 'x-manifest-hash': def.manifestHash },
        challenge: request.challenge,
      };
      // Nonce version 3 only when the request names it (assertNonceVersion: then with a challenge); else as before
      const attestResult = answer !== undefined && request.nonceVersion === ANSWER_NONCE_VERSION && attestArgs.challenge !== undefined
        ? await encodeBn254AndAttestAnswer(def.schema, result.values, { ...attestArgs, challenge: attestArgs.challenge, ...answer })
        : await encodeBn254AndAttest(def.schema, result.values, attestArgs);

      const attestMs = Date.now() - attestStartMs;
      const totalMs = Date.now() - startMs;
      log.info('Request complete', {
        status: result.status ?? 200,
        execute_ms: executeMs,
        attest_ms: attestMs,
        total_ms: totalMs,
        // The host only: the endpoint's path can hold the number asked (the HMRC lookup; security review E4)
        endpoint: logHostOf(result.apiEndpoint),
      });

      return {
        success: true,
        status: result.status ?? 200,
        headers: {
          ...result.responseHeaders,
          [`x-${def.name}-manifest-hash`]: def.manifestHash,
        },
        rawBody: attestResult.rawBody,
        attestation: attestResult.attestation,
        // A nonce-3 answer's opening: its own field, never inside the attestation (security review E1)
        ...('opening' in attestResult ? { opening: attestResult.opening } : {}),
        bn254: attestResult.rawBody,
        bn254Headers: result.bn254Headers,
        ...(result.upstreamBody !== undefined ? { upstreamBody: result.upstreamBody } : {}),
      };
    } catch (err: unknown) {
      const safeMessage = redactError(def.policies, toErrorMessage(err));
      log.error('Handler error', { error: safeMessage });
      return errorResponse(err instanceof RequestDeadlineError ? 504 : 502, safeMessage);
    }
  };
}

/**
 * The provider and vector version a handler's nonce-3 answers sign. THROWS when the schema is none of the provider's
 * vector versions, or that version has no disclosed row: such a handler could not sign nonce version 3.
 */
function answerOf(providerId: EnclaveProviderId, schema: FieldDef[]): { providerId: EnclaveProviderId; vectorVersion: number } {
  const vectorVersion = vectorVersionOf(providerId, schema);
  disclosedFieldsOf(providerId, vectorVersion);
  return { providerId, vectorVersion };
}
