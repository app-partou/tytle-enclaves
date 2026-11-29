/**
 * End-to-end enclave attestation verification command.
 *
 * Runs all checks sequentially and outputs a final report:
 * 1. Parse attestation document
 * 2. Verify COSE_Sign1 signature + certificate chain at the signed time (establishes trusted PCR0); a debug-mode
 *    enclave (PCR0 all zeroes) fails
 * 3. Verify nonce binding (application nonce == COSE payload nonce; a payload without one fails), the nonce for
 *    the version the document says it signed (a version-3 one must name the service verified), that the document's
 *    time agrees with the signed time, and that the signed time is at most a year old and at most 5 minutes ahead of
 *    this clock (the bounds every verifier of these documents uses)
 * 4. Verify the data binding: COSE user_data == bn254Hash (versions 1 and 2), and with --bn254 the vector's hashes;
 *    COSE user_data == answerCommitment (version 3), and with the opening (--opening, --bn254) both commitments and the
 *    disclosed words recomputed from it
 * 5. Fetch PCR0 + commit from public API (uses trusted PCR0 for history lookup)
 * 6. Compare PCR0 against API
 * 7. The operator binding: with --signing-cert, PCR8 must be that certificate's (the EIF was signed with it); without
 *    it, PCR8 is reported (lib/signing.ts)
 * 8. Reproduce Docker build, always from the repository below, only for a commit whose build recipe and nitro-cli
 *    helper are this CLI's; with --skip-build the report marks it SKIP, never PASS
 * 9. Extract PCR0 from reproduced build + compare
 *
 * Before the report it prints what a pass vouches for: the values the NSM signs, itself or through the nonce. The
 * document's attestationId, requestHash and apiMethod are not among them (nothing signs them): they are printed as
 * not signed, and no check needs them (enclave review 2026-10-09, E2b F-8).
 */

import { readFileSync, existsSync } from 'node:fs';
import crypto from 'node:crypto';
import type {
  AnswerAttestationDocument,
  AnswerOpening,
  AttestationDocument,
  CheckResult,
  LegacyAttestationDocument,
  ServiceName,
} from '../lib/types.js';
import { apiKeyForService, isAnswerDocument } from '../lib/types.js';
import { verifyCoseSignature } from '../lib/cose.js';
import { CHALLENGE_PATTERN, verifyNonce } from '../lib/nonce.js';
import { hexEqual } from '../lib/hex.js';
import {
  HEX64_PATTERN,
  SALT_PATTERN,
  answerCommitmentOf,
  disclosedEntriesOf,
  disclosedOf,
  isEnclaveProviderId,
  requestCommitmentOf,
  requestHashOf,
  schemaOfVectorVersion,
  type DisclosedEntry,
  type EnclaveProviderId,
} from '../lib/answerFormat.js';
import { fetchPcr0Info } from '../lib/pcr0Api.js';
import {
  checkDocker,
  reproduceBuild,
  cleanupTempDir,
} from '../lib/docker.js';
import { extractPcr0 } from '../lib/nitroCli.js';
import * as report from '../lib/report.js';
import { ageOf, isoTime, printCoverage, printReport, quoted } from '../lib/report.js';
import { isEmptyPcr, pcr8OfCertificate } from '../lib/signing.js';
import { validateSigningCertFile } from '../lib/validation.js';

export interface VerifyOptions {
  service: ServiceName;
  attestation: string; // file path or "-" for stdin
  apiUrl?: string;
  commit?: string;
  repoDir?: string;
  skipBuild?: boolean;
  pcr0?: string; // manual PCR0 override
  /** A file holding the BN254 vector (base64) the data holder received: its hashes are recomputed. */
  bn254?: string;
  /**
   * A file holding a nonce-3 answer's opening - the answer's own field `opening`, beside `attestation` (JSON: salt, and
   * any of vector, requestHash, requestUrl, requestMethod, requestHeaders): the answer commitment, the request
   * commitment and the disclosed words are recomputed from it. The only source of the opening besides --bn254.
   */
  opening?: string;
  /** A file holding the EIF signing certificate (PEM) Tytle publishes: PCR8 must be its. */
  signingCert?: string;
}

/**
 * The source every reproducible build comes from. Hardcoded: the thing being verified never chooses the code it is
 * compared with - the API's `repoUrl` is reported, never used.
 */
export const REPO_URL = 'https://github.com/app-partou/tytle-enclaves';

/**
 * How far the document's own time (the enclave's, in the nonce) may be from the signed NSM time. The same bound as
 * every verifier of these documents; since the 2026-10 enclave release the enclave signs the hypervisor's time, so an
 * honest document is within a second.
 */
const MAX_TIME_DRIFT_MS = 10 * 60 * 1000;

/**
 * Freshness: the bounds every verifier of these documents uses. A signed time more than 5 minutes ahead of this
 * computer's clock, or more than a year old, fails. The chain is judged at the signed time, so without an age bound a
 * key of a since-retired AWS CA, if it ever leaked, would sign backdated documents this CLI accepted forever (enclave
 * review 2026-10-09, E2b F-9).
 */
const MAX_FUTURE_DRIFT_MS = 5 * 60 * 1000;
const MAX_AGE_MS = 365 * 24 * 60 * 60 * 1000;

/** A SHA-256 in hex: a BN254 vector's, as the enclave puts it in user_data, and the responseHash. */
const HEX64 = /^[0-9a-f]{64}$/i;

/** A version 1 or 2 document's fields nothing signs (see LegacyAttestationDocument): printed as not signed, never relied on. */
const UNSIGNED_FIELDS = ['attestationId', 'requestHash', 'apiMethod'] as const;

/** A version 3 document's field nothing signs (see AnswerAttestationDocument). */
const UNSIGNED_ANSWER_FIELDS = ['attestationId'] as const;

export async function runVerification(options: VerifyOptions): Promise<boolean> {
  const checks: CheckResult[] = [];
  let commit = options.commit || 'unknown';
  let tempDir: string | undefined;

  // Register signal handlers for cleanup
  const cleanup = () => {
    if (tempDir) cleanupTempDir(tempDir);
  };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);

  try {
    // --- Step 1: Parse attestation document ---
    report.step(1, 'Parsing attestation document');

    const attestation = readAttestation(options.attestation);
    report.info('Read the attestation. What a pass vouches for, and what it does not, is printed before the report.');

    // --- Step 2: Verify COSE_Sign1 signature + certificate chain ---
    // This MUST happen before the API lookup so we have a trusted PCR0.
    // attestation.pcrs is self-reported; coseResult.pcrs comes from the
    // hardware-signed COSE payload and is trustworthy after signature check.
    report.step(2, 'Verifying COSE_Sign1 signature');

    let coseResult;
    try {
      coseResult = verifyCoseSignature(attestation.nsmDocument);
    } catch (err: any) {
      checks.push({
        name: 'COSE_Sign1 signature valid',
        passed: false,
        detail: `Decode error: ${err.message}`,
      });
      report.fail(`COSE_Sign1 decode error: ${err.message}`);
      printReport(options.service, commit, checks);
      return false;
    }

    checks.push({
      name: 'COSE_Sign1 signature valid',
      passed: coseResult.signatureValid,
      detail: coseResult.signatureValid ? undefined : coseResult.error,
    });

    if (coseResult.signatureValid) {
      report.pass('COSE_Sign1 signature is valid (ES384/P-384)');
    } else {
      report.fail(`COSE_Sign1 signature invalid: ${coseResult.error}`);
    }

    report.step(3, 'Verifying certificate chain');

    checks.push({
      name: 'Certificate chain roots to AWS Nitro CA',
      passed: coseResult.certChainValid,
      detail: coseResult.certChainValid ? undefined : coseResult.error,
    });

    if (coseResult.certChainValid) {
      report.pass('Certificate chain verified to AWS Nitro root CA');
    } else {
      report.fail(`Certificate chain invalid: ${coseResult.error}`);
    }

    // The trusted PCR0 from the hardware-signed COSE payload (normalized to lowercase)
    const trustedPcr0 = coseResult.pcrs.pcr0.toLowerCase();

    for (const warning of coseResult.chainWarnings) report.warn(warning);

    // A debug-mode enclave's document carries all-zero PCRs, and the host can read its memory: it proves nothing,
    // whatever PCR0 is published (the same rule as every verifier of these documents).
    const releaseMode = /[1-9a-f]/.test(trustedPcr0);
    checks.push({
      name: 'Enclave ran in release mode (PCR0 not all zeroes)',
      passed: releaseMode,
      detail: releaseMode ? undefined : 'PCR0 is all zeroes: a debug-mode enclave, never trusted',
    });
    if (releaseMode) report.pass('The enclave ran in release mode');
    else report.fail('PCR0 is all zeroes: a debug-mode enclave, never trusted');

    // --- Step 4: Verify nonce binding ---
    // The nonce in the COSE payload (hardware-signed) must match the
    // application-level nonce. This proves the application didn't
    // swap the envelope around a different NSM document.
    report.step(4, 'Verifying the nonce and the signed time');

    const version = attestation.nonceVersion ?? 1;
    const nonceResult = verifyNonce(attestation);

    checks.push({
      name: 'Nonce matches recomputed value',
      passed: nonceResult.valid,
      detail: nonceResult.valid
        ? undefined
        : nonceResult.error ?? `Expected ${nonceResult.expected}, got ${nonceResult.actual}`,
    });

    if (nonceResult.valid) {
      report.pass(version === 3
        ? 'Nonce matches recomputed SHA-256(tytle/format.enclave-nonce/3|providerId|vectorVersion|disclosed|answerCommitment|requestCommitment|timestamp|challenge)'
        : version === 2
          ? 'Nonce matches recomputed SHA-256(responseHash|apiEndpoint|timestamp|challenge)'
          : 'Nonce matches recomputed SHA-256(responseHash|apiEndpoint|timestamp)');
    } else {
      report.fail(nonceResult.error ?? `Nonce mismatch: expected ${nonceResult.expected}, got ${nonceResult.actual}`);
    }

    // A version-3 nonce names its provider: it must be the service whose pins this run compares PCR0 with, so a
    // document of one enclave is never verified against another enclave's PCR0.
    if (isAnswerDocument(attestation)) {
      const want = apiKeyForService(options.service);
      const sameProvider = attestation.providerId === want;
      checks.push({
        name: 'The nonce names the service verified',
        passed: sameProvider,
        detail: sameProvider ? undefined : `The nonce names ${quoted(attestation.providerId)}, this run verifies ${options.service} (${want})`,
      });
      if (sameProvider) report.pass(`The nonce names ${want}`);
      else report.fail(`The nonce names ${attestation.providerId}, not ${want}: verify it with its own --service`);
    }

    // The COSE payload nonce must match the application nonce. A payload without one binds the document to nothing.
    const nonceBinding = coseResult.payloadNonce !== null && safeEqual(coseResult.payloadNonce, attestation.nonce);
    checks.push({
      name: 'COSE payload nonce matches application nonce',
      passed: nonceBinding,
      detail: nonceBinding
        ? undefined
        : coseResult.payloadNonce === null
          ? 'The NSM payload carries no nonce: the document is not bound to this answer'
          : `COSE payload: ${coseResult.payloadNonce.slice(0, 16)}..., App: ${attestation.nonce.slice(0, 16)}...`,
    });
    if (nonceBinding) {
      report.pass('COSE payload nonce bound to application nonce');
    } else {
      report.fail(coseResult.payloadNonce === null
        ? 'COSE payload carries no nonce'
        : 'COSE payload nonce does NOT match application nonce');
    }

    // The document's own time (in the nonce) must agree with the signed NSM time.
    const timeAgrees = coseResult.payloadTimestampMs !== null
      && Math.abs(coseResult.payloadTimestampMs - attestation.timestamp * 1000) <= MAX_TIME_DRIFT_MS;
    checks.push({
      name: 'Attestation time agrees with the signed NSM time',
      passed: timeAgrees,
      detail: timeAgrees
        ? undefined
        : coseResult.payloadTimestampMs === null
          ? 'The NSM payload carries no valid signed time'
          : `Attestation: ${isoTime(attestation.timestamp * 1000)}, signed: ${isoTime(coseResult.payloadTimestampMs)} (at most ${MAX_TIME_DRIFT_MS / 60_000} minutes apart)`,
    });
    if (timeAgrees) report.pass('Attestation time agrees with the signed NSM time');
    else report.fail('Attestation time does not agree with the signed NSM time');

    // Freshness of the signed time, with the bounds every verifier of these documents uses.
    const now = Date.now();
    const signedMs = coseResult.payloadTimestampMs;
    const ahead = signedMs !== null && signedMs > now + MAX_FUTURE_DRIFT_MS;
    const tooOld = signedMs !== null && now - signedMs > MAX_AGE_MS;
    const fresh = signedMs !== null && !ahead && !tooOld;
    checks.push({
      name: 'Signed time is under a year old, not in the future',
      passed: fresh,
      detail: signedMs === null
        ? 'The NSM payload carries no valid signed time'
        : ahead
          ? `Signed ${isoTime(signedMs)}: more than ${MAX_FUTURE_DRIFT_MS / 60_000} minutes ahead of this computer's clock`
          : tooOld
            ? `Signed ${isoTime(signedMs)}: more than a year ago`
            : undefined,
    });
    if (fresh) report.pass(`The signed time is fresh: ${ageOf(signedMs, now)}`);
    else report.fail('The signed time is not fresh: more than a year old, ahead of this clock, or absent');

    // --- Step 5: Verify the data binding ---
    report.step(5, 'Verifying the data binding (user_data)');
    if (isAnswerDocument(attestation)) {
      verifyAnswerBinding(attestation, coseResult.payloadUserData, openingPartsOf(options), checks);
    } else {
      verifyLegacyBinding(attestation, coseResult.payloadUserData, options.bn254, checks);
    }

    // --- Step 6: Fetch PCR0 + commit from API ---
    report.step(6, 'Fetching PCR0 and commit from public API');

    let apiPcr0: string | undefined;

    if (options.pcr0) {
      apiPcr0 = options.pcr0.toLowerCase();
      report.info(`Using provided PCR0: ${apiPcr0.slice(0, 16)}...`);
    } else {
      try {
        const pcr0Info = await fetchPcr0Info(options.service, options.apiUrl);
        apiPcr0 = pcr0Info.pcr0.toLowerCase();
        if (pcr0Info.repoUrl && pcr0Info.repoUrl !== REPO_URL) {
          report.warn(`The API names ${pcr0Info.repoUrl} as the source; the build always comes from ${REPO_URL}`);
        }
        commit = options.commit || pcr0Info.gitCommit;
        report.info(`Published PCR0: ${apiPcr0.slice(0, 16)}...`);
        report.info(`Published commit: ${commit}`);

        // If the trusted PCR0 doesn't match current, search history
        if (trustedPcr0 !== apiPcr0 && pcr0Info.history?.length) {
          const historyMatch = pcr0Info.history.find(
            (h) => h.pcr0.toLowerCase() === trustedPcr0,
          );
          if (historyMatch) {
            report.info(
              `Attestation PCR0 matches historical entry from ${historyMatch.deployedAt}`,
            );
            apiPcr0 = historyMatch.pcr0.toLowerCase();
            commit = options.commit || historyMatch.gitCommit;
          } else {
            report.warn(
              'Attestation PCR0 does not match current or any historical value',
            );
          }
        }
      } catch (err: any) {
        report.warn(`Failed to fetch from API: ${err.message}`);
        report.warn('Continuing without API comparison');
      }
    }

    // --- Step 7: Compare PCR0 against API ---
    report.step(7, 'Comparing PCR0 against published value');

    if (apiPcr0) {
      const pcr0Match = trustedPcr0 === apiPcr0;
      checks.push({
        name: 'PCR0 matches published value (API)',
        passed: pcr0Match,
        detail: pcr0Match
          ? undefined
          : `Attestation: ${trustedPcr0.slice(0, 32)}..., API: ${apiPcr0.slice(0, 32)}...`,
      });

      if (pcr0Match) {
        report.pass('PCR0 from attestation matches published value');
      } else {
        report.fail(
          `PCR0 mismatch: attestation has ${trustedPcr0.slice(0, 32)}..., API has ${apiPcr0.slice(0, 32)}...`,
        );
      }
    } else {
      checks.push({
        name: 'PCR0 matches published value (API)',
        passed: false,
        detail: 'API unreachable and no --pcr0 provided',
      });
      report.fail('Cannot compare PCR0 — API unreachable and no --pcr0 provided');
    }

    // --- Step 8: The operator binding (PCR8) ---
    // PCR0 says which code ran, wherever it ran. An EIF signed with a certificate boots with PCR8 = that certificate's
    // (lib/signing.ts); an unsigned one with PCR8 all zeroes. The certificate is one the person names: the document
    // never chooses what it is compared with.
    report.step(8, 'Checking the operator binding (PCR8)');

    const trustedPcr8 = coseResult.pcrs.pcr8.toLowerCase();
    const signedEif = !isEmptyPcr(trustedPcr8);
    if (options.signingCert) {
      const certificatePcr8 = pcr8OfCertificate(validateSigningCertFile(options.signingCert));
      const bound = safeEqual(trustedPcr8, certificatePcr8);
      checks.push({
        name: "PCR8 is the signing certificate's (--signing-cert)",
        passed: bound,
        detail: bound
          ? undefined
          : signedEif
            ? `PCR8: ${trustedPcr8.slice(0, 32)}..., the certificate's: ${certificatePcr8.slice(0, 32)}...`
            : 'PCR8 is zero: the EIF that ran was not signed',
      });
      if (bound) report.pass("PCR8 is the signing certificate's: the EIF that ran was signed with it");
      else if (signedEif) report.fail("PCR8 is NOT the signing certificate's: another key signed the EIF that ran");
      else report.fail('PCR8 is zero: the EIF that ran was not signed');
    } else if (signedEif) {
      report.info(`PCR8 ${trustedPcr8.slice(0, 16)}...: a signed EIF. --signing-cert <pem> checks whose key signed it`);
    } else {
      report.info('PCR8 is zero: an unsigned EIF, so the document does not say whose EIF ran');
    }

    // --- Steps 9-10: Reproducible build (optional) ---
    if (!options.skipBuild) {
      report.step(9, 'Reproducing Docker build');

      if (!checkDocker()) {
        checks.push({
          name: 'Docker build reproduced deterministically',
          passed: false,
          detail: 'Docker not available — install Docker or use --skip-build',
        });
        report.fail('Docker is not available. Install Docker or use --skip-build.');
      } else if (commit === 'unknown') {
        checks.push({
          name: 'Docker build reproduced deterministically',
          passed: false,
          detail: 'No commit hash — provide --commit or ensure API is reachable',
        });
        report.fail(
          'No commit hash available. Provide --commit or ensure API is reachable.',
        );
      } else {
        try {
          const buildResult = reproduceBuild(
            options.service,
            commit,
            REPO_URL,
            options.repoDir,
          );
          tempDir = buildResult.tempDir;

          checks.push({
            name: 'Docker build reproduced deterministically',
            passed: true,
            detail: `Image: ${buildResult.imageTag}`,
          });
          report.pass(`Image built: ${buildResult.imageTag}`);

          // Extract PCR0 from reproduced build and compare
          report.step(10, 'Extracting and comparing reproduced PCR0');

          try {
            const buildPcr0 = extractPcr0(buildResult.imageTag);
            const reproduced = buildPcr0.pcr0 === trustedPcr0;

            checks.push({
              name: 'PCR0 from reproduced build matches attestation',
              passed: reproduced,
              detail: reproduced
                ? undefined
                : `Built: ${buildPcr0.pcr0.slice(0, 32)}..., Attestation: ${trustedPcr0.slice(0, 32)}...`,
            });

            if (reproduced) {
              report.pass(
                'Reproduced PCR0 matches attestation — code identity confirmed',
              );
            } else {
              report.fail(
                `Reproduced PCR0 mismatch: built ${buildPcr0.pcr0.slice(0, 32)}..., attestation has ${trustedPcr0.slice(0, 32)}...`,
              );
            }
          } catch (err: any) {
            checks.push({
              name: 'PCR0 from reproduced build matches attestation',
              passed: false,
              detail: `nitro-cli failed: ${err.message}`,
            });
            report.fail(`PCR0 extraction failed: ${err.message}`);
          }
        } catch (err: any) {
          checks.push({
            name: 'Docker build reproduced deterministically',
            passed: false,
            detail: err.message,
          });
          report.fail(`Docker build failed: ${err.message}`);
        }
      }
    } else {
      // Skipped is never a pass: code identity then rests on the published PCR0 alone (E2b F-9).
      checks.push({
        name: 'Reproducible build verification',
        passed: false,
        skipped: 'the build was not reproduced',
        detail: 'Not run (--skip-build): PCR0 is compared with the published value only',
      });
      report.warn('Skipping Docker build (--skip-build): the build is not reproduced');
    }

    // --- What a pass vouches for, then the final report ---
    const challenge = attestation.challenge;
    const signedTime = signedMs === null ? 'none' : `${isoTime(signedMs)} (${ageOf(signedMs, now)})`;
    const challengeLine = challenge === undefined
      ? 'none'
      : `${quoted(challenge)} (only the caller who chose it can tell the document answers its request)`;
    if (isAnswerDocument(attestation)) {
      printCoverage(
        [
          ['providerId', quoted(attestation.providerId)],
          ['vectorVersion', String(attestation.vectorVersion)],
          ['disclosed', disclosedLine(attestation)],
          ['answer commit', quoted(attestation.answerCommitment)],
          ['request commit', quoted(attestation.requestCommitment)],
          ['signed time', signedTime],
          ['challenge', challengeLine],
          ['PCR0', trustedPcr0 === '' ? 'none' : trustedPcr0],
          ['user_data', coseResult.payloadUserData ?? 'none'],
        ],
        UNSIGNED_ANSWER_FIELDS.map((field) => {
          const value = attestation[field];
          return [field, value === undefined ? 'absent' : quoted(value)] as const;
        }),
      );
    } else {
      printCoverage(
        [
          ['apiEndpoint', quoted(attestation.apiEndpoint)],
          ['responseHash', quoted(attestation.responseHash)],
          ['signed time', signedTime],
          ['challenge', challengeLine],
          ['PCR0', trustedPcr0 === '' ? 'none' : trustedPcr0],
          ['user_data', coseResult.payloadUserData ?? 'none'],
        ],
        UNSIGNED_FIELDS.map((field) => {
          const value = attestation[field];
          return [field, value === undefined ? 'absent' : quoted(value)] as const;
        }),
      );
    }
    printReport(options.service, commit, checks);

    return checks.every((c) => c.passed || c.skipped !== undefined);
  } finally {
    process.removeListener('SIGINT', cleanup);
    process.removeListener('SIGTERM', cleanup);
    cleanup();
  }
}

/**
 * A version 1 or 2 document's data binding: the enclave puts the SHA-256 of its BN254 vector in user_data, so what the
 * data holder received is what was signed.
 */
function verifyLegacyBinding(
  attestation: LegacyAttestationDocument,
  userData: string | null,
  bn254File: string | undefined,
  checks: CheckResult[],
): void {
  if (attestation.bn254Hash !== undefined) {
    const bound = userData !== null && safeEqual(userData, attestation.bn254Hash);
    checks.push({
      name: 'COSE user_data equals bn254Hash',
      passed: bound,
      detail: bound ? undefined : `user_data: ${userData ?? 'none'}, bn254Hash: ${attestation.bn254Hash}`,
    });
    if (bound) report.pass('COSE user_data is the bn254Hash');
    else report.fail('COSE user_data is NOT the bn254Hash');
  } else if (userData !== null) {
    checks.push({
      name: 'COSE user_data equals bn254Hash',
      passed: false,
      detail: 'The document carries user_data, but the attestation names no bn254Hash',
    });
    report.fail('The document carries user_data, but the attestation names no bn254Hash');
  } else {
    report.info('No user_data and no bn254Hash: this answer carries no BN254 vector');
  }

  if (bn254File) {
    // The vector as the data holder received it: base64. The enclave hashes its bytes into user_data
    // (bn254Hash), and its rawBody - the base64 STRING - into responseHash (shared/src/attestor.ts).
    const vectorB64 = readFileSync(bn254File, 'utf-8').trim();
    const vectorHash = crypto.createHash('sha256').update(Buffer.from(vectorB64, 'base64')).digest('hex');
    const vectorResponseHash = crypto.createHash('sha256').update(vectorB64, 'utf-8').digest('hex');
    const hashOk = attestation.bn254Hash !== undefined && safeEqual(vectorHash, attestation.bn254Hash);
    const responseOk = safeEqual(vectorResponseHash, attestation.responseHash);
    checks.push({
      name: 'bn254Hash is SHA-256 of the vector (--bn254)',
      passed: hashOk,
      detail: hashOk ? undefined : `SHA-256 of the vector: ${vectorHash}, bn254Hash: ${attestation.bn254Hash ?? 'none'}`,
    });
    checks.push({
      name: 'responseHash is SHA-256 of the vector as base64 (--bn254)',
      passed: responseOk,
      detail: responseOk ? undefined : `SHA-256 of the base64: ${vectorResponseHash}, responseHash: ${attestation.responseHash}`,
    });
    if (hashOk && responseOk) report.pass('The vector given with --bn254 is the one signed');
    else report.fail('The vector given with --bn254 is NOT the one signed');
  }
}

/**
 * A version 3 document's data binding: user_data is the answer commitment. Given the opening, the commitments and the
 * disclosed words are recomputed from it: the vector and the salt give the answer commitment and the disclosed words,
 * the salt and the request hash give the request commitment, and the request gives the request hash.
 */
function verifyAnswerBinding(
  attestation: AnswerAttestationDocument,
  userData: string | null,
  parts: Partial<AnswerOpening>,
  checks: CheckResult[],
): void {
  const bound = userData !== null && safeEqual(userData, attestation.answerCommitment);
  checks.push({
    name: 'COSE user_data equals answerCommitment',
    passed: bound,
    detail: bound ? undefined : `user_data: ${userData ?? 'none'}, answerCommitment: ${attestation.answerCommitment}`,
  });
  if (bound) report.pass('COSE user_data is the answerCommitment');
  else report.fail('COSE user_data is NOT the answerCommitment');

  if (parts.salt === undefined) {
    // A vector or a request hash given without the salt opens nothing: each is a check that did not run, said in the
    // result, never a pass by silence.
    const unchecked: Array<[string, string]> = [];
    if (parts.vector !== undefined) {
      unchecked.push(['answerCommitment is Poseidon2 of the vector and the salt (opening)', 'the vector given was not checked against the answerCommitment: no salt (--opening)']);
    }
    if (parts.requestHash !== undefined) {
      unchecked.push(['requestCommitment is SHA-256(salt || requestHash) (opening)', 'the requestHash given was not checked against the requestCommitment: no salt (--opening)']);
    }
    if (unchecked.length === 0) {
      report.info('No opening given (--opening, --bn254): the document alone shows its disclosed outcome, and nothing that identifies the number asked');
      return;
    }
    for (const [name, skipped] of unchecked) checks.push({ name, passed: false, skipped, detail: 'Not run: the opening names no salt' });
    report.warn('The opening names no salt: no commitment can be recomputed');
    return;
  }
  const opening = parts as AnswerOpening;
  const providerId = attestation.providerId as EnclaveProviderId;
  const recompute = (name: string, compute: () => string, signed: string, what: string): void => {
    let value: string;
    try {
      value = compute();
    } catch (err: unknown) {
      checks.push({ name, passed: false, detail: err instanceof Error ? err.message : String(err) });
      report.fail(`${what}: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    const ok = value === signed;
    checks.push({ name, passed: ok, detail: ok ? undefined : `recomputed: ${value || '(none)'}, signed: ${signed || '(none)'}` });
    if (ok) report.pass(what);
    else report.fail(`${what}: NOT the signed value`);
  };

  if (opening.vector !== undefined) {
    const vector = Buffer.from(opening.vector, 'base64');
    recompute('answerCommitment is Poseidon2 of the vector and the salt (opening)',
      () => answerCommitmentOf({ providerId, vectorVersion: attestation.vectorVersion, vector, salt: opening.salt }),
      attestation.answerCommitment, 'The vector and the salt give the answerCommitment');
    recompute('disclosed is the vector\'s disclosed words (opening)',
      () => disclosedOf(providerId, attestation.vectorVersion, vector),
      attestation.disclosed, 'The vector gives the disclosed words');
  } else {
    report.info('The opening names no vector (--bn254 or its "vector"): the answerCommitment is not recomputed');
  }
  if (opening.requestHash !== undefined) {
    const requestHash = opening.requestHash;
    recompute('requestCommitment is SHA-256(salt || requestHash) (opening)',
      () => requestCommitmentOf(opening.salt, requestHash),
      attestation.requestCommitment, 'The salt and the request hash give the requestCommitment');
    const { requestUrl, requestMethod, requestHeaders } = opening;
    if (requestUrl !== undefined && requestMethod !== undefined && requestHeaders !== undefined) {
      recompute('requestHash is SHA-256 of the request (opening)',
        () => requestHashOf(requestUrl, requestMethod, requestHeaders),
        requestHash, `The request gives the request hash (${requestMethod} ${requestUrl})`);
    }
  } else {
    report.info('The opening names no requestHash: the requestCommitment is not recomputed');
  }
}

/**
 * A nonce-3 document's opening, as far as it is given: the --opening file (the answer's own field `opening`), and the
 * vector from --bn254 when the opening names none. Never a part of the document: it carries none (readAnswerAttestation
 * refuses one that does; security review E1).
 */
function openingPartsOf(options: VerifyOptions): Partial<AnswerOpening> {
  const opening: Partial<AnswerOpening> = options.opening ? openingFileOf(options.opening) : {};
  if (opening.vector === undefined && options.bn254) opening.vector = readFileSync(options.bn254, 'utf-8').trim();
  return opening;
}

/** The --opening file, its parts checked for their shape. THROWS for a file that is not one. */
function openingFileOf(file: string): Partial<AnswerOpening> {
  if (!existsSync(file)) throw new Error(`--opening file not found: ${file}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, 'utf-8'));
  } catch {
    throw new Error('--opening is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('--opening must be a JSON object');
  const o = parsed as Record<string, unknown>;
  assertOpeningShape(o, '--opening');
  if (o.vector !== undefined && typeof o.vector !== 'string') throw new Error('--opening field vector must be base64 text');
  return o as Partial<AnswerOpening>;
}

/** The opening's parts, when present, are of their shape (`where` names the source in the error). */
function assertOpeningShape(o: Record<string, unknown>, where: string): void {
  if (o.salt !== undefined && (typeof o.salt !== 'string' || !SALT_PATTERN.test(o.salt))) {
    throw new Error(`${where} field salt must be 62 lowercase hex characters (31 bytes)`);
  }
  if (o.requestHash !== undefined && (typeof o.requestHash !== 'string' || !HEX64_PATTERN.test(o.requestHash))) {
    throw new Error(`${where} field requestHash must be 64 lowercase hex characters`);
  }
  for (const field of ['requestUrl', 'requestMethod'] as const) {
    if (o[field] !== undefined && typeof o[field] !== 'string') throw new Error(`${where} field ${field} must be text`);
  }
  const headers = o.requestHeaders;
  if (headers !== undefined && (typeof headers !== 'object' || headers === null || Array.isArray(headers)
    || !Object.values(headers).every((v) => typeof v === 'string'))) {
    throw new Error(`${where} field requestHeaders must be an object of text values`);
  }
}

/** The disclosed words as their fields' values: a short string as its text, a number as itself. */
function disclosedLine(attestation: AnswerAttestationDocument): string {
  let entries: DisclosedEntry[];
  try {
    entries = disclosedEntriesOf(attestation.providerId as EnclaveProviderId, attestation.vectorVersion, attestation.disclosed);
  } catch {
    return quoted(attestation.disclosed);
  }
  if (entries.length === 0) return 'none';
  return entries.map((e) => `${e.name}=${valueOf(e)}`).join(', ');
}

function valueOf(entry: DisclosedEntry): string {
  if (entry.encoding === 'shortString') {
    if (entry.word === 0n) return 'none';
    const hex = entry.word.toString(16);
    return quoted(Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex').toString('utf8'));
  }
  return entry.word.toString();
}

/** Constant-time hex comparison at the exact length of both values (lib/hex.ts; security review E5). */
const safeEqual = hexEqual;

function readAttestation(filePath: string): AttestationDocument {
  let raw: string;

  if (filePath === '-') {
    raw = readFileSync(0, 'utf-8');
  } else {
    if (!existsSync(filePath)) {
      throw new Error(`Attestation file not found: ${filePath}`);
    }
    raw = readFileSync(filePath, 'utf-8');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(
      'Attestation file is not valid JSON. Expected a JSON object with attestation fields.',
    );
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Attestation must be a JSON object, not an array or primitive.');
  }

  const doc = parsed as Record<string, unknown>;

  if (doc.nonceVersion === 3) return readAnswerAttestation(doc);

  // The fields the checks need: each one is signed itself or bound by the nonce. Nothing signs attestationId,
  // requestHash or apiMethod, so none is required (E2b F-8).
  const stringFields = [
    'responseHash',
    'apiEndpoint',
    'nsmDocument',
    'nonce',
  ] as const;

  for (const field of stringFields) {
    if (typeof doc[field] !== 'string' || doc[field] === '') {
      throw new Error(
        `Attestation document missing or invalid field: ${field} (expected non-empty string)`,
      );
    }
  }

  // The enclave writes a SHA-256 in hex: anything else is refused, so the report never prints free text as a hash.
  if (!HEX64.test(doc.responseHash as string)) {
    throw new Error('Attestation field responseHash must be 64 hex characters');
  }

  for (const field of UNSIGNED_FIELDS) {
    if (doc[field] !== undefined && typeof doc[field] !== 'string') {
      throw new Error(`Attestation field ${field} must be a string when present (it is not signed)`);
    }
  }

  if (typeof doc.timestamp !== 'number' || doc.timestamp <= 0) {
    throw new Error(
      'Attestation document missing or invalid field: timestamp (expected positive number)',
    );
  }

  const pcrs = doc.pcrs as Record<string, unknown> | undefined;
  if (
    !pcrs ||
    typeof pcrs !== 'object' ||
    typeof pcrs.pcr0 !== 'string' ||
    pcrs.pcr0 === ''
  ) {
    throw new Error('Attestation document missing or invalid field: pcrs.pcr0');
  }

  // Validate nsmDocument is plausible base64 with sane bounds
  const nsmDoc = doc.nsmDocument as string;
  const decodedLength = Math.floor((nsmDoc.length * 3) / 4);
  if (decodedLength < 100) {
    throw new Error(
      'Attestation field nsmDocument is too short to be a valid COSE_Sign1 document',
    );
  }
  if (decodedLength > 1_048_576) {
    throw new Error(
      'Attestation field nsmDocument exceeds 1MB — likely not a valid attestation',
    );
  }

  // Validate nonce looks like a hex string
  const nonce = doc.nonce as string;
  if (!/^[0-9a-f]+$/i.test(nonce)) {
    throw new Error(
      'Attestation field nonce is not a valid hex string',
    );
  }

  // Optional fields: present means well-formed.
  if (doc.bn254Hash !== undefined && (typeof doc.bn254Hash !== 'string' || !HEX64.test(doc.bn254Hash))) {
    throw new Error('Attestation field bn254Hash must be 64 hex characters');
  }
  if (doc.nonceVersion !== undefined && doc.nonceVersion !== 1 && doc.nonceVersion !== 2) {
    throw new Error('Attestation field nonceVersion must be 1, 2 or 3');
  }
  if (doc.challenge !== undefined && (typeof doc.challenge !== 'string' || !CHALLENGE_PATTERN.test(doc.challenge))) {
    throw new Error('Attestation field challenge must be 64 lowercase hex characters');
  }

  return doc as unknown as AttestationDocument;
}

/**
 * A nonce-3 document: the NSM fields, and the public parts its nonce is computed from, each of its shape. No endpoint
 * and no response hash: a version-3 document signs neither. No part of the opening either: the enclave's answer carries
 * it in its own field `opening`, beside `attestation` (security review E1), so a document that names one is refused and
 * the opening is read only from --opening.
 */
function readAnswerAttestation(doc: Record<string, unknown>): AnswerAttestationDocument {
  checkNsmFields(doc);
  if (typeof doc.providerId !== 'string' || !isEnclaveProviderId(doc.providerId)) {
    throw new Error('Attestation field providerId must name an enclave provider (vies, sicae, stripe_payment, monerium_payment)');
  }
  const vectorVersion = doc.vectorVersion;
  if (typeof vectorVersion !== 'number' || !Number.isSafeInteger(vectorVersion) || vectorVersion < 1) {
    throw new Error('Attestation field vectorVersion must be a whole number from 1');
  }
  schemaOfVectorVersion(doc.providerId, vectorVersion);
  if (typeof doc.disclosed !== 'string') throw new Error('Attestation field disclosed must be text');
  for (const field of ['answerCommitment', 'requestCommitment'] as const) {
    if (typeof doc[field] !== 'string' || !HEX64_PATTERN.test(doc[field] as string)) {
      throw new Error(`Attestation field ${field} must be 64 lowercase hex characters`);
    }
  }
  if (typeof doc.challenge !== 'string' || !CHALLENGE_PATTERN.test(doc.challenge)) {
    throw new Error('Attestation field challenge must be 64 lowercase hex characters (a version-3 document always has one)');
  }
  if (doc.attestationId !== undefined && typeof doc.attestationId !== 'string') {
    throw new Error('Attestation field attestationId must be a string when present (it is not signed)');
  }
  // An opening field that is null is not given: a server that keeps no opening sends its full view with requestHash
  // null. Any other value is the opening's, which is never part of the document.
  const read: Record<string, unknown> = { ...doc };
  for (const field of OPENING_FIELDS) {
    if (read[field] === null) {
      delete read[field];
    } else if (read[field] !== undefined) {
      throw new Error(
        `Attestation field ${field} belongs to the opening, not to a version-3 document: the answer carries the opening in its own field \`opening\`, beside \`attestation\` (give it with --opening)`,
      );
    }
  }
  return read as unknown as AnswerAttestationDocument;
}

/** The fields of a nonce-3 answer's opening (none is signed: each proves itself by recomputing a commitment). */
const OPENING_FIELDS = ['salt', 'requestHash', 'requestUrl', 'requestMethod', 'requestHeaders'] as const;

/** The fields every document has: the NSM document, the nonce, the time and PCR0, each of its shape. */
function checkNsmFields(doc: Record<string, unknown>): void {
  for (const field of ['nsmDocument', 'nonce'] as const) {
    if (typeof doc[field] !== 'string' || doc[field] === '') {
      throw new Error(`Attestation document missing or invalid field: ${field} (expected non-empty string)`);
    }
  }
  if (typeof doc.timestamp !== 'number' || doc.timestamp <= 0) {
    throw new Error('Attestation document missing or invalid field: timestamp (expected positive number)');
  }
  const pcrs = doc.pcrs as Record<string, unknown> | undefined;
  if (!pcrs || typeof pcrs !== 'object' || typeof pcrs.pcr0 !== 'string' || pcrs.pcr0 === '') {
    throw new Error('Attestation document missing or invalid field: pcrs.pcr0');
  }
  const decodedLength = Math.floor(((doc.nsmDocument as string).length * 3) / 4);
  if (decodedLength < 100) throw new Error('Attestation field nsmDocument is too short to be a valid COSE_Sign1 document');
  if (decodedLength > 1_048_576) throw new Error('Attestation field nsmDocument exceeds 1MB — likely not a valid attestation');
  if (!/^[0-9a-f]+$/i.test(doc.nonce as string)) throw new Error('Attestation field nonce is not a valid hex string');
}
