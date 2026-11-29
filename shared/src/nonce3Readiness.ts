/**
 * Whether this enclave can sign nonce version 3: the boot self-check of the NSM's random number generator, which every
 * nonce-3 salt comes from (attestor.ts nsmRandomSelfCheck; security review E2), kept as a state.
 *
 * - At start: up to NONCE3_BOOT_TRIES tries, NONCE3_BOOT_GAP_MS apart, so a hiccup of the NSM at boot costs nothing.
 * - While it fails: the check runs again when someone needs the answer (a nonce-3 request, a ping that asks for it), at
 *   most once per NONCE3_RECHECK_MS on a monotonic clock, so a transient failure heals without a restart. Never on
 *   every request, and never again once it passed. The re-check is synchronous (two GetRandom calls to the NSM
 *   device): the request or the asking ping that runs it waits for it, as any attestation waits for its NSM call, so a
 *   slow NSM can delay that one answer - an asking ping past the parent's ping budget reads as unresponsive.
 * - What it gates is nonce version 3 alone (createEnclave.ts): a nonce-3 request is refused with NONCE3_UNAVAILABLE
 *   while it fails; versions 1 and 2 never draw from GetRandom and are served exactly as before, whatever it says. A
 *   reply shape of the real NSM the test fake does not model can so cost nonce 3, never the enclave.
 *
 * Only outcomes are logged, never a byte it read.
 */

import { nsmRandomSelfCheck, type NsmRandomSelfCheck } from './attestor.js';

/** How many times the boot runs the check before it says nonce 3 is unavailable. */
export const NONCE3_BOOT_TRIES = 3;
/** The pause between two boot tries. */
export const NONCE3_BOOT_GAP_MS = 1_000;
/** While the check fails, it runs again at most this often. */
export const NONCE3_RECHECK_MS = 15_000;
/** The name of the refusal of a nonce-3 request while the check fails (an answer's `code`, its error's first word). */
export const NONCE3_UNAVAILABLE = 'NONCE3_UNAVAILABLE' as const;

/** Why nonce 3 is unavailable: the self-check's reason, or `not_checked` before the boot ran it. */
export type Nonce3UnavailableReason = Extract<NsmRandomSelfCheck, { ok: false }>['reason'] | 'not_checked';

export type Nonce3State = { ready: true } | { ready: false; reason: Nonce3UnavailableReason };

export interface Nonce3Readiness {
  /** The boot check: up to NONCE3_BOOT_TRIES tries, NONCE3_BOOT_GAP_MS apart. */
  boot(): Promise<Nonce3State>;
  /** The state now. While it fails, this runs the check again when NONCE3_RECHECK_MS passed since the last one. */
  current(): Nonce3State;
}

export interface Nonce3ReadinessDeps {
  /** The enclave's name, for the log lines. */
  name: string;
  check?: () => NsmRandomSelfCheck;
  /** A monotonic clock in ms (default performance.now): a wall clock set back or forward moves no re-check. */
  nowMs?: () => number;
  sleep?: (ms: number) => Promise<void>;
  log?: (line: string) => void;
  warn?: (line: string) => void;
}

const sleepFor = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export function createNonce3Readiness(deps: Nonce3ReadinessDeps): Nonce3Readiness {
  const check = deps.check ?? nsmRandomSelfCheck;
  const nowMs = deps.nowMs ?? (() => performance.now());
  const sleep = deps.sleep ?? sleepFor;
  const log = deps.log ?? ((line: string) => console.log(line));
  const warn = deps.warn ?? ((line: string) => console.error(line));
  const tag = `[enclave:${deps.name}]`;

  let state: Nonce3State = { ready: false, reason: 'not_checked' };
  let checkedAtMs = Number.NEGATIVE_INFINITY;

  const run = (): Nonce3State => {
    checkedAtMs = nowMs();
    const result = check();
    state = result.ok ? { ready: true } : { ready: false, reason: result.reason };
    return state;
  };

  return {
    async boot() {
      for (let attempt = 1; attempt <= NONCE3_BOOT_TRIES; attempt++) {
        const outcome = run();
        if (outcome.ready) {
          log(`${tag} NSM GetRandom self-check passed${attempt > 1 ? ` (try ${attempt} of ${NONCE3_BOOT_TRIES})` : ''}`);
          return outcome;
        }
        if (attempt < NONCE3_BOOT_TRIES) await sleep(NONCE3_BOOT_GAP_MS);
      }
      const reason = state.ready ? 'not_checked' : state.reason;
      warn(`${tag} NSM GetRandom self-check FAILED (${reason}) after ${NONCE3_BOOT_TRIES} tries: nonce-3 requests are `
        + `refused (${NONCE3_UNAVAILABLE}), nonce 1 and 2 are served; checked again at most every ${NONCE3_RECHECK_MS / 1000} s`);
      return state;
    },
    current() {
      if (state.ready || nowMs() - checkedAtMs < NONCE3_RECHECK_MS) return state;
      const outcome = run();
      if (outcome.ready) log(`${tag} NSM GetRandom self-check passed on a re-check: nonce 3 is served again`);
      else warn(`${tag} NSM GetRandom self-check FAILED again (${outcome.reason}): nonce-3 requests stay refused (${NONCE3_UNAVAILABLE})`);
      return outcome;
    },
  };
}
