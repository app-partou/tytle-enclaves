/**
 * The ONE comparison of hex values in this CLI: a nonce, user_data against a hash or a commitment, a response hash, a
 * PCR. Constant-time, and only between whole hex strings of the same length: Buffer.from(text, 'hex') drops an odd last
 * digit and stops at the first pair that is not hex, so a nonce with one hex character more compared equal to the
 * signed one (security review E5). Hex digits in either case, as a document may write them.
 */

import crypto from 'node:crypto';

const HEX = /^[0-9a-fA-F]*$/;

/** Whether `a` and `b` are the same hex value: both whole hex (even length, hex digits only), of the same length. */
export function hexEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length % 2 !== 0 || !HEX.test(a) || !HEX.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}
