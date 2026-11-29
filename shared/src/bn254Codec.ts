/**
 * Generic BN254 Field Element Codec
 *
 * Schema-driven encoder for producing concatenated 32-byte BN254 field elements.
 * Each connector defines a schema (ordered list of field definitions), and the
 * encoder produces deterministic bytes consumable by ZK circuits.
 *
 * Field encoding types:
 *   shortString - UTF-8 string as BigInt (recoverable, must be < 31 bytes)
 *   sha256      - SHA-256 hash mod BN254_MODULUS (not recoverable, for long values)
 *   uint        - Numeric value as field element directly (booleans, counts, etc.)
 *
 * Output: N fields x 32 bytes, big-endian, fixed offsets.
 *
 * THE SCHEMAS ARE A PUBLISHED CONTRACT: every verifier decodes a vector with the same field list, and every vector
 * version a provider ever signed is listed in generated/enclaveFormats.ts (generated from the verifier's definitions;
 * a nonce-3 answer names its schema's 1-based position there). Each schema below must be its provider's newest version
 * there, field by field: answerFormat.test.ts holds them equal, and the verifier holds its own copy to this file. A
 * schema change is a new vector version, made in both at once.
 */

import crypto from 'node:crypto';

export const BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// =============================================================================
// Schema Types
// =============================================================================

export type FieldEncoding = 'shortString' | 'sha256' | 'uint';

export interface FieldDef {
  name: string;
  encoding: FieldEncoding;
  /** JS type hint for typed decoding. Default: 'string' */
  jsType?: 'string' | 'number' | 'boolean';
}

// =============================================================================
// Provider Schemas
// =============================================================================

// Version 2 of the VIES and SICAE vectors (the 2026-10 release, audit P1.4 / P1.5): `dataHash` (the SHA-256 of the
// upstream body the answer was read from) is appended to both, and SICAE's `transport` ('http' / 'https', from the
// host's allowlist entry) after it. Version 1 (VIES 5 fields, SICAE 6) is what earlier releases signed; a reader of a
// nonce version 1 or 2 answer finds its vector version by its length, so stored version-1 answers keep decoding (a
// nonce-3 answer signs its vector version).
//
// Version 2 of the STRIPE_PAYMENT vector (the R4 release, enclave review 2026-10-09, E-3): `livemode` (1 = the key the
// enclave asked Stripe with is a live key, 0 = a test key) is appended. Version 1 (6 fields) is what earlier releases
// signed: nothing in it said that a test key answered, and Stripe answers a test key asked about a live object with its
// own resource_missing, which was signed "not found".

export const SICAE_SCHEMA: FieldDef[] = [
  { name: 'nif',       encoding: 'shortString', jsType: 'string' },
  { name: 'name',      encoding: 'sha256',      jsType: 'string' },
  { name: 'cae1Code',  encoding: 'shortString', jsType: 'string' },
  { name: 'cae1Desc',  encoding: 'sha256',      jsType: 'string' },
  { name: 'cae2Code',  encoding: 'shortString', jsType: 'string' },
  { name: 'cae2Desc',  encoding: 'sha256',      jsType: 'string' },
  { name: 'dataHash',  encoding: 'sha256',      jsType: 'string' },
  { name: 'transport', encoding: 'shortString', jsType: 'string' },
];

export const VIES_SCHEMA: FieldDef[] = [
  { name: 'countryCode', encoding: 'shortString', jsType: 'string' },
  { name: 'vatNumber',   encoding: 'shortString', jsType: 'string' },
  { name: 'valid',       encoding: 'uint',        jsType: 'boolean' },
  { name: 'name',        encoding: 'sha256',      jsType: 'string' },
  { name: 'address',     encoding: 'sha256',      jsType: 'string' },
  { name: 'dataHash',    encoding: 'sha256',      jsType: 'string' },
];

export const STRIPE_PAYMENT_SCHEMA: FieldDef[] = [
  { name: 'operation',  encoding: 'shortString', jsType: 'string' },
  { name: 'accountId',  encoding: 'shortString', jsType: 'string' },
  { name: 'objectType', encoding: 'shortString', jsType: 'string' },
  { name: 'dataHash',   encoding: 'sha256',      jsType: 'string' },
  { name: 'totalCount', encoding: 'uint',        jsType: 'number' },
  { name: 'hasMore',    encoding: 'uint',        jsType: 'boolean' },
  { name: 'livemode',   encoding: 'uint',        jsType: 'boolean' },
];

export const MONERIUM_PAYMENT_SCHEMA: FieldDef[] = [
  { name: 'orderId',     encoding: 'sha256',      jsType: 'string' },
  { name: 'state',       encoding: 'shortString', jsType: 'string' },
  { name: 'orderAmount', encoding: 'shortString', jsType: 'string' },
  { name: 'currency',    encoding: 'shortString', jsType: 'string' },
  // Text: an 18-decimal EURe amount (one EURe is 10^18) is past Number.MAX_SAFE_INTEGER from about 0.009 EURe. The
  // encoding is the same uint, so every vector decodes as before (enclave review 2026-10-09, M2 F-4).
  { name: 'balance',     encoding: 'uint',        jsType: 'string' },
  { name: 'dataHash',    encoding: 'sha256',      jsType: 'string' },
];

// =============================================================================
// Encoding Functions
// =============================================================================

export function bigintToBytes32(val: bigint): Buffer {
  const hex = val.toString(16).padStart(64, '0');
  return Buffer.from(hex, 'hex');
}

function shortStringToFe(s: string): Buffer {
  const bytes = Buffer.from(s, 'utf8');
  if (bytes.length > 31) {
    throw new Error(`shortString exceeds 31 bytes: "${s}" (${bytes.length} bytes)`);
  }
  const fe = BigInt('0x' + bytes.toString('hex'));
  return bigintToBytes32(fe);
}

function sha256ToFe(s: string): Buffer {
  const hash = crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  const fe = BigInt('0x' + hash) % BN254_MODULUS;
  return bigintToBytes32(fe);
}

function uintToFe(n: number | bigint): Buffer {
  const val = typeof n === 'bigint' ? n : BigInt(n);
  if (val < 0n || val >= BN254_MODULUS) {
    throw new Error(`uint out of BN254 range: ${val}`);
  }
  return bigintToBytes32(val);
}

function encodeField(def: FieldDef, value: string | number | bigint | null): Buffer {
  // Null/empty → 32 zero bytes (sentinel for absent values)
  if (value === null || value === undefined || value === '') {
    return Buffer.alloc(32);
  }

  switch (def.encoding) {
    case 'shortString':
      return shortStringToFe(String(value));
    case 'sha256':
      return sha256ToFe(String(value));
    case 'uint':
      return uintToFe(typeof value === 'string' ? BigInt(value) : value);
    default:
      throw new Error(`Unknown encoding: ${(def as any).encoding}`);
  }
}

// =============================================================================
// Public API
// =============================================================================

/**
 * Encode a record of values into concatenated BN254 field elements.
 * Returns `schema.length * 32` bytes.
 */
export function encodeFieldElements(
  schema: FieldDef[],
  values: Record<string, string | number | bigint | null>,
): Buffer {
  const buffers: Buffer[] = [];
  for (const def of schema) {
    const value = values[def.name] ?? null;
    buffers.push(encodeField(def, value));
  }
  return Buffer.concat(buffers);
}

/**
 * Expected byte length for a given schema.
 */
export function schemaByteLength(schema: FieldDef[]): number {
  return schema.length * 32;
}

/**
 * SHA-256 hash of the encoded field elements.
 * This goes into NSM user_data to cryptographically bind the BN254
 * encoding to the hardware attestation.
 */
export function hashFieldElements(encoded: Buffer): string {
  return crypto.createHash('sha256').update(encoded).digest('hex');
}
