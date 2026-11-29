/**
 * The recipes of an enclave answer signed under nonce version 3: what the enclave signs, and what a verifier recomputes.
 *
 * Every constant comes from generated/enclaveFormats.ts (generated data; never edit it by hand): the nonce's text
 * prefix, the answer commitment's domain, and per provider its short-string field, every vector version it has signed
 * and the fields each version discloses. The verify CLI carries this same file and that same data (verify/src/lib/),
 * held byte-identical by its tests, so the enclave and an outside verifier compute with one text.
 *
 *   salt               31 random bytes the enclave draws from its NSM, 62 lowercase hex; as a field element
 *                      BigInt('0x' + salt), below the BN254 modulus by construction.
 *   vectorVersion      the 1-based position of the vector's schema in the provider's vectorVersions. Signed in the
 *                      nonce, so a reader never has to guess it from the vector's length.
 *   answerCommitment   Poseidon2 over BN254 of [domain, providerField, vectorVersion, f_0 .. f_(N-1), salt], 64
 *                      lowercase hex; f_i is the vector's word i (the vector is N x 32 bytes, big-endian). It is the
 *                      NSM document's user_data.
 *   requestHash        SHA-256 of `url|method|JSON(headers)`: the request the enclave sent upstream, its secrets
 *                      stripped and its manifest hash added (the same request hash every release computes).
 *   requestCommitment  SHA-256(the salt's 31 bytes || the request hash's 32 bytes), 64 lowercase hex.
 *   disclosed          the words of the provider's disclosed fields for that vector version, in the vector's order,
 *                      64 lowercase hex each, joined by ',' (the empty string for none). The outcome, in the clear.
 *   nonce              SHA-256 of the UTF-8 text
 *                      textPrefix + providerId|vectorVersion|disclosed|answerCommitment|requestCommitment|timestamp|challenge
 *                      (vectorVersion and timestamp in decimal). The endpoint is not in it: it can hold the number asked.
 *
 * The salt, the vector, the request hash and the request are the OPENING: whoever holds them can recompute both
 * commitments; whoever holds only the signed document learns the provider, the vector version and the disclosed
 * outcome, and nothing that identifies the number looked up.
 */
import crypto from 'node:crypto';
import { poseidon2Hash } from './poseidon2.js';
import { ENCLAVE_FORMATS as FORMATS } from './generated/enclaveFormats.js';

/** A provider an enclave answers for, by its lower-case name. */
export type EnclaveProviderId = keyof typeof FORMATS.providers;

/** One field of a vector's schema: its name, its encoding and its decoding hint. */
export interface FieldLayout {
  readonly name: string;
  readonly encoding: string;
  readonly jsType?: string;
}

/** The nonce version whose recipes these are. */
export const ANSWER_NONCE_VERSION = FORMATS.nonce.major;

/** The first bytes of every nonce-3 preimage. */
export const NONCE_V3_PREFIX: string = FORMATS.nonce.textPrefix;

/** The answer commitment's domain: Poseidon2 of ANSWER_TAG_INPUTS. */
export const ANSWER_DOMAIN = BigInt(FORMATS.answer.domain);

/** What ANSWER_DOMAIN is the Poseidon2 hash of: the format tag, the format id as a field element, the format's version. */
export const ANSWER_TAG_INPUTS: readonly bigint[] = FORMATS.answer.tagInputs.map((x) => BigInt(x));

/** The BN254 scalar field modulus. */
export const BN254_FIELD_MODULUS = BigInt(FORMATS.bn254Modulus);

/** Every provider, in the generated order. */
export const ENCLAVE_PROVIDER_IDS = Object.freeze(Object.keys(FORMATS.providers)) as readonly EnclaveProviderId[];

/** A nonce-3 salt: 31 bytes, lowercase hex. */
export const SALT_PATTERN = /^[0-9a-f]{62}$/;

/** A SHA-256 or a field element in hex: 32 bytes, lowercase. */
export const HEX64_PATTERN = /^[0-9a-f]{64}$/;

/** A caller challenge: 32 bytes as 64 lowercase hex. */
const CHALLENGE_HEX = /^[0-9a-f]{64}$/;

interface ProviderFormat {
  readonly field: string;
  readonly vectorVersions: readonly (readonly FieldLayout[])[];
  readonly disclosed: Readonly<Record<string, readonly string[]>>;
}

const PROVIDERS: Readonly<Record<string, ProviderFormat>> = FORMATS.providers;

export function isEnclaveProviderId(value: unknown): value is EnclaveProviderId {
  return typeof value === 'string' && Object.hasOwn(PROVIDERS, value);
}

function providerOf(providerId: string) {
  if (!isEnclaveProviderId(providerId)) throw new Error(`not an enclave provider: ${providerId}`);
  return PROVIDERS[providerId];
}

/** The provider's lower-case name as the codec's short-string field element. */
export function providerFieldOf(providerId: EnclaveProviderId): bigint {
  return BigInt(providerOf(providerId).field);
}

/** Every vector version the provider has signed, oldest first. */
export function vectorVersionsOf(providerId: EnclaveProviderId): readonly (readonly FieldLayout[])[] {
  return providerOf(providerId).vectorVersions;
}

/**
 * The vector version of `schema`: its 1-based position in the provider's vectorVersions, matched field by field (name
 * and encoding). THROWS for a schema the provider never signed.
 */
export function vectorVersionOf(providerId: EnclaveProviderId, schema: readonly FieldLayout[]): number {
  const index = vectorVersionsOf(providerId).findIndex((version) => version.length === schema.length
    && version.every((f, i) => f.name === schema[i].name && f.encoding === schema[i].encoding));
  if (index < 0) throw new Error(`the schema is no vector version of ${providerId}`);
  return index + 1;
}

/** The schema of a vector version. THROWS for a version the provider never signed. */
export function schemaOfVectorVersion(providerId: EnclaveProviderId, vectorVersion: number): readonly FieldLayout[] {
  const versions = vectorVersionsOf(providerId);
  if (!Number.isSafeInteger(vectorVersion) || vectorVersion < 1 || vectorVersion > versions.length) {
    throw new Error(`${providerId} has no vector version ${String(vectorVersion)} (it has 1 to ${versions.length})`);
  }
  return versions[vectorVersion - 1];
}

/**
 * The names of the fields a vector version discloses, in the vector's order. THROWS for a (provider, vector version)
 * with no row: such an answer cannot be signed under nonce version 3.
 */
export function disclosedFieldsOf(providerId: EnclaveProviderId, vectorVersion: number): readonly string[] {
  const rows = providerOf(providerId).disclosed;
  const names = Object.hasOwn(rows, String(vectorVersion)) ? rows[String(vectorVersion)] : undefined;
  if (!names) throw new Error(`no disclosed fields are defined for ${providerId} vector version ${vectorVersion}`);
  return names;
}

/**
 * The words of a vector (N x 32 bytes, big-endian), checked against its vector version's schema: its length is the
 * schema's, and every word is below the BN254 modulus.
 */
export function vectorWordsOf(providerId: EnclaveProviderId, vectorVersion: number, vector: Uint8Array): bigint[] {
  const schema = schemaOfVectorVersion(providerId, vectorVersion);
  if (vector.length !== schema.length * 32) {
    throw new Error(`a ${providerId} vector of version ${vectorVersion} is ${schema.length * 32} bytes, not ${vector.length}`);
  }
  const bytes = Buffer.from(vector);
  return schema.map((f, i) => {
    const word = BigInt(`0x${bytes.subarray(i * 32, (i + 1) * 32).toString('hex')}`);
    if (word >= BN254_FIELD_MODULUS) throw new Error(`word ${i} (${f.name}) of the ${providerId} vector is not below the BN254 modulus`);
    return word;
  });
}

const hex64 = (value: bigint): string => value.toString(16).padStart(64, '0');

/** The disclosed words of a vector: its disclosed fields' words, in the vector's order, 64 hex each, joined by ','. */
export function disclosedOf(providerId: EnclaveProviderId, vectorVersion: number, vector: Uint8Array): string {
  const names = disclosedFieldsOf(providerId, vectorVersion);
  const words = vectorWordsOf(providerId, vectorVersion, vector);
  return schemaOfVectorVersion(providerId, vectorVersion)
    .map((f, i) => (names.includes(f.name) ? hex64(words[i]) : null))
    .filter((word): word is string => word !== null)
    .join(',');
}

/** One disclosed field, read back from a signed `disclosed` text. */
export interface DisclosedEntry {
  readonly name: string;
  readonly encoding: string;
  readonly jsType: string;
  readonly word: bigint;
}

/**
 * The disclosed fields a `disclosed` text names, checked against the table: one 64-hex word per disclosed field of the
 * vector version, joined by ','. THROWS for a text of another shape.
 */
export function disclosedEntriesOf(providerId: EnclaveProviderId, vectorVersion: number, disclosed: string): DisclosedEntry[] {
  const names = disclosedFieldsOf(providerId, vectorVersion);
  const words = disclosed === '' ? [] : disclosed.split(',');
  if (words.length !== names.length || !words.every((w) => HEX64_PATTERN.test(w))) {
    throw new Error(`disclosed must be ${names.length} words of 64 lowercase hex (${names.join(', ')}), joined by ','`);
  }
  const schema = schemaOfVectorVersion(providerId, vectorVersion);
  const fields = schema.filter((f) => names.includes(f.name));
  return fields.map((f, i) => ({ name: f.name, encoding: f.encoding, jsType: f.jsType ?? 'string', word: BigInt(`0x${words[i]}`) }));
}

/** What the answer commitment is computed over. */
export interface AnswerCommitmentInput {
  providerId: EnclaveProviderId;
  vectorVersion: number;
  /** The vector's bytes (N x 32, big-endian), exactly as the enclave encoded them. */
  vector: Uint8Array;
  /** The 31-byte salt, 62 lowercase hex. */
  salt: string;
}

/** The inputs of the answer commitment: [domain, providerField, vectorVersion, f_0 .. f_(N-1), salt]. */
export function answerCommitmentInputs(input: AnswerCommitmentInput): bigint[] {
  if (!SALT_PATTERN.test(input.salt)) throw new Error('the salt is 31 bytes of lowercase hex (62 characters)');
  return [
    ANSWER_DOMAIN,
    providerFieldOf(input.providerId),
    BigInt(input.vectorVersion),
    ...vectorWordsOf(input.providerId, input.vectorVersion, input.vector),
    BigInt(`0x${input.salt}`),
  ];
}

/** The answer commitment, 64 lowercase hex. */
export function answerCommitmentOf(input: AnswerCommitmentInput): string {
  return hex64(poseidon2Hash(answerCommitmentInputs(input)));
}

/** SHA-256 of `url|method|JSON(headers)`, 64 lowercase hex: the request hash. */
export function requestHashOf(url: string, method: string, headers: Readonly<Record<string, string>>): string {
  return crypto.createHash('sha256').update(`${url}|${method}|${JSON.stringify(headers)}`).digest('hex');
}

/** SHA-256(the salt's 31 bytes || the request hash's 32 bytes), 64 lowercase hex. */
export function requestCommitmentOf(salt: string, requestHash: string): string {
  if (!SALT_PATTERN.test(salt)) throw new Error('the salt is 31 bytes of lowercase hex (62 characters)');
  if (!HEX64_PATTERN.test(requestHash)) throw new Error('the request hash is 32 bytes of lowercase hex (64 characters)');
  return crypto.createHash('sha256').update(Buffer.concat([Buffer.from(salt, 'hex'), Buffer.from(requestHash, 'hex')])).digest('hex');
}

/** The public fields a nonce-3 nonce is computed from. */
export interface NonceV3Fields {
  providerId: EnclaveProviderId;
  vectorVersion: number;
  disclosed: string;
  answerCommitment: string;
  requestCommitment: string;
  /** Unix seconds. */
  timestamp: number;
  /** 64 lowercase hex. */
  challenge: string;
}

/** The nonce-3 preimage, checked field by field: THROWS for a field that is missing or not of its shape. */
export function nonceV3PreimageOf(fields: NonceV3Fields): string {
  const { providerId, vectorVersion, disclosed, answerCommitment, requestCommitment, timestamp, challenge } = fields;
  if (!isEnclaveProviderId(providerId)) throw new Error(`not an enclave provider: ${String(providerId)}`);
  schemaOfVectorVersion(providerId, vectorVersion);
  disclosedEntriesOf(providerId, vectorVersion, disclosed);
  if (typeof answerCommitment !== 'string' || !HEX64_PATTERN.test(answerCommitment)) throw new Error('the answer commitment is 64 lowercase hex');
  if (typeof requestCommitment !== 'string' || !HEX64_PATTERN.test(requestCommitment)) throw new Error('the request commitment is 64 lowercase hex');
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0) throw new Error('the timestamp is whole seconds');
  if (typeof challenge !== 'string' || !CHALLENGE_HEX.test(challenge)) throw new Error('the challenge is 64 lowercase hex');
  return `${NONCE_V3_PREFIX}${providerId}|${vectorVersion}|${disclosed}|${answerCommitment}|${requestCommitment}|${timestamp}|${challenge}`;
}

/** The nonce-3 nonce: SHA-256 of the preimage's UTF-8 bytes, 64 lowercase hex. */
export function nonceV3Of(fields: NonceV3Fields): string {
  return crypto.createHash('sha256').update(nonceV3PreimageOf(fields), 'utf8').digest('hex');
}
