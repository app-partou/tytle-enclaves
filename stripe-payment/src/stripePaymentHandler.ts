/**
 * Stripe Payment Handler Definition
 *
 * Maps operation names to Stripe REST endpoints, makes the API call via
 * vsock proxy, validates the response, and returns structured HandlerResult
 * for BN254 encoding + attestation by the factory.
 *
 * Request body (JSON):
 *   {
 *     "operation": "list_charges" | "list_customers" | "list_invoices" | "get_payment_intent" | "get_account" | "get_charge",
 *     "apiKey": "sk_live_..."  OR  "sealedApiKey": "<base64>" (exactly one; the key names its mode: sk_live_, sk_test_,
 *               rk_live_ or rk_test_),
 *     "stripeAccount": "acct_..." (optional),
 *     "queryParams": { "limit": "100", "created[gte]": "..." } (optional; the keys the operation takes, QUERY_KEYS),
 *     "resourceId": "pi_..." (optional, for get_* operations)
 *   }
 *
 * STRIPE_PAYMENT_SCHEMA:
 *   [0..31]    operation    shortString
 *   [32..63]   accountId    shortString (the Stripe-Account asked, else the key's own account)
 *   [64..95]   objectType   shortString
 *   [96..127]  dataHash     sha256 (full JSON response)
 *   [128..159] totalCount   uint (the length of this page, never a total)
 *   [160..191] hasMore      uint (1 = true, 0 = false)
 *   [192..223] livemode     uint (1 = the key asked with is a live key, 0 = a test key)
 *
 * sealedApiKey is the platform key sealed to this enclave with KMS (`aws kms encrypt --encryption-context
 * enclave=stripe_payment`, enclave audit P1.7): only an enclave image the key policy names opens it, with the AWS
 * credentials the parent sends, so the key itself never crosses the host or data-bridge. apiKey (the key in clear)
 * stays accepted until every caller sends the sealed one.
 *
 * Only Stripe's own answer is signed (enclave audit 2026-10, P1.4): a 404 only when Stripe says the object does not
 * exist, a single object only when it is the one asked, a list only with its data array and has_more, each item the
 * operation's object. The signed answer carries Stripe's body beside it (upstreamBody): its SHA-256 is the signed
 * dataHash, so a reader can use the body as attested data.
 *
 * The answer signs its question (enclave review 2026-10-09, H5): the endpoint carries the path with the object's id
 * and the query, and accountId names the account that answered - the key's own one when no Stripe-Account is asked.
 * livemode names the key's mode (E-3): a test key asked about a live object gets Stripe's own "no such object".
 */

import crypto from 'node:crypto';
import { STRIPE_PAYMENT_SCHEMA, isSealedSecretText, SEALED_SECRET_MAX_BYTES } from '@tytle-enclaves/shared';
import type { HandlerDef, HandlerResult, HandlerContext, AllowedHost } from '@tytle-enclaves/shared';
import { HANDLER_MANIFEST, MANIFEST_HASH, STRIPE_API_VERSION } from './manifest.js';

/**
 * The enclave's allowlist, each over its host vsock-proxy port, HTTPS: Stripe's API, and KMS to open a sealed key
 * (shared KMS_HOST; the host's proxy configuration is built from these literals).
 */
export const STRIPE_HOSTS: AllowedHost[] = [
  { hostname: 'api.stripe.com', vsockProxyPort: 8446 },
  { hostname: 'kms.eu-central-1.amazonaws.com', vsockProxyPort: 8000 },
];

// =============================================================================
// Types
// =============================================================================

type StripeOperation =
  | 'list_charges'
  | 'list_customers'
  | 'list_invoices'
  | 'get_payment_intent'
  | 'get_account'
  | 'get_charge';

/** Where the API key comes from: the key itself, or the key sealed to this enclave (opened in execute). */
type StripeKey = { apiKey: string } | { sealedApiKey: string };

type StripeParams = StripeKey & {
  operation: StripeOperation;
  stripeAccount?: string;
  queryParams?: Record<string, string>;
  resourceId?: string;
};

// =============================================================================
// Constants
// =============================================================================

const OPERATION_PATH_MAP: Record<StripeOperation, string> = {
  list_charges: '/v1/charges',
  list_customers: '/v1/customers',
  list_invoices: '/v1/invoices',
  get_payment_intent: '/v1/payment_intents',
  get_account: '/v1/accounts',
  get_charge: '/v1/charges',
};

/** Expected Stripe `object` field for response validation */
const OPERATION_OBJECT_TYPE: Record<StripeOperation, string> = {
  list_charges: 'list',
  list_customers: 'list',
  list_invoices: 'list',
  get_payment_intent: 'payment_intent',
  get_account: 'account',
  get_charge: 'charge',
};

/** Operations that require a resourceId to fetch a single object */
const SINGLE_RESOURCE_OPS = new Set<string>(['get_payment_intent', 'get_account', 'get_charge']);

/**
 * The object each list operation's items must be. A list was checked only for `object: 'list'`, a data array and
 * has_more, so list_charges answered with customers was signed as charges (enclave review 2026-10-09, E2a F-12).
 */
const LIST_ITEM_TYPE: Partial<Record<StripeOperation, string>> = {
  list_charges: 'charge',
  list_customers: 'customer',
  list_invoices: 'invoice',
};

/** Paging and the time window, the query every list takes. */
const PAGING_AND_WINDOW = ['limit', 'starting_after', 'ending_before', 'created[gt]', 'created[gte]', 'created[lt]', 'created[lte]'];

/**
 * The query keys each operation takes (enclave review 2026-10-09, E2a F-13): any key went into Stripe's query string,
 * `expand[]` too, which reads nested objects in full. A single object takes none.
 */
const QUERY_KEYS: Record<StripeOperation, ReadonlySet<string>> = {
  list_charges: new Set(PAGING_AND_WINDOW),
  list_customers: new Set(PAGING_AND_WINDOW),
  list_invoices: new Set([...PAGING_AND_WINDOW, 'status']),
  get_payment_intent: new Set(),
  get_account: new Set(),
  get_charge: new Set(),
};

/** What each query value may be: a page size (1-100), a cursor (an object id), a time (Unix seconds), an invoice status. */
const UNIX_SECONDS = /^[0-9]{1,12}$/;
const OBJECT_ID = /^[A-Za-z0-9_]+$/;
const QUERY_VALUE: Record<string, RegExp> = {
  limit: /^(100|[1-9][0-9]?)$/,
  starting_after: OBJECT_ID,
  ending_before: OBJECT_ID,
  'created[gt]': UNIX_SECONDS,
  'created[gte]': UNIX_SECONDS,
  'created[lt]': UNIX_SECONDS,
  'created[lte]': UNIX_SECONDS,
  status: /^(draft|open|paid|uncollectible|void)$/,
};

const VALID_OPERATIONS = new Set<string>(Object.keys(OPERATION_PATH_MAP));

/** The encryption context `enclave` of a key sealed for this enclave: the key policy's name for it. */
export const SEALED_KEY_CONTEXT = 'stripe_payment';

/**
 * A Stripe secret key (sk_) or restricted key (rk_), the two kinds that can make this handler's calls, that names its
 * mode: live (sk_live_, rk_live_) or test - "Sandbox keys start with pk_test_ for publishable keys, rk_test_ for
 * restricted keys, and sk_test_ for secret keys" (docs.stripe.com/keys, read 2026-10-10).
 */
const STRIPE_KEY = /^(?:sk|rk)_(live|test)_[0-9A-Za-z_]+$/;
const KEY_PREFIXES = 'sk_live_, sk_test_, rk_live_ or rk_test_';

/**
 * The mode a Stripe key names, or null for any other value. Every answer signs it (livemode; enclave review 2026-10-09,
 * E-3): "Objects in one mode aren't accessible to the other" (docs.stripe.com/keys), so Stripe answers a test key asked
 * about a live object with its own resource_missing, and that "no such object" was signed with nothing saying a test
 * key asked. A key that names no mode is refused: the mode of its answer could not be signed.
 */
function keyModeOf(apiKey: string): 'live' | 'test' | null {
  const match = STRIPE_KEY.exec(apiKey);
  if (match === null) return null;
  return match[1] === 'live' ? 'live' : 'test';
}

/** A Stripe account id (the Stripe-Account header's value): acct_ followed by letters and digits. */
const STRIPE_ACCOUNT_ID = /^acct_[0-9A-Za-z]+$/;

/**
 * Stripe's error code for "the object does not exist": "The ID provided isn't valid. Either the resource doesn't
 * exist, or an ID for a different resource has been provided." (docs.stripe.com/error-codes, read 2026-10-07).
 */
const NO_SUCH_OBJECT = 'resource_missing';

// =============================================================================
// Caller input and answer rules
// =============================================================================

/** An optional text field: absent, null or '' is absent; any other non-text value is refused. */
function optionalText(value: unknown, name: string): string | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value !== 'string') throw new Error(`${name} must be text`);
  return value;
}

/**
 * The API key: in clear (apiKey, as every release before took it, with the same refusal when it is missing), or sealed
 * to this enclave (sealedApiKey, opened in execute). Never both: a caller that sends both does not know which is used.
 * A key in clear must name its mode before anything is asked; a sealed one, once opened.
 */
function keyOf(apiKey: unknown, sealedApiKey: unknown): StripeKey {
  if (sealedApiKey === undefined || sealedApiKey === null || sealedApiKey === '') {
    if (typeof apiKey !== 'string' || apiKey === '') throw new Error('apiKey is required');
    if (keyModeOf(apiKey) === null) {
      throw new Error(`apiKey must be a Stripe secret or restricted key that names its mode (${KEY_PREFIXES})`);
    }
    return { apiKey };
  }
  if (apiKey !== undefined && apiKey !== null && apiKey !== '') throw new Error('apiKey and sealedApiKey: send one, not both');
  if (!isSealedSecretText(sealedApiKey)) {
    throw new Error(`sealedApiKey must be a KMS ciphertext: base64 of at most ${SEALED_SECRET_MAX_BYTES} bytes`);
  }
  return { sealedApiKey };
}

/** Query parameters: an object of text values, each a key the operation takes with a value of its kind. */
function queryParamsOf(value: unknown, operation: StripeOperation): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'object' || Array.isArray(value)) throw new Error('queryParams must be an object of text values');
  const params: Record<string, string> = {};
  for (const [key, v] of Object.entries(value)) {
    if (typeof v !== 'string') throw new Error(`queryParams.${key} must be text`);
    if (!QUERY_KEYS[operation].has(key)) throw new Error(`queryParams.${key} is not a query ${operation} takes`);
    if (!QUERY_VALUE[key].test(v)) throw new Error(`queryParams.${key} is not a valid value`);
    params[key] = v;
  }
  return params;
}

/**
 * The query string Stripe is asked with: its keys in code-unit order, form-encoded (URLSearchParams). The signed
 * endpoint carries it (enclave review 2026-10-09, H5): it was cut off before the signature, so two lists of different
 * time windows or pages were the same signed answer.
 */
function canonicalQueryOf(queryParams: Record<string, string> | undefined): string {
  const entries = Object.entries(queryParams ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return new URLSearchParams(entries).toString();
}

/** Stripe's error code in an error body (`{"error": {"code": ...}}`), or undefined when the body has none. */
function stripeErrorCodeOf(body: string): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return undefined;
  }
  const error = typeof parsed === 'object' && parsed !== null ? (parsed as { error?: unknown }).error : undefined;
  const code = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined;
  return typeof code === 'string' ? code : undefined;
}

/**
 * The account the answer belongs to: the Stripe-Account the request named, or else the API key's own account
 * (ownAccountOf). Stripe refuses a Stripe-Account the key cannot act as (error code account_invalid: a 4xx, never
 * signed). When Stripe's answer names an account in its own Stripe-Account header, it must be the one asked.
 */
async function answeredAccount(
  asked: string | undefined,
  responseHeaders: Record<string, string>,
  ownAccount: () => Promise<string>,
): Promise<string> {
  const named = responseHeaders['stripe-account'];
  if (asked !== undefined && named !== undefined && named !== asked) {
    throw new Error(`Stripe answered for account ${named}, not the one asked`);
  }
  return asked ?? ownAccount();
}

/**
 * The API key's own account, from Stripe's GET /v1/account with that key (enclave review 2026-10-09, H5). With no
 * Stripe-Account the answer was signed with a null account, whatever key answered: another platform's key gave a
 * genuine signed "no such charge" that read as Tytle's. Asked with each such answer, so the account is always the
 * one of the key that answered. Anything but Stripe's account object is an error, never a null account.
 */
async function ownAccountOf(apiKey: string, host: AllowedHost, ctx: HandlerContext): Promise<string> {
  const response = await ctx.fetch(host, 'GET', '/v1/account', {
    'Authorization': `Bearer ${apiKey}`,
    'Stripe-Version': STRIPE_API_VERSION,
  });
  if (response.status !== 200) throw new Error(`Stripe answered HTTP ${response.status} for the key's own account`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.body);
  } catch {
    throw new Error("Stripe's answer for the key's own account is not JSON");
  }
  const account = typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  if (account.object !== 'account' || typeof account.id !== 'string' || !STRIPE_ACCOUNT_ID.test(account.id)) {
    throw new Error("Stripe's answer for the key's own account names no account");
  }
  return account.id;
}

// =============================================================================
// Handler Definition
// =============================================================================

export const stripePaymentHandlerDef: HandlerDef<StripeParams> = {
  name: 'stripe-payment',
  // Its nonce-3 answers name this provider; the schema's vector version is found when the factory starts
  providerId: 'stripe_payment',
  schema: STRIPE_PAYMENT_SCHEMA,
  manifestHash: MANIFEST_HASH,
  policies: HANDLER_MANIFEST.policies,
  requiredHosts: ['api.stripe.com', 'kms.eu-central-1.amazonaws.com'],

  parseParams(body: unknown): StripeParams {
    const b = (body ?? {}) as Record<string, unknown>;
    const { operation } = b;

    if (typeof operation !== 'string' || !VALID_OPERATIONS.has(operation)) {
      throw new Error(`Invalid operation: "${String(operation)}". Supported: ${[...VALID_OPERATIONS].join(', ')}`);
    }

    const key = keyOf(b.apiKey, b.sealedApiKey);

    // Checked before the fetch: the value goes into the Stripe-Account header, and a value that is not an account id
    // is never asked (audit 2026-10 agent 1 §2.3a).
    const stripeAccount = optionalText(b.stripeAccount, 'stripeAccount');
    if (stripeAccount !== undefined && !STRIPE_ACCOUNT_ID.test(stripeAccount)) {
      throw new Error('Invalid stripeAccount: a Stripe account id is acct_ followed by letters and digits');
    }

    const resourceId = optionalText(b.resourceId, 'resourceId');
    if (SINGLE_RESOURCE_OPS.has(operation) && resourceId === undefined) {
      throw new Error(`${operation} requires resourceId`);
    }

    return {
      operation: operation as StripeOperation,
      ...key,
      stripeAccount,
      queryParams: queryParamsOf(b.queryParams, operation as StripeOperation),
      resourceId,
    };
  },

  async execute(params: StripeParams, ctx: HandlerContext): Promise<HandlerResult> {
    const { operation, stripeAccount, queryParams, resourceId } = params;
    // A sealed key is opened before anything is asked of Stripe; a failure names no byte of it
    const apiKey = 'apiKey' in params ? params.apiKey : await ctx.unsealSecret(params.sealedApiKey, SEALED_KEY_CONTEXT);
    // A key in clear names its mode (keyOf); a sealed one is checked here, once opened
    const mode = keyModeOf(apiKey);
    if (mode === null) {
      throw new Error(`the sealed key is not a Stripe secret or restricted key (sk_ or rk_) that names its mode (${KEY_PREFIXES})`);
    }
    const livemode = mode === 'live' ? 1 : 0;

    const stripeHost = ctx.hosts.find((h: { hostname: string }) => h.hostname === 'api.stripe.com')!;

    // Build Stripe REST path
    let path = OPERATION_PATH_MAP[operation];

    if (SINGLE_RESOURCE_OPS.has(operation) && resourceId) {
      path = `${path}/${encodeURIComponent(resourceId)}`;
    }

    const query = canonicalQueryOf(queryParams);
    if (query !== '') {
      path = `${path}?${query}`;
    }

    // Build headers (include Authorization - factory strips it for attestation via STRIP_AUTH policy)
    const headers: Record<string, string> = {
      'Authorization': `Bearer ${apiKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Stripe-Version': STRIPE_API_VERSION,
    };

    if (stripeAccount) {
      headers['Stripe-Account'] = stripeAccount;
    }

    // Make API call. The signed endpoint is the whole question: the path with the object's id, and the query.
    const apiEndpoint = `${stripeHost.hostname}${path}`;
    const response = await ctx.fetch(stripeHost, 'GET', path, headers);

    // Transient errors (rate limits, auth errors, server errors) - skip attestation.
    // 404 is NOT transient: "entity not found" is a valid definitive answer.
    if (response.status >= 400 && response.status !== 404) {
      ctx.log.warn('Stripe transient error, skipping attestation', { status: response.status, operation });
      return {
        values: {},
        apiEndpoint,
        method: 'GET',
        url: `https://${stripeHost.hostname}${path}`,
        requestHeaders: headers,
        responseHeaders: response.headers,
        rawPassthrough: {
          status: response.status,
          headers: response.headers,
          rawBody: response.body,
        },
      };
    }

    const ownAccount = () => ownAccountOf(apiKey, stripeHost, ctx);
    const dataHash = crypto.createHash('sha256').update(response.body, 'utf8').digest('hex');

    // 404 - Stripe's own "no such object" is signed with objectType='not_found'. Any other 404 (a path Stripe does
    // not know, a proxy's page) is no answer: an error, never signed.
    if (response.status === 404) {
      const code = stripeErrorCodeOf(response.body);
      if (code !== NO_SUCH_OBJECT) {
        throw new Error(`Stripe answered 404 without its "${NO_SUCH_OBJECT}" code (code: ${code ?? 'none'})`);
      }
      const accountId = await answeredAccount(stripeAccount, response.headers, ownAccount);

      return {
        values: {
          operation,
          accountId,
          objectType: 'not_found',
          dataHash,
          totalCount: 0,
          hasMore: 0,
          livemode,
        },
        apiEndpoint,
        method: 'GET',
        url: `https://${stripeHost.hostname}${path}`,
        requestHeaders: headers,
        responseHeaders: {
          'x-stripe-operation': operation,
          'x-stripe-account-id': accountId,
          'x-stripe-object-type': 'not_found',
          'x-stripe-data-hash': dataHash,
          'x-stripe-total-count': '0',
          'x-stripe-has-more': '0',
          'x-stripe-livemode': String(livemode),
        },
        status: 404,
        bn254Headers: {
          'x-stripe-data-hash': dataHash,
        },
        upstreamBody: response.body,
      };
    }

    // Only a 200 is an answer. A status under 400 that is no error (a 201, a 302) was read as one and could be signed
    // (found while matching the manifest to the code, enclave review 2026-10-09, E2a F-17).
    if (response.status !== 200) {
      throw new Error(`Stripe answered HTTP ${response.status}: only a 200 is an answer`);
    }

    // Parse and validate response
    let parsed: unknown;
    try {
      parsed = JSON.parse(response.body);
    } catch {
      throw new Error('Stripe API returned invalid JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('Stripe API returned JSON that is not an object');
    }
    const jsonData = parsed as Record<string, unknown>;

    const expectedType = OPERATION_OBJECT_TYPE[operation];
    if (jsonData.object !== expectedType) {
      throw new Error(`Unexpected Stripe object type: expected "${expectedType}", got "${String(jsonData.object)}"`);
    }

    // A single object is signed only as the one asked.
    if (SINGLE_RESOURCE_OPS.has(operation) && jsonData.id !== resourceId) {
      throw new Error(`Stripe answered ${operation} with "${String(jsonData.id)}", not the object asked`);
    }

    // A list is signed only with what its count and has_more are read from, and only when each item is the
    // operation's object.
    const isListOp = expectedType === 'list';
    if (isListOp && (!Array.isArray(jsonData.data) || typeof jsonData.has_more !== 'boolean')) {
      throw new Error('Stripe answered a list without its data array and has_more');
    }
    const itemType = LIST_ITEM_TYPE[operation];
    if (isListOp && !(jsonData.data as unknown[]).every((item) =>
      typeof item === 'object' && item !== null && (item as { object?: unknown }).object === itemType)) {
      throw new Error(`Stripe answered ${operation} with an item that is not a ${itemType}`);
    }

    const accountId = await answeredAccount(stripeAccount, response.headers, ownAccount);

    // totalCount is the length of THIS page (data.length), never a total: hasMore says whether more follow.
    const totalCount = isListOp ? (jsonData.data as unknown[]).length : 0;
    const hasMore = isListOp && jsonData.has_more === true ? 1 : 0;

    return {
      values: {
        operation,
        accountId,
        objectType: String(jsonData.object),
        dataHash,
        totalCount,
        hasMore,
        livemode,
      },
      apiEndpoint,
      method: 'GET',
      url: `https://${stripeHost.hostname}${path}`,
      requestHeaders: headers,
      responseHeaders: {
        'x-stripe-operation': operation,
        'x-stripe-account-id': accountId,
        'x-stripe-object-type': String(jsonData.object),
        'x-stripe-data-hash': dataHash,
        'x-stripe-total-count': String(totalCount),
        'x-stripe-has-more': String(hasMore),
        'x-stripe-livemode': String(livemode),
      },
      bn254Headers: {
        'x-stripe-data-hash': dataHash,
      },
      upstreamBody: response.body,
    };
  },
};
