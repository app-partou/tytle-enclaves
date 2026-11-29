# Verification Guide

How to independently verify a Tytle enclave attestation, and what a verified one says: which code answered, on genuine AWS Nitro hardware, and the values it signed.

## Overview

Every API call made through a Tytle enclave produces an NSM (Nitro Security Module) attestation document. This document contains:

- **PCR0**: Hash of the enclave image (code identity)
- **Nonce**: SHA-256(responseHash|apiEndpoint|timestamp), with `|challenge` appended when the caller sent a challenge (version 2). It ties the attestation to a specific response (and, in version 2, to the request whose challenge it is, for the caller who chose it). Version 3, when the caller asks for it, names no endpoint and no plain hash at all: the outcome in the clear and two salted commitments (Nonce Version 3, below)
- **user_data**: SHA-256 of the BN254 vector the enclave encoded from the response, when the service encodes one: it ties the attestation to the data you receive. In version 3 it is the answer commitment instead
- **timestamp**: when the document was signed, stamped by the Nitro hypervisor
- **COSE_Sign1 signature**: Signed by AWS Nitro hardware, verifiable against the Nitro root CA

## What Is Signed

The attestation is a JSON object, and only part of it is signed. The NSM signs its payload (`nsmDocument`): the PCRs, its own `timestamp` (milliseconds), `user_data` and the `nonce`. The nonce in turn covers `responseHash`, `apiEndpoint`, the document's `timestamp` (seconds) and, in version 2, the `challenge`. A check can rely on these values, and on nothing else.

`attestationId`, `requestHash` and `apiMethod` are not signed. The enclave mints the id and hashes the request, but neither enters the nonce or `user_data`, so whoever hands you the JSON can write anything there: an id they want you to believe was verified, wrapped around another document's genuine signed parts. The CLI prints them under "Not signed" and needs none of them.

A version-3 document signs other fields: its nonce covers `providerId`, `vectorVersion`, `disclosed`, `answerCommitment`, `requestCommitment`, the `timestamp` and the `challenge`, and `user_data` is `answerCommitment`. It carries no `responseHash`, `apiEndpoint`, `apiMethod` or `bn254Hash`. `attestationId` is still not signed. Its opening (the salt, the vector, the request hash and the request) is no part of what is signed: it proves itself by recomputing the two commitments.

So a pass says: this code, on genuine Nitro hardware, at this signed time, answered this endpoint with this response (and, with `bn254Hash`, this vector). For version 3: this code answered this provider's question with this disclosed outcome, over a vector and a request only the holder of the opening can name. Compare those values with what you expected: the CLI prints each one under "What a pass vouches for". A version-2 challenge binds the document to the request whose challenge it is, and only the caller who chose the challenge can tell that request is theirs. To anyone else, a version-2 document says no more than a version-1 one.

A signed time more than a year old, or more than 5 minutes ahead of your clock, fails: the same bounds as Tytle's own verifier. The certificate chain is judged at the signed time, so without an age bound an old document would pass forever, and so would a backdated one if the key of a retired AWS CA ever leaked.

This repository builds four enclave services, each with its own PCR0:

| Service | Description |
|---------|-------------|
| `vies` | EU VAT number validation (VIES + HMRC) |
| `sicae` | Portuguese CAE code lookup |
| `stripe-payment` | Stripe payment data retrieval |
| `monerium-payment` | Monerium order + EURe on-chain balance |

Because this repository is public, anyone can reproduce the build, compute the expected PCR0, and verify it matches the attestation. The PCR0 and git commit of each service Tytle runs are published at:

```
GET https://api.tytle.io/api/enclave/pcr0
```

## Obtaining an Attestation Document

The verify endpoint returns the server's own verification result (`verification`) and the attestation document (`document`):

```
GET https://api.tytle.io/api/attestations/verify/:attestationId
```

What the document holds depends on who asks:

- **Anyone (no sign-in)**: the NSM material - `attestationId`, `responseHash`, `apiMethod`, `timestamp`, `nsmDocument`, `pcrs.pcr0`, `nonce`, `bn254Hash`, and `nonceVersion` + `challenge` for a version-2 document. `requestHash` and `apiEndpoint` are left out: they carry identifiers (the request carries the tax number looked up; an HMRC lookup path carries the GB VAT number). For a version-3 document, only its public fields are safe to show: `providerId`, `vectorVersion`, `disclosed`, `answerCommitment`, `requestCommitment`, `timestamp`, `challenge`, `nonceVersion`, `nonce`, `nsmDocument` and `pcrs` (and `attestationId`, which is not signed). Its opening - `salt`, `requestHash`, `requestUrl`, `requestMethod`, `requestHeaders` and the vector - is not: the request's url and headers can hold the number looked up, and the salt opens both commitments (Nonce Version 3).
- **A signed-in Tytle employee**: the full document, with `requestHash` and `apiEndpoint`.
- **A claim link** (`GET https://api.tytle.io/api/claims/verify/:token`): each attestation behind the claim with its `attestationId`, `apiEndpoint`, `responseHash`, PCR0, time and the server's verdict, but no NSM document.

Which checks each document allows:

| Check | Anonymous document | Full document |
|-------|--------------------|---------------|
| COSE_Sign1 signature and the AWS certificate chain | yes | yes |
| PCR0: published value, reproduced build, not a debug-mode enclave | yes | yes |
| PCR8: the EIF that ran was signed with Tytle's signing certificate (`--signing-cert`) | yes | yes |
| user_data equals bn254Hash; the vector you received (`--bn254`) | yes | yes |
| Nonce recomputed from responseHash, apiEndpoint, timestamp (and challenge) | no: it needs `apiEndpoint` | yes |
| Nonce of a version-3 document, and user_data equals answerCommitment | yes: it names no identifier | yes |
| A version-3 document's commitments, from its opening (`--opening`) | only for the holder of the opening | only for the holder of the opening |

For a version 1 or 2 document the nonce recompute needs the full document. The CLI below recomputes the nonce, so it needs the full document: it refuses a document without `apiEndpoint`. It never needs `requestHash`, which nothing signs (What Is Signed). With the anonymous document, do the other checks by hand (Manual Verification, steps 1-5, 7 and 9) or with any COSE library.

To download the document for independent verification (an employee's token gives the full document):

```bash
curl -s -H "Authorization: Bearer $JWT" \
  "https://api.tytle.io/api/attestations/verify/enc-YOUR-ID" \
  | jq '.document' > attestation.json
```

If you have a claim link, take the attestation ids from it:

```bash
curl -s https://api.tytle.io/api/claims/verify/YOUR_TOKEN | jq -r '.attestations[].attestationId'
```

## Quick Verification (CLI)

The `verify/` folder of this repository is a CLI that runs every check end to end and prints a report. It is not published on npm yet: build it from this repository (Node.js 20 or later):

```bash
git clone https://github.com/app-partou/tytle-enclaves.git
cd tytle-enclaves/verify
npm ci
npm run build

# Full verification (cryptographic + reproducible build; needs Docker):
node dist/cli.js --service vies --attestation attestation.json

# Cryptographic verification only (no Docker required; the report marks the rebuild SKIP):
node dist/cli.js --service vies --attestation attestation.json --skip-build

# Also check the BN254 vector you received (base64, in a file) is the one signed:
node dist/cli.js --service vies --attestation attestation.json --bn254 vector.b64

# Also check the EIF that ran was signed with Tytle's signing certificate (PCR8; Step 9):
node dist/cli.js --service vies --attestation attestation.json --signing-cert signing-cert.pem

# A version-3 document: also recompute both commitments from the opening you hold (Nonce Version 3). attestation.json is
# the answer's `attestation`, opening.json its `opening`, vector.b64 its `bn254`:
node dist/cli.js --service vies --attestation attestation.json --opening opening.json --bn254 vector.b64 --skip-build
```

Or as a single pipeline:

```bash
curl -s -H "Authorization: Bearer $JWT" "https://api.tytle.io/api/attestations/verify/enc-YOUR-ID" \
  | jq '.document' \
  | node dist/cli.js --service vies --attestation -
```

This will:
1. Verify the COSE_Sign1 signature (ES384) with the leaf certificate in the document
2. Validate the certificate chain to the AWS Nitro root CA embedded in the CLI (pinned by fingerprint), judged at the signed time; refuse a debug-mode enclave (PCR0 all zeroes)
3. Recompute the nonce (version 1, 2 or 3), check it is the nonce in the signed document (a document without one fails), check the document's `timestamp` is within 10 minutes of the signed time, and check the signed time is at most a year old and at most 5 minutes ahead of your clock. A version-3 nonce names its provider: it must be the `--service` verified, so a document is never compared with another enclave's PCR0
4. Check `user_data` equals `bn254Hash`; with `--bn254`, check the vector hashes to `bn254Hash` and, as base64, to `responseHash`. For version 3, check `user_data` equals `answerCommitment`; with the opening (`--opening`, and the vector there or by `--bn254`), recompute `answerCommitment`, the `disclosed` words, `requestCommitment` and, when it names the request, `requestHash`
5. Compare PCR0 against the published value from the API (or `--pcr0`), searching the published history for older releases
6. With `--signing-cert`, check PCR8 is that certificate's: the EIF that ran was signed with it (without it, the report only says whether the EIF was signed)
7. Reproduce the Docker build from the published commit of https://github.com/app-partou/tytle-enclaves (unless `--skip-build`: the report then marks the rebuild SKIP, never PASS, and its result line says what was not verified); the build never comes from a repository the API names
8. Extract PCR0 from the reproduced build with the pinned nitro-cli helper (`verify/Dockerfile.nitro-cli`). A commit whose build recipe (`scripts/build-recipe.json`) or nitro-cli helper differs from the CLI's own is refused, never measured another way: rebuild it with the CLI of that commit
9. Compare the reproduced PCR0 against the attestation
10. Print what a pass vouches for (the signed values, to compare with what you expected) and the fields nothing signs, then a final pass/fail report

## Manual Verification

The examples below use `vies` as the service. Replace `$SERVICE` with `sicae`, `stripe-payment` or `monerium-payment` for other services - the steps are identical.

### Step 1: Fetch PCR0 and Commit Hash

Query the public endpoint to get the PCR0 and git commit currently deployed:

```bash
SERVICE=vies

curl -s https://api.tytle.io/api/enclave/pcr0 | jq ".enclaves.$SERVICE"
```

Response:

```json
{
  "pcr0": "abc123...",
  "gitCommit": "06c87ea...",
  "repoUrl": "https://github.com/app-partou/tytle-enclaves",
  "buildDir": "vies",
  "history": [
    { "pcr0": "abc123...", "gitCommit": "06c87ea...", "deployedAt": "2026-03-01T..." }
  ]
}
```

The API key of a service is its name with `_` for `-` (`stripe_payment`, `monerium_payment`). Save the values:

```bash
PCR0_EXPECTED=$(curl -s https://api.tytle.io/api/enclave/pcr0 | jq -r ".enclaves.$SERVICE.pcr0")
COMMIT=$(curl -s https://api.tytle.io/api/enclave/pcr0 | jq -r ".enclaves.$SERVICE.gitCommit")
```

### Step 2: Clone and Checkout the Exact Commit

Check out the specific commit that produced the deployed PCR0, not the latest. Clone this repository, whatever `repoUrl` the API names:

```bash
git clone https://github.com/app-partou/tytle-enclaves.git
cd tytle-enclaves
git checkout "$COMMIT"
```

### Step 3: Reproduce the Build

Build the enclave image with the build recipe of the commit you checked out, `scripts/build-recipe.json`: linux/amd64 (what a Nitro host runs), a fixed file time (`SOURCE_DATE_EPOCH`, the same for every commit: an image changes only when what goes into it changes) and a BuildKit pinned by digest, run as its own builder. `scripts/lib/recipe.sh` builds every image of this repository with these values, and the verify CLI rebuilds with them. The image goes to a tarball, then into Docker: Docker's containerd image store (Docker Desktop's default) refuses `rewrite-timestamp` on a direct load.

The builder's name ends in the first 12 hex digits of the SHA-256 of the BuildKit image it runs, as the CLI names it (`node scripts/lib/recipe.mjs builder-name` prints it): a builder made for an earlier pin is never used for this one. The image does not depend on your umask either: a file an enclave image keeps from the checkout is copied with mode 0644, and the source folders are only compiled in build stages, so no mode from your checkout reaches the image.

```bash
# The pinned BuildKit, as its own builder (one-time)
docker buildx create --name tytle-repro-bc03338c6692 --driver docker-container \
  --driver-opt image=moby/buildkit:v0.27.1@sha256:1e110c71d389d6d24f67b9438e2f7b8da749a6ff407b22a1631e025c95599368

SOURCE_DATE_EPOCH=1767225600 docker buildx build \
  --builder tytle-repro-bc03338c6692 \
  --platform linux/amd64 \
  --provenance=false --sbom=false \
  --output "type=docker,dest=verify-$SERVICE.tar,rewrite-timestamp=true,name=verify-$SERVICE:latest" \
  -f "$SERVICE/Dockerfile" .

docker load -i "verify-$SERVICE.tar"
```

If the values in the commit's `scripts/build-recipe.json` differ from these, use the commit's (and a builder named after its BuildKit image). A commit without the file was built before the fixed recipe, with the time of its own commit.

### Step 4: Compute and Compare PCR0

Convert the Docker image to an EIF (Enclave Image Format) and extract PCR0. This uses `nitro-cli`, which only runs on Amazon Linux - but you can run it inside Docker on any machine. The `verify/Dockerfile.nitro-cli` in this repo pins the base image by digest and the nitro-cli version, so you get the same helper binary regardless of when you run it (the CLI builds its helper from the same file). Use the commit's own helper file: nitro-cli's kernel and init are in every PCR0, so another helper measures another PCR0. Build and run it for linux/amd64 on every machine: on an arm64 machine (an Apple Silicon Mac) Docker picks the arm64 variant, and that nitro-cli cannot read an amd64 image (error E48).

```bash
# Build the portable nitro-cli helper container (one-time)
docker build --platform linux/amd64 -t nitro-cli-helper -f verify/Dockerfile.nitro-cli verify/

# Convert the image to an EIF; nitro-cli prints its measurements as one JSON object
docker run --rm --platform linux/amd64 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  nitro-cli-helper build-enclave \
    --docker-uri "verify-$SERVICE:latest" \
    --output-file /tmp/verify.eif \
  | jq -r .Measurements.PCR0
```

Compare the output PCR0 against the expected value from Step 1:

```
Your PCR0:        abc123...
Expected PCR0:    abc123...  <- must match
```

The commit's `scripts/expected-digests.json` records the same PCR0 (and the image's config digest) for each enclave. On each pull request, CI builds every enclave twice and fails unless both builds are that record. That is a check on the pull request: a merge waits for it only where the main branch's protection requires it, which is a setting of the repository, not something a commit carries. Your own rebuild is what proves a commit.

### Step 5: Verify the COSE_Sign1 Signature and the Certificate Chain

The `nsmDocument` field in the attestation is a Base64-encoded COSE_Sign1 structure, signed by the Nitro Enclave's hardware key chain. To verify:

1. Decode the Base64 `nsmDocument`
2. Parse as CBOR - it's a COSE_Sign1: `[protected, unprotected, payload, signature]`; the protected header's algorithm must be ES384 (`-35`)
3. Build the Sig_structure: `["Signature1", protected, b"", payload]`
4. Extract the leaf certificate from the payload's `certificate` field
5. Verify the ECDSA P-384 (ES384) signature over the CBOR-encoded Sig_structure
6. Extract the `cabundle` from the payload. AWS orders it root first: `[ROOT, INTERM_1, ..., INTERM_N]`
7. Verify the path leaf → INTERM_N → ... → INTERM_1 → ROOT: the leaf is signed by the last cabundle member, and each member by the one before it; every member is a CA, the leaf is not
8. Verify `cabundle[0]` IS the [AWS Nitro Attestation PKI root CA](https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip): its SHA-256 fingerprint is `64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B`
9. Judge every certificate's validity at the payload's `timestamp` (milliseconds; the signing time), not at "now": the leaf lives about three hours, and the lower CAs days. The root itself must be valid now
10. Check PCR0 in the payload's `pcrs` is not all zeroes: a debug-mode enclave measures zeroes, and its memory is readable from the host, so its document proves nothing
11. Check the payload's `timestamp` is at most a year old and at most 5 minutes ahead of your clock (What Is Signed)

### Step 6: Verify the Nonce

The nonce ties the attestation to a specific response. The document says which version it signed (`nonceVersion`; absent means 1):

```
version 1: nonce = SHA-256(responseHash|apiEndpoint|timestamp)
version 2: nonce = SHA-256(responseHash|apiEndpoint|timestamp|challenge)
version 3: nonce = SHA-256("tytle/format.enclave-nonce/3|" + providerId|vectorVersion|disclosed|answerCommitment|requestCommitment|timestamp|challenge)
```

Versions 1 and 2 are explained here; version 3 under Nonce Version 3, below.

Where:
- `responseHash` = SHA-256 (hex) of the body the enclave returned: for a service that encodes a BN254 vector (the document has `bn254Hash`), the vector as base64 text; otherwise the raw HTTP response body
- `apiEndpoint` = hostname + path (e.g., `ec.europa.eu/taxation_customs/vies/services/checkVatService`)
- `timestamp` = the document's `timestamp` (Unix seconds). Since the 2026-10 enclave release it follows the hypervisor's clock, the same clock that signs the payload's `timestamp` (in milliseconds); it must be within 10 minutes of it
- `challenge` = the caller's challenge, 64 lowercase hex characters, echoed in the document (version 2 only)
- `|` = literal pipe delimiter

Example:

```
responseHash = "a1b2c3..."
apiEndpoint  = "ec.europa.eu/taxation_customs/vies/services/checkVatService"
timestamp    = 1711612200

nonce = SHA-256("a1b2c3...|ec.europa.eu/taxation_customs/vies/services/checkVatService|1711612200")
```

Recompute the nonce from the attestation fields and verify it matches the `nonce` field, and that the `nonce` field is the `nonce` in the signed payload. A payload without a nonce is not bound to the response.

### Step 7: Verify the Data Binding

When the service encodes a BN254 vector, the payload's `user_data` is SHA-256 of the vector's bytes, and the document's `bn254Hash` must equal it. If you received the vector (base64), check that SHA-256 of its decoded bytes is `bn254Hash` and that SHA-256 of the base64 text is `responseHash`. A document whose payload has `user_data` but no `bn254Hash`, or the other way round, fails.

For a version-3 document, the payload's `user_data` is `answerCommitment` (32 bytes). With the opening, recompute it as under Nonce Version 3.

### Step 8: Verify the Handler Manifest (Optional)

A handler's manifest is code in the enclave image, so PCR0 already covers it: the commit whose rebuild gives the document's PCR0 holds the manifest that ran. Services that declare one also send its hash, a SHA-256 of the manifest JSON (with deterministically sorted keys), in the `x-{service}-manifest-hash` response header and in the `x-manifest-hash` request header the enclave hashes into `requestHash`. Neither is signed (What Is Signed): use the hash to find the manifest, and the commit to trust it.

To verify:

1. Find the manifest hash in the response headers: `x-{service}-manifest-hash`
2. Read the handler's `manifest.ts` from the source commit checked out in Step 2 (the one whose rebuild gives the document's PCR0)
3. Compute `SHA-256(stableStringify(manifest))` where `stableStringify` sorts object keys recursively
4. Verify it matches the hash from step 1: the header then names the manifest that ran

The manifest describes every API query, every field derivation, and every validation policy. See [MANIFESTS.md](MANIFESTS.md) for the full specification.

### Step 9: Check Whose EIF Ran - PCR8 (Optional)

PCR0 says which code ran, not where: anyone can build this public EIF and run it in their own AWS account, and their documents carry the same PCR0. Tytle signs the EIFs it runs. A signed EIF boots with PCR8 = SHA-384(48 zero bytes || SHA-384(the signing certificate's DER)), and signing changes no other PCR. An unsigned EIF - the one you rebuild in steps 3 and 4 - has PCR8 all zeroes: compare PCR0, PCR1 and PCR2 with your rebuild, and PCR8 with the certificate.

```bash
# The PCR8 of an EIF signed with the certificate
{ head -c 48 /dev/zero; openssl x509 -in signing-cert.pem -outform DER | openssl dgst -sha384 -binary; } \
  | openssl dgst -sha384 | awk '{print $NF}'
```

It must equal PCR8 (index 8 of `pcrs` in the signed payload). PCR8 all zeroes means the EIF that ran was not signed. The CLI does this with `--signing-cert signing-cert.pem`.

Tytle will publish its signing certificate next to the PCR0s (`GET https://api.tytle.io/api/enclave/pcr0`) when it starts to run signed EIFs. Until then its EIFs are unsigned, and PCR8 is all zeroes.

## Nonce Version 3

A caller asks for version 3 by naming it in its request (`nonceVersion: 3`, always with a challenge). A request that names no version gets version 1 or 2, byte for byte as before; any other value is refused. Version 3 signs no plain hash of anything that can name the number looked up (the tax number, a company name, an account or an order id): its public fields can be shown to anyone, and they say only the outcome.

**The answer has three parts, and only one of them is public.** The enclave's answer to a version-3 request carries:

- `attestation`: the document - `attestationId`, `providerId`, `vectorVersion`, `disclosed`, `answerCommitment`, `requestCommitment`, `timestamp`, `challenge`, `nonceVersion`, `nonce`, `nsmDocument` and `pcrs`. Nothing in it names the number looked up: it is safe to show to anyone, and safe to forward as it is.
- `opening`, beside `attestation` and never inside it: `salt`, `requestHash`, `requestUrl`, `requestMethod` and `requestHeaders`. The request's url and headers can hold the number looked up, and the salt opens both commitments.
- `bn254` (also `rawBody`): the vector, which holds the number.

Keep the opening and the vector only where the number itself may be kept, and hand them only to someone who may learn the number. The CLI takes the opening only from its own file (`--opening`, the answer's `opening` as it is) and refuses a version-3 document that carries a part of it.

The enclave draws a **salt** of 31 bytes from its NSM's random number generator for each answer (62 lowercase hex; as an integer it is below the BN254 field modulus). It signs nonce version 3 only while a self-check of that generator holds (two draws, neither short, all zero, nor equal; run at start and again while it fails); otherwise it answers a nonce-3 request with a 503 whose `code` is `NONCE3_UNAVAILABLE`, and versions 1 and 2, which draw no salt, are served as before. It then computes:

```
answerCommitment  = Poseidon2([domain, providerField, vectorVersion, f_0, ..., f_(N-1), salt])     64 lowercase hex
requestHash       = SHA-256(url|method|JSON(headers))
requestCommitment = SHA-256(salt (31 bytes) || requestHash (32 bytes))                              64 lowercase hex
disclosed         = the words of the provider's disclosed fields, in the vector's order, 64 hex each, joined by ","
nonce             = SHA-256("tytle/format.enclave-nonce/3|" + providerId + "|" + vectorVersion + "|" + disclosed + "|"
                            + answerCommitment + "|" + requestCommitment + "|" + timestamp + "|" + challenge)
user_data         = answerCommitment (32 bytes, big-endian)
```

Where:
- `JSON(headers)` is the exact text of the header object as the answer's `opening.requestHeaders` gives it: its keys in the order the answer lists them (the order the enclave built the object in, never sorted), compact JSON with no space after `:` or `,`, and JSON's own string escapes (`JSON.stringify` in JavaScript; in another language, serialize the parsed object keeping its key order, or hash the `requestHeaders` text as received). A verifier that sorts the keys or pretty-prints gets another hash. `url` and `method` are taken as given, and the three are joined by `|`
- Poseidon2 is the Poseidon2 hash over the BN254 scalar field (width 4, x^5, 8 full and 56 partial rounds, the reference parameters; `shared/src/poseidon2.ts`, which checks its permutation against the reference's published test vector). The hash is a sponge that starts its capacity element at the input length times 2^64, so inputs of different lengths never collide
- `domain` = Poseidon2 of `[0x7479666d ("tyfm"), the ASCII bytes of "format.enclave-answer" as one integer, 1]` = `0x24a6b0a9ed8a4425246794513dd364ab0cd7761859b7d55b90da4fde8c4e5de1`
- `providerId` is the provider's lower-case name (`vies`, `sicae`, `stripe_payment`, `monerium_payment`) and `providerField` its UTF-8 bytes as one integer
- `vectorVersion` is the 1-based position of the vector's field list among every field list the provider has signed; `f_i` is word i of the vector (N words of 32 bytes, big-endian)
- `url`, `method` and `headers` are the request the enclave sent upstream: its secrets stripped (an `Authorization` header never enters it), the manifest hash added as `x-manifest-hash`
- `timestamp` is the document's own time (Unix seconds) and `challenge` the caller's (64 lowercase hex)

Every constant (the prefix, the domain, the provider fields, the field lists and the disclosed table) is in `shared/src/generated/enclaveFormats.ts`, and the recipe in `shared/src/answerFormat.ts`; the verify CLI carries both files unchanged. `shared/src/__tests__/fixtures/enclave-answer-vectors.json` holds golden vectors computed from this formula alone: the enclave's tests reproduce each one byte for byte.

The disclosed fields are fixed per provider and vector version, and never change for a version that was signed (a new version adds its own row):

| Provider | Vector version | Disclosed, in the clear |
|----------|----------------|-------------------------|
| `vies` | 2 | `countryCode`, `valid` |
| `sicae` | 2 | `cae1Code`, `cae2Code`, `transport` |
| `stripe_payment` | 2 | `operation`, `objectType`, `totalCount`, `hasMore`, `livemode` |
| `monerium_payment` | 1 | `state`, `currency` |

The number, the names, addresses, account and order ids, amounts and the data hashes are never disclosed.

**With the document alone** (no opening), recompute the nonce from `providerId`, `vectorVersion`, `disclosed`, `answerCommitment`, `requestCommitment`, `timestamp` and `challenge`; check it is the payload's nonce, that `user_data` is `answerCommitment`, and PCR0 against the published value of that provider's enclave (never another's). You learn the disclosed outcome and nothing that identifies the number.

**With the opening** - the salt and the vector, and optionally the request hash and the request - recompute `answerCommitment` from the vector and the salt, `disclosed` from the vector, `requestCommitment` from the salt and the request hash, and the request hash from the request. The CLI reads the opening from `--opening`: the answer's `opening` field saved as a JSON file (`salt`, and any of `requestHash`, `requestUrl`, `requestMethod`, `requestHeaders`, plus `vector` as base64 if you like); the vector may come by `--bn254` instead.

Example (the `vies` golden vector `nonce@3+answer@1/vies-2-valid`: a DE number answered valid; a test value that fails the German check digit, so no registrant's):

```
providerId        = vies, vectorVersion = 2
disclosed         = 0000...4445,0000...0001                  (countryCode "DE", valid 1)
salt              = 5e41256e8021181fbb37c06dc5295374ccba618822acc9b497a0cc2b46ef79
requestHash       = 0c359d9dc5e78d02476adf3c423342f527a13ac0efb74f50f99aecc6abb95da9
answerCommitment  = 06d74817b5d6b613e4ad96dd2b39a3b7646738dd558c94e14c3bcf9606ee5a30
requestCommitment = 676dad1aa9afc3e4f94df9176fe0088fa5a90a049e0ed444b5a4b0330bbe1bdb
timestamp         = 1791201600
challenge         = b7599dc6fb565c45edbb6f058d7b7ad5d59a1b1ec48ca4f9ed937582869ee2f4
nonce             = cd398b78ce1276b94270adf2d6b97671c40f807a54960d336a698bb201c1822e
```

## Why This Works

1. **PCR0 is deterministic**: Same source code + same base images + same dependencies = same PCR0
2. **PCR0 is in the attestation**: The NSM hardware includes PCR0 in the signed attestation document
3. **The signature is unforgeable**: Only AWS Nitro hardware can produce valid COSE_Sign1 signatures that chain to the Nitro root CA
4. **The nonce is bound**: The nonce commits the attestation to a specific API response (and, in version 2, to the request whose challenge it is: only the caller who chose the challenge can tell). In version 3 it commits to the provider, the outcome and the two commitments
5. **The data is bound**: `user_data` commits the attestation to the BN254 vector you receive (in version 3, through the salted answer commitment)
6. **The operator is bound** (a signed EIF): PCR8 names the certificate whose key signed the EIF that ran
7. **The time is bound**: the signed `timestamp` says when; a document more than a year old fails

Together, this proves: "This specific response came from this specific code running in genuine Nitro hardware" - and, with PCR8, from an EIF Tytle signed. It proves nothing about the fields nothing signs: `attestationId`, `requestHash` and `apiMethod` (What Is Signed).

## PCR0 Drift

Any change to the enclave code, dependencies, or base image produces a new PCR0. When we update an enclave:

1. The new PCR0 is recorded and published via the public API: `GET https://api.tytle.io/api/enclave/pcr0`
2. The `history` array in the API response contains all previous PCR0 values with their git commits and deployment timestamps
3. Previous attestations remain valid against their respective PCR0 values for a year after they were signed (the age bound) - use the `history` array to find the matching entry
4. A new signing certificate changes PCR8 only: PCR0 stays the same

## Tools

For automated verification, build and run the CLI (see Quick Verification):

```bash
node verify/dist/cli.js --service vies --attestation attestation.json
```

For programmatic verification in other languages, use any COSE/CBOR library:

- Python: `pycose`, `cbor2`
- JavaScript: `cose-js`, `cbor`
- Go: `go-cose`
- Rust: `coset`, `ciborium`

The AWS Nitro root certificate is available at:
https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip
