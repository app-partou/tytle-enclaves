/**
 * GENERATED - do not edit. The constants of an enclave answer signed under nonce version 3: the nonce text prefix,
 * the answer commitment domain (Poseidon2 over BN254 of tagInputs) and, per provider, its short-string field, every
 * vector version it has signed (an answer names its 1-based position) and the fields each version discloses in the
 * clear. Regenerated from the verifier's format definitions, which hold this copy equal to them. The enclaves
 * (shared/src/generated/) and the verify CLI (verify/src/lib/generated/) carry the same file.
 */
export const ENCLAVE_FORMATS = {
  "bn254Modulus": "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
  "nonce": {
    "id": "format.enclave-nonce",
    "major": 3,
    "textPrefix": "tytle/format.enclave-nonce/3|"
  },
  "answer": {
    "id": "format.enclave-answer",
    "major": 1,
    "tagInputs": [
      "0x000000000000000000000000000000000000000000000000000000007479666d",
      "0x0000000000000000000000666f726d61742e656e636c6176652d616e73776572",
      "0x0000000000000000000000000000000000000000000000000000000000000001"
    ],
    "domain": "0x24a6b0a9ed8a4425246794513dd364ab0cd7761859b7d55b90da4fde8c4e5de1"
  },
  "providers": {
    "vies": {
      "field": "0x0000000000000000000000000000000000000000000000000000000076696573",
      "vectorVersions": [
        [
          {
            "name": "countryCode",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "vatNumber",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "valid",
            "encoding": "uint",
            "jsType": "boolean"
          },
          {
            "name": "name",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "address",
            "encoding": "sha256",
            "jsType": "string"
          }
        ],
        [
          {
            "name": "countryCode",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "vatNumber",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "valid",
            "encoding": "uint",
            "jsType": "boolean"
          },
          {
            "name": "name",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "address",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "dataHash",
            "encoding": "sha256",
            "jsType": "string"
          }
        ]
      ],
      "disclosed": {
        "2": [
          "countryCode",
          "valid"
        ]
      }
    },
    "sicae": {
      "field": "0x0000000000000000000000000000000000000000000000000000007369636165",
      "vectorVersions": [
        [
          {
            "name": "nif",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "name",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "cae1Code",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "cae1Desc",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "cae2Code",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "cae2Desc",
            "encoding": "sha256",
            "jsType": "string"
          }
        ],
        [
          {
            "name": "nif",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "name",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "cae1Code",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "cae1Desc",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "cae2Code",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "cae2Desc",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "dataHash",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "transport",
            "encoding": "shortString",
            "jsType": "string"
          }
        ]
      ],
      "disclosed": {
        "2": [
          "cae1Code",
          "cae2Code",
          "transport"
        ]
      }
    },
    "stripe_payment": {
      "field": "0x0000000000000000000000000000000000007374726970655f7061796d656e74",
      "vectorVersions": [
        [
          {
            "name": "operation",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "accountId",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "objectType",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "dataHash",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "totalCount",
            "encoding": "uint",
            "jsType": "number"
          },
          {
            "name": "hasMore",
            "encoding": "uint",
            "jsType": "boolean"
          }
        ],
        [
          {
            "name": "operation",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "accountId",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "objectType",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "dataHash",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "totalCount",
            "encoding": "uint",
            "jsType": "number"
          },
          {
            "name": "hasMore",
            "encoding": "uint",
            "jsType": "boolean"
          },
          {
            "name": "livemode",
            "encoding": "uint",
            "jsType": "boolean"
          }
        ]
      ],
      "disclosed": {
        "2": [
          "operation",
          "objectType",
          "totalCount",
          "hasMore",
          "livemode"
        ]
      }
    },
    "monerium_payment": {
      "field": "0x000000000000000000000000000000006d6f6e657269756d5f7061796d656e74",
      "vectorVersions": [
        [
          {
            "name": "orderId",
            "encoding": "sha256",
            "jsType": "string"
          },
          {
            "name": "state",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "orderAmount",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "currency",
            "encoding": "shortString",
            "jsType": "string"
          },
          {
            "name": "balance",
            "encoding": "uint",
            "jsType": "string"
          },
          {
            "name": "dataHash",
            "encoding": "sha256",
            "jsType": "string"
          }
        ]
      ],
      "disclosed": {
        "1": [
          "state",
          "currency"
        ]
      }
    }
  }
} as const;
