# The module surface

How kagi's pieces fit together: the shared `no_std` core, the PIC modules,
the wire protocol between them, and how downstream projects embed them.

## Layered design

```
modules/common/*.rs      pure no_std fragments (crypto injected as fn pointers)
        │
        ├── modules/app/*          PIC mounts; the fluxor SDK supplies
        │                          sha256 / hmac-hkdf / aes_gcm / p256 / ed25519
        └── tests/harness/src      host mount; sha2/hkdf/aes-gcm/p256 crates
```

The fragment layer is the compatibility contract. A token minted by
`token_mint` is indistinguishable from one any conforming implementation
mints for identical inputs, and a secret sealed on a Pi opens in any other
backend implementing the same AEAD. The host mount is how that is checked:
the suites run each fragment beside crates written by other people and
compare.

## Wire protocol

`modules/common/auth_wire.rs`. Every message is a 3-byte envelope:

```
[msg_type u8][len u16 LE][payload]
```

Field encodings are `f8` = `[len u8][bytes]` and `f16` = `[len u16 LE][bytes]`.

Two carriers. Operator inputs and module-private ports — secrets, the
keyset, the control plane, the ledger — are byte streams of envelopes, and a
request there carries a `u32 LE` correlation id its reply echoes. The typed
operations other projects compose — verify, admit, grant, authorize, code
exchange, mint — are exchanges of the workspace exchange contract: the
request body is one envelope, the answer body another, every verdict is a
200, and the exchange id is the correlation, so those messages carry none of
their own. Their exchange rules and byte layouts are in
[typed-operations.md](typed-operations.md).

This is v1. There is one layout per message, changed in place when it needs
to change, with every producer, consumer, fixture and graph moving with it.
Consume through the encode/decode helpers rather than raw offsets — that is
where the length and range checks live.

### Secrets

| msg | dir | payload |
|---|---|---|
| `SECRET_GET` 0x01 | → store | `[corr][id f8]` |
| `SECRET_PUT` 0x02 | → store | `[corr][id f8][ver f8][value f16]` |
| `SECRET_LIST` 0x03 | → store | `[corr][prefix f8]` |
| `SECRET_ROTATE` 0x04 | → store | `[corr][id f8]` |
| `SECRET_VALUE` 0x11 | store → | `[corr][status][id f8][ver f8][value f16]` |
| `SECRET_ACK` 0x12 | store → | `[corr][status]` |
| `SECRET_LIST_PAGE` 0x13 | store → | `[corr][count u8][{id f8}…][more u8]` |
| `KEY_EPOCH` 0x21 | → store | `[epoch u32][kek 32B]` |

### Key lifecycle

A keyset is indexed by `(issuer, profile_id, kid)` and holds more than one
live entry, because rotation needs two keys at once. The verbs are the whole
lifecycle, in the order a rotation uses them.

| msg | payload |
|---|---|
| `KEY_ADD` 0x22 | a `KeyRecord`: loaded, not yet signing |
| `KEY_ACTIVATE` 0x23 | `[issuer f8][profile_id u16][kid f8][generation u32]` |
| `KEY_RETIRE` 0x24 | `[issuer f8][profile_id u16][kid f8][remove_after_unix u64]` |
| `KEY_REMOVE` 0x25 | `[issuer f8][profile_id u16][kid f8]` |
| `KEYSET_SNAPSHOT` 0x26 | `[count u16]` then `count` `KeyRecord`s |

A `KeyRecord` is `[issuer f8][profile_id u16][kid f8][suite u16][state u8]
[key_use u8][generation u32][activate_after_unix u64][remove_after_unix u64]
[key_ref f8]`. For a signing record `key_ref` is a vault label, never key
material.

Loading and activating are separate decisions with a deliberate gap between
them: every verifier must hold a key before anything signs with it, or the
first credential minted under it is unverifiable everywhere that has not
caught up. `RETIRE` stops signing and keeps verifying; its
`remove_after_unix` must outlast the longest credential the key ever signed.
`REMOVE` is the compromise path — immediate and unconditional.
`KEYSET_SNAPSHOT` is how a verifier that just started reaches current state.

A verifier selects the key a credential names by `(issuer, kid)` — the
credential's `iss` claim and the `kid` in its header — never by `kid` alone.
A `kid` is a name an issuer gives its own keys: two issuers in one keyset (a
cell verifying a provisioned issuer beside its own mint) may both use it,
and each credential is checked only under the key its own issuer published,
so neither issuer can sign as the other and neither shadows the other. A
credential claiming an issuer the keyset holds no key for is refused
(`verify_err::UNKNOWN_ISSUER`); a known issuer without that `kid` is
`UNKNOWN_KID`. Where a request names a profile, a key of that profile is
preferred among those sharing the `(issuer, kid)`.

### Minting and verification

| msg | dir | payload |
|---|---|---|
| `MINT_REQ` 0x31 | → mint | see below |
| `MINT_RESP` 0x32 | mint → | `[status][delivery u8][required_len u32][body f16]` |
| `VERIFY_REQ` 0x42 | → verify | the credential and the policy it must satisfy |
| `VERIFY_RESP` 0x43 | verify → | a typed `VerifiedIdentity` |

```text
MINT_REQ:
[request_type u8][suite u16][profile_id u16][kid f8]
[ttl_seconds u32][iss f16][sub f16][aud f16][scope f16]
[thumbprint_alg u8][jkt f8][extra_count u8]
( [key f8][valtype u8][value f16] ) * extra_count
```

An empty `kid` selects the profile's active key, which is what a caller
minting a fresh credential should ask for: pinning one would defeat
rotation. A non-empty `iss` confines the choice to that issuer's keys; the
minted `iss` claim is always the signing key's issuer, since a verifier
selects the key by `(iss, kid)`. `jkt` is length-checked against `thumbprint_alg`, so a thumbprint
of any supported digest is expressible and only the right length is
accepted. An empty `jkt` omits the `cnf` claim, which is how a token with no
DPoP binding is minted. Up to `MAX_EXTRA_CLAIMS` (32) custom claims travel
with the request (valtype 1=Str, 2=U64, 3=Bool, 4=Raw JSON) and reach
`jose::write_access_claims_ext`, so the emitted claim set matches what any
other consumer of that fragment emits.

A mint reply's `status` is a `mint_err` code rather than a shared `ST_*` one,
because a reader has to know what a refusal meant for a mint specifically.
`required_len` is the credential's true length whatever the delivery, so a
caller sizing a buffer never has to infer it from `body`.

`VERIFY_RESP` carries a typed identity rather than claims JSON. The policy
travels with the request, so the audience check happens in one place instead
of once per caller.

### Admission and the OAuth surface

| msg | dir | payload |
|---|---|---|
| `ADMIT_REQ` 0x35 | → admission | the credential and DPoP proof, with the request they were made for |
| `ADMIT_RESP` 0x36 | admission → | subject, device, key binding and the evidence established, or a typed refusal |
| `GRANT_REQ` 0x37 | → admission | as `ADMIT_REQ`; admission mints as well |
| `GRANT_RESP` 0x38 | admission → | `[status][token f16]` |
| `AUTHORIZE_REQ` 0x39 | → authcode | the client's ask plus the subject's presentation |
| `AUTHORIZE_RESP` 0x3A | authcode → | `[status][code f16][redirect_uri f16][state f16]` |
| `CODE_EXCHANGE_REQ` 0x3B | → authcode | `[code f16][redirect_uri f16][client_id f8][code_verifier f16]` |
| `CODE_EXCHANGE_RESP` 0x3C | authcode → | `[status][access_token f16][id_token f16]` |

A grant request carries no subject, audience, scope or lifetime. The subject
and key binding come from the credential admission established; the audience,
scope and lifetime are deployment params on the admitter. A client cannot ask
for a wider audience or a longer life because there is no field to ask in.

Every reply in this family refuses at decode to carry both a refusal status
and a payload: a caller that ignored `status` cannot end up holding something
token-shaped.

### Assurance

Admission is the only stage that sees both what the enrolment record says
was proved and what the request in front of it just proved, so it is where
the two are combined. `ADMIT_RESP` carries the result as a fixed-width
`assurance::EvidenceWire` — a method bitset, a key binding, two flags and
the time of the proof — and both minters render it into the `amr`, `acr`
and `auth_time` claims through the same fragment a relying party scores
with. The bitset is the fragment's own, so a method added there needs no
change to any wire that carries one.

`VERIFY_RESP` reports the same shape, read out of the credential's own
claims rather than inferred from its form: a `cnf` binding says a
credential is non-bearer, which is one fact among the several a level is
scored from.

### Replay

A DPoP proof admits once. Each module keeps a time-bounded, fail-closed
window in its own memory: an entry lives until the proof it came from would
be refused as stale anyway, and a saturated window refuses rather than
evicting, because an eviction under load is an admission under load.

That window is memory, so it answers for one process. The modules whose
decisions rest on the shared ledger — `mint_admission` and `authcode` —
additionally claim the proof's replay identifier under `NS_REPLAY`, as a
create-only write: the first caller records it and every other gets a
conflict, at one linearization point, whichever replica they reached and
whether or not a process has restarted since. A claim that cannot be made
refuses, because the ledger's absence must not become a way to replay.

The key is a digest of the proof, not the client's own `jti`, which is
whatever the client wrote. The entry expires with the proof: one outside its
freshness window is refused before it is ever offered, so remembering it
longer would be paying to store what nothing can present.

Modules whose state is their own memory — `e2ee_state_endpoint`,
`keypackage_endpoint` — keep only the local window, and correctly: a proof
replayed at another replica reaches a different pool of state and can take
nothing this one holds.

### Control plane

| msg | payload |
|---|---|
| `REVOKE` 0x51 | `[id f8]` |
| `ENROL_AUTH_REQ` 0x53 | `[corr][purpose u8][ttl_seconds u32][audience f16]` |
| `ENROL_AUTH_RESP` 0x54 | `[corr][status][auth_id f8][secret f8][expires_at u64]` |

Statuses: `OK=0, NOT_FOUND=1, DECRYPT_FAILED=2, MALFORMED=3, NO_KEY=4,
FULL=5, BAD_SIGNATURE=6, EXPIRED=7, CONFLICT=8, UNAVAILABLE=9, RETAINED=10`.
`RETAINED` is the store's retention or legal hold refusing a ledger write: the
ledger is up, and asking again changes nothing until the hold ends. The
admission and OAuth families carry their own typed reasons (`admit_err`,
`grant_err`, `authz_err`) so a refusal says which question was answered.

## Ledger protocol

`modules/common/state_wire.rs` carries the durable side: conditional writes
and reads against `security_state`, keyed by a namespace byte. Namespaces
declare what they need — `requires_linearized` for the ones where a stale
read is a security answer, and a minimum durability fence per namespace, so
a deployment cannot quietly serve identity decisions from a volatile tier.
Its message ids start at `0x60`, above everything `auth_wire` has claimed.

## secret_store

Encrypted store with one KEK, delivered as `KEY_EPOCH`; every request
answers `ST_NO_KEY` until it arrives. Records are sealed with AES-256-GCM in
the `secret_record.rs` envelope — AAD binds `id ‖ 0x00 ‖ version_id`, so
ciphertext cannot be swapped between identities, and nonces are
`epoch u32 ‖ counter u64` with the counter seeded from wall-clock millis so
a restart never reuses a nonce under the same key.

Persistence is a single file `secrets/store.bin` through the fs contract:
`["KSF1"][body_len u32]` then concatenated records, full-file rewrite and
fsync on PUT and ROTATE. `answer::RETRY` from a provider still initialising holds
and retries; a hard error degrades to memory-only with one log line.

The format is the portable part: a store sealed by a Pi module opens
unchanged wherever the same KEK and the same AEAD are available. secret_store
builds for `bcm2712` and `wasm`. The wasm build is the browser backend: with
no fs provider there it runs memory-only, and the AES-256-GCM sealing uses the
SDK's portable code path. It exports the fluxor module ABI and imports only
the declared host capability surface.

`MSG_SECRET_DERIVE` (`[corr][id f8][context f16]`) answers
`HMAC-SHA256(secret, "kagi/secret-derive.v1" ‖ context)` for one context
(`modules/common/secret_derive.rs`), the secret itself never leaving the
store. A secret several hosts must hold alike is provisioned into each
host's store once and read only that way: the traffic fabric's route seed secret
(`fabric/route-seed`), from which every route builder derives its route's
seed secret for `"fabric-route-seed.v1" ‖ service ‖ hash_seed_ref`, so the
directors of a route agree per flow on every host.

## keychain

The `secret` contract's provider: an application's named secrets, one sealed
file each in the person's data directory. `keychain` derives its key from the
platform's root at every start, hands it to the graph's `key_vault`, and keeps
no copy. It shares nothing with `secret_store`, which takes its key from a port
and serves a channel.

An item is sealed whole, with its name in the associated data, so a file moved
to another name does not open. An old copy of a file put back does: the platform
keeps no counter to tell it by. A write goes to a temporary name and is renamed
over the item, so a reader finds the old item or the new one.

With no root key, or an `fs` that cannot keep a file durably, a write is refused
and nothing is kept unsealed. One request is worked on at a time; another caller
is answered `BUSY`.

`kagi_cli` is the `kagi` command. Its graph composes the same `keychain` with
`operator: yes`, which is what lets it reach every application's items.
[guides/secrets.md](../guides/secrets.md) covers its use and who may read what.

## token_mint

Stateless JWS minting, WCET-bounded at four signs per step. The bound is a
count rather than a duration, and what a sign costs depends on the suite:
an ML-DSA-87 signature is orders of magnitude more work than an ES256 one,
so a deployment choosing a post-quantum issuer key is choosing a longer
step.

Token assembly is the `jose.rs` fragment — the same fragment every other
minting path mounts, which is what makes their output identical. Every
signature scheme here is deterministic (RFC 6979 ECDSA, RFC 8032 EdDSA,
FIPS 204 ML-DSA in its deterministic variant), so no runtime entropy is
needed.

Signing goes through the fluxor `key_vault` capability surface, and that is
the only signing path: a `KeyRecord` names a label, the private half is
generated inside the vault on first open, and it leaves only as signatures.
The public half is announced back out on `key_announce`, which is how
verifiers come to hold it. The module refuses to construct without a
backend, so there is no in-module key to fall back to and no second place
for one to be. The software backend is deterministic, so its tokens are
byte-identical to what an independent implementation produces for the same
claims; a device HSM may use random-k and produce its own valid ECDSA
signatures.

## token_verify

The on-target counterpart: stateless JWS verification in every implemented
credential suite, WCET-bounded at four verifies per step, `bcm2712` only.
The verifying keys arrive as the same keyset lifecycle. A `VERIFY_REQ`
splits the compact JWS with `jose.rs`, checks the signature with the SDK
primitive the key's own suite names — `ecdsa_verify`, `ed25519_verify` or
`ml_dsa_verify` — and only then range-checks `iat`/`exp` against a
60-second skew. The reply is a typed identity, so the caller authorises on fields it
did not have to parse.

## storage_key, storage_custodian and storage_key_endpoint

The storage-key service: signed grants for encrypted volumes, fresh
attachment share sets released after a device proof, rotation, renewal,
recovery and erasure, every decision audited in the ledger. Kagi holds no
volume key; the custodians' vaults rewrap shares under orders it signed.
Message ids `0x80`–`0x87`, ledger namespaces 9–13. Nodes reach the service
over `POST /storage-key`, which admits only the operations that carry their
own proof. See [storage-key.md](storage-key.md).

## Embedding elsewhere

kagi publishes to the local OCI store (`fluxor publish` → the `kagi-common`
source tree plus the module artefacts), so any fluxor-native project can add
`[dependencies] kagi = "0.0.1"`, run `fluxor sync`, and wire `token_mint`
into its graph as the provider of an exchange: the stage that needs outbound
credentials is the requester, sending one `POST` per token whose body is a
`MINT_REQ` envelope and reading the `MINT_RESP` envelope from the 200; key
material comes from the deployment's key source on `key_material`. Validation
on the receiving side is `token_verify` — the same shape, `VERIFY_REQ` in and
`VERIFY_RESP` out — or `resource_gate` if the receiving surface wants the
DPoP binding checked too.

Step by step: [../guides/embedding-token-mint.md](../guides/embedding-token-mint.md).
