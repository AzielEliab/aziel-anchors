# Operator root custody and recovery

Status: **needs owner decision**

`keys/operator-root.json` publishes `public_key: null`. `loadPinnedRoot` returns null. `verifyWitnessRotation` and `gateWitnessRotation` return `WITNESS-ROTATION-NO-ROOT` for every rotation document, including one that includes `sig_old` and `sig_root`. `rotate-keys.yml` runs that gate before it mints keys, so the job refuses and does not generate a key.

This repository does not generate an operator root. This procedure does not put a public key in the pin. Choosing where the private key lives, generating it, and committing the public key are not done here.

## What the owner decides

needs owner decision, by Aziel Eliab, before any rotation can succeed:

1. Custody of a root private key. No such key exists yet: this repository has not generated one, and the published pin is null. It must not be committed, and it must not be stored in `WITNESS_ED25519_PKCS8` or `AUDITOR_ED25519_PKCS8`. Those Actions secrets are the keys a rotation is meant to constrain. If a root is created later, its private key stays outside this repository.
2. Publication of the root public key only. A later commit may set `keys/operator-root.json` `public_key` to the 32-byte Ed25519 public key, base64url, no padding. The file stays a public pin. `keys/epochs.json` is not rewritten. `anchors/log.jsonl` is not rewritten.
3. Whether a lost root is replaced. This document does not choose a replacement.

## Rotation after a root is pinned

The rotation body is `AZRT-WITNESS-ROTATION-1.0` with `role` `witness`, `from_public_key` equal to the current `keys/witness.pub`, and a different `to_public_key`. `sig_old` must verify with the old witness public key and `sig_root` must verify with the pinned operator root, both over the canonical body from `rotationBody`. Only then may `rotate-keys.yml` mint a witness key. It deletes the minted file when that public key is not `to_public_key`.

These documents stay refused:

| Code | When |
|---|---|
| `WITNESS-ROTATION-NO-ROOT` | The pin is null or is not a 32-byte public key. This is the published state. |
| `WITNESS-ROTATION-UNSIGNED` | Neither signature verifies. |
| `WITNESS-ROTATION-OLD-ONLY` | Only the old witness key verifies. |
| `WITNESS-ROTATION-ROOT-ONLY` | Only the root verifies. |
| `WITNESS-ROTATION-MALFORMED` | The body is not a witness rotation, or the public keys do not match the body. |
| `WITNESS-ROTATION-GENERATED-MISMATCH` | The minted witness public key is not the `to_public_key` that verified. |

An authorized rotation is both signatures verifying against a pinned root. That check is in `scripts/witness-rotation.mjs`. `tests/witness-rotation.test.mjs` exercises it with ephemeral keys created in the test process. Those keys are not the published root. The published pin remains null, so that path is not available for this repository's witness key until the owner pins a public key.

## Recovery

If the root private key was never created, nothing further is required for the current refusal. Rotations stay `WITNESS-ROTATION-NO-ROOT`.

If the owner later pins a public key and then loses the private key, a rotation still cannot pass, because `sig_root` will not verify. Clearing the pin returns every rotation to `WITNESS-ROTATION-NO-ROOT`. Putting a different public key in the pin is a new root. It does not change `anchors/log.jsonl` or `keys/epochs.json`. Whether to clear the pin, publish a new public key, or leave rotations refused is needs owner decision. This repository does not generate that key.

Paid satellite stays HELD. Cap-7 is not ICANN.
