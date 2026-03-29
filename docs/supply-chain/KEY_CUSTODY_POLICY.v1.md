# Key Custody Policy v1

## Scope
Applies to RAM0NA release signing and provenance signing keys.

## Key Roles
- **TRUST_ROOT_PUBKEY_V1**: Verification trust anchor (public only in repo)
- **RELEASE_SIGNING_KEY_V1**: Detached signatures for release manifests
- **ATTESTATION_SIGNING_KEY_V1**: Detached signatures for provenance attestations

## Deterministic Controls
1. No automatic key generation during release.
2. No automatic key rotation.
3. No fallback keys.
4. Only explicitly declared key IDs are valid.
5. Refuse verification on unknown key IDs.

## Custody Rules
1. Private keys must never be committed to source control.
2. Private keys must be stored in controlled encrypted storage.
3. Any signing action must emit an operator-attributed transcript.
4. Public key fingerprints must be published and pinned.

## Rotation / Revocation
- Rotation is manual, versioned, and must create a new explicit key ID.
- Revocation requires a signed revocation notice and release gate re-approval.
