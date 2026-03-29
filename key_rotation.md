# Key Rotation

Current state
- Allowed key IDs are locked by the policy bundle and the immutable key map under `data/keys`.
- Runtime activation refuses bundles whose `allowed_key_ids` differ from the immutable trust set.
- Threshold signing is enforced by `required_signatures` in the bundle.

Rotation process
1. Generate the replacement public key and compute its `sha256:` key ID.
2. Stage the new trust root material in a release branch without removing the old key.
3. Update `allowed_key_ids` to the exact approved set and increase `key_set_version`.
4. Raise `required_signatures` to the desired threshold for the transition window.
5. Re-sign `policy.bundle.json` with the new threshold and verify activation on a cold start.
6. Deploy runtime and standalone verifier artifacts together.
7. Remove retired key IDs only after all environments accept the new bundle.

Rules
- Never rotate keys by changing the runtime trust store without shipping a matching bundle update.
- Never lower the threshold to bypass a missing signer.
- Treat any bundle/key-set mismatch as a launch blocker.
