# Offline Verification Workflow

1. Verify provenance attestation signature:
   - file: provenance_attestation.v1.json
   - signature: provenance_attestation.v1.sig.b64
   - transcript: provenance_attestation.verify.json

2. Verify release checksums signature:
   - file: release_checksums.sha256
   - signature: release_checksums.sig.b64
   - transcript: release_checksums.verify.json

3. Verify each dist artifact hash matches release_checksums.sha256.

4. Trust root public key:
   - data/keys/ed25519-public.pem
