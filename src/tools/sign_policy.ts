import { readFileSync, writeFileSync } from "node:fs";
import { POLICY_CANONICALIZATION_VERSION, readImmutablePolicyKeyMap, signPolicyCanonical } from "../crypto/policyCanonical.js";

const [, , policyPath] = process.argv;
if (!policyPath) {
  throw new Error("POLICY_PATH_REQUIRED");
}

const keyMap = readImmutablePolicyKeyMap();
if (keyMap.size !== 1) {
  throw new Error("POLICY_KEY_MAP_INVALID");
}
const [activeKeyId] = [...keyMap.keys()];
const privateKeyPem = readFileSync("data/keys/ed25519-private.pem", "utf8");
const policy = JSON.parse(readFileSync(policyPath, "utf8"));
policy.canonicalization_version = POLICY_CANONICALIZATION_VERSION;
policy.allowed_key_ids = [activeKeyId];
policy.required_signatures = 1;
policy.key_set_version = "keyset-v1";
policy.signatures = [];
const signed = signPolicyCanonical(policy, privateKeyPem);
policy.signatures = [{ key_id: activeKeyId, algorithm: "ed25519", signature: signed.signature_b64 }];
writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n", "utf8");
console.log(JSON.stringify({ policy_hash: signed.policy_hash, key_id: activeKeyId }));
